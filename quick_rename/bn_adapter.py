"""Binary Ninja side of Quick Rename.

Converts a function's High Level IL into a :class:`~.core.models.FuncModel`,
collects parameter names of called functions from Binary Ninja's types, runs the
rename engine and writes accepted names back as user variable names.  The names
Quick Rename gives are recorded in the function's metadata, so a later run may
refine them and :func:`reset_function` can restore the generated names.

Every Binary Ninja API access is guarded: an unreadable expression becomes an
opaque constant in the model instead of aborting the whole function.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import math
import os
import re
import stat
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Collection, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core.builtin_signatures import BUILTIN_SIGNATURES
from .core.detector import (
    SOURCE_FLAG,
    SOURCE_OTHER,
    SOURCE_REGISTER,
    SOURCE_STACK,
    classify_variable,
    is_auto_field_name,
    is_auto_function_name,
    is_auto_name,
)
from .core.engine import MAX_PASSES, Rename, RenameEngine, RenameResult
from .core.errors import ModelError, QuickRenameError
from .core.models import (
    MAX_ARGS,
    MAX_DEPTH,
    MAX_NAME_LENGTH,
    MAX_NODES,
    MAX_STRING_LENGTH,
    MAX_TYPE_LENGTH,
    MAX_VARS,
    AddrOf,
    Assign,
    BinOp,
    Call,
    Const,
    FieldAccess,
    FuncModel,
    GlobalRef,
    Node,
    StrConst,
    UnaryOp,
    Var,
    iter_nodes,
)
from .core.naming import callee_base_name, is_identifier, strip_decorations, strip_verb_prefix
from .core.reader import decode_c_string, decode_wide_string
from .core.rules import (
    DEFAULT_ENABLED,
    DEFAULT_GENERIC_PARAMETER_NAMES,
    DEFAULT_RESOLVED_PREFIX,
    default_rules,
    resolved_functions,
)
from .core.signatures import (
    MAX_DECL_LENGTH,
    MAX_PARAMS,
    MAX_SIGNATURE_FILE_BYTES,
    Param,
    ParseResult,
    Signature,
    SignatureDB,
    parse_signatures,
)

__all__ = [
    "AdapterError",
    "AnalysisSkippedError",
    "ApplyOutcome",
    "FunctionOutcome",
    "LEGACY_AUTO_RUN_KEY",
    "LOGGER_NAME",
    "METADATA_KEY",
    "ModelBuild",
    "RenameConfig",
    "ResetOutcome",
    "STATE_KEY",
    "STATE_VERSION",
    "apply_renames",
    "auto_run_done",
    "build_model",
    "call_order",
    "clear_auto_run",
    "force_analysis",
    "function_label",
    "is_library_function",
    "line_variables",
    "load_signature_file",
    "log",
    "mark_auto_run",
    "process_function",
    "recorded_names",
    "reset_function",
    "signature_file_version",
    "undo_group",
]

LOGGER_NAME = "QuickRename"
METADATA_KEY = "quick_rename.names"
"""Function metadata: ``{"version": 1, "records": {variable key: [name before, name given, was a user
variable (0/1), type text]}}`` (the first release stored the records dict itself)."""
RECORDS_VERSION = 1
STATE_KEY = "quick_rename.state"
"""View metadata (saved with the database): ``{"version": 1, "autoRan": true}`` once Rename After Initial
Analysis ran for the file."""
STATE_VERSION = 1
LEGACY_AUTO_RUN_KEY = "quick_rename.autoRan"
"""View metadata of the first release: 1 once Rename After Initial Analysis ran.  It is read when
:data:`STATE_KEY` is absent and moved to :data:`STATE_KEY` the next time the mark changes."""

NODE_BUDGET = 500_000
"""Most model nodes built for one function; larger functions are truncated."""
_STOP_POLL = 256
"""Statements converted between two cancellation polls."""
STMT_BUDGET = 100_000
EXPR_DEPTH_LIMIT = MAX_DEPTH - 16
"""Expressions nested deeper than this are replaced by an opaque constant."""
MAX_LIST_ITEMS = 100_000
MAX_RECORDS = MAX_VARS
_MAX_REGISTERS = 8192
_MAX_MEMBERS = 4096
_MAX_CALLEES = 4096
_TYPE_KEY_LENGTH = 200

SKIPPED_ANALYSIS = (
    "analysis of this function was skipped (it may be too large); to rename it, analyze it first: "
    "raise analysis.limits.maxFunctionSize if needed, then right-click the function and choose "
    "Reanalyze Function (or let Quick Rename force its analysis)"
)


class AdapterError(QuickRenameError):
    """A function cannot be processed (no HLIL, analysis skipped ...)."""


class AnalysisSkippedError(AdapterError):
    """Binary Ninja skipped the analysis of the function (usually because it is too large)."""


def log(level: str, text: str) -> None:
    """Write to the Binary Ninja log under the Quick Rename logger name."""
    writer = getattr(bn, f"log_{level}", None) or getattr(bn, "log_info", None)
    if writer is None:  # pragma: no cover - every Binary Ninja has log_info
        return
    try:
        writer(text, LOGGER_NAME)
    except TypeError:  # pragma: no cover - very old API without logger names
        writer(text)


# ------------------------------------------------------------------ helpers


def _safe(getter: Callable[[], Any], default: Any = None) -> Any:
    try:
        return getter()
    except Exception:
        return default


def _safe_str(getter: Callable[[], Any]) -> str:
    value = _safe(getter)
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:
        return ""


def _op(instr: Any) -> str:
    operation = getattr(instr, "operation", None)
    name = getattr(operation, "name", None)
    return name if isinstance(name, str) else ""


def _is_instr(value: Any) -> bool:
    return _op(value) != ""


def _type_class(type_: Any) -> str:
    return _safe_str(lambda: type_.type_class.name)


def _clamp(value: Any, bits: int = 64) -> int:
    try:
        number = int(value)
    except Exception:
        return 0
    limit = 1 << (bits * 2 - 1)
    if -limit < number < limit:
        return number
    return number & ((1 << bits) - 1)


def _capped(value: Any, limit: int = MAX_LIST_ITEMS) -> Tuple[List[Any], bool]:
    """The first ``limit`` items of ``value`` and whether it had more (an unreadable value reads as empty)."""
    if value is None:
        return [], False
    try:
        items = []
        for index, item in enumerate(value):
            if index >= limit:
                return items, True
            items.append(item)
        return items, False
    except Exception:
        return [], False


def _list(value: Any, limit: int = MAX_LIST_ITEMS) -> List[Any]:
    return _capped(value, limit)[0]


def _cap_note(what: str, limit: int) -> str:
    """The report note for a list that was cut at ``limit`` items."""
    return f"at least {limit + 1} {what} in one list; only the first {limit} were read"


def _same(first: Any, second: Any) -> bool:
    if first is second:
        return True
    try:
        return bool(first == second)
    except Exception:
        return False


_QUALIFIED_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:::~?[A-Za-z_$][A-Za-z0-9_$]*)*\Z", re.ASCII)
_TAG_PREFIX = re.compile(r"^(?:(?:const|volatile)\s+)*(?:struct|class|union)\s+")


def _symbol_name(symbol: Any) -> str:
    """The name to use for a symbol: its short (demangled) name when that is a plain name."""
    if symbol is None:
        return ""
    short = _safe_str(lambda: symbol.short_name)
    raw = _safe_str(lambda: symbol.name)
    if short and _QUALIFIED_NAME.match(short):
        return short
    if raw and is_identifier(raw):
        return raw
    return short or raw


def function_label(func: Any) -> str:
    """A readable name for ``func``."""
    name = _symbol_name(_safe(lambda: func.symbol)) or _safe_str(lambda: func.name)
    if name:
        return name[:MAX_NAME_LENGTH]
    start = _safe(lambda: int(func.start))
    return f"sub_{start:x}" if isinstance(start, int) else "function"


def is_library_function(func: Any) -> bool:
    """True for a function Binary Ninja identified as library code (signature or WARP match)."""
    return _safe_str(lambda: func.symbol.type.name) == "LibraryFunctionSymbol"


@contextlib.contextmanager
def undo_group(bv: Any) -> Iterator[None]:
    """One undo step for the changes made inside (when the API supports it)."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
    else:  # pragma: no cover - API without undoable_transaction
        yield


def variable_key(bn_var: Any) -> Optional[str]:
    """A stable key for a function variable: ``source type:index:storage``."""
    source = _safe(lambda: int(bn_var.source_type))
    index = _safe(lambda: int(bn_var.index))
    storage = _safe(lambda: int(bn_var.storage))
    if not all(isinstance(value, int) for value in (source, index, storage)):
        return None
    return f"{source}:{index}:{storage}"


def _all_vars(func: Any) -> List[Any]:
    """The function's variables and parameters, each once."""
    found: List[Any] = []
    keys: Set[str] = set()
    variables, cut_vars = _capped(_safe(lambda: func.vars), MAX_VARS)
    parameters, cut_params = _capped(_safe(lambda: func.parameter_vars), MAX_VARS)
    if cut_vars or cut_params:
        log("warn", f"{function_label(func)}: {_cap_note('variables', MAX_VARS)}")
    for bn_var in variables + parameters:
        key = variable_key(bn_var) or f"id:{id(bn_var)}"
        if key not in keys:
            keys.add(key)
            found.append(bn_var)
    return found


def _read_records(func: Any) -> Tuple[Dict[str, List[Any]], bool]:
    """The records of :func:`recorded_names` and whether they may be written back.

    Records of a newer layout (a version above :data:`RECORDS_VERSION`) are
    neither read nor overwritten; missing or corrupt records read as none.
    """
    raw = _safe(lambda: func.query_metadata(METADATA_KEY))
    if not isinstance(raw, dict):
        return {}, True
    if "version" in raw:
        version = raw.get("version")
        if isinstance(version, bool) or not isinstance(version, int):
            return {}, True
        if version > RECORDS_VERSION:
            return {}, False
        entries = raw.get("records") if version == RECORDS_VERSION else None
        if not isinstance(entries, dict):
            return {}, True
    else:
        entries = raw  # the first release: the records themselves
    records: Dict[str, List[Any]] = {}
    for key, value in itertools.islice(entries.items(), MAX_RECORDS):
        if (
            isinstance(key, str)
            and isinstance(value, (list, tuple))
            and len(value) == 4
            and isinstance(value[0], str)
            and isinstance(value[1], str)
            and value[1]
        ):
            records[key] = [value[0], value[1], 1 if value[2] else 0, str(value[3] or "")]
    return records, True


def recorded_names(func: Any) -> Dict[str, List[Any]]:
    """The names Quick Rename gave in ``func``: variable key to [before, given, was user (0/1), type]."""
    return _read_records(func)[0]


def _store_records(func: Any, records: Mapping[str, List[Any]]) -> None:
    if records:
        stored = {"version": RECORDS_VERSION, "records": {key: list(value) for key, value in records.items()}}
        _safe(lambda: func.store_metadata(METADATA_KEY, stored))
    else:
        _safe(lambda: func.remove_metadata(METADATA_KEY))


# ---------------------------------------------------------------- conversion

_CONTROL_FIELDS: Mapping[str, Tuple[str, ...]] = {
    "HLIL_BLOCK": ("body",),
    "HLIL_IF": ("condition", "true", "false"),
    "HLIL_WHILE": ("condition", "body"),
    "HLIL_DO_WHILE": ("body", "condition"),
    "HLIL_FOR": ("init", "condition", "update", "body"),
    "HLIL_SWITCH": ("condition", "cases", "default"),
    "HLIL_CASE": ("body",),
}
_EXPRESSION_FIELDS = frozenset({"condition"})
_IGNORED_STATEMENTS = frozenset(
    {
        "HLIL_NOP", "HLIL_BREAK", "HLIL_CONTINUE", "HLIL_GOTO", "HLIL_LABEL", "HLIL_NORET",
        "HLIL_UNREACHABLE", "HLIL_BP", "HLIL_TRAP", "HLIL_UNDEF", "HLIL_UNIMPL", "HLIL_UNIMPL_MEM",
        "HLIL_VAR_DECLARE",
    }
)
_ADDRESS_OPS = frozenset({"HLIL_CONST_PTR", "HLIL_IMPORT", "HLIL_EXTERN_PTR", "HLIL_CONST"})
_CAST_OPS = frozenset({"HLIL_ZX", "HLIL_SX", "HLIL_LOW_PART", "HLIL_PASS_BY_REF", "HLIL_RETURN_BY_REF"})
_DERIVED_STRING_OPS = frozenset(
    {"HLIL_CONST", "HLIL_CONST_PTR", "HLIL_EXTERN_PTR", "HLIL_IMPORT", "HLIL_CONST_DATA", "HLIL_STRUCT_INIT"}
)
_GLOBAL_SYMBOL_TYPES = frozenset({"DataSymbol", "ImportedDataSymbol", "ExternalSymbol", "ImportAddressSymbol"})
_WIDE_BUILTINS = frozenset({"BuiltinWcscpy", "BuiltinWmemcpy"})
_SOURCES: Mapping[str, str] = {
    "RegisterVariableSourceType": SOURCE_REGISTER,
    "StackVariableSourceType": SOURCE_STACK,
    "FlagVariableSourceType": SOURCE_FLAG,
    "CompositeReturnValueSourceType": SOURCE_OTHER,
    "CompositeParameterSourceType": SOURCE_OTHER,
}
_IGNORED_PARAMETER_NAMES = frozenset({"this", "This", "self", "_this"})


def _text_of(value: Any) -> Optional[str]:
    """Text from a derived string's value (a StringRef, bytes or str)."""
    if value is None:
        return None
    if isinstance(value, str):
        text: Optional[str] = value
    else:
        raw = value if isinstance(value, (bytes, bytearray)) else _safe(lambda: bytes(value))
        if isinstance(raw, (bytes, bytearray)):
            try:
                text = bytes(raw).decode("utf-8")
            except UnicodeDecodeError:
                text = decode_c_string(bytes(raw), max_chars=MAX_STRING_LENGTH)
        else:
            text = _safe_str(lambda: str(value)) or None
    if text is None:
        return None
    text = text.split("\x00", 1)[0][:MAX_STRING_LENGTH]
    if not text or not all(ch.isprintable() or ch in "\t\r\n" for ch in text):
        return None
    return text


class _Converter:
    """Builds one function's model.  Not thread-safe; one instance per function."""

    def __init__(
        self,
        func: Any,
        *,
        use_types: bool,
        node_budget: int,
        stmt_budget: int,
        improve_auto_names: bool = False,
        records: Optional[Mapping[str, List[Any]]] = None,
        should_stop: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.func = func
        self.should_stop = should_stop
        self.stopped = False  # should_stop asked to end the conversion early
        self.bv = _safe(lambda: func.view)
        self.arch = _safe_str(lambda: func.arch.name)[:64]
        self.use_types = use_types
        self.node_budget = node_budget
        self.stmt_budget = stmt_budget
        self.improve_auto_names = improve_auto_names
        self.records = {key: value[1] for key, value in (records or {}).items()}
        self.table: Dict[str, Var] = {}
        self.variables: Dict[str, Any] = {}
        self.signatures: Dict[str, Signature] = {}
        self._callees: Dict[int, Tuple[str, Optional[Signature]]] = {}
        self._globals: Dict[int, Optional[str]] = {}
        self._storage: Dict[int, frozenset] = {}
        self._register_info: Optional[Dict[str, str]] = None
        self._type_params: Optional[Set[str]] = None
        self._parameters: Optional[List[Any]] = None
        self._parameters_read = False
        self.stmts: List[Node] = []
        self.nodes = 0
        self.model_nodes = 0  # nodes of the emitted statements, kept within the model's MAX_NODES
        self.truncated = False  # a budget (nodes, statements, variables) stopped the conversion
        self.unreadable = 0
        self.shared_names = 0
        self.too_deep = 0  # subexpressions nested deeper than EXPR_DEPTH_LIMIT, each an opaque constant
        self.dropped = 0  # statements that could not be modelled and were skipped
        self.capped: Dict[str, int] = {}  # lists cut at a limit: what they hold to the limit
        self.returned: Set[str] = set()  # variables the function returns
        self.returns_other = False  # some return gives an expression that is neither a variable nor a constant

    def _items(self, value: Any, limit: int, what: str) -> List[Any]:
        """:func:`_list`, remembering in :attr:`capped` when ``value`` had more than ``limit`` items."""
        items, cut = _capped(value, limit)
        if cut:
            self.capped.setdefault(what, limit)
        return items

    def cap_notes(self) -> List[str]:
        return [_cap_note(what, limit) for what, limit in sorted(self.capped.items())]

    def _note_return(self, instr: Any) -> None:
        """Remember which variable a ``return`` statement returns (casts looked through, constants ignored)."""
        values = _list(_safe(lambda: instr.src), 2)
        if not values:
            return  # a plain return
        value = values[0] if len(values) == 1 else None
        for _ in range(8):
            if _op(value) not in _CAST_OPS:
                break
            value = _safe(lambda: value.src)
        op = _op(value)
        if op == "HLIL_CONST":
            return  # error and sentinel paths (return 0) do not decide what the function returns
        name = _safe_str(lambda: value.var.name)[:MAX_NAME_LENGTH] if op == "HLIL_VAR" else ""
        if name:
            self.returned.add(name)
        else:
            self.returns_other = True

    @property
    def returned_variable(self) -> Optional[str]:
        """The one variable every ``return`` with a non-constant value returns, if there is one."""
        if self.returns_other or self.truncated or len(self.returned) != 1:
            return None
        return next(iter(self.returned))

    # ------------------------------------------------------------ variables

    def declare(self, bn_var: Any) -> Optional[Var]:
        name = _safe_str(lambda: bn_var.name)[:MAX_NAME_LENGTH]
        if not name:
            return None
        existing = self.table.get(name)
        if existing is not None:
            known = self.variables.get(name)
            if known is not None and not _same(known, bn_var):
                # Two variables share a name: neither is renamed, the name stays taken.
                self.shared_names += 1
                del self.variables[name]
                existing = Var(name, False, existing.type_hint)
                self.table[name] = existing
            return existing
        if len(self.table) >= MAX_VARS - 1:
            self.truncated = True
            return None
        var = Var(name, self._is_auto(bn_var, name), self._type_hint(bn_var))
        self.table[name] = var
        self.variables[name] = bn_var
        return var

    def _registers(self) -> Dict[str, str]:
        if self._register_info is None:
            info: Dict[str, str] = {}
            regs = _safe(lambda: self.func.arch.regs)
            items = self._items(_safe(lambda: regs.items()), _MAX_REGISTERS, "registers") if regs is not None else []
            for item in items:
                name = _safe_str(lambda: item[0])
                if name:
                    info[name] = _safe_str(lambda: item[1].full_width_reg) or name
            self._register_info = info
        return self._register_info

    def _storage_registers(self, bn_var: Any) -> frozenset:
        storage = _safe(lambda: int(bn_var.storage))
        if not isinstance(storage, int):
            return frozenset()
        cached = self._storage.get(storage)
        if cached is None:
            name = _safe_str(lambda: self.func.arch.get_reg_name(storage))
            regs = self._registers()
            if name:
                full = regs.get(name, name)
                cached = frozenset({name, full} | {reg for reg, owner in regs.items() if owner == full})
            else:
                cached = frozenset()
            self._storage[storage] = cached
        return cached

    def _type_parameter_names(self) -> Set[str]:
        if self._type_params is None:
            type_ = self._resolve(_safe(lambda: self.func.type))
            self._type_params = {
                _safe_str(lambda: parameter.name)
                for parameter in self._items(_safe(lambda: type_.parameters), MAX_PARAMS, "prototype parameters")
            } - {""}
        return self._type_params

    def _is_auto(self, bn_var: Any, name: str) -> bool:
        source = _SOURCES.get(_safe_str(lambda: bn_var.source_type.name))
        key = variable_key(bn_var)
        recorded = key is not None and self.records.get(key) == name
        user = _safe(lambda: bool(self.func.is_var_user_defined(bn_var)))
        improve = self.improve_auto_names and name not in self._type_parameter_names()
        offset = _safe(lambda: int(bn_var.storage)) if source == SOURCE_STACK else None
        return classify_variable(
            name,
            self.arch,
            source=source,
            storage_registers=self._storage_registers(bn_var) if source == SOURCE_REGISTER else (),
            arch_registers=self._registers(),
            user_defined=user,
            recorded=recorded,
            improve_auto_names=improve,
            storage_offset=offset if isinstance(offset, int) else None,
            parameter_index=self._parameter_index(bn_var) if user else None,
        )

    def _parameter_index(self, bn_var: Any) -> Optional[int]:
        """``bn_var``'s position among the function's parameters, -1 for no parameter, None when unknown."""
        if not self._parameters_read:
            self._parameters_read = True
            raw = _safe(lambda: self.func.parameter_vars)
            self._parameters = None if raw is None else self._items(raw, MAX_VARS, "parameters")
        if self._parameters is None:
            return None
        for index, parameter in enumerate(self._parameters):
            if _same(parameter, bn_var):
                return index
        return -1

    def _resolve(self, type_: Any) -> Any:
        if type_ is not None and _type_class(type_) == "NamedTypeReferenceClass":
            deref = getattr(type_, "deref_named_type_reference", None)
            if callable(deref) and self.bv is not None:
                resolved = _safe(lambda: deref(self.bv))
                if resolved is not None:
                    return resolved
        return type_

    def _type_hint(self, bn_var: Any) -> Optional[str]:
        type_ = _safe(lambda: bn_var.type)
        if type_ is None:
            return None
        text = _safe_str(lambda: str(self._resolve(type_)))
        return text[:MAX_TYPE_LENGTH] or None

    # ----------------------------------------------------------- statements

    def _emit(self, node: Optional[Node]) -> None:
        if node is None:
            return
        if len(self.stmts) >= self.stmt_budget or self.model_nodes + node.size > MAX_NODES:
            # NODE_BUDGET counts expr() calls only; Assign, store and callee nodes come on top
            self.truncated = True
            return
        self.model_nodes += node.size
        self.stmts.append(node)

    def convert(self, root: Any) -> None:
        stack: List[Tuple[str, Any]] = [("stmt", root)]
        steps = 0
        while stack and not self.truncated:
            steps += 1
            if self.should_stop is not None and steps % _STOP_POLL == 0 and self.should_stop():
                self.stopped = self.truncated = True
                break
            kind, item = stack.pop()
            if item is None:
                continue
            if kind == "list":
                stack.extend(("stmt", sub) for sub in reversed(self._items(item, MAX_LIST_ITEMS, "statements")))
                continue
            if kind == "expr":
                self._emit(self._guarded(lambda: self.expr(item, 1)))
                continue
            op = _op(item)
            if op in _CONTROL_FIELDS:
                for name in reversed(_CONTROL_FIELDS[op]):
                    value = _safe(lambda: getattr(item, name))
                    if name in _EXPRESSION_FIELDS:
                        stack.append(("expr", value))
                    elif isinstance(value, (list, tuple)):
                        stack.append(("list", value))
                    else:
                        stack.append(("stmt", value))
                continue
            if op in _IGNORED_STATEMENTS or not op:
                continue
            if op == "HLIL_RET":
                self._note_return(item)
                stack.extend(("expr", value) for value in reversed(self._items(_safe(lambda: item.src), MAX_LIST_ITEMS, "returned values")))
                continue
            if op == "HLIL_JUMP":
                self.returns_other = True  # may leave the function: what it returns there is unknown
                stack.append(("expr", _safe(lambda: item.dest)))
                continue
            self._emit(self._guarded(lambda: self.statement(item)))

    def _guarded(self, build: Callable[[], Optional[Node]]) -> Optional[Node]:
        try:
            return build()
        except ModelError:  # the problem is local to this statement: the others are still converted
            self.dropped += 1
            return None

    def statement(self, instr: Any) -> Optional[Node]:
        op = _op(instr)
        if op == "HLIL_VAR_INIT":
            dst = self.declare(_safe(lambda: instr.dest))
            src = self.expr(_safe(lambda: instr.src), 2)
            return src if dst is None else Assign(dst, src)
        if op == "HLIL_ASSIGN":
            dest = _safe(lambda: instr.dest)
            src = self.expr(_safe(lambda: instr.src), 2)
            dest_op = _op(dest)
            if dest_op == "HLIL_SPLIT":
                # edx:eax = f(): the low part names the value
                dest = _safe(lambda: dest.low)
                dest_op = _op(dest)
            if dest_op == "HLIL_VAR":
                dst = self.declare(_safe(lambda: dest.var))
                if dst is not None:
                    return Assign(dst, src)
            return BinOp("store", self.expr(dest, 2), src)
        if op == "HLIL_ASSIGN_UNPACK":
            dests = self._items(_safe(lambda: instr.dest), MAX_ARGS, "unpacked destinations")
            src = self.expr(_safe(lambda: instr.src), 2)
            if dests and _op(dests[0]) == "HLIL_VAR":
                dst = self.declare(_safe(lambda: dests[0].var))
                if dst is not None:
                    return Assign(dst, src)
            return src
        return self.expr(instr, 1)

    # ---------------------------------------------------------- expressions

    def expr(self, instr: Any, depth: int) -> Node:
        self.nodes += 1
        if self.nodes > self.node_budget:
            self.truncated = True
            return Const(0)
        if depth > EXPR_DEPTH_LIMIT:  # only this subexpression is left out
            self.too_deep += 1
            return Const(0)
        if instr is None:
            return Const(0)
        try:
            return self._expr(instr, _op(instr), depth)
        except ModelError:
            raise
        except Exception:
            self.unreadable += 1
            return Const(0)

    def _expr(self, instr: Any, op: str, depth: int) -> Node:
        if op == "HLIL_VAR":
            var = self.declare(instr.var)
            return var if var is not None else Const(0)
        if op in _DERIVED_STRING_OPS:
            derived = _text_of(_safe(lambda: instr.derived_string_reference.value))
            if derived is not None and op != "HLIL_CONST_PTR":
                return StrConst(derived)
            if op == "HLIL_CONST_PTR":
                return self._const_ptr(instr, derived)
            if op in ("HLIL_IMPORT", "HLIL_EXTERN_PTR"):
                address = _clamp(instr.constant)
                name = self._global_name(address)
                return GlobalRef(name) if name else Const(address)
            if op == "HLIL_CONST":
                return Const(_clamp(instr.constant))
            if op == "HLIL_CONST_DATA":
                return self._const_data(instr)
        if op == "HLIL_FLOAT_CONST":
            return Const(0)
        if op == "HLIL_ADDRESS_OF":
            return AddrOf(self.expr(instr.src, depth + 1))
        if op in ("HLIL_STRUCT_FIELD", "HLIL_DEREF_FIELD"):
            return FieldAccess(
                self.expr(instr.src, depth + 1),
                self._field_name(instr, deref=op == "HLIL_DEREF_FIELD"),
                _clamp(instr.offset, 32),
            )
        if op == "HLIL_DEREF":
            return UnaryOp("deref", self.expr(instr.src, depth + 1))
        if op in _CAST_OPS:
            return UnaryOp("cast", self.expr(instr.src, depth + 1))
        if op in ("HLIL_CALL", "HLIL_TAILCALL"):
            if op == "HLIL_TAILCALL":
                self.returns_other = True  # the function returns whatever the tail-called function returns
            target, signature, callee = self._callee(_safe(lambda: instr.dest))
            args = [self.expr(param, depth + 1) for param in self._items(instr.params, MAX_ARGS, "call arguments")]
            if signature is not None and target not in self.signatures:
                self.signatures[target] = signature
            return Call(target, args, None, callee)
        if op == "HLIL_INTRINSIC":
            name = _safe_str(lambda: instr.intrinsic.name) or _safe_str(lambda: instr.intrinsic)
            target = name[:MAX_NAME_LENGTH] if name.isprintable() else ""
            return Call(target, [self.expr(param, depth + 1) for param in self._items(instr.params, MAX_ARGS, "call arguments")])
        if op == "HLIL_SYSCALL":
            return Call("", [self.expr(param, depth + 1) for param in self._items(instr.params, MAX_ARGS, "call arguments")])
        if op == "HLIL_ARRAY_INDEX":
            return BinOp("index", self.expr(instr.src, depth + 1), self.expr(instr.index, depth + 1))
        if op == "HLIL_SPLIT":
            return BinOp("split", self.expr(instr.high, depth + 1), self.expr(instr.low, depth + 1))
        return self._generic(instr, op, depth)

    def _generic(self, instr: Any, op: str, depth: int) -> Node:
        children: List[Any] = []
        for operand in self._items(_safe(lambda: instr.operands, ()), MAX_ARGS, "operands"):
            if _is_instr(operand):
                children.append(operand)
            elif isinstance(operand, (list, tuple)):
                if len(operand) > MAX_ARGS:
                    self.capped.setdefault("operands", MAX_ARGS)
                children.extend(item for item in operand[:MAX_ARGS] if _is_instr(item))
        if len(children) > MAX_ARGS:
            self.capped.setdefault("operands", MAX_ARGS)
        children = children[:MAX_ARGS]
        name = (op[5:] if op.startswith("HLIL_") else op).lower()[:32] or "op"
        if not children:
            return Const(0)
        levels = max(0, math.ceil(math.log2(len(children)))) if len(children) > 1 else 0
        nodes = [self.expr(child, depth + 1 + levels) for child in children]
        if len(nodes) == 1:
            return UnaryOp(name, nodes[0])
        return _fold(name, nodes)

    def _const_ptr(self, instr: Any, derived: Optional[str]) -> Node:
        value = _safe(lambda: instr.string)
        text = None
        if isinstance(value, tuple) and value and isinstance(value[0], str):
            text = value[0]
        elif isinstance(value, str):
            text = value
        if text is None:
            text = derived
        if text is not None:
            return StrConst(text[:MAX_STRING_LENGTH])
        address = _clamp(_safe(lambda: instr.constant, 0))
        name = self._global_name(address)
        return GlobalRef(name) if name else Const(address)

    def _const_data(self, instr: Any) -> Node:
        data = _safe(lambda: instr.constant_data)
        if data is None:
            return Const(0)
        pair = _safe(lambda: data.data_and_builtin)
        builtin = ""
        raw = None
        if isinstance(pair, tuple) and len(pair) == 2:
            raw = _safe(lambda: bytes(pair[0]))
            builtin = _safe_str(lambda: pair[1].name)
        if not isinstance(raw, bytes):
            raw = _safe(lambda: bytes(data.data))
        if not raw:
            return Const(0)
        if builtin in _WIDE_BUILTINS:
            text = decode_wide_string(raw, max_chars=MAX_STRING_LENGTH)
        else:
            text = decode_c_string(raw, max_chars=MAX_STRING_LENGTH)
        return StrConst(text) if text is not None else Const(0)

    def _global_name(self, address: int) -> Optional[str]:
        """The name of the named data symbol at ``address`` (not functions or function pointers)."""
        if address in self._globals:
            return self._globals[address]
        name: Optional[str] = None
        bv = self.bv
        if bv is not None and _safe(lambda: bv.get_function_at(address)) is None:
            symbol = _safe(lambda: bv.get_symbol_at(address))
            if symbol is not None and _safe_str(lambda: symbol.type.name) in _GLOBAL_SYMBOL_TYPES:
                data_var = _safe(lambda: bv.get_data_var_at(address))
                if data_var is None or self._function_type(_safe(lambda: data_var.type)) is None:
                    text = _symbol_name(symbol)[:MAX_NAME_LENGTH]
                    base = strip_decorations(text)
                    if text and text.isprintable() and base and not is_auto_function_name(base):
                        name = text
        if len(self._globals) < MAX_LIST_ITEMS:
            self._globals[address] = name
        return name

    def _field_name(self, instr: Any, *, deref: bool) -> str:
        type_ = self._resolve(_safe(lambda: instr.src.expr_type))
        if type_ is None:
            return ""
        if deref:
            if _type_class(type_) != "PointerTypeClass":
                return ""
            type_ = self._resolve(_safe(lambda: type_.target))
        if type_ is None or _type_class(type_) != "StructureTypeClass":
            return ""
        members = self._items(_safe(lambda: type_.members), _MAX_MEMBERS, "structure members")
        index = _safe(lambda: instr.member_index)
        offset = _safe(lambda: instr.offset)
        if isinstance(index, int) and 0 <= index < len(members):
            name = _safe_str(lambda: members[index].name)
            if name:
                return name[:MAX_NAME_LENGTH]
        for member in members:
            if _safe(lambda: member.offset) == offset:
                return _safe_str(lambda: member.name)[:MAX_NAME_LENGTH]
        return ""

    def _struct_name(self, instr: Any, *, deref: bool) -> str:
        """The name of the structure a field access reads from ("" when unknown)."""
        type_ = _safe(lambda: instr.src.expr_type)
        if deref:
            type_ = self._resolve(type_)
            if _type_class(type_) != "PointerTypeClass":
                return ""
            type_ = _safe(lambda: type_.target)
        if type_ is None:
            return ""
        if _type_class(type_) == "NamedTypeReferenceClass":
            text = _safe_str(lambda: type_.name)
        else:
            text = _safe_str(lambda: type_.registered_name.name) or _safe_str(lambda: str(type_))
        text = _TAG_PREFIX.sub("", text.strip())
        return text if _QUALIFIED_NAME.match(text) and len(text) <= 128 else ""

    # -------------------------------------------------------------- callees

    def _callee(self, dest: Any) -> Tuple[str, Optional[Signature], Optional[Var]]:
        op = _op(dest)
        constant = dest
        if op == "HLIL_DEREF":
            constant = _safe(lambda: dest.src)
        if _op(constant) in _ADDRESS_OPS:
            address = _safe(lambda: int(constant.constant))
            if not isinstance(address, int):
                return "", None, None
            cached = self._callees.get(address)
            if cached is None:
                cached = self._resolve_callee(address)
                self._callees[address] = cached
            return cached[0], cached[1], None
        return self._indirect_callee(dest)

    def _indirect_callee(self, dest: Any) -> Tuple[str, Optional[Signature], Optional[Var]]:
        """Calls through a variable, a structure member (vtables, COM interfaces) or any other expression."""
        function_type = self._function_type(_safe(lambda: dest.expr_type))
        core = dest
        for _ in range(8):
            if _op(core) not in _CAST_OPS:
                break
            core = _safe(lambda: core.src)
        op = _op(core)
        target = ""
        callee: Optional[Var] = None
        if op == "HLIL_VAR":
            bn_var = _safe(lambda: core.var)
            callee = self.declare(bn_var) if bn_var is not None else None
            if function_type is None:
                function_type = self._function_type(_safe(lambda: bn_var.type))
            if callee is not None and not callee.is_auto and not is_auto_name(callee.name, self.arch):
                target = callee.name
        elif op in ("HLIL_DEREF_FIELD", "HLIL_STRUCT_FIELD"):
            deref = op == "HLIL_DEREF_FIELD"
            member = self._field_name(core, deref=deref)
            if member and not is_auto_field_name(member) and _QUALIFIED_NAME.match(member):
                owner = self._struct_name(core, deref=deref)
                # a qualified name over MAX_NAME_LENGTH would make Call() reject the statement
                target = f"{owner}::{member}" if owner and len(owner) + 2 + len(member) <= MAX_NAME_LENGTH else member
        if not self.use_types or function_type is None:
            return target, None, callee
        key = target or self._type_key(function_type)
        signature = self._signature(key, function_type) if key else None
        if signature is None and not target:
            return "", None, callee
        return key, signature, callee

    @staticmethod
    def _type_key(function_type: Any) -> str:
        """The signature key of an indirect call's function type: ``*`` and the type's text."""
        text = "".join(ch if ch.isprintable() else "?" for ch in _safe_str(lambda: str(function_type)))
        if not text:
            return ""
        if len(text) > _TYPE_KEY_LENGTH:
            digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]
            text = text[: _TYPE_KEY_LENGTH - 20] + "#" + digest
        return "*" + text

    def _resolve_callee(self, address: int) -> Tuple[str, Optional[Signature]]:
        bv = self.bv
        if bv is None:
            return "", None
        name = ""
        function_type = None
        function = _safe(lambda: bv.get_function_at(address))
        if function is not None:
            name = _symbol_name(_safe(lambda: function.symbol)) or _safe_str(lambda: function.name)
            function_type = self._function_type(_safe(lambda: function.type))
        if not name:
            name = _symbol_name(_safe(lambda: bv.get_symbol_at(address)))
        if function_type is None:
            data_var = _safe(lambda: bv.get_data_var_at(address))
            if data_var is not None:
                function_type = self._function_type(_safe(lambda: data_var.type))
        name = name[:MAX_NAME_LENGTH]
        if not name or not self.use_types or function_type is None:
            return name, None
        return name, self._signature(name, function_type)

    def _function_type(self, type_: Any) -> Any:
        type_ = self._resolve(type_)
        if type_ is None:
            return None
        kind = _type_class(type_)
        if kind == "FunctionTypeClass":
            return type_
        if kind == "PointerTypeClass":
            target = self._resolve(_safe(lambda: type_.target))
            if target is not None and _type_class(target) == "FunctionTypeClass":
                return target
        return None

    def _signature(self, name: str, function_type: Any) -> Optional[Signature]:
        params: List[Param] = []
        named = 0
        for parameter in self._items(_safe(lambda: function_type.parameters), MAX_PARAMS, "prototype parameters"):
            param_name: Optional[str] = _safe_str(lambda: parameter.name)
            if (
                not param_name
                or not is_identifier(param_name)
                or len(param_name) > 256
                or param_name in _IGNORED_PARAMETER_NAMES
                or is_auto_name(param_name, self.arch)
            ):
                param_name = None
            else:
                named += 1
            params.append(Param(param_name, self._param_decl(parameter, param_name)))
        if not named:
            return None
        variadic = bool(_safe(lambda: function_type.has_variable_arguments.value, False))
        return_type = _safe_str(lambda: function_type.return_value)[:MAX_DECL_LENGTH]
        try:
            return Signature(name, tuple(params), variadic, return_type)
        except ModelError:
            return None

    @staticmethod
    def _param_decl(parameter: Any, name: Optional[str]) -> str:
        type_ = _safe(lambda: parameter.type)
        before = _safe_str(lambda: type_.get_string_before_name())
        after = _safe_str(lambda: type_.get_string_after_name())
        if before or after:
            text = f"{before} {name or ''}{after}".strip()
        else:
            text = f"{_safe_str(lambda: str(type_))} {name or ''}".strip()
        return text[:MAX_DECL_LENGTH]


def _fold(name: str, nodes: Sequence[Node]) -> Node:
    """A balanced tree of BinOp nodes over ``nodes`` (depth grows logarithmically)."""
    if len(nodes) == 1:
        return nodes[0]
    middle = len(nodes) // 2
    return BinOp(name, _fold(name, nodes[:middle]), _fold(name, nodes[middle:]))


@dataclass(frozen=True)
class ModelBuild:
    model: FuncModel
    variables: Mapping[str, Any]
    """Model variable name to Binary Ninja variable, for every variable that may be renamed."""
    signatures: Tuple[Signature, ...]
    """Signatures of called functions found in Binary Ninja's types."""
    truncated: bool
    notes: Tuple[str, ...]
    returned: Optional[str] = None
    """The model variable every ``return`` of the function returns (constants aside), when there is one."""


def _hlil_root(func: Any) -> Any:
    if _safe(lambda: bool(func.analysis_skipped), False):
        raise AnalysisSkippedError(SKIPPED_ANALYSIS)
    try:
        hlil = func.hlil
    except Exception as exc:
        raise AdapterError(f"HLIL is not available: {exc}") from None
    if hlil is None:
        raise AdapterError("HLIL is not available for this function")
    root = _safe(lambda: hlil.root)
    if root is None:
        raise AdapterError("the function has no HLIL")
    return root


def _converter(func: Any, *, use_binary_types: bool, improve_auto_names: bool, node_budget: int, stmt_budget: int,
               should_stop: Optional[Callable[[], bool]] = None) -> _Converter:
    converter = _Converter(
        func,
        use_types=use_binary_types,
        node_budget=node_budget,
        stmt_budget=stmt_budget,
        improve_auto_names=improve_auto_names,
        records=recorded_names(func),
        should_stop=should_stop,
    )
    return converter


def build_model(
    func: Any,
    *,
    use_binary_types: bool = True,
    improve_auto_names: bool = False,
    node_budget: int = NODE_BUDGET,
    stmt_budget: int = STMT_BUDGET,
    should_stop: Optional[Callable[[], bool]] = None,
) -> ModelBuild:
    """The model of ``func`` built from its HLIL.  Raises :class:`AdapterError` without HLIL.

    ``should_stop`` is polled during the conversion; once it returns True the
    model is truncated where the conversion stood.
    """
    root = _hlil_root(func)
    converter = _converter(
        func, use_binary_types=use_binary_types, improve_auto_names=improve_auto_names,
        node_budget=node_budget, stmt_budget=stmt_budget, should_stop=should_stop,
    )
    params = []
    for bn_var in converter._items(_safe(lambda: func.parameter_vars), MAX_VARS, "parameters"):
        var = converter.declare(bn_var)
        if var is not None:
            params.append(var)
    for bn_var in converter._items(_safe(lambda: func.vars), MAX_VARS, "variables"):
        converter.declare(bn_var)
    converter.convert(root)
    table = converter.table
    model = FuncModel(
        function_label(func),
        tuple(table[param.name] for param in params),
        tuple(converter.stmts),
        tuple(table.values()),
        converter.arch,
    )
    notes = []
    if converter.truncated:
        notes.append("the function is too large; only part of it was analysed")
    if converter.too_deep:
        notes.append(f"{converter.too_deep} expression(s) nested more than {EXPR_DEPTH_LIMIT} levels deep were not analysed")
    if converter.dropped:
        notes.append(f"{converter.dropped} statement(s) could not be modelled and were skipped")
    if converter.unreadable:
        notes.append(f"{converter.unreadable} expression(s) could not be read")
    if converter.shared_names:
        notes.append(f"{converter.shared_names} name(s) are shared by several variables and were left alone")
    capped = converter.cap_notes()
    for text in capped:
        log("warn", f"{model.name}: {text}")
    notes.extend(capped)
    variables = {name: bn_var for name, bn_var in converter.variables.items() if table[name].is_auto}
    returned = converter.returned_variable
    if returned is not None and returned not in converter.variables:  # unknown, or a name shared by several variables
        returned = None
    return ModelBuild(model, variables, tuple(converter.signatures.values()), converter.truncated, tuple(notes), returned)


def line_variables(func: Any, instr: Any) -> Set[str]:
    """Names of the variables an HLIL instruction (one line of the decompilation) uses."""
    converter = _Converter(func, use_types=False, node_budget=NODE_BUDGET, stmt_budget=STMT_BUDGET)
    for bn_var in (converter._items(_safe(lambda: func.parameter_vars), MAX_VARS, "parameters")
                   + converter._items(_safe(lambda: func.vars), MAX_VARS, "variables")):
        converter.declare(bn_var)
    op = _op(instr)
    if op in _CONTROL_FIELDS:
        condition = _safe(lambda: instr.condition) if "condition" in _CONTROL_FIELDS[op] else None
        node = converter._guarded(lambda: converter.expr(condition, 1)) if condition is not None else None
    elif op == "HLIL_RET":
        def returned() -> Optional[Node]:
            values = [converter.expr(value, 2) for value in converter._items(_safe(lambda: instr.src), MAX_ARGS, "returned values")]
            return _fold("ret", values) if values else None

        node = converter._guarded(returned)
    else:
        node = converter._guarded(lambda: converter.statement(instr))
    for text in converter.cap_notes():
        log("warn", f"{function_label(func)}: {text}")
    if node is None:
        return set()
    return {item.name for item in iter_nodes(node) if isinstance(item, Var)}


# ------------------------------------------------------------------ applying


@dataclass
class ApplyOutcome:
    applied: List[Tuple[str, str]] = field(default_factory=list)
    failed: List[Tuple[str, str, str]] = field(default_factory=list)


def apply_renames(
    func: Any, result: RenameResult, variables: Mapping[str, Any], *, only: Optional[Collection[str]] = None
) -> ApplyOutcome:
    """Write the renames of ``result`` (those of the variables in ``only``, when given) as user variable names.

    A rename is not written when its variable no longer exists, was renamed in
    the meantime, has no type, or when the new name is already in use.  The
    renames are written in dependency order: a name another rename of the batch
    frees (``rax_1`` -> ``hFile`` while ``hFile`` -> ``hThing``) is taken once it
    is free.  Every name written is recorded in the function's metadata
    (:data:`METADATA_KEY`).
    """
    outcome = ApplyOutcome()
    names = {_safe_str(lambda: bn_var.name) for bn_var in _all_vars(func)}
    records, writable = _read_records(func)
    recorded_any = False
    pending: List[Tuple[Rename, Any, Any]] = []
    for rename in result.renames:
        if only is not None and rename.old not in only:
            continue
        bn_var = variables.get(rename.old)
        if bn_var is None:
            outcome.failed.append((rename.old, rename.new, "the variable no longer exists"))
            continue
        if _safe_str(lambda: bn_var.name) != rename.old:
            outcome.failed.append((rename.old, rename.new, "the variable was renamed in the meantime"))
            continue
        var_type = _safe(lambda: bn_var.type)
        if var_type is None:
            outcome.failed.append((rename.old, rename.new, "the variable has no type"))
            continue
        pending.append((rename, bn_var, var_type))
    progress = True
    while pending and progress:
        progress = False
        holders = {rename.old for rename, _, _ in pending}
        waiting: List[Tuple[Rename, Any, Any]] = []
        for item in pending:
            rename, bn_var, var_type = item
            if rename.new in names:
                if rename.new in holders:
                    waiting.append(item)  # another rename of this batch frees the name
                else:
                    outcome.failed.append((rename.old, rename.new, "the name is already in use"))
                    progress = True
                continue
            progress = True
            was_user = _safe(lambda: bool(func.is_var_user_defined(bn_var)), False)
            try:
                func.create_user_var(bn_var, var_type, rename.new)
            except Exception as exc:
                outcome.failed.append((rename.old, rename.new, f"Binary Ninja rejected the name: {exc}"[:200]))
                continue
            names.discard(rename.old)
            names.add(rename.new)
            outcome.applied.append((rename.old, rename.new))
            key = variable_key(bn_var)
            if key is not None:
                previous = records.get(key)
                if previous is not None and previous[1] == rename.old:
                    records[key] = [previous[0], rename.new, previous[2], previous[3]]
                else:
                    records[key] = [rename.old, rename.new, 1 if was_user else 0, _safe_str(lambda: str(var_type))]
                recorded_any = True
        pending = waiting
    for rename, _, _ in pending:  # names the renames would only swap among themselves
        outcome.failed.append((rename.old, rename.new, "the name is already in use"))
    if recorded_any and writable:
        _store_records(func, records)
    return outcome


@dataclass
class ResetOutcome:
    restored: List[Tuple[str, str]] = field(default_factory=list)
    """(name Quick Rename gave, name restored)."""
    kept: List[Tuple[str, str]] = field(default_factory=list)
    """(current name, why it was kept)."""


def reset_function(func: Any) -> ResetOutcome:
    """Restore the names the variables of ``func`` had before Quick Rename renamed them.

    A variable whose name was changed since (by a person) keeps it.  A variable
    that was not a user variable before becomes automatic again (its type too,
    unless its type was changed since); otherwise its earlier name is restored.
    """
    outcome = ResetOutcome()
    records = recorded_names(func)
    if not records:
        return outcome
    remaining = dict(records)
    for bn_var in _all_vars(func):
        key = variable_key(bn_var)
        if key is None or key not in records:
            continue
        before, given, was_user, type_text = records[key]
        current = _safe_str(lambda: bn_var.name)
        del remaining[key]
        if current != given:
            outcome.kept.append((current, "renamed since Quick Rename named it"))
            continue
        var_type = _safe(lambda: bn_var.type)
        try:
            if not was_user and _safe_str(lambda: str(var_type)) == type_text:
                func.delete_user_var(bn_var)
            else:
                func.create_user_var(bn_var, var_type, before)
        except Exception as exc:
            outcome.kept.append((current, f"Binary Ninja refused: {exc}"[:200]))
            remaining[key] = records[key]
            continue
        outcome.restored.append((given, _safe_str(lambda: bn_var.name) or before))
    _store_records(func, remaining)
    return outcome


def force_analysis(func: Any) -> bool:
    """Ask Binary Ninja to analyse a function whose analysis was skipped; True when the request was made."""
    try:
        func.analysis_skipped = False
    except Exception:
        return False
    _safe(lambda: func.reanalyze())
    return True


# ------------------------------------------------------------ configuration


@dataclass(frozen=True)
class RenameConfig:
    """Everything that decides how functions are renamed.

    ``signatures`` is the built-in list; ``file_layer`` holds the signature
    file's prototypes (a database whose own entries are the file's).  Parameter
    names come from the signature file first, then from Binary Ninja's types of
    the called functions, then from the built-in list.
    """

    enabled: Mapping[str, bool] = field(default_factory=lambda: dict(DEFAULT_ENABLED))
    return_fallback: bool = True
    max_passes: int = MAX_PASSES
    use_binary_types: bool = True
    signatures: SignatureDB = BUILTIN_SIGNATURES
    notes: Tuple[str, ...] = ()
    file_layer: Optional[SignatureDB] = None
    notes_version: Tuple[Any, ...] = ()
    """Identifies what ``notes`` are about (the signature file's version), so they are shown once per version."""
    generic_names: Optional[Tuple[str, ...]] = None
    resolved_prefix: str = DEFAULT_RESOLVED_PREFIX
    copy_backward: bool = True
    improve_auto_names: bool = False

    def database(self, binary: Sequence[Signature] = ()) -> SignatureDB:
        """The signatures used for a function: built-in list, ``binary`` (Binary Ninja's types) and the file on top."""
        base = self.signatures.layered(binary) if binary else self.signatures
        if self.file_layer is not None:
            return self.file_layer.rebase(base)
        return base

    def engine(self, signatures: Optional[SignatureDB] = None) -> RenameEngine:
        rules = default_rules(
            self.database() if signatures is None else signatures,
            enabled=self.enabled,
            return_fallback=self.return_fallback,
            generic_names=self.generic_names,
            resolved_prefix=self.resolved_prefix,
            copy_backward=self.copy_backward,
        )
        return RenameEngine(rules, max_passes=self.max_passes)


_SIGNATURE_CACHE: Dict[str, Tuple[Tuple[int, int], SignatureDB, ParseResult]] = {}
_SIGNATURE_LOCK = threading.Lock()
_SIGNATURE_CACHE_SIZE = 8


_NETWORK_PATH = "network and device paths are not read; copy the signature file to a local disk"


def _signature_path(path: str) -> str:
    """The absolute path of a signature file, before anything touches the file system.

    The path may come from a database (resource-scope settings), so paths that
    reach other machines or devices are refused: UNC paths (``\\\\server\\share``,
    ``//server/share``; opening them would authenticate to that server), the
    ``\\\\?\\`` and ``\\\\.\\`` namespaces and Windows device names (``CON``
    becomes ``\\\\.\\CON``).  Raises :class:`AdapterError` for those and for a
    path containing a NUL character.
    """
    text = path.strip()
    if "\x00" in text:
        raise AdapterError("the signature file path contains a NUL character")
    if text.startswith(("\\\\", "//")):
        raise AdapterError(_NETWORK_PATH)
    resolved = os.path.abspath(os.path.expanduser(text))
    if resolved.startswith(("\\\\", "//")):
        raise AdapterError(_NETWORK_PATH)
    return resolved


def load_signature_file(path: str, base: SignatureDB = BUILTIN_SIGNATURES) -> Tuple[SignatureDB, ParseResult]:
    """``base`` with the prototypes of the file at ``path`` on top, and the parse result.

    Raises ``OSError`` when the file cannot be read and :class:`AdapterError`
    when it is too large, not a regular file (a directory, a FIFO, a device) or
    a path that is not read (see :func:`_signature_path`).  The file is opened
    without blocking and checked through the open handle.  Results are cached
    until the file changes.
    """
    resolved = _signature_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(resolved, flags)
    except OSError:
        if os.path.isdir(resolved):  # Windows refuses to open a directory
            raise AdapterError(f"{resolved} is not a regular file") from None
        raise
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode):
            raise AdapterError(f"{resolved} is not a regular file")
        if status.st_size > MAX_SIGNATURE_FILE_BYTES:
            raise AdapterError(f"{resolved} is larger than {MAX_SIGNATURE_FILE_BYTES // (1024 * 1024)} MiB")
        key = (status.st_mtime_ns, status.st_size)
        with _SIGNATURE_LOCK:
            cached = _SIGNATURE_CACHE.get(resolved)
            if cached is not None and cached[0] == key and cached[1].parent is base:
                return cached[1], cached[2]
        handle = os.fdopen(fd, "rb")
        fd = -1  # closed with the handle
        with handle:
            data = handle.read(MAX_SIGNATURE_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_SIGNATURE_FILE_BYTES:
        raise AdapterError(f"{resolved} is larger than {MAX_SIGNATURE_FILE_BYTES // (1024 * 1024)} MiB")
    result = parse_signatures(data)
    database = base.layered(result.signatures)
    with _SIGNATURE_LOCK:
        if len(_SIGNATURE_CACHE) >= _SIGNATURE_CACHE_SIZE and resolved not in _SIGNATURE_CACHE:
            _SIGNATURE_CACHE.pop(next(iter(_SIGNATURE_CACHE)))
        _SIGNATURE_CACHE[resolved] = (key, database, result)
    return database, result


def _query_view(bv: Any, key: str) -> Tuple[bool, Any]:
    """``(found, value)`` of ``bv``'s metadata ``key``; never raises."""
    try:
        return True, bv.query_metadata(key)
    except Exception:  # KeyError when it is not stored, AttributeError without a metadata API
        return False, None


def _view_state(bv: Any) -> Tuple[Dict[str, Any], bool]:
    """The view's state (the well-typed fields this version knows) and whether it may be written back.

    :data:`STATE_KEY` is read when present: version :data:`STATE_VERSION` as it
    is, a newer version only for the fields this version knows (it is never
    overwritten), anything else (corrupt data) as empty.  Without it, the mark
    the first release stored under :data:`LEGACY_AUTO_RUN_KEY` is carried over, so
    upgrading never forgets that a file was renamed automatically.
    """
    found, raw = _query_view(bv, STATE_KEY)
    if found:
        if not isinstance(raw, dict):
            return {}, True
        version = raw.get("version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            return {}, True
        state: Dict[str, Any] = {}
        auto_ran = raw.get("autoRan")
        if isinstance(auto_ran, (bool, int)):
            state["autoRan"] = bool(auto_ran)
        return state, version <= STATE_VERSION
    found, legacy = _query_view(bv, LEGACY_AUTO_RUN_KEY)
    if found:
        return {"autoRan": _safe(lambda: bool(legacy), False)}, True
    return {}, True


def auto_run_done(bv: Any) -> bool:
    """True when Rename After Initial Analysis already ran for ``bv`` (its database remembers it)."""
    try:
        return bool(_view_state(bv)[0].get("autoRan", False))
    except Exception:
        return False


def mark_auto_run(bv: Any) -> bool:
    """Remember in ``bv``'s metadata that Rename After Initial Analysis ran; False when that failed.

    The mark is written to :data:`STATE_KEY`; the key of the first release is
    removed only after that write succeeded.  The state of a newer version of
    Quick Rename is never overwritten (False).
    """
    try:
        if not _view_state(bv)[1]:
            return False
        bv.store_metadata(STATE_KEY, {"version": STATE_VERSION, "autoRan": True})
    except Exception:
        return False
    _safe(lambda: bv.remove_metadata(LEGACY_AUTO_RUN_KEY))
    return auto_run_done(bv)


def clear_auto_run(bv: Any) -> None:
    """Forget that Rename After Initial Analysis ran for ``bv`` (also the mark of the first release).

    The state of a newer version of Quick Rename is left as it is.
    """
    if _view_state(bv)[1]:
        _safe(lambda: bv.remove_metadata(STATE_KEY))
        _safe(lambda: bv.remove_metadata(LEGACY_AUTO_RUN_KEY))


def signature_file_version(path: str) -> Tuple[str, Optional[int], Optional[int]]:
    """(absolute path, modification time in ns, size) of a signature file; None for what cannot be read.

    Never raises; a path :func:`load_signature_file` refuses is not looked at.
    """
    try:
        resolved = _signature_path(path)
    except AdapterError:
        return path.strip(), None, None
    try:
        status = os.stat(resolved)
    except (OSError, ValueError):
        return resolved, None, None
    return resolved, status.st_mtime_ns, status.st_size


def clear_signature_cache() -> None:
    with _SIGNATURE_LOCK:
        _SIGNATURE_CACHE.clear()


# ---------------------------------------------------------------- functions


@dataclass
class FunctionOutcome:
    function: str
    address: Optional[int]
    result: Optional[RenameResult] = None
    applied: List[Tuple[str, str]] = field(default_factory=list)
    failed: List[Tuple[str, str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    auto_count: int = 0
    """How many variables had names that may be changed."""
    analysis_skipped: bool = False
    variables: Mapping[str, Any] = field(default_factory=dict, repr=False)
    learned: Optional[Signature] = None
    """The function's own parameter names after this run (and, for an unnamed function, the name of what it
    returns), for its callers."""

    @property
    def proposed(self) -> int:
        return 0 if self.result is None else len(self.result.renames)


_WEAK_RETURN_NAMES = frozenset({"result", "ret", "retval", "rv", "res", "rc"})
_ENGINE_SUFFIX = re.compile(r"_[0-9]+\Z")


def _learned_return_name(
    label: str,
    model: FuncModel,
    result: RenameResult,
    returned: Optional[str],
    signatures: Optional[SignatureDB],
    generic_names: Collection[str],
) -> Optional[str]:
    """The name of the variable an unnamed function (``sub_401000``) returns, when that name says what it is.

    Only a function whose every ``return`` gives the same variable counts (no
    tail call or indirect jump leaves it elsewhere), and only when that variable
    is not one of its parameters.  Generated, generic
    and suffixed (``hFile_2``) names are left out, and so are the weak names the
    return value rule derives from a callee's own name (``ProcAddress`` from
    ``GetProcAddress``, ``parse_result``), unless they are that callee's known
    return name.
    """
    if returned is None or not is_auto_function_name(strip_decorations(label) or label):
        return None
    if any(param.name == returned for param in model.params):
        return None
    var = model.lookup(returned)
    if var is None:
        return None
    name = result.mapping.get(returned)
    if name is None:
        if var.is_auto and returned not in result.kept:
            return None  # still the generated name
        name = returned
    if (not is_identifier(name) or len(name) > 64 or is_auto_name(name, model.arch) or _ENGINE_SUFFIX.search(name)
            or name in _IGNORED_PARAMETER_NAMES or name.lower() in _WEAK_RETURN_NAMES
            or name.lower() in generic_names):
        return None
    resolved = resolved_functions(model)
    for call in model.calls():
        # the name the return value rule used: a function looked up by name (GetProcAddress) counts as that name
        target = resolved[call.callee.name][0] if call.callee is not None and call.callee.name in resolved else call.target
        base = callee_base_name(target) if target else None
        if not base or name not in (strip_verb_prefix(base), base + "_result"):
            continue
        known = signatures.lookup(target) if signatures is not None else None
        if known is None or known.return_name != name:
            return None
    return name


def _learned_signature(
    label: str,
    model: FuncModel,
    result: RenameResult,
    *,
    returned: Optional[str] = None,
    signatures: Optional[SignatureDB] = None,
    generic_names: Collection[str] = (),
) -> Optional[Signature]:
    """``label``'s parameter names after this run and, for an unnamed function, the name of what it returns."""
    mapping = result.mapping
    return_name = _learned_return_name(label, model, result, returned, signatures, generic_names)
    params: List[Param] = []
    named = 0
    for var in model.params:
        name = mapping.get(var.name, var.name)
        # this/self name the object, not the caller's argument: _Converter._signature drops them too
        if (is_identifier(name) and len(name) <= 256 and name not in _IGNORED_PARAMETER_NAMES
                and not is_auto_name(name, model.arch)):
            params.append(Param(name, ""))
            named += 1
        else:
            params.append(Param(None, ""))
    if return_name is not None:
        try:
            return Signature(label, tuple(params[:MAX_PARAMS]), return_name=return_name)
        except ModelError:
            pass  # e.g. a reserved word: the parameter names alone are still worth keeping
    if not named:
        return None
    try:
        return Signature(label, tuple(params[:MAX_PARAMS]))
    except ModelError:
        return None


def process_function(
    func: Any,
    config: RenameConfig,
    *,
    apply: bool,
    learned: Optional[Dict[str, Signature]] = None,
    only: Optional[Collection[str]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> FunctionOutcome:
    """Build the model of ``func``, run the engine and, with ``apply``, write the names back.

    ``learned`` maps function names to their parameter (and return) names found
    earlier in a run over many functions (callees first); it is read for the calls of
    ``func`` and updated with ``func``'s own.  ``only`` limits the names written
    to those of the listed variables.  The caller groups the writes into an undo
    step (see :func:`undo_group`).  ``should_stop`` (a cancellation poll) is
    checked while the model is built and the rules run; once it returns True
    nothing is written and the outcome is partial.
    """
    address = _safe(lambda: int(func.start))
    outcome = FunctionOutcome(function_label(func), address if isinstance(address, int) else None)
    try:
        build = build_model(func, use_binary_types=config.use_binary_types, improve_auto_names=config.improve_auto_names,
                            should_stop=should_stop)
    except AnalysisSkippedError as exc:
        outcome.notes.append(str(exc))
        outcome.analysis_skipped = True
        return outcome
    except AdapterError as exc:
        outcome.notes.append(str(exc))
        return outcome
    outcome.notes.extend(build.notes)
    outcome.auto_count = len(build.variables)
    outcome.variables = build.variables
    binary = list(build.signatures)
    if learned:
        targets = {call.target for call in build.model.calls() if call.target}
        typed = {signature.name: signature for signature in build.signatures}
        for target in sorted(targets):
            entry = learned.get(target)
            if entry is None:
                continue
            known = typed.get(target)
            if known is not None and entry.return_name is not None and not any(entry.param_names):
                # only a learned return name: keep the parameter names of Binary Ninja's type
                if known.return_name is not None or known.returns_arg is not None:
                    continue
                entry = replace(known, return_name=entry.return_name)
            binary.append(entry)
    database = config.database(binary)
    result = config.engine(database).run(build.model, should_stop=should_stop)
    outcome.result = result
    if should_stop is not None and should_stop():
        outcome.notes.append("cancelled")
        return outcome
    if result.errors:
        outcome.notes.append(f"{len(result.errors)} rule error(s)")
    if result.skips_truncated:
        text = f"at least {len(result.skipped)} proposal(s) were rejected; only the first {len(result.skipped)} were recorded"
        log("warn", f"{outcome.function}: {text}")
        outcome.notes.append(text)
    generic = DEFAULT_GENERIC_PARAMETER_NAMES if config.generic_names is None else config.generic_names
    outcome.learned = _learned_signature(
        outcome.function, build.model, result, returned=build.returned, signatures=database,
        generic_names=frozenset(str(name).strip().lower() for name in generic),
    )
    if learned is not None and outcome.learned is not None:
        learned[outcome.function] = outcome.learned
    if apply and result.renames:
        applied = apply_renames(func, result, build.variables, only=only)
        outcome.applied = applied.applied
        outcome.failed = applied.failed
    return outcome


def call_order(functions: Iterable[Any], should_stop: Optional[Callable[[], bool]] = None) -> List[Any]:
    """``functions`` with every function after the functions it calls (cycles are broken).

    The order is deterministic: roots and callees are visited by address.
    ``should_stop`` is polled before each function's callees are read; once it
    returns True the functions come back in their original order.
    """
    items = list(functions)
    by_start: Dict[int, Any] = {}
    for func in items:
        start = _safe(lambda: int(func.start))
        if isinstance(start, int) and start not in by_start:
            by_start[start] = func

    class _Stopped(Exception):
        pass

    capped: List[Any] = []

    def callees(func: Any) -> Iterator[Any]:
        if should_stop is not None and should_stop():
            raise _Stopped
        found, cut = _capped(_safe(lambda: func.callees), _MAX_CALLEES)
        if cut:
            capped.append(func)
        starts = sorted({start for start in (_safe(lambda: int(callee.start)) for callee in found)
                         if isinstance(start, int) and start in by_start})
        return (by_start[start] for start in starts)

    def warn_capped() -> None:
        if capped:
            log("warn", f"{len(capped)} function(s) call more than {_MAX_CALLEES} functions; only the first "
                        f"{_MAX_CALLEES} callees of each were ordered first (for example {function_label(capped[0])})")

    seen: Set[int] = set()
    order: List[Any] = []
    try:
        for start in sorted(by_start):
            if start in seen:
                continue
            seen.add(start)
            stack = [(by_start[start], callees(by_start[start]))]
            while stack:
                node, children = stack[-1]
                for child in children:
                    child_start = int(child.start)
                    if child_start not in seen:
                        seen.add(child_start)
                        stack.append((child, callees(child)))
                        break
                else:
                    stack.pop()
                    order.append(node)
    except _Stopped:
        return items
    warn_capped()
    listed = {id(func) for func in order}
    order.extend(func for func in items if id(func) not in listed)
    return order
