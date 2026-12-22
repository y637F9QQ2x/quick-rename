"""Naming rules.

A rule looks at a :class:`~.models.FuncModel` and proposes new names as a mapping
from a variable's current name to the proposed name.  Rules are pure: they never
modify the model and return the same proposals for the same model.  A proposed
name may be a :class:`Proposal`, a ``str`` that also carries the evidence for the
name (shown in reports); plain strings work as well.

The built-in rules only propose names for *unnamed* variables (automatic and not
yet named in the current run, see :meth:`FuncModel.is_unnamed`), except
:class:`PointerPrefixRule`, which refines names given earlier in the run.  When a
rule finds several candidates for one variable it picks one deterministically:
:class:`CalleeParamRule` prefers specific parameter names over generic ones and
names seen more often, every other rule takes the first one in program order.
A generic parameter name is proposed as a fallback, which every other rule's
name for the same variable beats.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import ClassVar, Dict, FrozenSet, Iterable, List, Mapping, Optional, Protocol, Set, Tuple, runtime_checkable

from .builtin_signatures import BUILTIN_SIGNATURES
from .detector import is_auto_name
from .models import (
    AddrOf,
    Assign,
    BinOp,
    Call,
    FieldAccess,
    FuncModel,
    Node,
    UnaryOp,
    Var,
    as_addr_of_var,
    as_global,
    as_str_const,
    as_var,
    strip_casts,
)
from .naming import (
    DEFAULT_VERB_PREFIXES,
    callee_base_name,
    clean_field_name,
    global_base_name,
    has_pointer_prefix,
    is_identifier,
    objc_selector_name,
    pointee_name,
    pointer_depth,
    sanitize_name,
    singular,
    string_slug,
    strip_decorations,
    strip_verb_prefix,
)
from .signatures import Signature, SignatureDB, candidate_keys

__all__ = [
    "DEFAULT_ENABLED",
    "DEFAULT_GENERIC_PARAMETER_NAMES",
    "DEFAULT_RESOLVED_PREFIX",
    "OBJC_SEND_FUNCTIONS",
    "RESOLVER_FUNCTIONS",
    "RULE_NAMES",
    "RULE_TITLES",
    "STRING_COPY_FUNCTIONS",
    "CalleeParamRule",
    "CopyPropRule",
    "FieldSinkRule",
    "FieldSourceRule",
    "PointerPrefixRule",
    "Proposal",
    "ResolvedImportRule",
    "ReturnValueRule",
    "Rule",
    "SelfSignatureRule",
    "StringConstRule",
    "default_rules",
    "resolved_functions",
]

MAX_EVIDENCE_LENGTH = 200
_EVIDENCE_STRING = 40


class Proposal(str):
    """A proposed name (a ``str``) together with ``evidence``: where the name comes from.

    A ``fallback`` proposal is weak: the engine applies it only when no other
    rule names the variable, in this pass or in a later pass that the names given
    meanwhile lead to (see :class:`~.engine.RenameEngine`).
    """

    evidence: str
    fallback: bool

    def __new__(cls, name: str, evidence: str = "", *, fallback: bool = False) -> "Proposal":
        proposal = super().__new__(cls, name)
        text = str(evidence)
        proposal.evidence = text if len(text) <= MAX_EVIDENCE_LENGTH else text[: MAX_EVIDENCE_LENGTH - 3] + "..."
        proposal.fallback = bool(fallback)
        return proposal


@runtime_checkable
class Rule(Protocol):
    """What the engine expects of a rule."""

    name: str
    enabled: bool

    def apply(self, func: FuncModel) -> Dict[str, str]:
        """Proposed renames: current variable name to new name."""
        ...  # pragma: no cover - protocol


def _usable(func: FuncModel, raw: Optional[str], min_length: int = 2) -> Optional[str]:
    """``raw`` sanitised, or None when it is too short or looks generated."""
    if raw is None:
        return None
    name = sanitize_name(raw)
    if len(name) < min_length or is_auto_name(name, func.arch):
        return None
    return name


def _propose(func: FuncModel, out: Dict[str, str], var: Optional[Var], name: Optional[str], evidence: str = "") -> None:
    if var is not None and name and var.name not in out and func.is_unnamed(var.name):
        out[var.name] = Proposal(name, evidence)


def _assigned_var(node: object) -> Optional[Tuple[Var, Node]]:
    """(variable, source) for ``x = source``."""
    if isinstance(node, Assign):
        return node.dst, node.src
    return None


def _quote(text: str) -> str:
    """A string literal for evidence texts: quoted, shortened, control characters escaped."""
    short = text if len(text) <= _EVIDENCE_STRING else text[: _EVIDENCE_STRING - 3] + "..."
    return '"' + short.encode("unicode_escape").decode("ascii").replace('"', '\\"') + '"'


def _lookup(table: Mapping[str, Tuple[int, int]], target: str) -> Optional[Tuple[int, int]]:
    for key in candidate_keys(target):
        spec = table.get(key)
        if spec is not None:
            return spec
    return None


# ------------------------------------------------------------- shared facts

STRING_COPY_FUNCTIONS: Mapping[str, Tuple[int, int]] = MappingProxyType(
    {
        # name: (destination argument, source argument)
        "strcpy": (0, 1), "strncpy": (0, 1), "stpcpy": (0, 1), "stpncpy": (0, 1), "strlcpy": (0, 1),
        "wcscpy": (0, 1), "wcsncpy": (0, 1), "wcslcpy": (0, 1), "lstrcpyW": (0, 1), "lstrcpynW": (0, 1),
        "lstrcpy": (0, 1), "lstrcpyn": (0, 1),
        "_mbscpy": (0, 1), "_tcscpy": (0, 1), "_tcsncpy": (0, 1), "_tcscpy_s": (0, 2), "_mbscpy_s": (0, 2),
        "strcpy_s": (0, 2), "strncpy_s": (0, 2), "wcscpy_s": (0, 2), "wcsncpy_s": (0, 2),
        "__strcpy_chk": (0, 1), "__strncpy_chk": (0, 1), "__stpcpy_chk": (0, 1),
        "memcpy": (0, 1), "memmove": (0, 1), "mempcpy": (0, 1), "__memcpy_chk": (0, 1), "__memcpy": (0, 1),
        "__memmove_chk": (0, 1), "memcpy_s": (0, 2), "memmove_s": (0, 2), "wmemcpy": (0, 1), "wmemmove": (0, 1),
        "wmemcpy_s": (0, 2), "wmemmove_s": (0, 2), "RtlMoveMemory": (0, 1), "RtlCopyMemory": (0, 1),
        "StringCchCopyW": (0, 2), "StringCbCopyW": (0, 2), "StringCchCopyNW": (0, 2), "StringCbCopyNW": (0, 2),
        "StringCchCopyExW": (0, 2), "StringCbCopyExW": (0, 2), "RtlStringCchCopyW": (0, 2),
        "RtlStringCbCopyW": (0, 2), "RtlStringCchCopyNW": (0, 2), "RtlStringCbCopyNW": (0, 2),
        "RtlInitUnicodeString": (0, 1), "RtlInitAnsiString": (0, 1), "RtlInitString": (0, 1),
        "RtlInitUnicodeStringEx": (0, 1), "RtlCreateUnicodeString": (0, 1),
        "sprintf": (0, 1), "vsprintf": (0, 1), "snprintf": (0, 2), "vsnprintf": (0, 2),
        "_snprintf": (0, 2), "_snwprintf": (0, 2), "sprintf_s": (0, 2), "swprintf_s": (0, 2),
        "swprintf": (0, 2), "vswprintf": (0, 2), "_swprintf": (0, 1), "_vswprintf": (0, 1),
        "wsprintfW": (0, 1), "wvsprintfW": (0, 1), "__sprintf_chk": (0, 3), "__snprintf_chk": (0, 4),
        "__vsprintf_chk": (0, 3), "__vsnprintf_chk": (0, 4), "StringCchPrintfW": (0, 2),
        "StringCbPrintfW": (0, 2), "StringCchPrintfExW": (0, 5), "StringCbPrintfExW": (0, 5),
        "RtlStringCchPrintfW": (0, 2), "RtlStringCbPrintfW": (0, 2),
    }
)
"""Functions that fill a destination from a source string: (destination argument, source argument)."""

RESOLVER_FUNCTIONS: Mapping[str, Tuple[int, int]] = MappingProxyType(
    {
        # name: (argument holding the symbol name, receiving argument; -1 for the return value)
        "GetProcAddress": (1, -1),
        "GetProcAddressForCaller": (1, -1),
        "dlsym": (1, -1),
        "dlvsym": (1, -1),
        "MmGetSystemRoutineAddress": (0, -1),
        "RtlFindExportedRoutineByName": (1, -1),
        "FltGetRoutineAddress": (0, -1),
        "NdisGetRoutineAddress": (0, -1),
        "LdrGetProcedureAddress": (1, 3),
        "LdrGetProcedureAddressEx": (1, 3),
        "LdrGetProcedureAddressForCaller": (1, 3),
    }
)
"""Functions that look a function up by name at run time."""

OBJC_SEND_FUNCTIONS = frozenset(
    {"objc_msgSend", "objc_msgSendSuper", "objc_msgSendSuper2", "objc_msgSend_stret", "objc_msgSendSuper_stret",
     "objc_msgSend_fpret", "objc_msgSend_fp2ret", "objc_msgSendSuper2_stret"}
)
"""Objective-C message dispatch functions (receiver, selector, arguments ...)."""

DEFAULT_RESOLVED_PREFIX = "pfn"

DEFAULT_GENERIC_PARAMETER_NAMES: Tuple[str, ...] = (
    "hObject", "hHandle", "Handle", "ptr", "pv", "s", "s1", "s2", "str", "string", "buf", "buffer",
    "lpBuffer", "dest", "dst", "src", "source", "Destination", "Source", "data", "pvData", "mem", "lpMem",
    "lpString", "lpString1", "lpString2", "lpAddress", "lpBaseAddress", "lParam", "wParam", "lpParameter",
    "arg", "value", "obj",
)
"""Parameter names so general that a more specific one from another call is preferred."""


def _copy_spec(target: str) -> Optional[Tuple[int, int]]:
    return _lookup(STRING_COPY_FUNCTIONS, target)


def _calls_with_receivers(func: FuncModel) -> Iterable[Tuple[Call, Optional[Var]]]:
    """Every call with the variable receiving its return value (``x = f()`` or ``Call.ret``)."""
    assigned: Dict[int, Var] = {}
    for node in func.walk():
        if isinstance(node, Assign):
            source = strip_casts(node.src)
            if isinstance(source, Call):
                assigned[id(source)] = node.dst
        elif isinstance(node, Call):
            yield node, node.ret if node.ret is not None else assigned.get(id(node))


def _definition_counts(func: FuncModel) -> Dict[str, int]:
    """How often each variable is (or may be) written: assignments, return values, taken addresses, parameters."""
    counts: Dict[str, int] = {}
    for param in func.params:
        counts[param.name] = counts.get(param.name, 0) + 1
    for node in func.walk():
        target: Optional[Var] = None
        if isinstance(node, Assign):
            target = node.dst
        elif isinstance(node, Call) and node.ret is not None:
            target = node.ret
        elif isinstance(node, AddrOf):
            target = as_var(node.expr)
        if target is not None:
            counts[target.name] = counts.get(target.name, 0) + 1
    return counts


def _string_values(func: FuncModel) -> Dict[str, str]:
    """Variables that only ever hold one string literal (``x = "..."`` or ``strcpy(x, "...")``)."""
    candidates: Dict[str, Set[str]] = {}
    spoiled: Set[str] = set()
    for node in func.walk():
        if isinstance(node, Assign):
            text = as_str_const(node.src)
            if text is None:
                spoiled.add(node.dst.name)
            else:
                candidates.setdefault(node.dst.name, set()).add(text)
        elif isinstance(node, Call):
            if node.ret is not None:
                spoiled.add(node.ret.name)
            spec = _copy_spec(node.target) if node.target else None
            if spec is not None and max(spec) < len(node.args):
                text = as_str_const(node.args[spec[1]])
                dest = node.args[spec[0]]
                var = as_var(dest) or as_addr_of_var(dest)
                if var is not None and text is not None:
                    candidates.setdefault(var.name, set()).add(text)
    return {name: next(iter(texts)) for name, texts in candidates.items() if len(texts) == 1 and name not in spoiled}


def _literal(expr: Node, values: Mapping[str, str]) -> Optional[str]:
    text = as_str_const(expr)
    if text is not None:
        return text
    var = as_var(expr) or as_addr_of_var(expr)
    return None if var is None else values.get(var.name)


def _symbol_from_literal(text: Optional[str]) -> Optional[str]:
    if text is None:
        return None
    symbol = strip_decorations(text.strip())
    return symbol if is_identifier(symbol) and len(symbol) <= 128 else None


def resolved_functions(func: FuncModel) -> Dict[str, Tuple[str, str]]:
    """Variables holding a function looked up by name: variable name to (function name, resolver).

    ``p = GetProcAddress(h, "VirtualAlloc")`` (also through a variable holding
    the string, and ``LdrGetProcedureAddress``'s output argument) and copies of
    such a variable that are written only once.
    """
    values = _string_values(func)
    found: Dict[str, Set[Tuple[str, str]]] = {}
    for call, receiver in _calls_with_receivers(func):
        if not call.target:
            continue
        spec = _lookup(RESOLVER_FUNCTIONS, call.target)
        if spec is None or spec[0] >= len(call.args) or spec[1] >= len(call.args):
            continue
        symbol = _symbol_from_literal(_literal(call.args[spec[0]], values))
        if symbol is None:
            continue
        dest = receiver if spec[1] < 0 else as_addr_of_var(call.args[spec[1]]) or as_var(call.args[spec[1]])
        if dest is not None:
            found.setdefault(dest.name, set()).add((symbol, callee_base_name(call.target) or call.target))
    resolved = {name: next(iter(items)) for name, items in found.items() if len(items) == 1}
    if resolved:
        counts = _definition_counts(func)
        copies = [(node.dst.name, source.name) for node in func.walk() if isinstance(node, Assign)
                  for source in (as_var(node.src),) if source is not None]
        for _ in range(16):
            changed = False
            for dst, src in copies:
                if dst not in resolved and src in resolved and counts.get(dst, 0) == 1:
                    resolved[dst] = resolved[src]
                    changed = True
            if not changed:
                break
    return resolved


def _call_signature(
    signatures: SignatureDB, call: Call, resolved: Mapping[str, Tuple[str, str]]
) -> Tuple[str, Optional[Signature]]:
    """(the name the callee is known by, its signature) for ``call``."""
    if call.callee is not None and call.callee.name in resolved:
        symbol = resolved[call.callee.name][0]
        return symbol, signatures.lookup(symbol)
    if call.target:
        return call.target, signatures.lookup(call.target)
    return "", None


def _display(target: str) -> str:
    return "an indirect call" if target.startswith("*") else target


# ------------------------------------------------------------------ strings


@dataclass(frozen=True)
class StringConstRule:
    """``x = "/etc/fstab"`` or ``strcpy(x, "/etc/fstab")``: name ``x`` ``str_etc_fstab``."""

    enabled: bool = True
    prefix: str = "str"
    max_words: int = 4
    name: ClassVar[str] = "string_const"

    def _name_for(self, value: str) -> str:
        slug = string_slug(value, max_words=self.max_words)
        return f"{self.prefix}_{slug}" if slug else self.prefix

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        names: Dict[str, Optional[str]] = {}

        def usable_name(text: str) -> Optional[str]:
            if text not in names:
                names[text] = _usable(func, self._name_for(text))
            return names[text]

        def open_var(var: Optional[Var]) -> bool:
            return var is not None and var.name not in out and func.is_unnamed(var.name)

        for node in func.walk():
            assigned = _assigned_var(node)
            if assigned is not None:
                text = as_str_const(assigned[1])
                if text is not None and open_var(assigned[0]):
                    _propose(func, out, assigned[0], usable_name(text), f"assigned {_quote(text)}")
                continue
            if isinstance(node, Call) and node.target:
                spec = _copy_spec(node.target)
                if spec is None or max(spec) >= len(node.args):
                    continue
                text = as_str_const(node.args[spec[1]])
                if text is None:
                    continue
                dest = node.args[spec[0]]
                var = as_var(dest) or as_addr_of_var(dest)
                if open_var(var):
                    _propose(func, out, var, usable_name(text), f"{node.target} copies {_quote(text)}")
        return out


# ------------------------------------------------------------ calls


@dataclass(frozen=True)
class ResolvedImportRule:
    """``x = GetProcAddress(h, "VirtualAlloc")``: name ``x`` ``pfnVirtualAlloc``.

    Also ``dlsym``, ``dlvsym``, ``MmGetSystemRoutineAddress``,
    ``RtlFindExportedRoutineByName``, ``FltGetRoutineAddress``,
    ``NdisGetRoutineAddress`` and ``LdrGetProcedureAddress`` (whose fourth
    argument receives the address).
    ``prefix`` "" names the variable after the function itself.
    """

    enabled: bool = True
    prefix: str = DEFAULT_RESOLVED_PREFIX
    name: ClassVar[str] = "resolved_import"

    def name_for(self, symbol: str) -> str:
        base = sanitize_name(symbol)
        if not self.prefix or not base:
            return base
        joiner = "" if base[0].isupper() else "_"
        return self.prefix + joiner + base.lstrip("_")

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for var_name, (symbol, resolver) in resolved_functions(func).items():
            _propose(func, out, func.lookup(var_name), _usable(func, self.name_for(symbol)), f"{resolver}({_quote(symbol)})")
        return out


@dataclass(frozen=True)
class _Candidate:
    name: str
    evidence: str
    order: int
    generic: bool


@dataclass(frozen=True)
class CalleeParamRule:
    """``f(x)`` where ``f`` has a known parameter name: name ``x`` after the parameter.

    ``f(&x)`` names ``x`` after the parameter with one pointer prefix removed
    (``lpNumberOfBytesRead`` gives ``NumberOfBytesRead``).  When ``x`` is passed
    to several functions, a specific parameter name beats one of
    ``generic_names`` (``hFile`` from ``ReadFile`` beats ``hObject`` from
    ``CloseHandle``), then the name seen most often wins, then the first one.
    A generic name is only a fallback (:attr:`Proposal.fallback`): any other
    rule that names the variable, even in a later pass, wins over it, so
    ``h = CreateFileW(...); CloseHandle(h)`` names ``h`` ``hFile`` (the return
    name), not ``hObject``.  Calls through a variable holding a function looked
    up by name (``GetProcAddress``) use that function's signature.
    """

    signatures: SignatureDB = field(default=BUILTIN_SIGNATURES, repr=False)
    enabled: bool = True
    min_length: int = 2
    generic_names: FrozenSet[str] = frozenset(name.lower() for name in DEFAULT_GENERIC_PARAMETER_NAMES)
    name: ClassVar[str] = "callee_param"

    def _is_generic(self, *names: str) -> bool:
        return any(name.lower() in self.generic_names for name in names)

    def apply(self, func: FuncModel) -> Dict[str, str]:
        resolved = resolved_functions(func)
        candidates: Dict[str, List[_Candidate]] = {}
        order = 0
        for call in func.calls():
            known, signature = _call_signature(self.signatures, call, resolved)
            if signature is None:
                continue
            for index, (arg, param) in enumerate(zip(call.args, signature.params)):
                if param.name is None:
                    continue
                var = as_var(arg)
                wanted: Optional[str] = param.name
                how = "argument"
                if var is None:
                    var = as_addr_of_var(arg)
                    wanted = pointee_name(param.name) if var is not None else None
                    how = "address passed as argument"
                if var is None or not func.is_unnamed(var.name):
                    continue
                name = _usable(func, wanted, self.min_length)
                if name is None:
                    continue
                evidence = f"{how} {index + 1} ({param.name}) of {_display(known)}"
                candidates.setdefault(var.name, []).append(
                    _Candidate(name, evidence, order, self._is_generic(param.name, name))
                )
                order += 1
        out: Dict[str, str] = {}
        for var_name, items in candidates.items():
            counts: Dict[str, int] = {}
            for item in items:
                counts[item.name] = counts.get(item.name, 0) + 1
            best = max(items, key=lambda item: (not item.generic, counts[item.name], -item.order))
            out[var_name] = Proposal(best.name, best.evidence, fallback=best.generic)
        return out


@dataclass(frozen=True)
class ReturnValueRule:
    """``x = f(...)``: name ``x`` after ``f``.

    The name is the signature's return name when there is one (``malloc`` gives
    ``mem``), otherwise ``f`` without a leading Get/Create/Alloc/Allocate/Open
    word (``GetProcAddress`` gives ``ProcAddress``), otherwise ``f`` followed by
    ``fallback_suffix`` (``parse_header_result``; no name when the suffix is
    None).  A function that returns one of its arguments (``strcpy`` returns
    ``dest``, ``-> =dest`` in a signature) makes ``x`` a copy of that argument
    instead.  Objective-C sends are named after the selector.  Calls of unnamed
    functions (``sub_401000``) are ignored unless a signature gives their
    return name (the Binary Ninja adapter learns one in runs over many
    functions).
    """

    signatures: SignatureDB = field(default=BUILTIN_SIGNATURES, repr=False)
    enabled: bool = True
    fallback_suffix: Optional[str] = "_result"
    prefixes: Tuple[str, ...] = DEFAULT_VERB_PREFIXES
    name: ClassVar[str] = "return_value"

    def name_for(self, target: str) -> Optional[str]:
        if not target:
            return None
        signature = self.signatures.lookup(target)
        if signature is not None and signature.return_name:
            return signature.return_name
        if signature is not None and signature.returns_arg is not None:
            return None
        base = callee_base_name(target)
        if base is None or base in OBJC_SEND_FUNCTIONS:
            return None
        if target.lstrip().startswith(("-[", "+[")):
            return base  # an Objective-C method: the name comes from its selector
        stripped = strip_verb_prefix(base, self.prefixes)
        if stripped:
            return stripped
        if self.fallback_suffix:
            return base + self.fallback_suffix
        return None

    def _for_call(self, func: FuncModel, call: Call, resolved: Mapping[str, Tuple[str, str]]) -> Tuple[Optional[str], str]:
        known, signature = _call_signature(self.signatures, call, resolved)
        if signature is not None and signature.returns_arg is not None and not signature.return_name:
            index = signature.returns_arg
            if index < len(call.args):
                source = as_var(call.args[index]) or as_addr_of_var(call.args[index])
                if source is not None and func.has_good_name(source.name):
                    return source.name, f"{known} returns argument {index + 1} ({source.name})"
            return None, ""
        base = callee_base_name(known)
        if base in OBJC_SEND_FUNCTIONS:
            selector = as_str_const(call.args[1]) if len(call.args) > 1 else None
            name = objc_selector_name(selector) if selector is not None else None
            return name, f"{base} {_quote(selector or '')}"
        return self.name_for(known), f"return value of {_display(known)}"

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        resolved = resolved_functions(func)
        for call, receiver in _calls_with_receivers(func):
            if receiver is None:
                continue
            wanted, evidence = self._for_call(func, call, resolved)
            _propose(func, out, receiver, _usable(func, wanted), evidence)
        return out


@dataclass(frozen=True)
class SelfSignatureRule:
    """Name a function's own parameters from its signature (``main`` gives ``argc``, ``argv``, ``envp``)."""

    signatures: SignatureDB = field(default=BUILTIN_SIGNATURES, repr=False)
    enabled: bool = True
    min_length: int = 2
    name: ClassVar[str] = "self_signature"

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        if not func.name or not func.params:
            return out
        signature = self.signatures.lookup(func.name)
        if signature is None:
            return out
        for index, (var, param) in enumerate(zip(func.params, signature.params)):
            _propose(func, out, var, _usable(func, param.name, self.min_length), f"parameter {index + 1} of {signature.name}")
        return out


# ------------------------------------------------------------ data flow


def _field_name_of(expr: Node) -> Tuple[Optional[str], str]:
    """(name, evidence) for a value read from a structure member, through casts, ``&``, ``[i]`` and ``*``."""
    expr = strip_casts(expr)
    if isinstance(expr, AddrOf):
        expr = strip_casts(expr.expr)
    if isinstance(expr, FieldAccess):
        return clean_field_name(expr.field_name), f"loaded from member {expr.field_name}"
    if isinstance(expr, BinOp) and expr.op == "index":
        inner = strip_casts(expr.left)
        if isinstance(inner, FieldAccess):
            name = clean_field_name(inner.field_name)
            return (singular(name) if name else None), f"element of member {inner.field_name}"
    if isinstance(expr, UnaryOp) and expr.op == "deref":
        inner = strip_casts(expr.expr)
        if isinstance(inner, FieldAccess):
            name = clean_field_name(inner.field_name)
            return (pointee_name(name) if name else None), f"loaded through member {inner.field_name}"
    return None, ""


@dataclass(frozen=True)
class FieldSourceRule:
    """``x = base->field`` (also ``&base->field``, ``base->items[i]``, ``*base->ppName``): name ``x`` after the member.

    An element of a member gets the singular (``items`` gives ``item``), a value
    loaded through a pointer member loses one pointer prefix (``ppName`` gives
    ``pName``).
    """

    enabled: bool = True
    name: ClassVar[str] = "field_source"

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for node in func.walk():
            assigned = _assigned_var(node)
            if assigned is None:
                continue
            wanted, evidence = _field_name_of(assigned[1])
            _propose(func, out, assigned[0], _usable(func, wanted), evidence)
        return out


@dataclass(frozen=True)
class FieldSinkRule:
    """``base->field = x``: name ``x`` after the member it is stored in (``ctx->hFile = rax_1``)."""

    enabled: bool = True
    name: ClassVar[str] = "field_sink"

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for node in func.walk():
            if not (isinstance(node, BinOp) and node.op == "store"):
                continue
            target = strip_casts(node.left)
            if not isinstance(target, FieldAccess):
                continue
            _propose(func, out, as_var(node.right), _usable(func, clean_field_name(target.field_name)),
                     f"stored in member {target.field_name}")
        return out


_CONFLICT_SUFFIX = re.compile(r"_[0-9]+\Z", re.ASCII)


def _copy_name(func: FuncModel, name: str) -> str:
    """The name a copy of ``name`` should get: without the ``_N`` conflict suffix the engine added in this run."""
    if func.is_renamed(name):
        stripped = _CONFLICT_SUFFIX.sub("", name)
        if stripped and stripped != name:
            return stripped
    return name


@dataclass(frozen=True)
class CopyPropRule:
    """``x = y`` where ``y`` has a meaningful name: give ``x`` the same name.

    ``y`` may also be a named global (``x = g_hInstance`` gives ``hInstance``).
    Chains (``x = y; z = x``) are followed within one application, up to
    ``max_sweeps`` sweeps over the copies; the engine's later passes continue
    longer chains.  With ``backward``, ``x = y`` where ``x`` has a meaningful
    name and ``y`` is written only once also names ``y`` (``rax_1 = sub_401000();
    var_20 = rax_1; ReadFile(var_20, ...)`` names ``rax_1`` too); copies in the
    forward direction come first.
    """

    enabled: bool = True
    max_sweeps: int = 64
    backward: bool = True
    name: ClassVar[str] = "copy_prop"

    def apply(self, func: FuncModel) -> Dict[str, str]:
        edges: List[Tuple[str, str, bool]] = []  # (destination, source, source is a global)
        for node in func.walk():
            if isinstance(node, Assign):
                source = as_var(node.src)
                if source is not None:
                    if source.name != node.dst.name:
                        edges.append((node.dst.name, source.name, False))
                    continue
                global_name = as_global(node.src)
                if global_name is not None:
                    edges.append((node.dst.name, global_name, True))
        out: Dict[str, str] = {}
        sweeps = max(1, self.max_sweeps)
        for _ in range(sweeps):
            changed = False
            for dst, src, is_global in edges:
                if dst in out or not func.is_unnamed(dst):
                    continue
                if is_global:
                    wanted, evidence = global_base_name(src), f"copy of global {src}"
                elif func.has_good_name(src):
                    wanted, evidence = _copy_name(func, src), f"copy of {src}"
                elif src in out:
                    wanted, evidence = out[src], f"copy of {src}"
                else:
                    continue
                name = _usable(func, wanted, 1)
                if name:
                    out[dst] = Proposal(name, evidence)
                    changed = True
            if not changed:
                break
        if self.backward:
            counts = _definition_counts(func)
            for _ in range(sweeps):
                changed = False
                for dst, src, is_global in edges:
                    if is_global or src in out or not func.is_unnamed(src) or counts.get(src, 0) > 1:
                        continue
                    if func.has_good_name(dst):
                        wanted = _copy_name(func, dst)
                    elif dst in out:
                        wanted = out[dst]
                    else:
                        continue
                    name = _usable(func, wanted, 1)
                    if name:
                        out[src] = Proposal(name, f"copied to {dst}")
                        changed = True
                if not changed:
                    break
        return out


@dataclass(frozen=True)
class PointerPrefixRule:
    """Add ``p_`` (``pp_`` for pointers to pointers) to names given earlier in the run
    to pointer-typed variables, unless the name already says it is a pointer or handle."""

    enabled: bool = True
    name: ClassVar[str] = "pointer_prefix"

    def apply(self, func: FuncModel) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for var in func.table().values():
            if not func.is_renamed(var.name) or has_pointer_prefix(var.name):
                continue
            depth = pointer_depth(var.type_hint)
            if depth <= 0:
                continue
            out[var.name] = Proposal(("pp_" if depth >= 2 else "p_") + var.name, f"pointer type {var.type_hint}")
        return out


# ------------------------------------------------------------ defaults

RULE_NAMES: Tuple[str, ...] = (
    SelfSignatureRule.name,
    ResolvedImportRule.name,
    StringConstRule.name,
    CalleeParamRule.name,
    ReturnValueRule.name,
    FieldSourceRule.name,
    CopyPropRule.name,
    FieldSinkRule.name,
    PointerPrefixRule.name,
)
"""Built-in rules in their default order (which is also their priority)."""

RULE_TITLES: Mapping[str, str] = MappingProxyType(
    {
        SelfSignatureRule.name: "Name Entry Point Parameters",
        ResolvedImportRule.name: "Name Resolved Function Pointers",
        StringConstRule.name: "Name String Variables",
        CalleeParamRule.name: "Name Arguments After Parameters",
        ReturnValueRule.name: "Name Return Values",
        FieldSourceRule.name: "Name Structure Loads",
        CopyPropRule.name: "Propagate Names Through Copies",
        FieldSinkRule.name: "Name Values Stored in Structures",
        PointerPrefixRule.name: "Prefix Pointer Names",
    }
)
"""The title of each built-in rule, as its setting shows it."""

DEFAULT_ENABLED: Mapping[str, bool] = MappingProxyType({name: name != PointerPrefixRule.name for name in RULE_NAMES})


def default_rules(
    signatures: Optional[SignatureDB] = None,
    *,
    enabled: Optional[Mapping[str, bool]] = None,
    return_fallback: bool = True,
    generic_names: Optional[Iterable[str]] = None,
    resolved_prefix: str = DEFAULT_RESOLVED_PREFIX,
    copy_backward: bool = True,
) -> List[Rule]:
    """The built-in rules in default order.

    ``enabled`` overrides :data:`DEFAULT_ENABLED` by rule name (unknown names
    are ignored); ``return_fallback`` turns the ``<function>_result`` names of
    :class:`ReturnValueRule` on or off; ``generic_names`` replaces
    :data:`DEFAULT_GENERIC_PARAMETER_NAMES`; ``resolved_prefix`` is the prefix of
    :class:`ResolvedImportRule`; ``copy_backward`` is :class:`CopyPropRule`'s
    ``backward``.
    """
    database = BUILTIN_SIGNATURES if signatures is None else signatures
    flags = dict(DEFAULT_ENABLED)
    for key, value in (enabled or {}).items():
        if key in flags:
            flags[key] = bool(value)
    generic = DEFAULT_GENERIC_PARAMETER_NAMES if generic_names is None else tuple(generic_names)
    prefix = sanitize_name(resolved_prefix) if resolved_prefix else ""
    return [
        SelfSignatureRule(database, enabled=flags[SelfSignatureRule.name]),
        ResolvedImportRule(enabled=flags[ResolvedImportRule.name], prefix=prefix),
        StringConstRule(enabled=flags[StringConstRule.name]),
        CalleeParamRule(
            database,
            enabled=flags[CalleeParamRule.name],
            generic_names=frozenset(str(name).strip().lower() for name in generic if str(name).strip()),
        ),
        ReturnValueRule(
            database,
            enabled=flags[ReturnValueRule.name],
            fallback_suffix="_result" if return_fallback else None,
        ),
        FieldSourceRule(enabled=flags[FieldSourceRule.name]),
        CopyPropRule(enabled=flags[CopyPropRule.name], backward=bool(copy_backward)),
        FieldSinkRule(enabled=flags[FieldSinkRule.name]),
        PointerPrefixRule(enabled=flags[PointerPrefixRule.name]),
    ]
