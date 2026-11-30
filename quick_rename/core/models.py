"""Abstract expression trees describing one function.

The models are immutable, validated on construction and bounded in size and
depth, so every traversal in the core is safe from ``RecursionError`` and runs in
time proportional to the size of the model.

Variables are identified by name inside a function.  ``FuncModel.vars`` (and
``FuncModel.params``) declare the variables; a :class:`Var` that appears inside a
statement is a reference to the declared variable of the same name.  When a
statement references a name that is not declared, the reference itself declares
it.  :meth:`FuncModel.table` returns the resulting canonical declarations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, FrozenSet, Iterable, Iterator, Mapping, Optional, Tuple, Union

from .detector import is_auto_name
from .errors import ModelError

__all__ = [
    "CAST_OPS",
    "MAX_ARGS",
    "MAX_DEPTH",
    "MAX_NAME_LENGTH",
    "MAX_NODES",
    "MAX_STMTS",
    "MAX_STRING_LENGTH",
    "MAX_TYPE_LENGTH",
    "MAX_VARS",
    "AddrOf",
    "Assign",
    "BinOp",
    "Call",
    "Const",
    "Expr",
    "FieldAccess",
    "FuncModel",
    "GlobalRef",
    "Node",
    "Stmt",
    "StrConst",
    "UnaryOp",
    "Var",
    "as_addr_of_var",
    "as_global",
    "as_str_const",
    "as_var",
    "iter_nodes",
    "map_vars",
    "strip_casts",
]

MAX_NAME_LENGTH = 1024
"""Longest variable name, call target or field name a model accepts."""
MAX_TYPE_LENGTH = 1024
MAX_STRING_LENGTH = 4096
MAX_OP_LENGTH = 32
MAX_ARCH_LENGTH = 64
MAX_ARGS = 256
MAX_DEPTH = 128
"""Deepest expression nesting a model accepts (a leaf has depth 1)."""
MAX_NODES = 1_000_000
"""Most nodes a single expression tree, or all statements of a function together, may contain."""
MAX_VARS = 65_536
MAX_STMTS = 200_000
_CONST_LIMIT = 1 << 128
_OFFSET_LIMIT = 1 << 64

CAST_OPS = frozenset({"cast", "zx", "sx", "trunc", "low_part"})
"""Unary operators that rules look through (they do not change which variable an expression names)."""


def _check_str(value: Any, what: str, limit: int, *, allow_empty: bool = True) -> None:
    if not isinstance(value, str):
        raise ModelError(f"{what} must be a str, not {type(value).__name__}")
    if not allow_empty and not value:
        raise ModelError(f"{what} must not be empty")
    if len(value) > limit:
        raise ModelError(f"{what} is {len(value)} characters long; the limit is {limit}")


def _check_int(value: Any, what: str, limit: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ModelError(f"{what} must be an int, not {type(value).__name__}")
    if not -limit < value < limit:
        raise ModelError(f"{what} is out of range")


def _set_shape(node: Node, depth: int, size: int) -> None:
    if depth > MAX_DEPTH:
        raise ModelError(f"expression nesting exceeds {MAX_DEPTH} levels")
    if size > MAX_NODES:
        raise ModelError(f"expression exceeds {MAX_NODES} nodes")
    object.__setattr__(node, "_depth", depth)
    object.__setattr__(node, "_size", size)


class Node:
    """Base class of every expression and statement node."""

    __slots__ = ()

    @property
    def depth(self) -> int:
        """Nesting depth of this subtree (a leaf has depth 1)."""
        return self._depth  # type: ignore[attr-defined]

    @property
    def size(self) -> int:
        """Number of nodes in this subtree."""
        return self._size  # type: ignore[attr-defined]

    def children(self) -> Tuple[Node, ...]:
        """Direct sub-nodes in evaluation order."""
        return ()


def _check_node(value: Any, what: str) -> None:
    if not isinstance(value, _NODE_TYPES):
        raise ModelError(f"{what} must be an expression node, not {type(value).__name__}")


@dataclass(frozen=True, slots=True)
class Var(Node):
    """A variable, or a reference to the declared variable with the same name.

    ``is_auto`` is True when the name was chosen by analysis rather than a person;
    only such variables are ever renamed.  ``type_hint`` is the C type as text.
    """

    name: str
    is_auto: bool = False
    type_hint: Optional[str] = None
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.name, "Var.name", MAX_NAME_LENGTH, allow_empty=False)
        if not isinstance(self.is_auto, bool):
            raise ModelError("Var.is_auto must be a bool")
        if self.type_hint is not None:
            _check_str(self.type_hint, "Var.type_hint", MAX_TYPE_LENGTH)
        _set_shape(self, 1, 1)


@dataclass(frozen=True, slots=True)
class Assign(Node):
    """``dst = src``."""

    dst: Var
    src: Node
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.dst, Var):
            raise ModelError(f"Assign.dst must be a Var, not {type(self.dst).__name__}")
        _check_node(self.src, "Assign.src")
        _set_shape(self, 1 + max(self.dst.depth, self.src.depth), 1 + self.dst.size + self.src.size)

    def children(self) -> Tuple[Node, ...]:
        return (self.src, self.dst)


@dataclass(frozen=True, slots=True)
class Call(Node):
    """A call of ``target`` (a function name, or "" when the callee is unknown).

    ``ret``, when set, is the variable that receives the return value.
    ``callee``, when set, is the variable the call goes through (``rax_2(...)``,
    a function pointer).  A ``target`` that starts with ``*`` is not a function
    name but the key of the signature of an indirect call's function type.
    """

    target: str
    args: Tuple[Node, ...] = ()
    ret: Optional[Var] = None
    callee: Optional[Var] = None
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.target, "Call.target", MAX_NAME_LENGTH)
        args = self.args
        if not isinstance(args, (list, tuple)):
            raise ModelError(f"Call.args must be a list or tuple, not {type(args).__name__}")
        if len(args) > MAX_ARGS:
            raise ModelError(f"Call.args has {len(args)} entries; the limit is {MAX_ARGS}")
        args = tuple(args)
        for index, arg in enumerate(args):
            _check_node(arg, f"Call.args[{index}]")
        object.__setattr__(self, "args", args)
        if self.ret is not None and not isinstance(self.ret, Var):
            raise ModelError(f"Call.ret must be a Var or None, not {type(self.ret).__name__}")
        if self.callee is not None and not isinstance(self.callee, Var):
            raise ModelError(f"Call.callee must be a Var or None, not {type(self.callee).__name__}")
        children = self.children()
        _set_shape(
            self,
            1 + max((child.depth for child in children), default=0),
            1 + sum(child.size for child in children),
        )

    def children(self) -> Tuple[Node, ...]:
        head: Tuple[Node, ...] = () if self.callee is None else (self.callee,)
        tail: Tuple[Node, ...] = () if self.ret is None else (self.ret,)
        if not head and not tail:
            return self.args
        return head + self.args + tail


@dataclass(frozen=True, slots=True)
class FieldAccess(Node):
    """``base.field_name`` or ``base->field_name`` (the member at ``field_offset``)."""

    base: Node
    field_name: str
    field_offset: int = 0
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_node(self.base, "FieldAccess.base")
        _check_str(self.field_name, "FieldAccess.field_name", MAX_NAME_LENGTH)
        _check_int(self.field_offset, "FieldAccess.field_offset", _OFFSET_LIMIT)
        _set_shape(self, 1 + self.base.depth, 1 + self.base.size)

    def children(self) -> Tuple[Node, ...]:
        return (self.base,)


@dataclass(frozen=True, slots=True)
class AddrOf(Node):
    """``&expr``."""

    expr: Node
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_node(self.expr, "AddrOf.expr")
        _set_shape(self, 1 + self.expr.depth, 1 + self.expr.size)

    def children(self) -> Tuple[Node, ...]:
        return (self.expr,)


@dataclass(frozen=True, slots=True)
class Const(Node):
    """An integer constant."""

    value: int
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_int(self.value, "Const.value", _CONST_LIMIT)
        _set_shape(self, 1, 1)


@dataclass(frozen=True, slots=True)
class StrConst(Node):
    """A string literal (already decoded to text)."""

    value: str
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.value, "StrConst.value", MAX_STRING_LENGTH)
        _set_shape(self, 1, 1)


@dataclass(frozen=True, slots=True)
class GlobalRef(Node):
    """A named global variable (a data symbol such as ``g_config`` or ``stderr``)."""

    name: str
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.name, "GlobalRef.name", MAX_NAME_LENGTH, allow_empty=False)
        _set_shape(self, 1, 1)


@dataclass(frozen=True, slots=True)
class BinOp(Node):
    """``left <op> right``; ``op`` is free text such as ``"+"`` or ``"index"``."""

    op: str
    left: Node
    right: Node
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.op, "BinOp.op", MAX_OP_LENGTH, allow_empty=False)
        _check_node(self.left, "BinOp.left")
        _check_node(self.right, "BinOp.right")
        _set_shape(self, 1 + max(self.left.depth, self.right.depth), 1 + self.left.size + self.right.size)

    def children(self) -> Tuple[Node, ...]:
        return (self.left, self.right)


@dataclass(frozen=True, slots=True)
class UnaryOp(Node):
    """``<op> expr``; the operators in :data:`CAST_OPS` are treated as casts."""

    op: str
    expr: Node
    _depth: int = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.op, "UnaryOp.op", MAX_OP_LENGTH, allow_empty=False)
        _check_node(self.expr, "UnaryOp.expr")
        _set_shape(self, 1 + self.expr.depth, 1 + self.expr.size)

    def children(self) -> Tuple[Node, ...]:
        return (self.expr,)


_NODE_TYPES = (Var, Assign, Call, FieldAccess, AddrOf, Const, StrConst, GlobalRef, BinOp, UnaryOp)

Expr = Union[Var, Assign, Call, FieldAccess, AddrOf, Const, StrConst, GlobalRef, BinOp, UnaryOp]
Stmt = Expr
"""Any expression can be a statement; assignments and calls are the usual ones."""


# ------------------------------------------------------------------ helpers


def iter_nodes(root: Node) -> Iterator[Node]:
    """Pre-order traversal (a node, then its children in evaluation order), without recursion."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        kids = node.children()
        if kids:
            stack.extend(reversed(kids))


def strip_casts(expr: Node) -> Node:
    """``expr`` without surrounding cast operators."""
    while isinstance(expr, UnaryOp) and expr.op in CAST_OPS:
        expr = expr.expr
    return expr


def as_var(expr: Node) -> Optional[Var]:
    """The variable ``expr`` names, looking through casts."""
    expr = strip_casts(expr)
    return expr if isinstance(expr, Var) else None


def as_addr_of_var(expr: Node) -> Optional[Var]:
    """The variable whose address ``expr`` is (``&x``), looking through casts."""
    expr = strip_casts(expr)
    if isinstance(expr, AddrOf):
        return as_var(expr.expr)
    return None


def as_str_const(expr: Node) -> Optional[str]:
    """The string literal ``expr`` is, looking through casts."""
    expr = strip_casts(expr)
    return expr.value if isinstance(expr, StrConst) else None


def as_global(expr: Node) -> Optional[str]:
    """The name of the global ``expr`` reads, takes the address of or dereferences, looking through casts."""
    for _ in range(8):
        expr = strip_casts(expr)
        if isinstance(expr, GlobalRef):
            return expr.name
        if isinstance(expr, AddrOf):
            expr = expr.expr
        elif isinstance(expr, UnaryOp) and expr.op == "deref":
            expr = expr.expr
        else:
            return None
    return None


def map_vars(node: Node, fn: Callable[[Var], Var]) -> Node:
    """A copy of ``node`` with every :class:`Var` replaced by ``fn(var)``.

    Unchanged subtrees are returned as they are.  Recursion is bounded by
    :data:`MAX_DEPTH`.
    """
    if isinstance(node, Var):
        result = fn(node)
        if not isinstance(result, Var):
            raise ModelError("map_vars: the mapping must return a Var")
        return result
    if isinstance(node, Assign):
        dst = map_vars(node.dst, fn)
        src = map_vars(node.src, fn)
        if dst is node.dst and src is node.src:
            return node
        return Assign(dst, src)  # type: ignore[arg-type]
    if isinstance(node, Call):
        args = tuple(map_vars(arg, fn) for arg in node.args)
        ret = None if node.ret is None else map_vars(node.ret, fn)
        callee = None if node.callee is None else map_vars(node.callee, fn)
        if ret is node.ret and callee is node.callee and all(new is old for new, old in zip(args, node.args)):
            return node
        return Call(node.target, args, ret, callee)  # type: ignore[arg-type]
    if isinstance(node, FieldAccess):
        base = map_vars(node.base, fn)
        return node if base is node.base else FieldAccess(base, node.field_name, node.field_offset)
    if isinstance(node, AddrOf):
        expr = map_vars(node.expr, fn)
        return node if expr is node.expr else AddrOf(expr)
    if isinstance(node, BinOp):
        left = map_vars(node.left, fn)
        right = map_vars(node.right, fn)
        if left is node.left and right is node.right:
            return node
        return BinOp(node.op, left, right)
    if isinstance(node, UnaryOp):
        expr = map_vars(node.expr, fn)
        return node if expr is node.expr else UnaryOp(node.op, expr)
    if isinstance(node, (Const, StrConst, GlobalRef)):
        return node
    raise ModelError(f"map_vars: unsupported node {type(node).__name__}")


def _merge(first: Var, other: Var) -> Var:
    """Combine two declarations of one variable: any non-auto declaration wins."""
    is_auto = first.is_auto and other.is_auto
    type_hint = first.type_hint if first.type_hint is not None else other.type_hint
    if is_auto == first.is_auto and type_hint == first.type_hint:
        return first
    return Var(first.name, is_auto, type_hint)


def _as_tuple(value: Any, what: str, kind: type, limit: int) -> tuple:
    if not isinstance(value, (list, tuple)):
        raise ModelError(f"{what} must be a list or tuple, not {type(value).__name__}")
    if len(value) > limit:
        raise ModelError(f"{what} has {len(value)} entries; the limit is {limit}")
    items = tuple(value)
    for index, item in enumerate(items):
        if kind is Node:
            _check_node(item, f"{what}[{index}]")
        elif not isinstance(item, kind):
            raise ModelError(f"{what}[{index}] must be a {kind.__name__}, not {type(item).__name__}")
    return items


@dataclass(frozen=True, slots=True)
class FuncModel:
    """One function: its parameters, statements in program order and variables.

    ``arch`` is the architecture name (for recognising register-derived names).
    ``renamed`` holds the current names of variables the rename engine has
    already named during the current run; it is empty for models built by an
    adapter.
    """

    name: str
    params: Tuple[Var, ...] = ()
    stmts: Tuple[Node, ...] = ()
    vars: Tuple[Var, ...] = ()
    arch: str = ""
    renamed: FrozenSet[str] = frozenset()
    _table: Any = field(init=False, repr=False, compare=False)
    _size: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_str(self.name, "FuncModel.name", MAX_NAME_LENGTH)
        object.__setattr__(self, "params", _as_tuple(self.params, "FuncModel.params", Var, MAX_VARS))
        object.__setattr__(self, "stmts", _as_tuple(self.stmts, "FuncModel.stmts", Node, MAX_STMTS))
        object.__setattr__(self, "vars", _as_tuple(self.vars, "FuncModel.vars", Var, MAX_VARS))
        _check_str(self.arch, "FuncModel.arch", MAX_ARCH_LENGTH)
        renamed = self.renamed
        if isinstance(renamed, (str, bytes)) or not isinstance(renamed, (set, frozenset, list, tuple)):
            raise ModelError("FuncModel.renamed must be a set of names")
        if len(renamed) > MAX_VARS:
            raise ModelError(f"FuncModel.renamed has more than {MAX_VARS} entries")
        for name in renamed:
            _check_str(name, "FuncModel.renamed entry", MAX_NAME_LENGTH, allow_empty=False)
        object.__setattr__(self, "renamed", frozenset(renamed))
        size = sum(stmt.size for stmt in self.stmts)
        if size > MAX_NODES:
            raise ModelError(f"the statements contain {size} nodes; the limit is {MAX_NODES}")
        object.__setattr__(self, "_size", size)
        object.__setattr__(self, "_table", None)

    # ------------------------------------------------------------ queries

    @property
    def size(self) -> int:
        """Number of nodes in all statements."""
        return self._size

    def walk(self) -> Iterator[Node]:
        """Every node of every statement, in program order (pre-order)."""
        for stmt in self.stmts:
            yield from iter_nodes(stmt)

    def calls(self) -> Iterator[Call]:
        """Every call, in program order."""
        for node in self.walk():
            if isinstance(node, Call):
                yield node

    def table(self) -> Mapping[str, Var]:
        """Canonical declaration of every variable, by name.

        Declared variables (``vars`` then ``params``) come first, in declaration
        order, followed by variables that are only referenced, in order of first
        reference.  Repeated declarations are merged; a variable is automatic only
        if every declaration says so.
        """
        table = self._table
        if table is None:
            declared: dict[str, Var] = {}
            for var in self.vars + self.params:
                previous = declared.get(var.name)
                declared[var.name] = var if previous is None else _merge(previous, var)
            undeclared: dict[str, Var] = {}
            for node in self.walk():
                if isinstance(node, Var) and node.name not in declared:
                    previous = undeclared.get(node.name)
                    undeclared[node.name] = node if previous is None else _merge(previous, node)
            if len(declared) + len(undeclared) > MAX_VARS:
                raise ModelError(f"the function has more than {MAX_VARS} variables")
            declared.update(undeclared)
            table = MappingProxyType(declared)
            object.__setattr__(self, "_table", table)
        return table

    def lookup(self, name: str) -> Optional[Var]:
        """The canonical declaration of ``name``, or None."""
        return self.table().get(name)

    def is_unnamed(self, name: str) -> bool:
        """True for an automatic variable that has not been renamed in this run yet."""
        var = self.lookup(name)
        return var is not None and var.is_auto and name not in self.renamed

    def is_renamed(self, name: str) -> bool:
        """True for an automatic variable that was renamed earlier in this run."""
        var = self.lookup(name)
        return var is not None and var.is_auto and name in self.renamed

    def has_good_name(self, name: str) -> bool:
        """True when ``name`` is meaningful: renamed in this run, or chosen by a person."""
        var = self.lookup(name)
        if var is None:
            return False
        if var.is_auto:
            return name in self.renamed
        return not is_auto_name(name, self.arch)

    # ---------------------------------------------------------- rebuilding

    def normalized(self) -> FuncModel:
        """An equivalent model in which every reference is the canonical declaration
        and every referenced variable is declared."""
        table = self.table()

        def canonical(var: Var) -> Var:
            return table[var.name]

        return FuncModel(
            self.name,
            tuple(table[param.name] for param in self.params),
            tuple(map_vars(stmt, canonical) for stmt in self.stmts),
            tuple(table.values()),
            self.arch,
            self.renamed,
        )

    def with_names(
        self,
        mapping: Mapping[str, str],
        *,
        renamed: Optional[Iterable[str]] = None,
        auto: Optional[Mapping[str, bool]] = None,
    ) -> FuncModel:
        """A normalized copy with variables renamed by ``mapping`` (old name to new name).

        ``renamed`` replaces the set of names renamed in this run (by default the
        current set, carried through ``mapping``); ``auto`` overrides ``is_auto``
        by new name.  Raises :class:`ModelError` if two variables would end up with
        the same name.
        """
        table = self.table()
        auto = auto or {}
        new_vars: dict[str, Var] = {}
        for old, var in table.items():
            new = mapping.get(old, old)
            if not isinstance(new, str):
                raise ModelError("with_names: new names must be strings")
            if new in new_vars:
                raise ModelError(f"with_names: two variables would be named {new!r}")
            is_auto = auto.get(new, var.is_auto)
            if new == old and is_auto == var.is_auto:
                new_vars[new] = var
            else:
                new_vars[new] = Var(new, bool(is_auto), var.type_hint)
        by_old = {old: new_vars[mapping.get(old, old)] for old in table}

        def rename(var: Var) -> Var:
            return by_old[var.name]

        if renamed is None:
            renamed = {mapping.get(name, name) for name in self.renamed}
        return FuncModel(
            self.name,
            tuple(by_old[param.name] for param in self.params),
            tuple(map_vars(stmt, rename) for stmt in self.stmts),
            tuple(new_vars.values()),
            self.arch,
            frozenset(renamed),
        )
