"""JSON form of a :class:`~.models.FuncModel`, for bug reports and test fixtures.

``loads_model`` treats its input as untrusted: size, nesting depth, integer
length and the schema are checked, and every problem raises
:class:`~.errors.ParseError` (never ``RecursionError``, ``KeyError`` or
``ValueError`` from the JSON decoder).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Union

from .errors import ModelError, ParseError
from .models import (
    MAX_DEPTH,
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
)
from .reader import BytesLike, decode_text

__all__ = ["FORMAT_ID", "FORMAT_VERSION", "MAX_MODEL_TEXT", "dumps_model", "loads_model", "model_from_dict", "model_to_dict"]

FORMAT_ID = "quick-rename/function-model"
FORMAT_VERSION = 1
MAX_MODEL_TEXT = 64 * 1024 * 1024
MAX_JSON_DEPTH = 2 * MAX_DEPTH + 16
_MAX_INT_DIGITS = 40


# ------------------------------------------------------------------- writing


def _encode(node: Node) -> Dict[str, Any]:
    if isinstance(node, Var):
        return {"k": "var", "name": node.name}
    if isinstance(node, Assign):
        return {"k": "assign", "dst": node.dst.name, "src": _encode(node.src)}
    if isinstance(node, Call):
        encoded: Dict[str, Any] = {
            "k": "call",
            "target": node.target,
            "args": [_encode(arg) for arg in node.args],
            "ret": None if node.ret is None else node.ret.name,
        }
        if node.callee is not None:
            encoded["callee"] = node.callee.name
        return encoded
    if isinstance(node, FieldAccess):
        return {"k": "field", "base": _encode(node.base), "name": node.field_name, "offset": node.field_offset}
    if isinstance(node, AddrOf):
        return {"k": "addr", "expr": _encode(node.expr)}
    if isinstance(node, Const):
        return {"k": "const", "value": node.value}
    if isinstance(node, StrConst):
        return {"k": "str", "value": node.value}
    if isinstance(node, GlobalRef):
        return {"k": "global", "name": node.name}
    if isinstance(node, BinOp):
        return {"k": "bin", "op": node.op, "left": _encode(node.left), "right": _encode(node.right)}
    if isinstance(node, UnaryOp):
        return {"k": "un", "op": node.op, "expr": _encode(node.expr)}
    raise ModelError(f"cannot encode {type(node).__name__}")  # pragma: no cover - models are sealed


def model_to_dict(func: FuncModel) -> Dict[str, Any]:
    """A JSON-compatible dict describing ``func`` (normalized first)."""
    model = func.normalized()
    return {
        "format": FORMAT_ID,
        "version": FORMAT_VERSION,
        "name": model.name,
        "arch": model.arch,
        "vars": [{"name": var.name, "auto": var.is_auto, "type": var.type_hint} for var in model.vars],
        "params": [param.name for param in model.params],
        "renamed": sorted(model.renamed),
        "stmts": [_encode(stmt) for stmt in model.stmts],
    }


def dumps_model(func: FuncModel, *, indent: Union[int, None] = None) -> str:
    """``func`` as JSON text (deterministic: the same model always gives the same text)."""
    return json.dumps(model_to_dict(func), indent=indent, ensure_ascii=True, allow_nan=False) + "\n"


# ------------------------------------------------------------------- reading


class _Reject(Exception):
    pass


def _check_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for index, ch in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ParseError(f"JSON nesting deeper than {MAX_JSON_DEPTH} levels", offset=index)
        elif ch in "]}":
            depth -= 1


def _pairs(pairs: List[tuple]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _Reject(f"duplicate key {key!r}")
        result[key] = value
    return result


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > _MAX_INT_DIGITS:
        raise _Reject("integer too long")
    return int(text)


def _reject_float(text: str) -> float:
    raise _Reject(f"floating-point number {text[:20]!r} is not allowed")


def _reject_constant(text: str) -> float:
    raise _Reject(f"{text} is not allowed")


def _expect(obj: Any, path: str, keys: set, optional: set = frozenset()) -> Mapping[str, Any]:  # type: ignore[assignment]
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    missing = keys - set(obj)
    if missing:
        raise ParseError(f"{path}: missing {', '.join(sorted(missing))}")
    unknown = set(obj) - keys - optional
    if unknown:
        raise ParseError(f"{path}: unknown key(s) {', '.join(sorted(unknown))}")
    return obj


def _string(value: Any, path: str) -> str:
    if not isinstance(value, str):
        raise ParseError(f"{path}: expected a string")
    return value


def _integer(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ParseError(f"{path}: expected an integer")
    return value


def _array(value: Any, path: str) -> list:
    if not isinstance(value, list):
        raise ParseError(f"{path}: expected an array")
    return value


def _decode(obj: Any, path: str, table: Mapping[str, Var]) -> Node:
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    kind = obj.get("k")

    def var(name: Any, where: str) -> Var:
        text = _string(name, where)
        if text not in table:
            raise ParseError(f"{where}: undeclared variable {text[:80]!r}")
        return table[text]

    try:
        if kind == "var":
            node = _expect(obj, path, {"k", "name"})
            return var(node["name"], path + ".name")
        if kind == "assign":
            node = _expect(obj, path, {"k", "dst", "src"})
            return Assign(var(node["dst"], path + ".dst"), _decode(node["src"], path + ".src", table))
        if kind == "call":
            node = _expect(obj, path, {"k", "target", "args"}, {"ret", "callee"})
            args = _array(node["args"], path + ".args")
            decoded = [_decode(arg, f"{path}.args[{index}]", table) for index, arg in enumerate(args)]
            ret = node.get("ret")
            callee = node.get("callee")
            return Call(
                _string(node["target"], path + ".target"),
                decoded,
                None if ret is None else var(ret, path + ".ret"),
                None if callee is None else var(callee, path + ".callee"),
            )
        if kind == "field":
            node = _expect(obj, path, {"k", "base", "name", "offset"})
            return FieldAccess(
                _decode(node["base"], path + ".base", table),
                _string(node["name"], path + ".name"),
                _integer(node["offset"], path + ".offset"),
            )
        if kind == "addr":
            node = _expect(obj, path, {"k", "expr"})
            return AddrOf(_decode(node["expr"], path + ".expr", table))
        if kind == "const":
            node = _expect(obj, path, {"k", "value"})
            return Const(_integer(node["value"], path + ".value"))
        if kind == "str":
            node = _expect(obj, path, {"k", "value"})
            return StrConst(_string(node["value"], path + ".value"))
        if kind == "global":
            node = _expect(obj, path, {"k", "name"})
            return GlobalRef(_string(node["name"], path + ".name"))
        if kind == "bin":
            node = _expect(obj, path, {"k", "op", "left", "right"})
            return BinOp(
                _string(node["op"], path + ".op"),
                _decode(node["left"], path + ".left", table),
                _decode(node["right"], path + ".right", table),
            )
        if kind == "un":
            node = _expect(obj, path, {"k", "op", "expr"})
            return UnaryOp(_string(node["op"], path + ".op"), _decode(node["expr"], path + ".expr", table))
    except ModelError as exc:
        raise ParseError(f"{path}: {exc}") from None
    raise ParseError(f"{path}: unknown node kind {str(kind)[:40]!r}")


def model_from_dict(obj: Any) -> FuncModel:
    """The model described by a dict from :func:`model_to_dict` (validated)."""
    root = _expect(obj, "model", {"format", "version", "name", "arch", "vars", "params", "stmts"}, {"renamed"})
    if root["format"] != FORMAT_ID:
        raise ParseError(f"not a Quick Rename function model (format {str(root['format'])[:60]!r})")
    if _integer(root["version"], "version") != FORMAT_VERSION:
        raise ParseError(f"unsupported model version {root['version']}")
    table: Dict[str, Var] = {}
    try:
        for index, entry in enumerate(_array(root["vars"], "vars")):
            item = _expect(entry, f"vars[{index}]", {"name", "auto"}, {"type"})
            name = _string(item["name"], f"vars[{index}].name")
            if name in table:
                raise ParseError(f"vars[{index}]: duplicate variable {name[:80]!r}")
            auto = item["auto"]
            if not isinstance(auto, bool):
                raise ParseError(f"vars[{index}].auto: expected true or false")
            type_hint = item.get("type")
            if type_hint is not None:
                type_hint = _string(type_hint, f"vars[{index}].type")
            table[name] = Var(name, auto, type_hint)
        params = []
        for index, name in enumerate(_array(root["params"], "params")):
            text = _string(name, f"params[{index}]")
            if text not in table:
                raise ParseError(f"params[{index}]: undeclared variable {text[:80]!r}")
            params.append(table[text])
        renamed = [_string(name, f"renamed[{index}]") for index, name in enumerate(_array(root.get("renamed", []), "renamed"))]
        stmts = [_decode(stmt, f"stmts[{index}]", table) for index, stmt in enumerate(_array(root["stmts"], "stmts"))]
        return FuncModel(
            _string(root["name"], "name"),
            params,
            stmts,
            list(table.values()),
            _string(root["arch"], "arch"),
            frozenset(renamed),
        )
    except ModelError as exc:
        raise ParseError(str(exc)) from None


def loads_model(data: Union[str, BytesLike]) -> FuncModel:
    """Parse JSON text (or UTF-8 bytes) written by :func:`dumps_model`."""
    text = decode_text(data, limit=MAX_MODEL_TEXT)
    _check_depth(text)
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=_parse_int,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except _Reject as exc:
        raise ParseError(str(exc)) from None
    except json.JSONDecodeError as exc:
        raise ParseError(exc.msg, line=exc.lineno, column=exc.colno) from None
    except (RecursionError, ValueError) as exc:
        raise ParseError(f"invalid JSON: {exc}") from None
    return model_from_dict(obj)
