"""Expression trees and function models: validation, traversal, canonical variables, rebuilding."""

from __future__ import annotations

import dataclasses

import pytest

from quick_rename.core import models
from quick_rename.core.errors import ModelError
from quick_rename.core.models import (
    MAX_ARGS,
    MAX_DEPTH,
    MAX_NAME_LENGTH,
    MAX_STRING_LENGTH,
    AddrOf,
    Assign,
    BinOp,
    Call,
    Const,
    FieldAccess,
    FuncModel,
    StrConst,
    UnaryOp,
    Var,
    as_addr_of_var,
    as_str_const,
    as_var,
    iter_nodes,
    map_vars,
    strip_casts,
)


def auto(name, type_hint=None):
    return Var(name, True, type_hint)


# ------------------------------------------------------------------ nodes


def test_var_defaults_and_shape():
    var = Var("x")
    assert var.is_auto is False and var.type_hint is None
    assert var.depth == 1 and var.size == 1 and var.children() == ()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": ""},
        {"name": 5},
        {"name": "x" * (MAX_NAME_LENGTH + 1)},
        {"name": "x", "is_auto": 1},
        {"name": "x", "is_auto": "yes"},
        {"name": "x", "type_hint": 3},
        {"name": "x", "type_hint": "t" * 2000},
    ],
)
def test_var_rejects_invalid_fields(kwargs):
    with pytest.raises(ModelError):
        Var(**kwargs)


def test_nodes_are_immutable():
    var = Var("x")
    with pytest.raises(dataclasses.FrozenInstanceError):
        var.name = "y"  # type: ignore[misc]
    call = Call("f", [var])
    assert isinstance(call.args, tuple)
    with pytest.raises(dataclasses.FrozenInstanceError):
        call.target = "g"  # type: ignore[misc]


def test_call_validation():
    assert Call("").target == ""
    assert Call("f", (Const(1),), Var("r")).children() == (Const(1), Var("r"))
    with pytest.raises(ModelError):
        Call(5)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Call("f", "abc")  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Call("f", iter([Const(1)]))  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Call("f", [1])  # type: ignore[list-item]
    with pytest.raises(ModelError):
        Call("f", [Const(0)] * (MAX_ARGS + 1))
    with pytest.raises(ModelError):
        Call("f", [], Const(1))  # type: ignore[arg-type]
    assert len(Call("f", [Const(0)] * MAX_ARGS).args) == MAX_ARGS


def test_other_node_validation():
    with pytest.raises(ModelError):
        Assign(Const(1), Const(2))  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Assign(Var("x"), "y")  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        FieldAccess(Var("x"), 3)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        FieldAccess(Var("x"), "f", True)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        FieldAccess(Var("x"), "f", 1 << 64)
    with pytest.raises(ModelError):
        Const(True)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Const(1.5)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Const(1 << 128)
    assert Const(-(1 << 128) + 1).value < 0
    with pytest.raises(ModelError):
        StrConst(b"abc")  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        StrConst("a" * (MAX_STRING_LENGTH + 1))
    with pytest.raises(ModelError):
        BinOp("", Const(1), Const(2))
    with pytest.raises(ModelError):
        BinOp("x" * 33, Const(1), Const(2))
    with pytest.raises(ModelError):
        UnaryOp("neg", None)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        AddrOf("x")  # type: ignore[arg-type]


def test_depth_and_size_are_tracked_and_capped():
    node = Var("x")
    for _ in range(MAX_DEPTH - 1):
        node = UnaryOp("neg", node)
    assert node.depth == MAX_DEPTH and node.size == MAX_DEPTH
    with pytest.raises(ModelError, match="nesting"):
        UnaryOp("neg", node)
    tree = BinOp("+", Call("f", [Const(1), Var("a")]), FieldAccess(AddrOf(Var("b")), "m", 4))
    assert tree.size == 7 and tree.depth == 4


def test_size_cap(monkeypatch):
    monkeypatch.setattr(models, "MAX_NODES", 5)
    BinOp("+", Const(1), BinOp("+", Const(2), Const(3)))
    with pytest.raises(ModelError, match="nodes"):
        BinOp("+", BinOp("+", Const(1), Const(2)), BinOp("+", Const(2), Const(3)))


def test_children_follow_evaluation_order():
    x, y = auto("x"), auto("y")
    assert Assign(x, y).children() == (y, x)
    call = Call("f", [Const(1), y], x)
    assert call.children() == (Const(1), y, x)
    assert FieldAccess(y, "m").children() == (y,)
    assert StrConst("s").children() == ()


def test_iter_nodes_is_preorder_and_iterative():
    x, y = auto("x"), auto("y")
    stmt = Assign(x, Call("f", [BinOp("+", y, Const(1)), StrConst("s")]))
    kinds = [type(node).__name__ for node in iter_nodes(stmt)]
    assert kinds == ["Assign", "Call", "BinOp", "Var", "Const", "StrConst", "Var"]
    deep = Var("x")
    for _ in range(MAX_DEPTH - 1):
        deep = UnaryOp("neg", deep)
    assert sum(1 for _ in iter_nodes(deep)) == MAX_DEPTH


def test_cast_helpers():
    x = auto("x")
    cast = UnaryOp("cast", UnaryOp("zx", x))
    assert strip_casts(cast) is x
    assert as_var(cast) is x
    assert as_var(UnaryOp("neg", x)) is None
    assert as_addr_of_var(UnaryOp("cast", AddrOf(UnaryOp("sx", x)))) is x
    assert as_addr_of_var(x) is None
    assert as_addr_of_var(AddrOf(Const(1))) is None
    assert as_str_const(UnaryOp("trunc", StrConst("abc"))) == "abc"
    assert as_str_const(Const(1)) is None


def test_map_vars_rebuilds_only_changed_subtrees():
    x, y = auto("x"), auto("y")
    stmt = BinOp("+", Call("f", [x, Const(1)], y), FieldAccess(AddrOf(StrConst("s")), "m"))
    same = map_vars(stmt, lambda var: var)
    assert same is stmt
    renamed = map_vars(stmt, lambda var: Var(var.name.upper(), var.is_auto))
    assert renamed.left.args[0].name == "X" and renamed.left.ret.name == "Y"
    assert renamed.right is stmt.right
    with pytest.raises(ModelError):
        map_vars(x, lambda var: Const(1))  # type: ignore[arg-type,return-value]
    for node in (Assign(x, y), UnaryOp("neg", x), AddrOf(x), FieldAccess(x, "m")):
        assert map_vars(node, lambda var: Var("z")) != node
    with pytest.raises(ModelError):
        map_vars("not a node", lambda var: var)  # type: ignore[arg-type]


# ------------------------------------------------------------- FuncModel


def test_funcmodel_validation():
    FuncModel("f")
    with pytest.raises(ModelError):
        FuncModel(3)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        FuncModel("f", params=[Const(1)])  # type: ignore[list-item]
    with pytest.raises(ModelError):
        FuncModel("f", stmts=[1])  # type: ignore[list-item]
    with pytest.raises(ModelError):
        FuncModel("f", stmts="abc")  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        FuncModel("f", vars=[Var("x"), "y"])  # type: ignore[list-item]
    with pytest.raises(ModelError):
        FuncModel("f", arch="a" * 65)
    with pytest.raises(ModelError):
        FuncModel("f", renamed="abc")  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        FuncModel("f", renamed={""})
    with pytest.raises(ModelError):
        FuncModel("f", renamed={5})  # type: ignore[arg-type]
    model = FuncModel("f", [Var("a")], [Const(1)], [Var("a")], "x86_64", ["a"])
    assert isinstance(model.params, tuple) and model.renamed == frozenset({"a"})
    assert model.size == 1


def test_funcmodel_limits(monkeypatch):
    monkeypatch.setattr(models, "MAX_STMTS", 2)
    with pytest.raises(ModelError):
        FuncModel("f", stmts=[Const(1)] * 3)
    monkeypatch.setattr(models, "MAX_STMTS", 200_000)
    monkeypatch.setattr(models, "MAX_NODES", 3)
    with pytest.raises(ModelError):
        FuncModel("f", stmts=[Const(1)] * 4)
    monkeypatch.setattr(models, "MAX_NODES", 1_000_000)
    monkeypatch.setattr(models, "MAX_VARS", 2)
    with pytest.raises(ModelError):
        FuncModel("f", vars=[Var("a"), Var("b"), Var("c")])
    model = FuncModel("f", stmts=[Var("a"), Var("b"), Var("c")])
    with pytest.raises(ModelError):
        model.table()
    with pytest.raises(ModelError):
        FuncModel("f", renamed={"a", "b", "c"})


def test_table_merges_declarations_and_references():
    model = FuncModel(
        "f",
        params=[Var("arg1", True, "int32_t")],
        stmts=[
            Assign(Var("x", True), Var("undeclared", True, "char*")),
            Call("g", [Var("undeclared", False)]),
            Var("arg1", False),
        ],
        vars=[Var("x", True), Var("x", False, "int"), Var("y", True)],
    )
    table = model.table()
    assert list(table) == ["x", "y", "arg1", "undeclared"]
    assert table["x"] == Var("x", False, "int")  # any non-auto declaration wins
    assert table["arg1"].is_auto is True  # declarations beat references
    assert table["undeclared"] == Var("undeclared", False, "char*")
    assert model.table() is table  # cached
    assert model.lookup("missing") is None


def test_name_state_queries():
    model = FuncModel(
        "f",
        vars=[Var("var_8", True), Var("hFile", True), Var("count", False), Var("var_10", False)],
        renamed={"hFile", "count"},
    )
    assert model.is_unnamed("var_8") and not model.is_unnamed("hFile")
    assert not model.is_unnamed("count") and not model.is_unnamed("nope")
    assert model.is_renamed("hFile") and not model.is_renamed("count") and not model.is_renamed("var_8")
    assert model.has_good_name("hFile") and model.has_good_name("count")
    assert not model.has_good_name("var_8") and not model.has_good_name("nope")
    assert not model.has_good_name("var_10")  # chosen by a person but looks generated


def test_walk_and_calls():
    model = FuncModel(
        "f",
        stmts=[Assign(auto("x"), Call("a", [Call("b")])), Call("c", [], auto("y"))],
    )
    assert [call.target for call in model.calls()] == ["a", "b", "c"]
    assert len(list(model.walk())) == 6


def test_normalized_canonicalises_references():
    x_ref = Var("x", False)
    model = FuncModel("f", stmts=[Assign(x_ref, Var("y", True))], vars=[Var("x", True, "int")])
    normal = model.normalized()
    assert normal.stmts[0].dst is normal.table()["x"]
    assert normal.stmts[0].dst.is_auto is True
    assert [var.name for var in normal.vars] == ["x", "y"]
    assert normal.normalized() == normal


def test_with_names_renames_everywhere():
    x, y = auto("x", "char*"), auto("y")
    model = FuncModel("f", params=[x], stmts=[Assign(y, Call("g", [x], x))], vars=[x, y], renamed={"y"})
    renamed = model.with_names({"x": "buf", "y": "len"})
    assert renamed.params[0] == Var("buf", True, "char*")
    stmt = renamed.stmts[0]
    assert stmt.dst.name == "len" and stmt.src.args[0].name == "buf" and stmt.src.ret.name == "buf"
    assert renamed.renamed == frozenset({"len"})
    committed = model.with_names({"x": "buf"}, renamed=(), auto={"buf": False})
    assert committed.lookup("buf").is_auto is False and committed.renamed == frozenset()
    assert model.with_names({}) == model.normalized()
    with pytest.raises(ModelError):
        model.with_names({"x": "y"})
    with pytest.raises(ModelError):
        model.with_names({"x": 5})  # type: ignore[dict-item]


def test_models_compare_and_hash_by_value():
    first = FuncModel("f", stmts=[Assign(auto("x"), Const(1))], vars=[auto("x")])
    second = FuncModel("f", stmts=[Assign(auto("x"), Const(1))], vars=[auto("x")])
    assert first == second and hash(first) == hash(second)
    first.table()
    assert first == second  # the cached table does not take part in comparisons
    assert first != FuncModel("f", stmts=[Assign(auto("x"), Const(2))], vars=[auto("x")])
