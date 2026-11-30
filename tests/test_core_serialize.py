"""JSON function models: round trips and defensive reading."""

from __future__ import annotations

import json
import random

import pytest

from _gen import ModelGenerator
from quick_rename.core import serialize
from quick_rename.core.errors import ParseError
from quick_rename.core.models import MAX_DEPTH, AddrOf, Assign, BinOp, Call, Const, FieldAccess, FuncModel, StrConst, UnaryOp, Var
from quick_rename.core.serialize import FORMAT_ID, dumps_model, loads_model, model_from_dict, model_to_dict


def sample_model():
    x, y, z = Var("var_8", True, "char*"), Var("count", False), Var("rax_1", True)
    return FuncModel(
        "parse",
        (x,),
        (
            Assign(x, StrConst("/etc/fstab é名\"\\")),
            Call("fopen", [x, StrConst("r")], z),
            Assign(y, BinOp("+", FieldAccess(AddrOf(z), "m_count", 8), UnaryOp("cast", Const(-(1 << 100))))),
            Call("", []),
        ),
        (x, y, z),
        "x86_64",
        frozenset({"count"}),
    )


def test_round_trip():
    model = sample_model()
    text = dumps_model(model)
    assert text.endswith("\n") and text.isascii()
    assert loads_model(text) == model
    assert loads_model(text.encode("utf-8")) == model
    assert loads_model(b"\xef\xbb\xbf" + text.encode("utf-8")) == model
    assert dumps_model(loads_model(text)) == text
    assert loads_model(dumps_model(model, indent=2)) == model


def test_undeclared_references_are_declared_on_output():
    model = FuncModel("f", (), (Assign(Var("x", True), Var("y")),), ())
    loaded = loads_model(dumps_model(model))
    assert loaded == model.normalized() and [var.name for var in loaded.vars] == ["y", "x"]  # evaluation order


def test_document_shape():
    document = model_to_dict(sample_model())
    assert document["format"] == FORMAT_ID and document["version"] == 1
    assert document["vars"][0] == {"name": "var_8", "auto": True, "type": "char*"}
    assert document["params"] == ["var_8"] and document["renamed"] == ["count"]
    assert document["stmts"][1] == {
        "k": "call",
        "target": "fopen",
        "args": [{"k": "var", "name": "var_8"}, {"k": "str", "value": "r"}],
        "ret": "rax_1",
    }
    assert model_from_dict(json.loads(json.dumps(document))) == sample_model()


def corrupt(mutate):
    document = model_to_dict(sample_model())
    mutate(document)
    return json.dumps(document)


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d.update(format="other"), "not a Quick Rename function model"),
        (lambda d: d.update(version=2), "unsupported model version"),
        (lambda d: d.update(version="1"), "expected an integer"),
        (lambda d: d.pop("stmts"), "missing stmts"),
        (lambda d: d.update(extra=1), "unknown key"),
        (lambda d: d.update(vars="x"), "expected an array"),
        (lambda d: d["vars"].append({"name": "var_8", "auto": True}), "duplicate variable"),
        (lambda d: d["vars"].append({"name": "q", "auto": 1}), "expected true or false"),
        (lambda d: d["vars"].append({"name": "q", "auto": True, "type": 5}), "expected a string"),
        (lambda d: d["vars"].append({"name": "", "auto": True}), "must not be empty"),
        (lambda d: d["vars"].append({"name": "q"}), "missing auto"),
        (lambda d: d["params"].append("ghost"), "undeclared variable"),
        (lambda d: d["params"].append(5), "expected a string"),
        (lambda d: d.update(renamed=[5]), "expected a string"),
        (lambda d: d.update(name=None), "expected a string"),
        (lambda d: d.update(arch="a" * 100), "arch"),
        (lambda d: d["stmts"].append({"k": "var", "name": "ghost"}), "undeclared variable"),
        (lambda d: d["stmts"].append({"k": "bogus"}), "unknown node kind"),
        (lambda d: d["stmts"].append([]), "expected an object"),
        (lambda d: d["stmts"].append({"k": "const", "value": True}), "expected an integer"),
        (lambda d: d["stmts"].append({"k": "const", "value": 1 << 130}), "out of range"),
        (lambda d: d["stmts"].append({"k": "str", "value": 5}), "expected a string"),
        (lambda d: d["stmts"].append({"k": "call", "target": "f", "args": {}}), "expected an array"),
        (lambda d: d["stmts"].append({"k": "call", "target": "f", "args": [], "ret": "ghost"}), "undeclared variable"),
        (lambda d: d["stmts"].append({"k": "call", "target": "f", "args": [], "x": 1}), "unknown key"),
        (lambda d: d["stmts"].append({"k": "assign", "dst": "var_8"}), "missing src"),
        (lambda d: d["stmts"].append({"k": "field", "base": {"k": "const", "value": 1}, "name": "m", "offset": "8"}), "expected an integer"),
        (lambda d: d["stmts"].append({"k": "bin", "op": "", "left": {"k": "const", "value": 1}, "right": {"k": "const", "value": 1}}), "must not be empty"),
        (lambda d: d["stmts"].append({"k": "un", "op": "neg", "expr": {"k": "nope"}}), "unknown node kind"),
        (lambda d: d["stmts"].append({"k": "addr", "expr": 5}), "expected an object"),
    ],
)
def test_invalid_documents(mutate, message):
    with pytest.raises(ParseError, match=message):
        loads_model(corrupt(mutate))


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "Expecting value"),
        ("{", "Expecting property name"),
        ("[1, 2", "Expecting"),
        ("{\"a\": 1, \"a\": 2}", "duplicate key"),
        ("{\"a\": 1.5}", "floating-point"),
        ("{\"a\": NaN}", "NaN is not allowed"),
        ("{\"a\": Infinity}", "Infinity is not allowed"),
        ("{\"a\": " + "9" * 50 + "}", "integer too long"),
        ("[" * 1000 + "]" * 1000, "nesting deeper"),
        ("\"[[[[\"", "expected an object"),
        ("[]", "expected an object"),
        ("null", "expected an object"),
    ],
)
def test_malformed_json(text, message):
    with pytest.raises(ParseError, match=message):
        loads_model(text)


def test_json_errors_carry_positions():
    with pytest.raises(ParseError) as info:
        loads_model("{\n  \"a\": }")
    assert info.value.line == 2 and info.value.column == 8


def test_too_deep_models_are_rejected_without_recursion_errors():
    node = {"k": "const", "value": 1}
    for _ in range(MAX_DEPTH + 5):
        node = {"k": "un", "op": "neg", "expr": node}
    document = model_to_dict(FuncModel("f"))
    document["stmts"] = [node]
    with pytest.raises(ParseError, match="nesting exceeds"):
        loads_model(json.dumps(document))


def test_size_limit_and_bad_bytes(monkeypatch):
    with pytest.raises(ParseError):
        loads_model(b"\xff\xfe\x00")
    with pytest.raises(ParseError):
        loads_model(b"{\"a\": \"\xff\"}")
    monkeypatch.setattr(serialize, "MAX_MODEL_TEXT", 10)
    with pytest.raises(ParseError, match="limit"):
        loads_model(dumps_model(sample_model()))


@pytest.mark.parametrize("seed", range(10))
def test_random_models_round_trip(seed):
    generator = ModelGenerator(random.Random(seed))
    for _ in range(20):
        model = generator.model()
        text = dumps_model(model)
        loaded = loads_model(text)
        assert loaded == model.normalized()
        assert dumps_model(loaded) == text
