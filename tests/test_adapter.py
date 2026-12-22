"""bn_adapter against the fake Binary Ninja API: HLIL conversion, callee signatures, applying names."""

from __future__ import annotations

import os

import binaryninja as bn
import pytest
from binaryninja import HLIL, Symbol, SymbolType, Type, TypeClass, VariableSourceType

from quick_rename import bn_adapter as adapter
from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.engine import Rename, RenameResult
from quick_rename.core.errors import ModelError
from quick_rename.core.models import MAX_DEPTH, AddrOf, Assign, BinOp, Call, Const, FieldAccess, StrConst, UnaryOp, Var
from quick_rename.core.signatures import Param, Signature

REG = VariableSourceType.RegisterVariableSourceType


def make_view(arch="x86_64"):
    return bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture(arch))


def statements(build):
    return list(build.model.stmts)


# ------------------------------------------------------------- conversion


def test_variables_parameters_and_type_hints():
    bv = make_view()
    bv.types["LPCWSTR"] = Type.pointer(Type(TypeClass.WideCharTypeClass, "wchar16"), const=True)
    func = bv.add_function(0x1000, "worker")
    arg = func.add_var("arg1", Type.named_type_reference("LPCWSTR"), param=True, source_type=REG)
    named = func.add_var("count", Type.int(4))
    raw = func.add_var("rax_1", Type.named_type_reference("UNKNOWN_T"), source_type=REG)
    untyped = func.add_var("var_8", None)
    untyped._type = None
    func.root = HLIL.block()
    build = adapter.build_model(func)
    table = build.model.table()
    assert [var.name for var in build.model.params] == ["arg1"]
    assert table["arg1"] == Var("arg1", True, "wchar16 const*")  # typedef resolved
    assert table["count"] == Var("count", False, "int32_t")
    assert table["rax_1"].type_hint == "UNKNOWN_T"
    assert table["var_8"].type_hint is None
    assert set(build.variables) == {"arg1", "rax_1", "var_8"}  # only automatic names may be renamed
    assert build.model.arch == "x86_64" and build.model.name == "worker"
    assert build.notes == () and not build.truncated


def test_architecture_decides_which_register_names_are_generated():
    bv = make_view("aarch64")
    func = bv.add_function(0x1000)
    func.add_var("x0", Type.int(8), source_type=REG)
    func.add_var("rax", Type.int(8), source_type=REG)
    func.root = HLIL.block()
    table = adapter.build_model(func).model.table()
    assert table["x0"].is_auto and not table["rax"].is_auto


def test_control_flow_is_flattened_in_program_order():
    bv = make_view()
    func = bv.add_function(0x1000)
    a, b, c = (func.add_var(name, Type.int(4)) for name in ("var_8", "var_10", "var_18"))
    func.root = HLIL.block(
        HLIL.var_init(a, HLIL.const(1)),
        HLIL.if_(HLIL.binary("HLIL_CMP_E", HLIL.var(a), HLIL.const(0)), HLIL.block(HLIL.assign(HLIL.var(b), HLIL.const(2))), HLIL.assign(HLIL.var(b), HLIL.const(3))),
        HLIL.while_(HLIL.var(a), HLIL.assign(HLIL.var(c), HLIL.const(4))),
        HLIL.do_while(HLIL.assign(HLIL.var(c), HLIL.const(5)), HLIL.var(b)),
        HLIL.for_(HLIL.assign(HLIL.var(a), HLIL.const(6)), HLIL.var(a), HLIL.assign(HLIL.var(a), HLIL.const(7)), HLIL.block(HLIL.simple("HLIL_BREAK"))),
        HLIL.switch(HLIL.var(c), [HLIL.case([HLIL.const(1)], HLIL.assign(HLIL.var(b), HLIL.const(8)))], HLIL.assign(HLIL.var(b), HLIL.const(9))),
        HLIL.var_declare(a),
        HLIL.simple("HLIL_GOTO"),
        HLIL.simple("HLIL_NORET"),
        HLIL.jump(HLIL.var(c)),
        HLIL.ret(HLIL.var(a), HLIL.const(10)),
        None,
    )
    build = adapter.build_model(func)
    va, vb, vc = (build.model.table()[name] for name in ("var_8", "var_10", "var_18"))
    assert statements(build) == [
        Assign(va, Const(1)),
        BinOp("cmp_e", va, Const(0)),
        Assign(vb, Const(2)),
        Assign(vb, Const(3)),
        va,
        Assign(vc, Const(4)),
        Assign(vc, Const(5)),
        vb,
        Assign(va, Const(6)),
        va,
        Assign(va, Const(7)),
        vc,
        Assign(vb, Const(8)),
        Assign(vb, Const(9)),
        vc,
        va,
        Const(10),
    ]


def test_assignments_and_stores():
    bv = make_view()
    func = bv.add_function(0x1000)
    x, y, ptr = func.add_var("var_8"), func.add_var("var_10"), func.add_var("rdi", Type.pointer(Type.int(4)))
    func.root = HLIL.block(
        HLIL.assign(HLIL.deref(HLIL.var(ptr)), HLIL.var(x)),
        HLIL.assign_unpack([HLIL.var(x), HLIL.var(y)], HLIL.call(HLIL.const_ptr(0x50))),
        HLIL.assign_unpack([HLIL.deref(HLIL.var(ptr))], HLIL.const(1)),
        HLIL.var_init(None, HLIL.const(2)),
    )
    build = adapter.build_model(func)
    table = build.model.table()
    assert statements(build) == [
        BinOp("store", UnaryOp("deref", table["rdi"]), table["var_8"]),
        Assign(table["var_8"], Call("", [])),
        Const(1),
        Const(2),
    ]


def test_expressions():
    bv = make_view()
    ctx = Type.structure("ctx", [("hWnd", Type.pointer(Type.void()), 0), ("count", Type.int(4), 8)])
    bv.types["CTX"] = ctx
    func = bv.add_function(0x1000)
    obj = func.add_var("var_20", ctx)
    ptr = func.add_var("arg1", Type.pointer(Type.named_type_reference("CTX")), param=True)
    other = func.add_var("rax", Type.int(8))
    func.root = HLIL.block(
        HLIL.const_ptr(0x2000, "/etc/fstab"),
        HLIL.const_ptr(0x3000),
        HLIL.import_(0x4000),
        HLIL.extern_ptr(0x5000, 8),
        HLIL.const_data(b"stack string\x00"),
        HLIL.const_data(b"\x01\x02\x03"),
        HLIL.float_const(1.5),
        HLIL.address_of(HLIL.var(obj)),
        HLIL.struct_field(HLIL.var(obj), 8),
        HLIL.deref_field(HLIL.var(ptr), 0, 0),
        HLIL.deref_field(HLIL.var(ptr), 4),
        HLIL.struct_field(HLIL.var(other), 0),
        HLIL.deref_field(HLIL.var(other), 0),
        HLIL.unary("HLIL_ZX", HLIL.var(other)),
        HLIL.unary("HLIL_SX", HLIL.var(other)),
        HLIL.unary("HLIL_LOW_PART", HLIL.var(other)),
        HLIL.unary("HLIL_NEG", HLIL.var(other)),
        HLIL.array_index(HLIL.var(ptr), HLIL.const(3)),
        HLIL.split(HLIL.var(other), HLIL.const(0)),
        HLIL.syscall(HLIL.const(60)),
        HLIL.intrinsic("_mm_pause"),
        HLIL.struct_init(HLIL.const(1), HLIL.const(2), HLIL.const(3)),
        HLIL.simple("HLIL_UNDEF"),
        HLIL.op("HLIL_FORCE_VER"),
        HLIL.const(1 << 70),
    )
    build = adapter.build_model(func)
    table = build.model.table()
    vo, vp, vr = table["var_20"], table["arg1"], table["rax"]
    assert statements(build) == [
        StrConst("/etc/fstab"),
        Const(0x3000),
        Const(0x4000),
        Const(0x5000),
        StrConst("stack string"),
        Const(0),
        Const(0),
        AddrOf(vo),
        FieldAccess(vo, "count", 8),
        FieldAccess(vp, "hWnd", 0),
        FieldAccess(vp, "", 4),
        FieldAccess(vr, "", 0),
        FieldAccess(vr, "", 0),
        UnaryOp("cast", vr),
        UnaryOp("cast", vr),
        UnaryOp("cast", vr),
        UnaryOp("neg", vr),
        BinOp("index", vp, Const(3)),
        BinOp("split", vr, Const(0)),
        Call("", [Const(60)]),
        Call("_mm_pause", []),  # intrinsics are named after the intrinsic
        BinOp("struct_init", Const(1), BinOp("struct_init", Const(2), Const(3))),
        Const(0),  # HLIL_FORCE_VER has no operands; HLIL_UNDEF is not a statement at all
        Const(1 << 70),
    ]
    assert build.notes == ()


def test_callee_resolution_and_binary_signatures():
    bv = make_view()
    handle = Type.named_type_reference("HANDLE")
    create = Type.function(handle, [(Type.named_type_reference("LPCWSTR"), "lpFileName"), (Type.int(4, False), "dwDesiredAccess")])
    bv.define_data_var(0x100, Type.pointer(create), "CreateFileW")
    helper = bv.add_function(0x200, "helper", type=Type.function(Type.int(4), [(Type.int(4), "count"), (Type.int(4), "arg2")]))
    helper.symbol.short_name = "ns::helper"
    bv.add_function(0x300, "_Znwm", symbol=Symbol(SymbolType.FunctionSymbol, 0x300, "operator new", raw_name="_Znwm"),
                    type=Type.function(Type.pointer(Type.void()), [(Type.int(8), "")]))
    bv.define_user_symbol(Symbol(SymbolType.ImportedFunctionSymbol, 0x400, "printf"))
    bv.define_data_var(0x500, Type.pointer(Type.function(Type.int(4), [(Type.pointer(Type.char()), "format")], True)), "vprintf_ptr")
    bv.define_data_var(0x600, Type.int(8), "not_a_function")
    func = bv.add_function(0x1000)
    x = func.add_var("var_8", Type.pointer(Type.void()))
    func.root = HLIL.block(
        HLIL.call(HLIL.import_(0x100), HLIL.var(x), HLIL.const(1)),
        HLIL.call(HLIL.const_ptr(0x200), HLIL.var(x)),
        HLIL.call(HLIL.const_ptr(0x300), HLIL.const(16)),
        HLIL.call(HLIL.extern_ptr(0x400), HLIL.var(x)),
        HLIL.call(HLIL.deref(HLIL.const_ptr(0x500)), HLIL.var(x)),
        HLIL.call(HLIL.deref(HLIL.var(x))),
        HLIL.call(HLIL.var(x)),
        HLIL.call(HLIL.const_ptr(0x600)),
        HLIL.tailcall(HLIL.const_ptr(0x999)),
        HLIL.call(HLIL.import_(0x100)),
    )
    build = adapter.build_model(func)
    targets = [stmt.target for stmt in statements(build)]
    assert targets == ["CreateFileW", "ns::helper", "_Znwm", "printf", "vprintf_ptr", "", "", "not_a_function", "", "CreateFileW"]
    signatures = {signature.name: signature for signature in build.signatures}
    assert set(signatures) == {"CreateFileW", "ns::helper", "vprintf_ptr"}
    assert signatures["CreateFileW"].params == (Param("lpFileName", "LPCWSTR lpFileName"), Param("dwDesiredAccess", "uint32_t dwDesiredAccess"))
    assert signatures["ns::helper"].param_names == ("count", None)  # generated parameter names are dropped
    assert signatures["vprintf_ptr"].variadic is True and signatures["CreateFileW"].return_type == "HANDLE"
    without = adapter.build_model(func, use_binary_types=False)
    assert without.signatures == () and [stmt.target for stmt in without.model.stmts] == targets


def test_shared_names_and_unreadable_expressions():
    bv = make_view()
    func = bv.add_function(0x1000)
    first = func.add_var("var_8")
    second = func.add_var("var_8")

    class Broken:
        operation = bn.HighLevelILOperation.HLIL_VAR

        @property
        def var(self):
            raise RuntimeError("cannot read")

    func.root = HLIL.block(HLIL.assign(HLIL.var(first), HLIL.var(second)), Broken())
    build = adapter.build_model(func)
    assert build.model.table()["var_8"].is_auto is False and "var_8" not in build.variables
    assert any("shared by several variables" in note for note in build.notes)
    assert any("could not be read" in note for note in build.notes)
    assert statements(build)[-1] == Const(0)


def test_large_functions_are_truncated():
    bv = make_view()
    func = bv.add_function(0x1000)
    x = func.add_var("var_8")
    func.root = HLIL.block(*[HLIL.assign(HLIL.var(x), HLIL.const(index)) for index in range(50)])
    build = adapter.build_model(func, stmt_budget=10)
    assert len(build.model.stmts) == 10 and build.truncated and "too large" in build.notes[0]
    assert adapter.build_model(func, node_budget=20).truncated
    deep = HLIL.var(x)
    for _ in range(300):
        deep = HLIL.unary("HLIL_NEG", deep)
    # one expression nested too deeply is cut off on its own: the statements after it are still analysed
    func.root = HLIL.block(HLIL.assign(HLIL.var(x), deep), HLIL.assign(HLIL.var(x), HLIL.const(7)))
    build = adapter.build_model(func)
    assert not build.truncated and build.model.stmts[0].depth == adapter.EXPR_DEPTH_LIMIT + 1 < MAX_DEPTH
    assert build.model.stmts[1] == Assign(build.model.table()["var_8"], Const(7))
    assert any("nested more than" in note for note in build.notes)
    assert not any("too large" in note for note in build.notes)
    wide = HLIL.struct_init(*[HLIL.const(index) for index in range(500)])
    func.root = HLIL.block(wide)
    assert adapter.build_model(func).model.stmts[0].depth < 20


def test_a_statement_that_cannot_be_modelled_is_skipped_alone(monkeypatch):
    bv = make_view()
    func = bv.add_function(0x1000)
    x = func.add_var("var_8")
    bad = HLIL.assign(HLIL.var(x), HLIL.const(2))
    func.root = HLIL.block(HLIL.assign(HLIL.var(x), HLIL.const(1)), bad, HLIL.assign(HLIL.var(x), HLIL.const(3)))
    original = adapter._Converter.statement

    def statement(self, instr):
        if instr is bad:
            raise ModelError("cannot be modelled")
        return original(self, instr)

    monkeypatch.setattr(adapter._Converter, "statement", statement)
    build = adapter.build_model(func)
    var = build.model.table()["var_8"]
    assert statements(build) == [Assign(var, Const(1)), Assign(var, Const(3))]
    assert not build.truncated and any("1 statement(s) could not be modelled" in note for note in build.notes)
    assert not any("too large" in note for note in build.notes)


def test_too_many_variables(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_VARS", 5)
    bv = make_view()
    func = bv.add_function(0x1000)
    for index in range(10):
        func.add_var(f"var_{index + 8:x}")
    func.root = HLIL.block()
    build = adapter.build_model(func)
    assert len(build.model.vars) == 4 and build.truncated


@pytest.mark.parametrize("problem", ["skipped", "none", "raises", "no_root"])
def test_functions_without_hlil(problem):
    bv = make_view()
    func = bv.add_function(0x1000)
    func.root = HLIL.block()
    if problem == "skipped":
        func.analysis_skipped = True
    elif problem == "none":
        func.hlil_available = False
    elif problem == "raises":
        func.hlil_error = RuntimeError("ILException")
    else:
        func.root = None
    with pytest.raises(adapter.AdapterError):
        adapter.build_model(func)
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=True)
    assert outcome.result is None and outcome.notes and outcome.proposed == 0


# ---------------------------------------------------------------- applying


def renamed_function():
    bv = make_view()
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.pointer(Type.void()), [(Type.int(8), "size")])), "malloc")
    func = bv.add_function(0x1000, "worker")
    mem = func.add_var("rax_1", Type.pointer(Type.void()), source_type=REG)
    path = func.add_var("var_18", Type.pointer(Type.char()))
    func.root = HLIL.block(
        HLIL.var_init(mem, HLIL.call(HLIL.import_(0x100), HLIL.const(16))),
        HLIL.var_init(path, HLIL.const_ptr(0x2000, "/etc/passwd")),
    )
    return bv, func, mem, path


def test_process_function_applies_names():
    bv, func, mem, path = renamed_function()
    with adapter.undo_group(bv):
        outcome = adapter.process_function(func, adapter.RenameConfig(), apply=True)
    assert outcome.applied == [("rax_1", "mem"), ("var_18", "str_etc_passwd")]
    assert outcome.failed == [] and outcome.notes == [] and outcome.proposed == 2
    assert mem.name == "mem" and path.name == "str_etc_passwd"
    assert func.is_var_user_defined(mem) and bv.transactions == ["begin", "commit"]
    assert outcome.function == "worker" and outcome.address == 0x1000
    again = adapter.process_function(func, adapter.RenameConfig(), apply=True)
    assert again.applied == [] and again.proposed == 0


def test_preview_does_not_change_anything():
    bv, func, mem, _ = renamed_function()
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert outcome.proposed == 2 and outcome.applied == [] and mem.name == "rax_1" and not func.user_vars


def test_binary_signatures_take_precedence_over_the_builtin_list():
    bv = make_view()
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.int(4), [(Type.pointer(Type.char()), "my_path")])), "fopen")
    func = bv.add_function(0x1000)
    arg = func.add_var("var_8", Type.pointer(Type.char()))
    result_var = func.add_var("rax", Type.pointer(Type.void()), source_type=REG)
    func.root = HLIL.block(HLIL.var_init(result_var, HLIL.call(HLIL.import_(0x100), HLIL.var(arg))))
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert outcome.result.mapping == {"var_8": "my_path", "rax": "fp"}  # return name inherited from the built-in entry
    plain = adapter.process_function(func, adapter.RenameConfig(use_binary_types=False), apply=False)
    assert plain.result.mapping == {"var_8": "pathname", "rax": "fp"}


def test_apply_renames_reports_what_it_cannot_write():
    bv = make_view()
    func = bv.add_function(0x1000)
    gone, moved, clash, untyped, rejected, fine = (func.add_var(name) for name in ("var_8", "var_10", "var_18", "var_20", "var_28", "var_30"))
    func.add_var("taken")
    moved._name = "user_choice"
    untyped._type = None
    func.rejected_names.add("bad")
    variables = {"var_10": moved, "var_18": clash, "var_20": untyped, "var_28": rejected, "var_30": fine}
    result = RenameResult(
        "f",
        tuple(Rename(old, new, ("r",)) for old, new in [("var_8", "a"), ("var_10", "b"), ("var_18", "taken"), ("var_20", "c"), ("var_28", "bad"), ("var_30", "good")]),
        1,
        True,
    )
    outcome = adapter.apply_renames(func, result, variables)
    assert outcome.applied == [("var_30", "good")]
    reasons = {old: reason for old, _, reason in outcome.failed}
    assert reasons["var_8"] == "the variable no longer exists"
    assert reasons["var_10"] == "the variable was renamed in the meantime"
    assert reasons["var_18"] == "the name is already in use"
    assert reasons["var_20"] == "the variable has no type"
    assert reasons["var_28"].startswith("Binary Ninja rejected the name")


def test_undo_group_reverts_on_errors():
    bv, func, mem, _ = renamed_function()
    with pytest.raises(RuntimeError):
        with adapter.undo_group(bv):
            adapter.process_function(func, adapter.RenameConfig(), apply=True)
            assert mem.name == "mem"
            raise RuntimeError("abort")
    assert mem.name == "rax_1" and not func.user_vars and bv.transactions == ["begin", "revert"]


def test_rule_errors_are_noted(monkeypatch):
    bv, func, _, _ = renamed_function()

    class Broken:
        name = "broken"
        enabled = True

        def apply(self, model):
            raise ValueError("nope")

    config = adapter.RenameConfig()
    original = adapter.RenameConfig.engine

    def engine(self, signatures=None):
        built = original(self, signatures)
        return type(built)([Broken(), *built.rules], max_passes=built.max_passes)

    monkeypatch.setattr(adapter.RenameConfig, "engine", engine)
    outcome = adapter.process_function(func, config, apply=False)
    assert any("rule error" in note for note in outcome.notes) and outcome.proposed == 2


def test_function_label():
    bv = make_view()
    plain = bv.add_function(0x1000, "worker")
    mangled = bv.add_function(0x2000, symbol=Symbol(SymbolType.FunctionSymbol, 0x2000, "foo::bar", raw_name="_ZN3foo3barEv"))
    operator = bv.add_function(0x3000, symbol=Symbol(SymbolType.FunctionSymbol, 0x3000, "operator new", raw_name="_Znwm"))
    odd = bv.add_function(0x4000, symbol=Symbol(SymbolType.FunctionSymbol, 0x4000, "a b", raw_name="c d"))
    assert adapter.function_label(plain) == "worker"
    assert adapter.function_label(mangled) == "foo::bar"
    assert adapter.function_label(operator) == "_Znwm"
    assert adapter.function_label(odd) == "a b"

    class Nameless:
        start = 0x5000
        symbol = None
        name = ""

    assert adapter.function_label(Nameless()) == "sub_5000"

    class Broken:
        @property
        def start(self):
            raise RuntimeError

    assert adapter.function_label(Broken()) == "function"


def test_log_uses_the_logger_name():
    adapter.log("warn", "careful")
    adapter.log("nonsense", "fallback")
    assert bn.log_messages[-2] == ("warn", adapter.LOGGER_NAME, "careful")
    assert bn.log_messages[-1] == ("info", adapter.LOGGER_NAME, "fallback")


# ----------------------------------------------------------- signature files


def test_load_signature_file_caches_and_reloads(tmp_path):
    path = tmp_path / "sigs.h"
    path.write_text("int my_open(const char *path_name, int mode) -> handle;\nint broken(;\n", encoding="utf-8")
    database, parsed = adapter.load_signature_file(str(path))
    assert database.parent is BUILTIN_SIGNATURES
    assert database.get("my_open").param_names == ("path_name", "mode")
    assert database.get("malloc") is not None
    assert parsed.error_count == 1 and len(parsed.signatures) == 1
    again, _ = adapter.load_signature_file(str(path))
    assert again is database
    os.utime(path, ns=(1, 1))
    path.write_text("int other(int x);\n", encoding="utf-8")
    os.utime(path, ns=(10**18, 10**18))
    reloaded, _ = adapter.load_signature_file(str(path))
    assert reloaded is not database and reloaded.get("other") is not None and reloaded.get("my_open") is None
    custom_base = BUILTIN_SIGNATURES.layered([Signature("base_only", (Param("x"),))])
    layered, _ = adapter.load_signature_file(str(path), custom_base)
    assert layered.parent is custom_base and layered.get("base_only") is not None


def test_load_signature_file_errors(tmp_path, monkeypatch):
    with pytest.raises(OSError):
        adapter.load_signature_file(str(tmp_path / "missing.h"))
    big = tmp_path / "big.h"
    big.write_bytes(b"x" * 100)
    monkeypatch.setattr(adapter, "MAX_SIGNATURE_FILE_BYTES", 10)
    with pytest.raises(adapter.AdapterError, match="larger than"):
        adapter.load_signature_file(str(big))


@pytest.mark.parametrize("path", ["//server/share/x.h", r"\\server\share\x.h", r"\\?\C:\sigs.h", r"\\.\pipe\sigs"])
def test_network_and_device_signature_paths_are_never_touched(monkeypatch, path):
    touched = []

    def refuse(*args, **kwargs):
        touched.append(args)
        raise AssertionError("the file system must not be touched")

    monkeypatch.setattr(adapter.os, "stat", refuse)
    monkeypatch.setattr(adapter.os, "open", refuse)
    with pytest.raises(adapter.AdapterError, match="network and device paths"):
        adapter.load_signature_file(path)
    assert adapter.signature_file_version(f" {path} ") == (path, None, None)
    assert touched == []


def test_signature_paths_with_a_nul_character_are_refused():
    with pytest.raises(adapter.AdapterError, match="NUL"):
        adapter.load_signature_file("a\x00b")
    assert adapter.signature_file_version("a\x00b") == ("a\x00b", None, None)


def test_only_regular_files_are_read(tmp_path):
    with pytest.raises(adapter.AdapterError, match="not a regular file"):
        adapter.load_signature_file(str(tmp_path))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are a POSIX feature")
def test_a_fifo_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "sigs.h"
    os.mkfifo(fifo)
    with pytest.raises(adapter.AdapterError, match="not a regular file"):
        adapter.load_signature_file(str(fifo))  # opened without blocking, although no writer exists


def test_signature_cache_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "_SIGNATURE_CACHE_SIZE", 2)
    for index in range(4):
        path = tmp_path / f"s{index}.h"
        path.write_text(f"int f{index}(int x);\n", encoding="utf-8")
        adapter.load_signature_file(str(path))
    assert len(adapter._SIGNATURE_CACHE) == 2
    adapter.clear_signature_cache()
    assert adapter._SIGNATURE_CACHE == {}


# ----------------------------------------------------------- recorded names


def test_recorded_names_are_versioned_and_the_old_layout_is_still_read():
    bv, func, mem, path = renamed_function()
    adapter.process_function(func, adapter.RenameConfig(), apply=True)
    stored = func.metadata[adapter.METADATA_KEY]
    assert stored["version"] == adapter.RECORDS_VERSION == 1
    assert stored["records"][adapter.variable_key(mem)] == ["rax_1", "mem", 0, "void*"]
    assert adapter.recorded_names(func) == stored["records"]
    # the unversioned layout of the first release is read (and reset) as before
    func.metadata[adapter.METADATA_KEY] = dict(stored["records"])
    assert adapter.recorded_names(func) == stored["records"]
    outcome = adapter.reset_function(func)
    assert sorted(outcome.restored) == [("mem", "rax_1"), ("str_etc_passwd", "var_18")]
    assert adapter.METADATA_KEY not in func.metadata


def test_newer_or_corrupt_recorded_names(monkeypatch):
    bv, func, mem, path = renamed_function()
    newer = {"version": 2, "records": {"anything": "new layout"}, "more": [1, 2, 3]}
    func.metadata[adapter.METADATA_KEY] = newer
    assert adapter.recorded_names(func) == {}
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=True)
    assert outcome.applied and func.metadata[adapter.METADATA_KEY] == newer  # renamed, but never overwritten
    assert adapter.reset_function(func).restored == [] and func.metadata[adapter.METADATA_KEY] == newer
    for corrupt in ({"version": 1, "records": "text"}, {"version": 1}, {"version": "1", "records": {}},
                    {"version": True, "records": {}}, {"version": 0, "records": {}}):
        func.metadata[adapter.METADATA_KEY] = corrupt
        assert adapter.recorded_names(func) == {}
    monkeypatch.setattr(adapter, "MAX_RECORDS", 5)
    many = {f"1:{index}:0": ["a", "b", 0, ""] for index in range(adapter.MAX_RECORDS + 10)}
    func.metadata[adapter.METADATA_KEY] = {"version": 1, "records": many}
    assert len(adapter.recorded_names(func)) == 5
    func.metadata[adapter.METADATA_KEY] = many
    assert len(adapter.recorded_names(func)) == 5


def test_config_engine():
    config = adapter.RenameConfig(enabled={"pointer_prefix": True, "copy_prop": False}, return_fallback=False, max_passes=3)
    engine = config.engine()
    flags = {rule.name: rule.enabled for rule in engine.rules}
    assert flags["pointer_prefix"] and not flags["copy_prop"] and engine.max_passes == 3
    custom = BUILTIN_SIGNATURES.layered([])
    assert next(rule for rule in config.engine(custom).rules if rule.name == "callee_param").signatures is custom


def test_capped_skips_are_logged_and_noted(monkeypatch):
    from quick_rename.core import engine as engine_module

    class Unknown:
        name = "unknown"

        def apply(self, func):
            return {f"gone_{index}": "name" for index in range(3)}

    monkeypatch.setattr(engine_module, "MAX_SKIPS", 1)
    monkeypatch.setattr(adapter.RenameConfig, "engine", lambda self, signatures=None: engine_module.RenameEngine([Unknown()]))
    _, func, _, _ = renamed_function()
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert outcome.result.skips_truncated and len(outcome.result.skipped) == 1
    expected = "at least 1 proposal(s) were rejected; only the first 1 were recorded"
    assert expected in outcome.notes
    assert any(text == f"worker: {expected}" for text in bn.logged("warn"))
