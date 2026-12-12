"""bn_adapter: signature precedence, derived strings, intrinsics, globals, indirect calls, variable
classification from Binary Ninja's storage information, recorded names, reset, lines and call order."""

from __future__ import annotations

import binaryninja as bn
import pytest
from binaryninja import HLIL, BuiltinType, Symbol, SymbolType, Type, TypeClass, VariableSourceType

from quick_rename import bn_adapter as adapter
from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.models import Assign, Call, Const, GlobalRef, StrConst, UnaryOp
from quick_rename.core.signatures import Param, Signature

REG = VariableSourceType.RegisterVariableSourceType
STACK = VariableSourceType.StackVariableSourceType
X64_REGS = {"rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "rbx": "rbx", "ebx": "rbx", "rcx": "rcx", "rdi": "rdi"}


def make_view(arch="x86_64", registers=None):
    return bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture(arch, registers=registers))


def add_var(func, name, type_=None, *, source=STACK, storage=None, user=False, param=False):
    variable = func.add_var(name, type_ if type_ is not None else Type.int(4), source_type=source, param=param)
    if storage is not None:
        variable.storage = storage
    if user:
        func.user_vars[variable] = (variable.type, name)
    return variable


def mapping(func, config=None):
    outcome = adapter.process_function(func, config or adapter.RenameConfig(), apply=False)
    assert outcome.result is not None, outcome.notes
    return outcome.result.mapping


def fopen_view(callee="fopen"):
    bv = make_view(registers=X64_REGS)
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.pointer(Type.void()), [(Type.pointer(Type.char()), "my_path"), (Type.pointer(Type.char()), "m")])), callee)
    func = bv.add_function(0x1000)
    path = add_var(func, "var_8", Type.pointer(Type.char()))
    handle = add_var(func, "rax", Type.pointer(Type.void()), source=REG, storage=0)
    func.root = HLIL.block(HLIL.var_init(handle, HLIL.call(HLIL.import_(0x100), HLIL.var(path), HLIL.const_ptr(0x2000, "r"))))
    return bv, func


# ---------------------------------------------------------- precedence


def test_signature_file_beats_binary_ninja_types_which_beat_the_builtin_list(tmp_path):
    bv, func = fopen_view()
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text("FILE *fopen(const char *from_sigfile, const char *mode);\n", encoding="utf-8")
    file_layer, _ = adapter.load_signature_file(str(signature_file))
    with_file = adapter.RenameConfig(file_layer=file_layer)
    assert mapping(func, with_file) == {"var_8": "from_sigfile", "rax": "fp"}  # the built-in return name is kept
    assert mapping(func) == {"var_8": "my_path", "rax": "fp"}
    assert mapping(func, adapter.RenameConfig(use_binary_types=False)) == {"var_8": "pathname", "rax": "fp"}
    assert mapping(func, adapter.RenameConfig(use_binary_types=False, file_layer=file_layer))["var_8"] == "from_sigfile"


SIGNATURE_FILE = (
    "FILE *fopen(const char *from_sigfile, const char *mode);\n"
    "HANDLE CreateFileW(LPCWSTR from_file_w, DWORD access, DWORD share, void *sa, DWORD disp, DWORD flags, HANDLE t);\n"
)


@pytest.mark.parametrize(
    "callee, expected",
    [
        ("fopen", "from_sigfile"),
        ("_fopen", "from_sigfile"),  # every C import on Mach-O
        ("__imp_fopen", "from_sigfile"),
        ("j_fopen", "from_sigfile"),  # thunk
        ("j__fopen", "from_sigfile"),
        ("fopen@GLIBC_2.2.5", "from_sigfile"),  # versioned ELF import
        ("CreateFileW", "from_file_w"),
        ("_CreateFileW@28", "from_file_w"),  # 32-bit stdcall
        ("__imp_CreateFileW", "from_file_w"),
        ("__imp__CreateFileW@28", "from_file_w"),
        ("CreateFileA", "from_file_w"),  # the file has the W form only
        ("pfnCreateFileW", "from_file_w"),  # a typed function pointer a person named
    ],
)
def test_signature_file_beats_binary_ninja_types_for_decorated_callees(tmp_path, callee, expected):
    bv, func = fopen_view(callee)
    assert mapping(func)["var_8"] == "my_path"  # Binary Ninja's type, stored under the decorated name
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text(SIGNATURE_FILE, encoding="utf-8")
    file_layer, parsed = adapter.load_signature_file(str(signature_file))
    assert parsed.ok
    assert mapping(func, adapter.RenameConfig(file_layer=file_layer))["var_8"] == expected


def test_decorated_binary_ninja_type_still_beats_the_builtin_list():
    for callee in ("_fopen", "__imp_fopen", "j_fopen", "fopen@GLIBC_2.2.5"):
        bv, func = fopen_view(callee)
        assert mapping(func) == {"var_8": "my_path", "rax": "fp"}, callee  # built-in return name kept
    bv, func = fopen_view("_my_open")  # a function only Binary Ninja's types know
    file_layer = BUILTIN_SIGNATURES.layered([Signature("other", (Param("unused"),))])
    assert mapping(func, adapter.RenameConfig(file_layer=file_layer))["var_8"] == "my_path"


def test_config_database_layers():
    file_layer = BUILTIN_SIGNATURES.layered([Signature("f", (Param("from_file"),))])
    config = adapter.RenameConfig(file_layer=file_layer)
    binary = [Signature("f", (Param("from_types"),)), Signature("g", (Param("only_types"),))]
    database = config.database(binary)
    assert database.get("f").param_names == ("from_file",) and database.get("g").param_names == ("only_types",)
    assert database.get("malloc") is not None and config.database().get("f").param_names == ("from_file",)
    assert adapter.RenameConfig().database() is BUILTIN_SIGNATURES
    assert adapter.RenameConfig().database(binary).get("f").param_names == ("from_types",)


# ------------------------------------------------------ strings and data


def test_derived_strings_are_used_for_every_kind_of_constant():
    bv = make_view()
    func = bv.add_function(0x1000)
    variables = [add_var(func, f"var_{index * 8 + 8:x}") for index in range(7)]
    func.root = HLIL.block(
        HLIL.var_init(variables[0], HLIL.derived(HLIL.const_ptr(0x2000), "CFString text")),
        HLIL.var_init(variables[1], HLIL.derived(HLIL.const(0x3000), b"rust str")),
        HLIL.var_init(variables[2], HLIL.derived(HLIL.const_data(b"\x01\x02"), "outlined stack string")),
        HLIL.var_init(variables[3], HLIL.derived(HLIL.struct_init(HLIL.const(1), HLIL.const(2)), "go string")),
        HLIL.var_init(variables[4], HLIL.derived(HLIL.import_(0x4000), "imported")),
        HLIL.var_init(variables[5], HLIL.derived(HLIL.const(5), b"\xff\xfe bad\x00")),  # not UTF-8 and implausible
        HLIL.var_init(variables[6], HLIL.derived(HLIL.const_ptr(0x2100, "real string"), "derived")),
    )
    build = adapter.build_model(func)
    sources = [stmt.src for stmt in build.model.stmts]
    assert sources == [
        StrConst("CFString text"), StrConst("rust str"), StrConst("outlined stack string"), StrConst("go string"),
        StrConst("imported"), Const(5), StrConst("real string"),
    ]
    assert mapping(func)["var_8"] == "str_cf_string_text"


@pytest.mark.parametrize(
    "value, text",
    [("plain", "plain"), (b"bytes\x00tail", "bytes"), ("tab\tok", "tab\tok"), ("bell\x07", None), ("", None), (None, None),
     ("é".encode("utf-16-le") + b"\x00\x00", "é")],  # not UTF-8: read as a C string (here UTF-16)
)
def test_derived_string_values(value, text):
    assert adapter._text_of(value) == text


def test_derived_string_value_objects():
    class Odd:
        def __bytes__(self):
            raise TypeError

        def __str__(self):
            return "from str"

    assert adapter._text_of(Odd()) == "from str"
    assert adapter._text_of(bn.StringRef("Привет".encode("utf-8"))) == "Привет"
    assert adapter._text_of(b"\xc3(" + "ok".encode()) is None  # invalid UTF-8 that is not text either


def test_constant_data_uses_the_builtin_kind():
    bv = make_view()
    func = bv.add_function(0x1000)
    a, b, c, d = (add_var(func, name) for name in ("var_8", "var_10", "var_18", "var_20"))
    func.root = HLIL.block(
        HLIL.var_init(a, HLIL.const_data("Привет".encode("utf-16-le"), BuiltinType.BuiltinWcscpy)),
        HLIL.var_init(b, HLIL.const_data("こんにちは".encode("utf-16-le") + b"\x00\x00")),
        HLIL.var_init(c, HLIL.const_data(b"narrow\x00", BuiltinType.BuiltinStrcpy)),
        HLIL.var_init(d, HLIL.const_data(b"")),
    )
    sources = [stmt.src for stmt in adapter.build_model(func).model.stmts]
    assert sources == [StrConst("Привет"), StrConst("こんにちは"), StrConst("narrow"), Const(0)]
    names = mapping(func)
    assert names["var_8"] == "str_privet" and names["var_10"].startswith("str_u") and names["var_18"] == "str_narrow"


def test_constant_data_without_builtin_information():
    class OldConstantData:
        data = b"old api\x00"

        @property
        def data_and_builtin(self):
            raise AttributeError

    bv = make_view()
    func = bv.add_function(0x1000)
    x = add_var(func, "var_8")
    func.root = HLIL.block(
        HLIL.var_init(x, HLIL.op("HLIL_CONST_DATA", constant_data=OldConstantData())),
        HLIL.op("HLIL_CONST_DATA", constant_data=None),
    )
    assert [stmt for stmt in adapter.build_model(func).model.stmts] == [
        Assign(adapter.build_model(func).model.table()["var_8"], StrConst("old api")), Const(0)]


def test_intrinsics_are_named_and_builtin_copies_name_destinations():
    class Intrinsic:
        name = "__builtin_strcpy"

    bv = make_view()
    func = bv.add_function(0x1000)
    buffer = add_var(func, "var_28", Type.array(Type.char(), 16))
    func.root = HLIL.block(
        HLIL.op("HLIL_INTRINSIC", intrinsic=Intrinsic(), params=[HLIL.address_of(HLIL.var(buffer)), HLIL.const_ptr(0x2000, "hello world")]),
        HLIL.intrinsic("weird\nname"),
    )
    stmts = adapter.build_model(func).model.stmts
    assert stmts[0].target == "__builtin_strcpy" and stmts[1].target == ""
    assert mapping(func) == {"var_28": "str_hello_world"}


# --------------------------------------------------------------- globals


def test_named_data_symbols_become_globals():
    bv = make_view()
    bv.define_data_var(0x3000, Type.int(8), "g_hInstance")
    bv.define_data_var(0x3100, Type.pointer(Type.void()), "data_403100")
    bv.define_data_var(0x3200, Type.pointer(Type.function(Type.int(4), [(Type.int(4), "x")])), "pfnHandler")
    bv.define_user_symbol(Symbol(SymbolType.ImportAddressSymbol, 0x3300, "__imp_stderr"))
    bv.define_user_symbol(Symbol(SymbolType.ImportedFunctionSymbol, 0x3400, "printf"))
    bv.add_function(0x3500, "callback")
    func = bv.add_function(0x1000)
    names = ("var_8", "var_10", "var_18", "var_20", "var_28", "var_30", "var_38")
    a, b, c, d, e, f, g = (add_var(func, name) for name in names)
    func.root = HLIL.block(
        HLIL.var_init(a, HLIL.deref(HLIL.const_ptr(0x3000))),
        HLIL.var_init(b, HLIL.const_ptr(0x3100)),
        HLIL.var_init(c, HLIL.deref(HLIL.const_ptr(0x3200))),
        HLIL.var_init(d, HLIL.deref(HLIL.import_(0x3300))),
        HLIL.var_init(e, HLIL.extern_ptr(0x3400)),
        HLIL.var_init(f, HLIL.const_ptr(0x3500)),
        HLIL.var_init(g, HLIL.const_ptr(0x3000)),
    )
    sources = [stmt.src for stmt in adapter.build_model(func).model.stmts]
    assert sources == [
        UnaryOp("deref", GlobalRef("g_hInstance")), Const(0x3100), UnaryOp("deref", Const(0x3200)),
        UnaryOp("deref", GlobalRef("__imp_stderr")), Const(0x3400), Const(0x3500), GlobalRef("g_hInstance"),
    ]
    names = mapping(func)
    assert names["var_8"] == "hInstance" and names["var_20"] == "stderr_2" and names["var_38"] == "hInstance_2"
    assert "var_10" not in names and "var_18" not in names


def test_globals_without_a_view():
    converter = adapter._Converter(None, use_types=True, node_budget=10, stmt_budget=10)
    assert converter._global_name(0x10) is None and converter._global_name(0x10) is None


# ---------------------------------------------------------- indirect calls


def test_calls_through_typed_function_pointer_variables():
    bv = make_view()
    func = bv.add_function(0x1000)
    pointer_type = Type.pointer(Type.function(Type.int(4), [(Type.pointer(Type.char()), "name"), (Type.int(4), "flags")]))
    callee = add_var(func, "rax_2", pointer_type, source=REG)
    arg, flags = add_var(func, "var_8"), add_var(func, "var_10")
    func.root = HLIL.block(HLIL.call(HLIL.var(callee), HLIL.var(arg), HLIL.var(flags)))
    build = adapter.build_model(func)
    call = build.model.stmts[0]
    assert call.target.startswith("*") and call.callee == build.model.table()["rax_2"]
    assert build.signatures[0].param_names == ("name", "flags")
    assert mapping(func) == {"var_8": "name", "var_10": "flags"}
    plain = adapter.build_model(func, use_binary_types=False)
    assert plain.model.stmts[0].target == "" and plain.signatures == ()


def test_calls_through_variables_a_person_named():
    bv = make_view()
    func = bv.add_function(0x1000)
    callee = add_var(func, "pfnCreateFileW", Type.pointer(Type.void()), user=True)
    path = add_var(func, "var_8", Type.pointer(Type.char()))
    result = add_var(func, "rax", Type.int(8), source=REG)
    func.root = HLIL.block(HLIL.var_init(result, HLIL.call(HLIL.unary("HLIL_ZX", HLIL.var(callee)), HLIL.var(path))))
    assert adapter.build_model(func).model.stmts[0].src.target == "pfnCreateFileW"
    assert mapping(func) == {"var_8": "lpFileName", "rax": "hFile"}


def test_typed_function_pointer_a_person_named_follows_the_signature_file(tmp_path):
    bv = make_view()
    func = bv.add_function(0x1000)
    pointer = Type.pointer(Type.function(Type.pointer(Type.void()), [(Type.pointer(Type.char()), "my_name")]))
    callee = add_var(func, "pfnCreateFileW", pointer, user=True)
    path = add_var(func, "var_8", Type.pointer(Type.char()))
    func.root = HLIL.block(HLIL.call(HLIL.var(callee), HLIL.var(path)))
    assert mapping(func) == {"var_8": "my_name"}  # the pointer's own type beats the built-in list
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text(SIGNATURE_FILE, encoding="utf-8")
    file_layer, _ = adapter.load_signature_file(str(signature_file))
    assert mapping(func, adapter.RenameConfig(file_layer=file_layer)) == {"var_8": "from_file_w"}


def com_view(member_type):
    bv = make_view()
    vtable = Type.structure("IUnknownVtbl", [("QueryInterface", member_type, 0), ("field_8", member_type, 8)])
    bv.types["IUnknownVtbl"] = vtable
    func = bv.add_function(0x1000)
    vtbl = add_var(func, "rax", Type.pointer(Type.named_type_reference("IUnknownVtbl")), source=REG)
    this, riid, out = add_var(func, "rcx", source=REG), add_var(func, "var_10"), add_var(func, "var_18")
    return bv, func, vtbl, this, riid, out


def test_vtable_member_calls_use_the_member_type_and_name():
    member_type = Type.pointer(Type.function(Type.int(4), [(Type.pointer(Type.void()), "This"), (Type.pointer(Type.void()), "riid"),
                                                           (Type.pointer(Type.pointer(Type.void())), "ppvObject")]))
    bv, func, vtbl, this, riid, out = com_view(member_type)
    dest = HLIL.op("HLIL_DEREF_FIELD", expr_type=member_type, src=HLIL.var(vtbl), offset=0, member_index=0)
    func.root = HLIL.block(HLIL.call(dest, HLIL.var(this), HLIL.var(riid), HLIL.address_of(HLIL.var(out))))
    build = adapter.build_model(func)
    assert build.model.stmts[0].target == "IUnknownVtbl::QueryInterface"
    assert build.signatures[0].param_names == (None, "riid", "ppvObject")  # "This" is not a useful name
    assert mapping(func) == {"var_10": "riid", "var_18": "pvObject"}
    generated = HLIL.op("HLIL_DEREF_FIELD", expr_type=member_type, src=HLIL.var(vtbl), offset=8, member_index=1)
    func.root = HLIL.block(HLIL.call(generated, HLIL.var(this), HLIL.var(riid)))
    assert adapter.build_model(func).model.stmts[0].target.startswith("*")  # generated member names are not used


def test_member_calls_without_types_and_struct_field_calls():
    plain_member = Type.pointer(Type.void())
    bv, func, vtbl, this, riid, out = com_view(plain_member)
    dest = HLIL.op("HLIL_DEREF_FIELD", expr_type=plain_member, src=HLIL.var(vtbl), offset=0, member_index=0)
    func.root = HLIL.block(HLIL.call(dest, HLIL.var(this)))
    assert adapter.build_model(func).model.stmts[0].target == "IUnknownVtbl::QueryInterface"  # name without a signature
    handler = Type.pointer(Type.function(Type.void(), [(Type.int(4), "signum")]))
    table = Type.structure("ops", [("on_signal", handler, 0)])
    holder = add_var(func, "var_40", table)
    signal = add_var(func, "var_48")
    dest = HLIL.op("HLIL_STRUCT_FIELD", expr_type=handler, src=HLIL.var(holder), offset=0, member_index=0)
    func.root = HLIL.block(HLIL.call(dest, HLIL.var(signal)))
    assert adapter.build_model(func).model.stmts[0].target == "ops::on_signal"
    assert mapping(func) == {"var_48": "signum"}
    anonymous = HLIL.op("HLIL_STRUCT_FIELD", expr_type=handler, src=HLIL.op("HLIL_CONST", constant=0), offset=0)
    func.root = HLIL.block(HLIL.call(anonymous, HLIL.var(signal)))
    assert adapter.build_model(func).model.stmts[0].target.startswith("*")


def test_dispatch_tables_and_untyped_indirect_calls():
    bv = make_view()
    func = bv.add_function(0x1000)
    index, arg = add_var(func, "rcx", source=REG), add_var(func, "var_8")
    handler = Type.pointer(Type.function(Type.int(4), [(Type.int(4), "request")]))
    typed = HLIL.op("HLIL_ARRAY_INDEX", expr_type=handler, src=HLIL.const_ptr(0x4000), index=HLIL.var(index))
    untyped = HLIL.array_index(HLIL.const_ptr(0x4000), HLIL.var(index))
    nameless = Type.pointer(Type.function(Type.int(4), [(Type.int(4), "arg1")]))
    func.root = HLIL.block(
        HLIL.call(typed, HLIL.var(arg)),
        HLIL.call(untyped, HLIL.var(arg)),
        HLIL.call(HLIL.op("HLIL_DEREF", expr_type=nameless, src=HLIL.var(index)), HLIL.var(arg)),
    )
    stmts = adapter.build_model(func).model.stmts
    assert stmts[0].target.startswith("*") and stmts[1].target == "" and stmts[2].target == ""
    assert mapping(func) == {"var_8": "request"}


def test_long_function_types_get_a_hashed_key():
    long_type = Type.function(Type.int(4), [(Type.int(4), "p" + str(index)) for index in range(60)])
    key = adapter._Converter._type_key(long_type)
    assert key.startswith("*") and len(key) <= 201 and "#" in key
    assert adapter._Converter._type_key(long_type) == key
    assert adapter._Converter._type_key(Type(TypeClass.FunctionTypeClass, "")) == ""


def test_pass_by_reference_and_split_destinations():
    bv = make_view()
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.int(4), [(Type.int(8), "hFile")])), "CloseHandle")
    bv.define_data_var(0x200, Type.pointer(Type.function(Type.pointer(Type.void()), [(Type.int(8), "size")])), "malloc")
    func = bv.add_function(0x1000)
    handle, high, low = add_var(func, "var_8"), add_var(func, "edx", source=REG), add_var(func, "eax", source=REG)
    func.root = HLIL.block(
        HLIL.call(HLIL.import_(0x100), HLIL.unary("HLIL_PASS_BY_REF", HLIL.var(handle))),
        HLIL.assign(HLIL.split(HLIL.var(high), HLIL.var(low)), HLIL.call(HLIL.import_(0x200), HLIL.const(8))),
        HLIL.assign(HLIL.split(HLIL.deref(HLIL.var(high)), HLIL.deref(HLIL.var(low))), HLIL.const(1)),
    )
    stmts = adapter.build_model(func).model.stmts
    assert isinstance(stmts[1], Assign) and stmts[1].dst.name == "eax"
    assert stmts[2].op == "store"
    assert mapping(func) == {"var_8": "hFile", "eax": "mem"}


# ------------------------------------------------------ which names are automatic


def test_classification_from_storage_and_user_definitions():
    bv = make_view("x86_64", registers=X64_REGS)
    func = bv.add_function(0x1000)
    retyped = add_var(func, "var_18", user=True)
    chosen = add_var(func, "rax", user=True)  # a stack variable a person called rax
    register = add_var(func, "eax_1", source=REG, storage=0, user=True)  # retyped register variable
    other = add_var(func, "rbx", source=REG, storage=0, user=True)  # rbx is not where it lives
    plain = add_var(func, "rcx_2", source=REG, storage=6)
    stack_name = add_var(func, "var_20", source=REG, storage=6, user=True)  # a stack-style name on a register
    func.root = HLIL.block()
    table = adapter.build_model(func).model.table()
    assert table["var_18"].is_auto and not table["rax"].is_auto and table["eax_1"].is_auto
    assert not table["rbx"].is_auto and table["rcx_2"].is_auto and not table["var_20"].is_auto
    assert stack_name
    assert set(adapter.build_model(func).variables) == {"var_18", "eax_1", "rcx_2"}
    assert retyped and chosen and register and other and plain


def test_generated_looking_names_a_person_chose_for_other_storage_are_kept():
    bv = make_view("x86_64", registers=X64_REGS)
    func = bv.add_function(0x1000, type=Type.function(Type.int(4), [(Type.int(4), "a"), (Type.int(4), "b")]))
    first = add_var(func, "arg1", source=REG, storage=7, param=True, user=True)  # retyped first parameter
    second = add_var(func, "arg5", source=REG, storage=6, param=True, user=True)  # the second, called arg5 on purpose
    retyped = add_var(func, "var_18", user=True, storage=-0x18)
    moved = add_var(func, "var_40", user=True, storage=-0x18)  # var_18 renamed to var_40 by a person
    split = add_var(func, "var_28_1", user=True, storage=-0x28)
    stack_arg = add_var(func, "arg_8", user=True, storage=8)
    wrong_arg = add_var(func, "arg_10", user=True, storage=8)
    not_param = add_var(func, "arg2", user=True, storage=-0x30)  # a local a person called arg2
    func.root = HLIL.block(*(HLIL.call(HLIL.const_ptr(0x500), HLIL.var(var)) for var in func.vars))
    table = adapter.build_model(func).model.table()
    assert table["arg1"].is_auto and not table["arg5"].is_auto
    assert table["var_18"].is_auto and not table["var_40"].is_auto and table["var_28_1"].is_auto
    assert table["arg_8"].is_auto and not table["arg_10"].is_auto and not table["arg2"].is_auto
    assert first and second and retyped and moved and split and stack_arg and wrong_arg and not_param
    # not user defined: whatever Binary Ninja called it is generated
    automatic = bv.add_function(0x2000)
    add_var(automatic, "var_40", storage=-0x18)
    automatic.root = HLIL.block()
    assert adapter.build_model(automatic).model.table()["var_40"].is_auto


def test_unreadable_parameter_list_falls_back_to_the_name():
    bv = make_view("x86_64", registers=X64_REGS)
    func = bv.add_function(0x1000)
    add_var(func, "arg3", user=True, storage=-0x30)
    func.root = HLIL.block()

    class NoParameters(type(func)):
        @property
        def parameter_vars(self):
            raise RuntimeError("unavailable")

    func.__class__ = NoParameters
    assert adapter.build_model(func).model.table()["arg3"].is_auto  # unknown position: the name decides


def test_registers_of_architectures_without_a_family_list():
    bv = make_view("sparc", registers={"o0": "o0", "l0": "l0", "i0": "i0"})
    func = bv.add_function(0x1000)
    add_var(func, "o0_1", source=REG, storage=0)
    add_var(func, "l0", source=REG, storage=1)
    add_var(func, "x0", source=REG, storage=0)  # an AArch64 register name: not generated on SPARC
    add_var(func, "x1", source=STACK)
    func.root = HLIL.block()
    table = adapter.build_model(func).model.table()
    assert table["o0_1"].is_auto and table["l0"].is_auto and not table["x0"].is_auto and not table["x1"].is_auto


def test_variables_without_storage_information_fall_back_to_the_name():
    class Bare:
        def __init__(self, name):
            self.name = name
            self.type = Type.int(4)

    bv = make_view()
    func = bv.add_function(0x1000)
    func._vars.extend([Bare("rax_1"), Bare("hFile")])
    func.root = HLIL.block()
    table = adapter.build_model(func).model.table()
    assert table["rax_1"].is_auto and not table["hFile"].is_auto
    assert adapter.variable_key(Bare("x")) is None


def test_analysis_names_can_be_improved_but_prototype_names_stay():
    bv = make_view()
    func = bv.add_function(0x1000, type=Type.function(Type.int(4), [(Type.pointer(Type.char()), "path")]))
    path = add_var(func, "path", Type.pointer(Type.char()), param=True)
    derived = add_var(func, "lpFileName", Type.pointer(Type.char()))
    mine = add_var(func, "mine", user=True)
    func.root = HLIL.block(HLIL.call(HLIL.const_ptr(0x500), HLIL.var(derived)))
    bv.define_data_var(0x500, Type.pointer(Type.function(Type.int(4), [(Type.int(8), "hFile")])), "CloseHandle")
    assert adapter.build_model(func).model.table()["lpFileName"].is_auto is False
    improved = adapter.build_model(func, improve_auto_names=True).model.table()
    assert improved["lpFileName"].is_auto and not improved["path"].is_auto and not improved["mine"].is_auto
    assert mapping(func, adapter.RenameConfig(improve_auto_names=True)) == {"lpFileName": "hFile"}
    assert path and mine


# --------------------------------------------------- recorded names and reset


def test_names_are_recorded_and_refined_on_the_next_run(tmp_path):
    bv, func = fopen_view()
    path, handle = func.vars
    with adapter.undo_group(bv):
        first = adapter.process_function(func, adapter.RenameConfig(use_binary_types=False), apply=True)
    assert first.applied == [("var_8", "pathname"), ("rax", "fp")]
    records = adapter.recorded_names(func)
    assert records[adapter.variable_key(path)] == ["var_8", "pathname", 0, "char*"]
    assert records[adapter.variable_key(handle)] == ["rax", "fp", 0, "void*"]
    again = adapter.process_function(func, adapter.RenameConfig(use_binary_types=False), apply=True)
    assert again.proposed == 0 and again.applied == []  # stable: the names are confirmed
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text("FILE *fopen(const char *from_sigfile, const char *mode);\n", encoding="utf-8")
    file_layer, _ = adapter.load_signature_file(str(signature_file))
    refined = adapter.process_function(func, adapter.RenameConfig(file_layer=file_layer), apply=True)
    assert refined.applied == [("pathname", "from_sigfile")] and path.name == "from_sigfile"
    assert adapter.recorded_names(func)[adapter.variable_key(path)] == ["var_8", "from_sigfile", 0, "char*"]
    func.create_user_var(path, path.type, "my_own")  # a person renames it afterwards
    func.create_user_var(handle, handle.type, "fp")  # ... or keeps the given name
    later = adapter.process_function(func, adapter.RenameConfig(), apply=False)
    assert "my_own" not in later.result.mapping and "my_own" not in later.variables and "fp" in later.variables


def test_turning_on_the_pointer_prefix_later_refines_earlier_names():
    bv, func = fopen_view()
    adapter.process_function(func, adapter.RenameConfig(), apply=True)
    assert [var.name for var in func.vars] == ["my_path", "fp"]
    enabled = dict(adapter.RenameConfig().enabled, pointer_prefix=True)
    again = adapter.process_function(func, adapter.RenameConfig(enabled=enabled), apply=True)
    assert again.applied == [("my_path", "p_my_path"), ("fp", "p_fp")]
    assert adapter.process_function(func, adapter.RenameConfig(enabled=enabled), apply=True).applied == []


def test_recorded_names_ignore_malformed_metadata():
    bv, func = fopen_view()
    func.metadata[adapter.METADATA_KEY] = {"1:2:3": ["a", "b", 1, None], "bad": ["x"], "worse": "text", 5: ["a", "b", 0, ""],
                                           "empty": ["a", "", 0, ""]}
    assert adapter.recorded_names(func) == {"1:2:3": ["a", "b", 1, ""]}
    func.metadata[adapter.METADATA_KEY] = ["not", "a", "dict"]
    assert adapter.recorded_names(func) == {}


def test_reset_restores_earlier_names():
    bv, func = fopen_view()
    path, handle = func.vars
    func.user_vars[handle] = (handle.type, "rax")  # retyped by a person before Quick Rename ran
    adapter.process_function(func, adapter.RenameConfig(use_binary_types=False), apply=True)
    assert (path.name, handle.name) == ("pathname", "fp")
    outcome = adapter.reset_function(func)
    assert sorted(outcome.restored) == [("fp", "rax"), ("pathname", "var_8")] and outcome.kept == []
    assert path.name == "var_8" and not func.is_var_user_defined(path)  # automatic again
    assert handle.name == "rax" and func.is_var_user_defined(handle)  # still the person's user variable
    assert adapter.recorded_names(func) == {} and adapter.METADATA_KEY not in func.metadata
    assert adapter.reset_function(func).restored == []


def test_reset_keeps_names_changed_since_and_reports_failures():
    bv, func = fopen_view()
    path, handle = func.vars
    adapter.process_function(func, adapter.RenameConfig(use_binary_types=False), apply=True)
    func.create_user_var(path, path.type, "chosen")
    handle._type = Type.int(8)  # the type changed since: the name is restored with create_user_var
    func.rejected_names.add("rax")
    outcome = adapter.reset_function(func)
    assert outcome.restored == [] and ("chosen", "renamed since Quick Rename named it") in outcome.kept
    assert any(name == "fp" and why.startswith("Binary Ninja refused") for name, why in outcome.kept)
    assert list(adapter.recorded_names(func).values()) == [["rax", "fp", 0, "void*"]]  # kept for another try
    func.rejected_names.clear()
    assert adapter.reset_function(func).restored == [("fp", "rax")] and handle.name == "rax"


def test_apply_only_some_renames_and_record_chains():
    bv, func = fopen_view()
    path, handle = func.vars
    outcome = adapter.process_function(func, adapter.RenameConfig(use_binary_types=False), apply=True, only={"rax"})
    assert outcome.applied == [("rax", "fp")] and path.name == "var_8"
    assert list(adapter.recorded_names(func)) == [adapter.variable_key(handle)]
    unrecorded = bn.Variable(func, "var_99", Type.int(4))
    unrecorded.index = "no index"  # no key: renamed but not recorded
    from quick_rename.core.engine import Rename, RenameResult

    result = RenameResult("f", (Rename("var_99", "nice", ("r",)),), 1, True)
    assert adapter.apply_renames(func, result, {"var_99": unrecorded}).applied == [("var_99", "nice")]
    assert len(adapter.recorded_names(func)) == 1


def test_a_name_freed_by_another_rename_of_the_batch_is_taken():
    from quick_rename.core.engine import Rename, RenameResult

    bv = make_view()
    func = bv.add_function(0x1000)
    first, second = add_var(func, "rax_1", source=REG), add_var(func, "hFile", source=REG)  # both automatic
    # rax_1 comes first in the table, but its new name is only free once hFile was renamed
    result = RenameResult("f", (Rename("rax_1", "hFile", ("r",)), Rename("hFile", "hThing", ("r",))), 1, True)
    outcome = adapter.apply_renames(func, result, {"rax_1": first, "hFile": second})
    assert outcome.failed == [] and sorted(outcome.applied) == [("hFile", "hThing"), ("rax_1", "hFile")]
    assert (first.name, second.name) == ("hFile", "hThing")
    records = adapter.recorded_names(func)
    assert records[adapter.variable_key(first)][:2] == ["rax_1", "hFile"]
    assert records[adapter.variable_key(second)][:2] == ["hFile", "hThing"]


def test_names_a_batch_would_only_swap_are_reported():
    from quick_rename.core.engine import Rename, RenameResult

    bv = make_view()
    func = bv.add_function(0x1000)
    first, second = add_var(func, "alpha"), add_var(func, "beta")
    outside = add_var(func, "gamma")
    result = RenameResult("f", (Rename("alpha", "beta", ("r",)), Rename("beta", "alpha", ("r",)),
                                Rename("gamma", "alpha", ("r",))), 1, True)
    outcome = adapter.apply_renames(func, result, {"alpha": first, "beta": second, "gamma": outside}, only={"alpha", "beta"})
    assert outcome.applied == [] and sorted(old for old, _, _ in outcome.failed) == ["alpha", "beta"]
    assert all(reason == "the name is already in use" for _, _, reason in outcome.failed)
    assert (first.name, second.name, outside.name) == ("alpha", "beta", "gamma")
    assert adapter.recorded_names(func) == {}


# ------------------------------------------------------------- lines and order


def test_line_variables():
    bv = make_view()
    func = bv.add_function(0x1000)
    a, b, c = add_var(func, "var_8"), add_var(func, "var_10"), add_var(func, "var_18")
    assign = HLIL.var_init(a, HLIL.call(HLIL.const_ptr(0x10), HLIL.var(b)))
    condition = HLIL.if_(HLIL.binary("HLIL_CMP_E", HLIL.var(c), HLIL.const(0)), HLIL.assign(HLIL.var(a), HLIL.const(1)))
    loop = HLIL.do_while(HLIL.block(HLIL.assign(HLIL.var(a), HLIL.const(1))), HLIL.var(b))
    block = HLIL.block(HLIL.assign(HLIL.var(a), HLIL.const(1)))
    assert adapter.line_variables(func, assign) == {"var_8", "var_10"}
    assert adapter.line_variables(func, condition) == {"var_18"}
    assert adapter.line_variables(func, loop) == {"var_10"}
    assert adapter.line_variables(func, block) == set()
    assert adapter.line_variables(func, HLIL.ret(HLIL.var(c), HLIL.var(b))) == {"var_18", "var_10"}
    assert adapter.line_variables(func, HLIL.ret()) == set()
    assert adapter.line_variables(func, HLIL.nop()) == set()


def test_call_order_puts_callees_first_and_breaks_cycles():
    bv = make_view()
    funcs = {start: bv.add_function(start) for start in (0x1000, 0x2000, 0x3000, 0x4000, 0x5000)}
    funcs[0x1000].callee_starts = [0x3000, 0x2000]
    funcs[0x2000].callee_starts = [0x3000]
    funcs[0x3000].callee_starts = [0x1000]  # a cycle
    funcs[0x4000].callee_starts = [0x9999]  # not a function
    order = [func.start for func in adapter.call_order(bv.functions)]
    assert order == [0x3000, 0x2000, 0x1000, 0x4000, 0x5000]
    assert [func.start for func in adapter.call_order(reversed(bv.functions))] == order

    class Broken:
        start = "x"
        callees = None

    broken = Broken()
    assert adapter.call_order([broken, funcs[0x5000]])[-1] is broken  # unusable functions come last


def test_learned_parameter_names_reach_callers():
    bv = make_view()
    callee = bv.add_function(0x2000, "helper")
    param = add_var(callee, "arg1", param=True, source=REG)
    callee.root = HLIL.block(HLIL.call(HLIL.const_ptr(0x500), HLIL.var(param)))
    bv.define_data_var(0x500, Type.pointer(Type.function(Type.int(4), [(Type.int(8), "hFile")])), "CloseHandle")
    caller = bv.add_function(0x1000)
    value = add_var(caller, "var_8")
    caller.root = HLIL.block(HLIL.call(HLIL.const_ptr(0x2000), HLIL.var(value)))
    learned = {}
    first = adapter.process_function(callee, adapter.RenameConfig(), apply=False, learned=learned)
    assert first.learned == Signature("helper", (Param("hFile", ""),)) and learned == {"helper": first.learned}
    assert adapter.process_function(caller, adapter.RenameConfig(), apply=False).result.mapping == {}
    assert adapter.process_function(caller, adapter.RenameConfig(), apply=False, learned=learned).result.mapping == {"var_8": "hFile"}
    nothing = bv.add_function(0x3000)
    nothing.root = HLIL.block()
    assert adapter.process_function(nothing, adapter.RenameConfig(), apply=False, learned=learned).learned is None
    assert adapter._learned_signature("x" * 300, first.result and adapter.build_model(callee).model, first.result) is None


def test_force_analysis_and_library_functions():
    bv = make_view()
    func = bv.add_function(0x1000)
    func.analysis_skipped = True
    func.root = HLIL.block()
    outcome = adapter.process_function(func, adapter.RenameConfig(), apply=True)
    assert outcome.analysis_skipped and "Reanalyze Function" in outcome.notes[0]
    with pytest.raises(adapter.AnalysisSkippedError):
        adapter.build_model(func)
    assert adapter.force_analysis(func) is True and func.analysis_skipped is False and func.reanalyzed == 1

    class ReadOnly:
        @property
        def analysis_skipped(self):
            return True

    assert adapter.force_analysis(ReadOnly()) is False
    library = bv.add_function(0x2000, symbol=Symbol(SymbolType.LibraryFunctionSymbol, 0x2000, "memcpy"))
    assert adapter.is_library_function(library) and not adapter.is_library_function(func)
    assert not adapter.is_library_function(object())
