"""Each naming rule on its own."""

from __future__ import annotations

import pytest

from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.models import AddrOf, Assign, BinOp, Call, Const, FieldAccess, FuncModel, StrConst, UnaryOp, Var
from quick_rename.core.rules import (
    DEFAULT_ENABLED,
    RULE_NAMES,
    STRING_COPY_FUNCTIONS,
    CalleeParamRule,
    CopyPropRule,
    FieldSourceRule,
    PointerPrefixRule,
    ReturnValueRule,
    Rule,
    SelfSignatureRule,
    StringConstRule,
    default_rules,
)
from quick_rename.core.signatures import Param, Signature, SignatureDB


def auto(name, type_hint=None):
    return Var(name, True, type_hint)


def user(name, type_hint=None):
    return Var(name, False, type_hint)


def model(*stmts, vars=(), params=(), name="f", arch="x86_64", renamed=()):
    return FuncModel(name, tuple(params), tuple(stmts), tuple(vars), arch, frozenset(renamed))


def db(*entries):
    return SignatureDB(
        Signature(name, tuple(Param(p) for p in params), False, "", ret) for name, params, ret in entries
    )


# ------------------------------------------------------------------ protocol


def test_builtin_rules_satisfy_the_protocol():
    rules = default_rules()
    assert [rule.name for rule in rules] == list(RULE_NAMES)
    assert all(isinstance(rule, Rule) for rule in rules)
    assert [rule.enabled for rule in rules] == [DEFAULT_ENABLED[name] for name in RULE_NAMES]
    assert DEFAULT_ENABLED["pointer_prefix"] is False


def test_default_rules_options():
    rules = default_rules(enabled={"copy_prop": False, "pointer_prefix": True, "unknown": True}, return_fallback=False)
    flags = {rule.name: rule.enabled for rule in rules}
    assert flags["copy_prop"] is False and flags["pointer_prefix"] is True
    returns = next(rule for rule in rules if rule.name == "return_value")
    assert returns.fallback_suffix is None
    custom = db(("x", ("a",), None))
    assert next(rule for rule in default_rules(custom) if rule.name == "callee_param").signatures is custom
    assert next(rule for rule in default_rules() if rule.name == "callee_param").signatures is BUILTIN_SIGNATURES


def test_rules_do_not_modify_their_input():
    x = auto("var_8")
    func = model(Assign(x, StrConst("/etc/fstab")), vars=[x])
    before = func.normalized()
    for rule in default_rules(enabled={"pointer_prefix": True}):
        rule.apply(func)
        rule.apply(func)
    assert func.normalized() == before


# -------------------------------------------------------------- string const


def test_string_const_direct_assignment():
    x, y, z = auto("var_8"), auto("var_10"), auto("rax_1")
    func = model(
        Assign(x, StrConst("/etc/fstab")),
        Assign(y, UnaryOp("cast", StrConst("Usage: %s <file>\n"))),
        Assign(z, StrConst("%d")),
        vars=[x, y, z],
    )
    assert StringConstRule().apply(func) == {"var_8": "str_etc_fstab", "var_10": "str_usage_file", "rax_1": "str"}


def test_string_const_copy_functions():
    buf, dst, wide, fmt = auto("var_118"), auto("rdi_1"), auto("var_48"), auto("var_90")
    func = model(
        Call("strcpy", [AddrOf(buf), StrConst("/bin/sh")]),
        Call("__imp_lstrcpyA", [dst, StrConst("kernel32.dll")]),
        Call("wcscpy_s", [wide, Const(32), StrConst("C:\\Temp\\x.dat")]),
        Call("snprintf", [fmt, Const(64), StrConst("/proc/%d/maps"), Var("pid")]),
        Call("strcpy", [user("named"), StrConst("ignored")]),
        Call("strcpy", [auto("var_1"), auto("var_2")]),
        Call("strcpy", [StrConst("too few")]),
        vars=[buf, dst, wide, fmt],
    )
    assert StringConstRule().apply(func) == {
        "var_118": "str_bin_sh",
        "rdi_1": "str_kernel32_dll",
        "var_48": "str_c_temp_x_dat",
        "var_90": "str_proc_maps",
    }


def test_string_const_first_occurrence_wins_and_skips_named_vars():
    x = auto("var_8")
    func = model(Assign(x, StrConst("first")), Assign(x, StrConst("second")), vars=[x], renamed=())
    assert StringConstRule().apply(func) == {"var_8": "str_first"}
    renamed = model(Assign(auto("buf"), StrConst("x")), vars=[auto("buf")], renamed={"buf"})
    assert StringConstRule().apply(renamed) == {}


def test_string_const_options():
    x = auto("var_8")
    func = model(Assign(x, StrConst("alpha beta gamma")), vars=[x])
    assert StringConstRule(prefix="s", max_words=1).apply(func) == {"var_8": "s_alpha"}
    assert set(STRING_COPY_FUNCTIONS) >= {"strcpy", "memcpy", "sprintf", "wcscpy", "StringCchCopyW"}


# -------------------------------------------------------------- callee param


def test_callee_param_names_arguments():
    h, buf, n, path = auto("var_20"), auto("var_118"), auto("var_24"), auto("rcx")
    func = model(
        Call("ReadFile", [h, UnaryOp("cast", buf), Const(0x100), AddrOf(n), Const(0)]),
        Call("CreateFileA", [path, Const(1)]),
        vars=[h, buf, n, path],
    )
    assert CalleeParamRule().apply(func) == {
        "var_20": "hFile",
        "var_118": "lpBuffer",
        "var_24": "NumberOfBytesRead",
        "rcx": "lpFileName",
    }


def test_callee_param_first_use_wins_and_skips_bad_names():
    x, y = auto("var_8"), auto("var_10")
    custom = db(
        ("first", ("s",), None),  # too short: skipped, a later use names x
        ("second", ("buf",), None),
        ("third", ("dest",), None),
        ("generated", ("arg1",), None),
        ("pp", ("p",), None),
    )
    func = model(
        Call("first", [x]),
        Call("second", [x]),
        Call("third", [x]),
        Call("generated", [y]),
        Call("pp", [AddrOf(y)]),
        Call("unknown", [y]),
        Call("", [y]),
        vars=[x, y],
    )
    assert CalleeParamRule(custom).apply(func) == {"var_8": "buf"}
    assert CalleeParamRule(custom, min_length=1).apply(func) == {"var_8": "s", "var_10": "p"}


def test_callee_param_ignores_named_and_extra_arguments():
    custom = db(("f", ("alpha", None), None))
    func = model(Call("f", [user("mine"), auto("var_8"), auto("var_10"), auto("var_18")]), vars=[auto("var_8")])
    assert CalleeParamRule(custom).apply(func) == {}
    variadic = model(Call("printf", [auto("var_8"), auto("var_10")]), vars=[auto("var_8"), auto("var_10")])
    assert CalleeParamRule().apply(variadic) == {"var_8": "format"}


def test_callee_param_nested_calls_are_visited():
    x = auto("var_8")
    func = model(Assign(auto("rax"), Call("strlen", [Call("getenv", [x])])), vars=[x])
    assert CalleeParamRule().apply(func) == {"var_8": "name"}


# -------------------------------------------------------------- return value


@pytest.mark.parametrize(
    "target, name",
    [
        ("malloc", "mem"),
        ("CreateFileW", "hFile"),
        ("__imp_CreateFileA", "hFile"),
        ("GetProcAddress", "ProcAddress"),
        ("GetLastError", "LastError"),
        ("GetModuleHandleW", "hModule"),
        ("OpenProcess", "hProcess"),
        ("OpenFooBar", "FooBar"),
        ("get_config_value", "config_value"),
        ("parse_header", "parse_header_result"),
        ("strlen", "len"),
        ("_strlen", "len"),
        ("getenv", "env"),
        ("unknownlowercase", "unknownlowercase_result"),
        ("RegOpenKeyExW", "status"),
        ("std::vector<int>::size()", "size_result"),
    ],
)
def test_return_value_names(target, name):
    assert ReturnValueRule().name_for(target) == name


@pytest.mark.parametrize("target", ["", "sub_401000", "j_sub_10", "operator new", "foo::~foo()", "FUN_00401000"])
def test_return_value_ignores_unknown_callees(target):
    assert ReturnValueRule().name_for(target) is None


def test_return_value_fallback_and_prefixes_are_configurable():
    assert ReturnValueRule(fallback_suffix=None).name_for("parse_header") is None
    assert ReturnValueRule(fallback_suffix="_ret").name_for("parse_header") == "parse_header_ret"
    assert ReturnValueRule(prefixes=("load",)).name_for("LoadConfig") == "Config"
    assert ReturnValueRule(prefixes=("load",)).name_for("GetThing") == "GetThing_result"


def test_return_value_rule_on_assignments_and_call_results():
    a, b, c, d = auto("rax_1"), auto("rax_2"), auto("eax"), auto("var_8")
    func = model(
        Assign(a, Call("malloc", [Const(16)])),
        Assign(b, UnaryOp("cast", Call("fopen", [StrConst("x"), StrConst("r")]))),
        Call("socket", [Const(2), Const(1), Const(0)], c),
        Assign(d, Call("sub_401000")),
        Assign(user("named"), Call("strlen", [StrConst("x")])),
        Assign(auto("rax_3"), BinOp("+", Call("strlen", [StrConst("x")]), Const(1))),
        vars=[a, b, c, d],
    )
    assert ReturnValueRule().apply(func) == {"rax_1": "mem", "rax_2": "fp", "eax": "sockfd"}


def test_return_value_names_that_look_generated_are_dropped():
    custom = db(("weird", (), "arg1"), ("odd", (), None))
    rule = ReturnValueRule(custom, fallback_suffix=None, prefixes=("get",))
    func = model(Assign(auto("var_8"), Call("weird")), Assign(auto("var_10"), Call("Getrax_1")), vars=[auto("var_8")])
    assert rule.apply(func) == {}


# ------------------------------------------------------------ self signature


def test_self_signature_names_entry_point_parameters():
    params = [auto("arg1"), auto("arg2"), auto("arg3"), auto("arg4")]
    func = model(params=params, name="main")
    assert SelfSignatureRule().apply(func) == {"arg1": "argc", "arg2": "argv", "arg3": "envp"}
    winmain = model(params=[auto("arg1"), user("named"), auto("arg3")], name="_WinMain@16")
    assert SelfSignatureRule().apply(winmain) == {"arg1": "hInstance", "arg3": "lpCmdLine"}
    assert SelfSignatureRule().apply(model(params=params, name="sub_401000")) == {}
    assert SelfSignatureRule().apply(model(params=[], name="main")) == {}
    assert SelfSignatureRule().apply(model(params=params, name="")) == {}


# -------------------------------------------------------------- field source


def test_field_source_names_loads_from_members():
    a, b, c, d, e = auto("rax_1"), auto("rcx"), auto("var_8"), auto("var_10"), auto("var_18")
    base = auto("arg1")
    func = model(
        Assign(a, FieldAccess(base, "hWnd", 0)),
        Assign(b, UnaryOp("cast", FieldAccess(FieldAccess(base, "inner", 8), "m_count", 4))),
        Assign(c, AddrOf(FieldAccess(base, "buffer", 16))),
        Assign(d, FieldAccess(base, "field_18", 24)),
        Assign(e, FieldAccess(base, "", 32)),
        Assign(user("mine"), FieldAccess(base, "size", 40)),
        vars=[a, b, c, d, e, base],
    )
    assert FieldSourceRule().apply(func) == {"rax_1": "hWnd", "rcx": "count", "var_8": "buffer"}


# -------------------------------------------------------------- copy prop


def test_copy_prop_from_good_names():
    named, renamed, x, y = user("hFile"), auto("ProcAddress"), auto("var_8"), auto("var_10")
    func = model(
        Assign(x, named),
        Assign(y, UnaryOp("cast", renamed)),
        vars=[named, renamed, x, y],
        renamed={"ProcAddress"},
    )
    assert CopyPropRule().apply(func) == {"var_8": "hFile", "var_10": "ProcAddress"}


def test_copy_prop_follows_chains_in_any_order():
    good = user("count")
    a, b, c = auto("var_8"), auto("var_10"), auto("var_18")
    func = model(Assign(c, b), Assign(b, a), Assign(a, good), vars=[good, a, b, c])
    assert CopyPropRule().apply(func) == {"var_8": "count", "var_10": "count", "var_18": "count"}
    assert CopyPropRule(max_sweeps=1).apply(func) == {"var_8": "count"}


def test_copy_prop_skips_unusable_sources():
    x, y = auto("var_8"), auto("var_10")
    func = model(
        Assign(x, y),
        Assign(y, x),
        Assign(x, x),
        Assign(auto("var_18"), user("var_20")),
        Assign(user("mine"), user("other")),
        Assign(auto("var_30"), user("名前")),
        vars=[x, y, auto("var_18"), user("var_20"), auto("var_30")],
    )
    assert CopyPropRule().apply(func) == {}
    # a variable that is only referenced is declared by the reference (not automatic by default)
    referenced = model(Assign(auto("var_28"), Var("from_debug_info")), vars=[auto("var_28")])
    assert CopyPropRule().apply(referenced) == {"var_28": "from_debug_info"}


# ------------------------------------------------------------ pointer prefix


def test_pointer_prefix_refines_names_given_in_this_run():
    func = model(
        vars=[
            auto("buf", "char*"),
            auto("list", "node**"),
            auto("pBuffer", "char*"),
            auto("hFile", "void*"),
            auto("count", "int32_t"),
            auto("name", "LPCWSTR"),
            auto("var_8", "char*"),
            user("path", "char*"),
        ],
        renamed={"buf", "list", "pBuffer", "hFile", "count", "name", "path"},
    )
    assert PointerPrefixRule().apply(func) == {"buf": "p_buf", "list": "pp_list", "name": "p_name"}
