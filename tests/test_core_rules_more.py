"""The rules added for resolved imports, evidence, ranking, stores, backward copies and globals."""

from __future__ import annotations

import pytest

from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.engine import RenameEngine
from quick_rename.core.models import AddrOf, Assign, BinOp, Call, Const, FieldAccess, FuncModel, GlobalRef, StrConst, UnaryOp, Var
from quick_rename.core.rules import (
    DEFAULT_ENABLED,
    DEFAULT_GENERIC_PARAMETER_NAMES,
    MAX_EVIDENCE_LENGTH,
    OBJC_SEND_FUNCTIONS,
    RESOLVER_FUNCTIONS,
    RULE_NAMES,
    RULE_TITLES,
    STRING_COPY_FUNCTIONS,
    CalleeParamRule,
    CopyPropRule,
    FieldSinkRule,
    FieldSourceRule,
    PointerPrefixRule,
    Proposal,
    ResolvedImportRule,
    ReturnValueRule,
    SelfSignatureRule,
    StringConstRule,
    default_rules,
    resolved_functions,
)
from quick_rename.core.signatures import Param, Signature, SignatureDB


def auto(name, type_hint=None):
    return Var(name, True, type_hint)


def user(name, type_hint=None):
    return Var(name, False, type_hint)


def model(*stmts, vars=(), params=(), name="f", arch="x86_64", renamed=()):
    return FuncModel(name, tuple(params), tuple(stmts), tuple(vars), arch, frozenset(renamed))


def evidence(proposals):
    return {name: getattr(value, "evidence", None) for name, value in proposals.items()}


# ----------------------------------------------------------------- basics


def test_proposal_is_a_string_with_evidence():
    proposal = Proposal("hFile", "argument 1 of ReadFile")
    assert proposal == "hFile" and isinstance(proposal, str) and proposal.evidence == "argument 1 of ReadFile"
    assert Proposal("x").evidence == ""
    long = Proposal("x", "e" * 500)
    assert len(long.evidence) == MAX_EVIDENCE_LENGTH and long.evidence.endswith("...")


def test_rule_order_titles_and_defaults():
    assert RULE_NAMES[0] == "self_signature" and RULE_NAMES.index("self_signature") < RULE_NAMES.index("callee_param")
    assert RULE_NAMES.index("resolved_import") < RULE_NAMES.index("return_value")
    assert RULE_NAMES.index("field_source") < RULE_NAMES.index("field_sink")
    assert set(RULE_TITLES) == set(RULE_NAMES) == set(DEFAULT_ENABLED)
    assert DEFAULT_ENABLED["field_sink"] and DEFAULT_ENABLED["resolved_import"] and not DEFAULT_ENABLED["pointer_prefix"]
    assert [rule.name for rule in default_rules()] == list(RULE_NAMES)


def test_default_rules_new_options():
    rules = {rule.name: rule for rule in default_rules(generic_names=["Foo", " ", "BAR"], resolved_prefix="fn ptr", copy_backward=False)}
    assert rules["callee_param"].generic_names == frozenset({"foo", "bar"})
    assert rules["resolved_import"].prefix == "fn_ptr"
    assert rules["copy_prop"].backward is False
    assert default_rules(resolved_prefix="")[1].prefix == ""
    defaults = {rule.name: rule for rule in default_rules()}
    assert defaults["callee_param"].generic_names == frozenset(name.lower() for name in DEFAULT_GENERIC_PARAMETER_NAMES)


# ------------------------------------------------------- resolved imports


def test_resolved_import_names_the_pointer_and_calls_through_it():
    module, proc, result = auto("var_8"), auto("rax_2"), auto("rax_3")
    func = model(
        Assign(module, Call("LoadLibraryA", [StrConst("kernel32.dll")])),
        Assign(proc, UnaryOp("cast", Call("GetProcAddress", [module, StrConst("VirtualAlloc")]))),
        Assign(result, Call("", [Const(0), Const(0x1000), Const(0x3000), Const(4)], None, proc)),
        vars=[module, proc, result],
    )
    assert resolved_functions(func) == {"rax_2": ("VirtualAlloc", "GetProcAddress")}
    proposals = ResolvedImportRule().apply(func)
    assert proposals == {"rax_2": "pfnVirtualAlloc"} and evidence(proposals)["rax_2"] == 'GetProcAddress("VirtualAlloc")'
    mapping = RenameEngine(default_rules()).run(func).mapping
    assert mapping["rax_2"] == "pfnVirtualAlloc" and mapping["rax_3"] == "mem" and mapping["var_8"] == "hModule"


def test_resolved_import_name_forms():
    assert ResolvedImportRule().name_for("VirtualAlloc") == "pfnVirtualAlloc"
    assert ResolvedImportRule().name_for("malloc") == "pfn_malloc"
    assert ResolvedImportRule().name_for("_internal") == "pfn_internal"
    assert ResolvedImportRule(prefix="").name_for("VirtualAlloc") == "VirtualAlloc"
    assert ResolvedImportRule(prefix="p").name_for("strlen") == "p_strlen"


def test_resolved_through_string_variables_out_arguments_and_copies():
    name, routine, pointer, copy, out = auto("var_18"), auto("rax"), auto("rcx_1"), auto("rdx"), auto("var_30")
    func = model(
        Call("RtlInitUnicodeString", [AddrOf(name), StrConst("ZwQuerySystemInformation")]),
        Assign(routine, Call("MmGetSystemRoutineAddress", [AddrOf(name)])),
        Assign(copy, routine),
        Call("", [Const(5), Const(0), Const(0), AddrOf(out)], None, copy),
        Call("LdrGetProcedureAddress", [auto("var_40"), AddrOf(auto("var_48")), Const(0), AddrOf(pointer)]),
        vars=[name, routine, pointer, copy, out],
    )
    resolved = resolved_functions(func)
    assert resolved["rax"] == ("ZwQuerySystemInformation", "MmGetSystemRoutineAddress")
    assert resolved["rdx"] == resolved["rax"]  # a copy written once
    assert "rcx_1" not in resolved  # the name argument holds no known string
    with_name = model(
        Assign(auto("var_48"), StrConst("NtClose")),
        Call("LdrGetProcedureAddress", [auto("var_40"), AddrOf(auto("var_48")), Const(0), AddrOf(pointer)]),
        vars=[pointer],
    )
    assert resolved_functions(with_name) == {"rcx_1": ("NtClose", "LdrGetProcedureAddress")}
    proposals = ResolvedImportRule().apply(func)
    assert proposals["rax"] == "pfnZwQuerySystemInformation"


def test_resolved_import_rejects_unknown_or_ambiguous_names():
    a, b, c, d = auto("var_8"), auto("var_10"), auto("var_18"), auto("var_20")
    func = model(
        Assign(a, Call("GetProcAddress", [Const(0), Const(5)])),  # by ordinal
        Assign(b, Call("GetProcAddress", [Const(0), StrConst("not a name")])),
        Assign(c, Call("dlsym", [Const(0), StrConst("open")])),
        Assign(c, Call("dlsym", [Const(0), StrConst("close")])),  # two different functions
        Assign(d, Call("GetProcAddress", [Const(0)])),  # too few arguments
        Call("GetProcAddress", [Const(0), StrConst("Lost")]),  # result not stored
        Call("", [], None, None),
        vars=[a, b, c, d],
    )
    assert resolved_functions(func) == {}
    assert ResolvedImportRule().apply(func) == {}
    assert set(RESOLVER_FUNCTIONS) >= {"GetProcAddress", "dlsym", "dlvsym", "MmGetSystemRoutineAddress", "LdrGetProcedureAddress"}


def test_resolved_copies_are_followed_a_bounded_number_of_times():
    proc = auto("rax")
    copies = [auto(f"var_{index * 8 + 8:x}") for index in range(20)]
    # written in reverse order, so each sweep over the copies resolves one more link
    stmts = [Assign(copies[index + 1], copies[index]) for index in reversed(range(19))]
    stmts += [Assign(copies[0], proc), Assign(proc, Call("dlsym", [Const(0), StrConst("open")]))]
    resolved = resolved_functions(model(*stmts, vars=[proc] + copies))
    assert len(resolved) == 1 + 16 and all(value == ("open", "dlsym") for value in resolved.values())


def test_resolved_literal_needs_a_single_string_value():
    holder, proc = auto("var_8"), auto("rax")
    spoiled = model(
        Assign(holder, StrConst("VirtualAlloc")),
        Assign(holder, Call("strdup", [StrConst("x")])),
        Assign(proc, Call("GetProcAddress", [Const(0), holder])),
        vars=[holder, proc],
    )
    assert resolved_functions(spoiled) == {}
    returned = model(
        Call("strcpy", [AddrOf(holder), StrConst("VirtualFree")], holder),
        Assign(proc, Call("GetProcAddress", [Const(0), holder])),
        vars=[holder, proc],
    )
    assert resolved_functions(returned) == {}
    copied = model(
        Call("strcpy", [AddrOf(holder), StrConst("VirtualFree")]),
        Assign(proc, Call("GetProcAddress", [Const(0), AddrOf(holder)])),
        vars=[holder, proc],
    )
    assert resolved_functions(copied) == {"rax": ("VirtualFree", "GetProcAddress")}


# ---------------------------------------------------- callee param ranking


def test_specific_parameter_names_beat_generic_ones():
    handle = auto("rax_1")
    func = model(
        Call("CloseHandle", [handle]),
        Call("WaitForSingleObject", [handle, Const(-1)]),
        Call("ReadFile", [handle, Const(0), Const(0), Const(0), Const(0)]),
        vars=[handle],
    )
    proposals = CalleeParamRule().apply(func)
    assert proposals == {"rax_1": "hFile"} and evidence(proposals)["rax_1"] == "argument 1 (hFile) of ReadFile"
    # both names generic: the first one wins
    generic = model(Call("CloseHandle", [handle]), Call("WaitForSingleObject", [handle, Const(0)]), vars=[handle])
    assert CalleeParamRule().apply(generic) == {"rax_1": "hObject"}
    # nothing is generic: the more frequent name wins, then the first
    custom = SignatureDB([Signature("a", (Param("alpha"),)), Signature("b", (Param("beta"),))])
    counted = model(Call("a", [handle]), Call("b", [handle]), Call("b", [handle]), vars=[handle])
    assert CalleeParamRule(custom, generic_names=frozenset()).apply(counted) == {"rax_1": "beta"}
    tied = model(Call("b", [handle]), Call("a", [handle]), vars=[handle])
    assert CalleeParamRule(custom, generic_names=frozenset()).apply(tied) == {"rax_1": "beta"}
    # a custom generic list changes the outcome
    assert CalleeParamRule(custom, generic_names=frozenset({"beta"})).apply(counted) == {"rax_1": "alpha"}


def test_generic_check_uses_the_derived_name_for_addresses():
    buffer = auto("var_118")
    func = model(
        Call("ReadFile", [Const(0), AddrOf(buffer), Const(0), Const(0), Const(0)]),  # lpBuffer -> Buffer (generic)
        Call("recvfrom", [Const(0), Const(0), Const(0), Const(0), AddrOf(buffer)]),  # src_addr -> src_addr
        vars=[buffer],
    )
    proposals = CalleeParamRule().apply(func)
    assert proposals == {"var_118": "src_addr"}
    assert evidence(proposals)["var_118"] == "address passed as argument 5 (src_addr) of recvfrom"


def test_callee_param_through_resolved_and_indirect_calls():
    proc, size = auto("rax_2"), auto("var_8")
    func = model(
        Assign(proc, Call("GetProcAddress", [Const(0), StrConst("VirtualAlloc")])),
        Call("", [Const(0), size], None, proc),
        vars=[proc, size],
    )
    proposals = CalleeParamRule().apply(func)
    assert proposals["var_8"] == "dwSize" and evidence(proposals)["var_8"] == "argument 2 (dwSize) of VirtualAlloc"
    typed = SignatureDB([Signature("*int32_t (char* name)", (Param("name"),))])
    indirect = model(Call("*int32_t (char* name)", [size], None, auto("rcx")), vars=[size])
    proposals = CalleeParamRule(typed).apply(indirect)
    assert proposals == {"var_8": "name"} and evidence(proposals)["var_8"] == "argument 1 (name) of an indirect call"
    unresolved = model(Call("", [size], None, auto("rcx")), vars=[size])
    assert CalleeParamRule().apply(unresolved) == {}


# ------------------------------------------------------------ return values


def test_functions_returning_an_argument_make_a_copy():
    buffer, copy = auto("var_28"), auto("rax")
    func = model(
        Call("strcpy", [AddrOf(buffer), StrConst("hello world")]),
        Assign(copy, Call("strcpy", [AddrOf(buffer), StrConst("again")])),
        vars=[buffer, copy],
    )
    assert ReturnValueRule().apply(func) == {}  # the destination has no name yet: no strcpy_result
    result = RenameEngine(default_rules()).run(func)
    assert result.mapping == {"var_28": "str_hello_world", "rax": "str_hello_world_2"}
    returned = next(rename for rename in result.renames if rename.old == "rax")
    assert returned.rules == ("return_value",) and returned.evidence == ("strcpy returns argument 1 (str_hello_world)",)
    named = model(Assign(copy, Call("memset", [user("table"), Const(0), Const(8)])), vars=[copy])
    assert ReturnValueRule().apply(named) == {"rax": "table"}
    assert ReturnValueRule().name_for("strcpy") is None and ReturnValueRule().name_for("memcpy") is None
    short = model(Assign(copy, Call("strcpy", [])), vars=[copy])
    assert ReturnValueRule().apply(short) == {}


def test_formatter_return_names():
    rule = ReturnValueRule()
    assert rule.name_for("sprintf") == "len" and rule.name_for("snprintf") == "len" and rule.name_for("printf") == "nwritten"
    assert rule.name_for("fprintf") == "nwritten" and rule.name_for("sscanf") == "nmatched" and rule.name_for("swprintf") == "len"
    assert rule.name_for("__builtin_strlen") == "len"


def test_objective_c_return_names():
    value = auto("rax")
    func = model(
        Assign(value, Call("_objc_msgSend", [user("dict"), StrConst("objectForKey:"), StrConst("k")])),
        vars=[value],
    )
    proposals = ReturnValueRule().apply(func)
    assert proposals == {"rax": "object"} and evidence(proposals)["rax"] == 'objc_msgSend "objectForKey:"'
    for target, args in (("objc_msgSend", [user("cls"), StrConst("alloc")]), ("objc_msgSend", [user("x")]),
                         ("objc_msgSend", [user("x"), Const(8)])):
        assert ReturnValueRule().apply(model(Assign(value, Call(target, args)), vars=[value])) == {}
    assert ReturnValueRule().name_for("objc_msgSend") is None
    method = model(Assign(value, Call("-[NSData dataWithContentsOfFile:]", [user("cls"), StrConst("x")])), vars=[value])
    assert ReturnValueRule().apply(method) == {"rax": "data"}
    assert "objc_msgSendSuper2" in OBJC_SEND_FUNCTIONS


def test_return_value_of_resolved_and_indirect_calls():
    proc, result = auto("rax_2"), auto("rax_3")
    func = model(
        Assign(proc, Call("dlsym", [Const(0), StrConst("malloc")])),
        Assign(result, Call("", [Const(16)], None, proc)),
        vars=[proc, result],
    )
    proposals = ReturnValueRule().apply(func)
    assert proposals["rax_3"] == "mem" and evidence(proposals)["rax_3"] == "return value of malloc"
    indirect = model(Assign(result, Call("*void* (size_t size)", [Const(1)])), vars=[result])
    assert ReturnValueRule().apply(indirect) == {}


def test_return_value_with_call_ret_and_evidence():
    fd = auto("eax")
    func = model(Call("socket", [Const(2), Const(1), Const(0)], fd), vars=[fd])
    proposals = ReturnValueRule().apply(func)
    assert proposals == {"eax": "sockfd"} and evidence(proposals)["eax"] == "return value of socket"


# ------------------------------------------------------- entry-point priority


def test_entry_point_parameter_beats_a_use_site_name():
    instance, reason = auto("arg1"), auto("arg2")
    func = model(Call("DisableThreadLibraryCalls", [instance]), params=[instance, reason], vars=[instance, reason], name="DllMain")
    custom = BUILTIN_SIGNATURES.layered([Signature("DisableThreadLibraryCalls", (Param("hLibModule"),))])
    result = RenameEngine(default_rules(custom)).run(func)
    assert result.mapping["arg1"] == "hinstDLL" and result.renames[0].rules == ("self_signature",)
    proposals = SelfSignatureRule().apply(func)
    assert evidence(proposals) == {"arg1": "parameter 1 of DllMain", "arg2": "parameter 2 of DllMain"}


# --------------------------------------------------------- structure members


def test_field_source_looks_through_index_and_deref():
    base = user("ctx")
    item, name, other, entry = auto("rax"), auto("rcx"), auto("rdx"), auto("rsi")
    func = model(
        Assign(item, BinOp("index", FieldAccess(base, "items", 8), Const(2))),
        Assign(name, UnaryOp("deref", UnaryOp("cast", FieldAccess(base, "ppName", 16)))),
        Assign(other, BinOp("index", base, Const(1))),
        Assign(entry, BinOp("index", FieldAccess(base, "field_20", 32), Const(0))),
        Assign(auto("rdi"), UnaryOp("deref", FieldAccess(base, "field_28", 40))),
        Assign(auto("r8"), UnaryOp("deref", base)),
        vars=[item, name, other, entry],
    )
    proposals = FieldSourceRule().apply(func)
    assert proposals == {"rax": "item", "rcx": "pName"}
    assert evidence(proposals) == {"rax": "element of member items", "rcx": "loaded through member ppName"}
    direct = FieldSourceRule().apply(model(Assign(item, FieldAccess(base, "hWnd", 0)), vars=[item]))
    assert evidence(direct) == {"rax": "loaded from member hWnd"}


def test_field_sink_names_stored_values():
    handle, timeout, unnamed = auto("rax_1"), auto("var_14"), auto("var_8")
    func = model(
        Assign(handle, Call("sub_401000")),
        BinOp("store", FieldAccess(user("ctx"), "hFile", 8), handle),
        BinOp("store", UnaryOp("cast", FieldAccess(user("cfg"), "m_timeout", 0)), UnaryOp("cast", timeout)),
        BinOp("store", FieldAccess(user("cfg"), "field_8", 8), unnamed),
        BinOp("store", UnaryOp("deref", user("p")), unnamed),
        BinOp("+", FieldAccess(user("cfg"), "size", 16), unnamed),
        BinOp("store", FieldAccess(user("cfg"), "size", 16), Const(5)),
        vars=[handle, timeout, unnamed],
    )
    proposals = FieldSinkRule().apply(func)
    assert proposals == {"rax_1": "hFile", "var_14": "timeout"}
    assert evidence(proposals)["rax_1"] == "stored in member hFile"
    # a load has priority over a store
    loaded = model(
        Assign(handle, FieldAccess(user("ctx"), "hSource", 0)),
        BinOp("store", FieldAccess(user("ctx"), "hTarget", 8), handle),
        vars=[handle],
    )
    assert RenameEngine(default_rules()).run(loaded).mapping == {"rax_1": "hSource"}
    assert RenameEngine(default_rules()).run(func).mapping == {"rax_1": "hFile", "var_14": "timeout"}


# ------------------------------------------- generic names are only fallbacks


def _run(*stmts, vars):
    return RenameEngine(default_rules()).run(model(*stmts, vars=vars))


def test_generic_parameter_name_of_a_cleanup_call_loses_to_the_return_name():
    handle = auto("rax_1")
    result = _run(Assign(handle, Call("CreateFileW", [StrConst("a.txt"), Const(0), Const(0), Const(0), Const(3), Const(0), Const(0)])),
                  Call("CloseHandle", [handle]), vars=[handle])
    assert result.mapping == {"rax_1": "hFile"}
    assert result.renames[0].rules == ("return_value",) and result.renames[0].evidence == ("return value of CreateFileW",)
    assert result.converged and not result.skipped


def test_malloc_free_and_virtualalloc_memcpy_keep_the_return_name():
    block, size = auto("rax"), user("n")
    assert _run(Assign(block, Call("malloc", [size])), Call("free", [block]), vars=[block]).mapping == {"rax": "mem"}
    region, source = auto("rax_1"), user("data_in")
    func = (Assign(region, Call("VirtualAlloc", [Const(0), Const(0x1000), Const(0x3000), Const(4)])),
            Call("memcpy", [region, source, Const(16)]))
    assert _run(*func, vars=[region]).mapping == {"rax_1": "mem"}
    # a heap block: HeapFree's lpMem is generic as well
    heap = auto("rax_2")
    assert _run(Assign(heap, Call("HeapAlloc", [user("hHeap"), Const(0), Const(32)])),
                Call("HeapFree", [user("hHeap"), Const(0), heap]), vars=[heap]).mapping == {"rax_2": "mem"}


def test_member_and_stored_names_beat_generic_parameter_names():
    loaded, stored = auto("rax_1"), auto("rax_2")
    result = _run(Assign(loaded, FieldAccess(user("ctx"), "hEvent", 0)), Call("CloseHandle", [loaded]),
                  Assign(stored, Call("sub_401000")), BinOp("store", FieldAccess(user("ctx"), "pBuffer", 8), stored),
                  Call("free", [stored]), vars=[loaded, stored])
    assert result.mapping == {"rax_1": "hEvent", "rax_2": "pBuffer"}


def test_generic_names_still_apply_when_nothing_better_is_known():
    handle, copy = auto("rax_1"), auto("var_20")
    alone = _run(Assign(handle, Call("sub_401000")), Call("CloseHandle", [handle]), vars=[handle])
    assert alone.mapping == {"rax_1": "hObject"} and alone.renames[0].rules == ("callee_param",)
    assert alone.renames[0].evidence == ("argument 1 (hObject) of CloseHandle",)
    # reaches copies in a later pass: the generic name is a name like any other once given
    chained = _run(Assign(handle, Call("sub_401000")), Assign(copy, handle), Call("CloseHandle", [copy]), vars=[handle, copy])
    assert chained.mapping == {"var_20": "hObject", "rax_1": "hObject_2"} and chained.converged
    # a specific parameter name from another call still beats the generic one
    specific = _run(Assign(handle, Call("sub_401000")), Call("ReadFile", [handle, Const(0), Const(0), Const(0), Const(0)]),
                    Call("CloseHandle", [handle]), vars=[handle])
    assert specific.mapping == {"rax_1": "hFile"} and specific.renames[0].rules == ("callee_param",)
    # and a specific parameter name keeps its priority over the return name
    read = auto("rax_3")
    first = _run(Assign(read, Call("CreateFileW", [StrConst("a")])), Call("ReadFile", [read]), vars=[read])
    assert first.mapping == {"rax_3": "hFile"} and first.renames[0].rules == ("callee_param",)


def test_second_run_keeps_the_names_of_the_first():
    handle = auto("rax_1")
    func = model(Assign(handle, Call("CreateFileW", [StrConst("a")])), Call("CloseHandle", [handle]), vars=[handle])
    first = RenameEngine(default_rules()).run(func)
    again = RenameEngine(default_rules()).run(first.apply(func, commit=False))
    assert again.mapping == {} and again.kept == ("hFile",)
    unknown = model(Assign(handle, Call("sub_401000")), Call("CloseHandle", [handle]), vars=[handle])
    named = RenameEngine(default_rules()).run(unknown)
    assert RenameEngine(default_rules()).run(named.apply(unknown, commit=False)).kept == ("hObject",)


class _Fixed:
    enabled = True

    def __init__(self, name, proposals):
        self.name = name
        self.proposals = proposals

    def apply(self, func):
        return {var: Proposal(*value) if isinstance(value, tuple) else value for var, value in self.proposals.items()}


def test_engine_holds_fallback_proposals_until_the_end_of_the_pass():
    a, b, c = auto("var_8"), auto("var_10"), user("mine")
    func = model(vars=[a, b, c])
    weak = _Fixed("weak", {"var_8": ("weak_a", ""), "var_10": Proposal("weak_b", "e", fallback=True),
                           "mine": Proposal("weak_c", fallback=True)})
    strong = _Fixed("strong", {"var_10": "strong_b"})
    second = _Fixed("second", {"var_10": Proposal("other_b", fallback=True), "nope": Proposal("weak_d", fallback=True)})
    result = RenameEngine([weak, second, strong]).run(func)
    assert result.mapping == {"var_8": "weak_a", "var_10": "strong_b"}  # the strong proposal of a later rule wins
    reasons = {(skip.var, skip.reason) for skip in result.skipped}
    assert ("mine", "variable was named by a person") in reasons and ("nope", "unknown variable") in reasons
    only_weak = RenameEngine([second, weak]).run(func)
    assert only_weak.mapping == {"var_8": "weak_a", "var_10": "other_b"}  # among fallbacks, rule order decides
    assert only_weak.renames[1].rules == ("second",) and only_weak.renames[1].evidence == ("",)
    assert Proposal("x").fallback is False and Proposal("x", fallback=1).fallback is True
    rejected = RenameEngine([_Fixed("weak", {"var_8": Proposal("rax_2", fallback=True)})]).run(func)
    assert rejected.mapping == {} and rejected.converged  # a held-back name is checked like any other
    assert [(skip.var, skip.wanted, skip.reason) for skip in rejected.skipped] == [("var_8", "rax_2", "name looks generated")]



class _AfterNamed:
    """Proposes ``wanted`` for ``var`` only once ``source`` lost its generated name (``before``: only until then)."""

    enabled = True

    def __init__(self, name, var, source, wanted, *, before=False):
        self.name, self.var, self.source, self.wanted, self.before = name, var, source, wanted, before

    def apply(self, func):
        named = func.lookup(self.source) is None
        return {self.var: self.wanted} if named != self.before else {}


def test_engine_holds_fallback_proposals_across_passes():
    a, b = auto("var_8"), auto("var_10")
    func = model(vars=[a, b])
    weak = _Fixed("weak", {"var_10": Proposal("weak_b", fallback=True)})
    first = _Fixed("first", {"var_8": "named_a"})
    later = _AfterNamed("later", "var_10", "var_8", "strong_b")  # names var_10 only in the pass after var_8 was named
    result = RenameEngine([later, weak, first]).run(func)
    assert result.mapping == {"var_8": "named_a", "var_10": "strong_b"} and result.converged
    assert result.renames[1].rules == ("later",)
    # with nothing better the fallback is applied after the first quiet pass
    alone = RenameEngine([weak, first]).run(func)
    assert alone.mapping == {"var_8": "named_a", "var_10": "weak_b"} and alone.converged and alone.passes == 3
    # the last allowed pass applies the held-back fallbacks even when it changed names
    short = RenameEngine([later, weak, first], max_passes=1).run(func)
    assert short.mapping == {"var_8": "named_a", "var_10": "weak_b"} and short.passes == 1 and not short.converged
    # a fallback a rule withdraws in a later pass is not applied
    withdrawn = RenameEngine([_AfterNamed("gone", "var_10", "var_8", Proposal("weak_b", fallback=True), before=True), first]).run(func)
    assert withdrawn.mapping == {"var_8": "named_a"} and withdrawn.converged


def test_generic_parameter_name_loses_to_a_name_found_in_a_later_pass():
    # memcpy returns its destination, which gets its name from the member only later in the first pass:
    # free's generic "ptr" must not be applied before the copy rule of the second pass names the result
    dest, block = auto("var_20"), auto("rax_1")
    result = _run(Assign(dest, FieldAccess(user("ctx"), "pBuffer", 8)), Assign(block, Call("memcpy", [dest, user("src"), Const(16)])),
                  Call("free", [block]), vars=[dest, block])
    assert result.mapping == {"var_20": "pBuffer", "rax_1": "pBuffer_2"} and result.converged
    assert result.renames[0].rules == ("field_source",) and result.renames[1].rules == ("return_value",)

# ------------------------------------------------------------- copies


def test_backward_copies_name_single_definition_sources():
    value, copy = auto("rax_1"), auto("var_20")
    func = model(
        Assign(value, Call("sub_401000")),
        Assign(copy, value),
        Call("ReadFile", [copy, Const(0), Const(0), Const(0), Const(0)]),
        vars=[value, copy],
    )
    assert RenameEngine(default_rules()).run(func).mapping == {"var_20": "hFile", "rax_1": "hFile_2"}
    assert RenameEngine(default_rules(copy_backward=False)).run(func).mapping == {"var_20": "hFile"}
    view = model(Assign(value, Call("sub_401000")), Assign(copy, value), vars=[value, user("var_20")],
                 renamed=())
    view = model(Assign(value, Call("sub_401000")), Assign(user("hFile"), value), vars=[value])
    proposals = CopyPropRule().apply(view)
    assert proposals == {"rax_1": "hFile"} and evidence(proposals)["rax_1"] == "copied to hFile"


def test_backward_copies_skip_reused_and_address_taken_sources():
    reg, copy = auto("rax"), auto("var_20")
    reused = model(
        Assign(reg, Call("sub_1")),
        Assign(user("hFile"), reg),
        Assign(reg, Call("sub_2")),
        vars=[reg],
    )
    assert CopyPropRule().apply(reused) == {}
    address_taken = model(Assign(reg, Call("sub_0")), Call("sub_1", [AddrOf(reg)]), Assign(user("hFile"), reg), vars=[reg])
    assert CopyPropRule().apply(address_taken) == {}
    out_parameter = model(Call("sub_1", [AddrOf(reg)]), Assign(user("hFile"), reg), vars=[reg])
    assert CopyPropRule().apply(out_parameter) == {"rax": "hFile"}  # written once, by sub_1
    param = auto("arg1")
    from_param = model(Assign(user("hFile"), param), params=[param], vars=[param])
    assert CopyPropRule().apply(from_param) == {"arg1": "hFile"}
    reassigned_param = model(Assign(param, Const(0)), Assign(user("hFile"), param), params=[param], vars=[param])
    assert CopyPropRule().apply(reassigned_param) == {}
    chain = model(Assign(copy, reg), Assign(user("count"), copy), vars=[reg, copy])
    assert CopyPropRule().apply(chain) == {"var_20": "count", "rax": "count"}
    unusable = model(Assign(user("名前"), reg), vars=[reg])
    assert CopyPropRule().apply(unusable) == {}  # the destination's name gives no ASCII name
    forward_first = model(Assign(copy, user("src_name")), Assign(user("dst_name"), copy), vars=[copy])
    assert CopyPropRule().apply(forward_first) == {"var_20": "src_name"}
    # one sweep follows one link of the chain; the engine's next pass continues it
    assert CopyPropRule(max_sweeps=1).apply(chain) == {"var_20": "count"}
    # "count" belongs to the person's variable; the engine's conflict suffix is not copied ("count_2_2")
    assert RenameEngine([CopyPropRule(max_sweeps=1)]).run(chain).mapping == {"var_20": "count_2", "rax": "count_3"}
    # a suffix that is part of a person's name is kept
    kept = model(Assign(copy, user("count_2")), vars=[copy])
    assert CopyPropRule().apply(kept) == {"var_20": "count_2"}


def test_copies_of_globals():
    a, b, c, d, e = auto("rax"), auto("rcx"), auto("rdx"), auto("rsi"), auto("rdi")
    func = model(
        Assign(a, GlobalRef("g_hInstance")),
        Assign(b, UnaryOp("deref", GlobalRef("__imp_stderr"))),
        Assign(c, AddrOf(GlobalRef("gConfig"))),
        Assign(d, GlobalRef("data_404000")),
        Assign(e, UnaryOp("cast", GlobalRef("__security_cookie"))),
        vars=[a, b, c, d, e],
    )
    proposals = CopyPropRule().apply(func)
    assert proposals == {"rax": "hInstance", "rcx": "stderr", "rdx": "Config", "rdi": "security_cookie"}
    assert evidence(proposals)["rax"] == "copy of global g_hInstance"
    # the global's own name is reserved, so a local copy of "stderr" gets a suffix
    result = RenameEngine(default_rules()).run(model(Assign(b, UnaryOp("deref", GlobalRef("stderr"))), vars=[b]))
    assert result.mapping == {"rcx": "stderr_2"}


def test_pointer_prefix_and_string_evidence():
    func = model(vars=[auto("buf", "char*")], renamed={"buf"})
    proposals = PointerPrefixRule().apply(func)
    assert proposals == {"buf": "p_buf"} and evidence(proposals) == {"buf": "pointer type char*"}
    x, y = auto("var_8"), auto("var_10")
    strings = StringConstRule().apply(model(
        Assign(x, StrConst("line\n" + "x" * 60)),
        Call("lstrcpyW", [y, StrConst('say "hi"')]),
        vars=[x, y],
    ))
    assert evidence(strings)["var_8"] == 'assigned "line\\n' + "x" * 32 + '..."'
    assert evidence(strings)["var_10"] == 'lstrcpyW copies "say \\"hi\\""'


@pytest.mark.parametrize(
    "target, args, name",
    [
        ("swprintf", ["DEST", Const(64), StrConst("Hello %s")], "str_hello"),
        ("_swprintf", ["DEST", StrConst("Hello %s")], "str_hello"),
        ("wmemcpy", ["DEST", StrConst("Hello")], "str_hello"),
        ("StringCchCopyNW", ["DEST", Const(8), StrConst("Hello"), Const(5)], "str_hello"),
        ("StringCbCopyExW", ["DEST", Const(8), StrConst("Hello"), Const(0), Const(0), Const(0)], "str_hello"),
        ("StringCchPrintfExW", ["DEST", Const(8), Const(0), Const(0), Const(0), StrConst("Hello %d")], "str_hello"),
        ("RtlStringCchCopyW", ["DEST", Const(8), StrConst("Hello")], "str_hello"),
        ("RtlStringCbPrintfW", ["DEST", Const(8), StrConst("Hello")], "str_hello"),
        ("RtlCreateUnicodeString", ["DEST", StrConst("\\Device\\Hello")], "str_device_hello"),
        ("RtlInitString", ["DEST", StrConst("Hello")], "str_hello"),
        ("_mbscpy", ["DEST", StrConst("Hello")], "str_hello"),
        ("__builtin_strcpy", ["DEST", StrConst("hello world")], "str_hello_world"),
        ("__builtin_wcscpy", ["DEST", StrConst("Hello")], "str_hello"),
        ("__builtin_memcpy", ["DEST", StrConst("Hello")], "str_hello"),
        ("__memcpy", ["DEST", StrConst("Hello")], "str_hello"),
    ],
)
def test_more_string_copy_functions(target, args, name):
    dest = auto("var_28")
    call = Call(target, [AddrOf(dest) if arg == "DEST" else arg for arg in args])
    assert StringConstRule().apply(model(call, vars=[dest])) == {"var_28": name}


def test_string_copy_table_entries_match_builtin_signatures():
    # where a copy function has a built-in prototype, the source argument is a string parameter
    for name, (dest, source) in STRING_COPY_FUNCTIONS.items():
        signature = BUILTIN_SIGNATURES.get(name)
        if signature is None:
            continue
        assert dest == 0 and source < len(signature.params) or signature.variadic, name
