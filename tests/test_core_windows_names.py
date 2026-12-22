"""Windows names: the Nt/Zw pair in lookups, kernel32's unsuffixed lstr* exports, the native, CNG, service,
OLE automation and shlwapi entries of the built-in list, and the kernel resolvers."""

from __future__ import annotations

import pytest

from quick_rename.core.builtin_signatures import BUILTIN_PROTOTYPES, BUILTIN_SIGNATURES
from quick_rename.core.engine import RenameEngine
from quick_rename.core.models import AddrOf, Assign, Call, Const, FuncModel, StrConst, Var
from quick_rename.core.rules import (
    RESOLVER_FUNCTIONS,
    STRING_COPY_FUNCTIONS,
    CalleeParamRule,
    ResolvedImportRule,
    ReturnValueRule,
    StringConstRule,
    default_rules,
    resolved_functions,
)
from quick_rename.core.signatures import Param, Signature, SignatureDB, candidate_keys, parse_signatures


def auto(name):
    return Var(name, True, None)


def model(*stmts, vars=(), params=()):
    return FuncModel("f", tuple(params), tuple(stmts), tuple(vars), "x86_64", frozenset())


# ------------------------------------------------------------------- Nt / Zw


@pytest.mark.parametrize(
    "callee, expected",
    [
        ("ZwCreateFile", ("ZwCreateFile", "NtCreateFile")),
        ("NtClose", ("NtClose", "ZwClose")),
        ("__imp_ZwReadFile", ("__imp_ZwReadFile", "ZwReadFile", "NtReadFile")),
        ("_ZwClose@4", ("_ZwClose@4", "ZwClose", "NtClose")),
        ("pfnZwQuerySystemInformation", ("pfnZwQuerySystemInformation", "ZwQuerySystemInformation", "NtQuerySystemInformation")),
        ("NtfsFsdCreate", ("NtfsFsdCreate",)),  # not a native pair: Nt followed by a lower-case letter
        ("Zwx", ("Zwx",)),
        ("Nt", ("Nt",)),
        ("Zw_Close", ("Zw_Close",)),
    ],
)
def test_native_routines_are_also_looked_up_under_their_other_entry_point(callee, expected):
    assert candidate_keys(callee) == expected


def test_the_exact_native_name_wins_over_its_pair():
    database = SignatureDB([
        Signature("ZwFrob", (Param("ZwSide"),)),
        Signature("NtFrob", (Param("NtSide"),)),
    ])
    assert database.lookup("ZwFrob").param_names == ("ZwSide",)
    assert database.lookup("NtFrob").param_names == ("NtSide",)
    only_nt = SignatureDB([Signature("NtFrob", (Param("NtSide"),))])
    assert only_nt.lookup("ZwFrob").param_names == ("NtSide",)
    # an upper layer that knows only the pair still wins over a parent that knows the exact name
    layered = SignatureDB([Signature("ZwFrob", (Param("parent"),))]).layered([Signature("NtFrob", (Param("file"),))])
    assert layered.lookup("ZwFrob").param_names == ("file",)


@pytest.mark.parametrize("callee", ["ZwCreateFile", "ZwReadFile", "ZwWriteFile", "ZwQuerySystemInformation",
                                    "ZwQueryInformationProcess", "ZwAllocateVirtualMemory", "NtOpenKey"])
def test_builtin_native_entries_serve_both_forms(callee):
    signature = BUILTIN_SIGNATURES.lookup(callee)
    assert signature is not None and signature.return_name == "status"
    assert ReturnValueRule().name_for(callee) == "status"


def test_driver_calls_through_zw_get_parameter_names():
    handle, status = auto("var_10"), auto("rax")
    func = model(Assign(status, Call("ZwCreateFile", [AddrOf(handle), Const(0), Const(0), Const(0)])),
                 vars=[handle, status])
    result = RenameEngine(default_rules()).run(func)
    assert result.mapping == {"var_10": "FileHandle", "rax": "status"}


# ------------------------------------------------------- unsuffixed aliases


@pytest.mark.parametrize(
    "callee, params, returned",
    [
        ("lstrlen", ("lpString",), "len"),
        ("lstrcmp", ("lpString1", "lpString2"), "cmp"),
        ("lstrcmpi", ("lpString1", "lpString2"), "cmp"),
        ("_strcmpi", ("string1", "string2"), "cmp"),
        ("stricmp", ("string1", "string2"), "cmp"),
        ("wcsicmp", ("string1", "string2"), "cmp"),
        ("fopen_s", ("pFile", "filename", "mode"), "err"),
        ("_wfopen_s", ("pFile", "filename", "mode"), "err"),
    ],
)
def test_unsuffixed_and_crt_aliases(callee, params, returned):
    signature = BUILTIN_SIGNATURES.lookup(callee)
    assert signature is not None and signature.param_names == params
    assert ReturnValueRule().name_for(callee) == returned


@pytest.mark.parametrize("callee", ["lstrcpy", "lstrcpyn", "lstrcat", "lstrcpyA"])
def test_unsuffixed_lstr_copies_return_their_destination(callee):
    signature = BUILTIN_SIGNATURES.lookup(callee)
    assert signature is not None and signature.returns_arg == 0 and signature.param_names[:2] == ("lpString1", "lpString2")
    assert ReturnValueRule().name_for(callee) is None  # never lstrcpy_result


@pytest.mark.parametrize("callee", ["lstrcpy", "lstrcpyn", "__imp_lstrcpy"])
def test_unsuffixed_lstrcpy_names_its_destination_after_the_string(callee):
    dest = auto("var_20")
    func = model(Call(callee, [AddrOf(dest), StrConst("config.ini")]), vars=[dest])
    assert StringConstRule().apply(func) == {"var_20": "str_config_ini"}
    assert {"lstrcpy", "lstrcpyn"} <= set(STRING_COPY_FUNCTIONS)


# ------------------------------------------------------- new Windows entries


@pytest.mark.parametrize(
    "callee, returned",
    [
        ("ZwCreateKey", "status"), ("ZwQueryValueKey", "status"), ("ZwSetValueKey", "status"),
        ("ZwQueryInformationFile", "status"), ("NtOpenProcess", "status"), ("ZwOpenProcess", "status"),
        ("NtCreateSection", "status"), ("ZwMapViewOfSection", "status"), ("ObReferenceObjectByHandle", "status"),
        ("IoAllocateMdl", "mdl"), ("MmMapLockedPagesSpecifyCache", "mappedAddress"),
        ("KeWaitForSingleObject", "status"), ("ExAllocatePool", "mem"),
        ("BCryptOpenAlgorithmProvider", "status"), ("BCryptGenRandom", "status"), ("BCryptEncrypt", "status"),
        ("BCryptDecrypt", "status"), ("BCryptImportKeyPair", "status"),
        ("StartServiceCtrlDispatcherW", "ok"), ("StartServiceCtrlDispatcherA", "ok"),
        ("RegisterServiceCtrlHandlerExW", "hServiceStatus"), ("SetServiceStatus", "ok"),
        ("SysAllocString", "bstr"), ("VariantClear", "hr"),
        ("PathFileExistsW", "exists"), ("PathFileExistsA", "exists"), ("StrStrIW", "found"),
        ("WinHttpReadData", "ok"),
    ],
)
def test_new_windows_entries_name_return_values(callee, returned):
    assert BUILTIN_SIGNATURES.lookup(callee) is not None
    assert ReturnValueRule().name_for(callee) == returned


@pytest.mark.parametrize("callee", ["ObfDereferenceObject", "KeInitializeEvent", "SysFreeString", "VariantInit"])
def test_new_entries_without_a_return_name(callee):
    signature = BUILTIN_SIGNATURES.lookup(callee)
    assert signature is not None and signature.return_name is None and signature.returns_arg is None


def test_path_combine_returns_its_destination():
    signature = BUILTIN_SIGNATURES.lookup("PathCombineW")
    assert signature.param_names == ("pszDest", "pszDir", "pszFile") and signature.returns_arg == 0


def test_new_entries_name_their_arguments():
    algorithm, buffer, size = auto("var_8"), auto("var_10"), auto("var_18")
    func = model(Call("BCryptGenRandom", [algorithm, AddrOf(buffer), size, Const(0)]), vars=[algorithm, buffer, size])
    proposals = CalleeParamRule().apply(func)
    assert proposals["var_8"] == "hAlgorithm" and proposals["var_18"] == "cbBuffer"


def test_the_builtin_list_has_no_duplicates_and_parses_strictly():
    result = parse_signatures(BUILTIN_PROTOTYPES, strict=True)
    names = [signature.name for signature in result.signatures]
    assert result.ok and len(names) == len(set(names)) == len(BUILTIN_SIGNATURES)


# ------------------------------------------------------------------ resolvers


@pytest.mark.parametrize(
    "resolver, args",
    [
        ("RtlFindExportedRoutineByName", lambda: [auto("var_40"), StrConst("PsGetProcessImageFileName")]),
        ("FltGetRoutineAddress", lambda: [StrConst("PsGetProcessImageFileName")]),
    ],
)
def test_kernel_resolvers_with_a_literal(resolver, args):
    routine = auto("rax")
    func = model(Assign(routine, Call(resolver, args())), vars=[routine])
    assert resolved_functions(func) == {"rax": ("PsGetProcessImageFileName", resolver)}
    assert ResolvedImportRule().apply(func) == {"rax": "pfnPsGetProcessImageFileName"}


def test_ndis_resolver_through_an_initialised_unicode_string():
    name, routine = auto("var_18"), auto("rax")
    func = model(
        Call("RtlInitUnicodeString", [AddrOf(name), StrConst("NdisMRegisterMiniportDriver")]),
        Assign(routine, Call("NdisGetRoutineAddress", [AddrOf(name)])),
        vars=[name, routine],
    )
    assert resolved_functions(func) == {"rax": ("NdisMRegisterMiniportDriver", "NdisGetRoutineAddress")}
    assert RESOLVER_FUNCTIONS["NdisGetRoutineAddress"] == (0, -1)
    assert RESOLVER_FUNCTIONS["FltGetRoutineAddress"] == (0, -1)
    assert RESOLVER_FUNCTIONS["RtlFindExportedRoutineByName"] == (1, -1)
