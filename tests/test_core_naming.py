"""Name construction helpers."""

from __future__ import annotations

import pytest

from quick_rename.core.naming import (
    NAME_MAX_LENGTH,
    RESERVED_WORDS,
    callee_base_name,
    clean_field_name,
    has_pointer_prefix,
    is_identifier,
    pointee_name,
    pointer_depth,
    sanitize_name,
    split_words,
    string_slug,
    strip_decorations,
    strip_verb_prefix,
    unique_name,
)

# ------------------------------------------------------------------ sanitize


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("lpFileName", "lpFileName"),
        ("hFile", "hFile"),
        ("/etc/fstab", "etc_fstab"),
        ("str_etc_fstab", "str_etc_fstab"),
        ("my var", "my_var"),
        ("a__b___c", "a_b_c"),
        ("__saved_rbp", "saved_rbp"),
        ("trailing__", "trailing"),
        ("1st", "_1st"),
        ("42", "_42"),
        ("_1", "_1"),
        ("café", "cafe"),
        ("Ｆｕｌｌ", "Full"),
        ("ﬁle", "file"),
        ("名前", ""),
        ("x名", "x"),
        ("cond:0", "cond_0"),
        ("$v0", "v0"),
        ("a\x00b", "a_b"),
        ("tab\there", "tab_here"),
        ("", ""),
        ("___", ""),
        ("!!!", ""),
        ("char", "char_"),
        ("int32_t", "int32_t_"),
        ("this", "this_"),
        ("new", "new_"),
        ("NULL", "NULL_"),
        ("Char", "Char"),
    ],
)
def test_sanitize_examples(raw, expected):
    assert sanitize_name(raw) == expected


@pytest.mark.parametrize("raw", [None, 5, 3.5, b"bytes", ["x"], object()])
def test_sanitize_rejects_non_strings(raw):
    assert sanitize_name(raw) == ""


def test_sanitize_length_limit():
    long = "a" * 100
    assert sanitize_name(long) == "a" * NAME_MAX_LENGTH
    assert sanitize_name("a" * 63 + "_b" + "c" * 10) == "a" * 63  # cut at the limit, trailing underscore dropped
    assert sanitize_name("abcdef", max_length=4) == "abcd"
    assert sanitize_name("abc", max_length=1) == ""
    assert sanitize_name("x" * 10_000) == "x" * NAME_MAX_LENGTH


def test_sanitized_names_are_stable_identifiers():
    for raw in ["lpFileName", "/etc/fstab", "char", "1st", "café", "a" * 200, "int"]:
        name = sanitize_name(raw)
        assert is_identifier(name)
        assert sanitize_name(name) == name
        assert name not in RESERVED_WORDS


def test_is_identifier():
    assert is_identifier("a_1") and is_identifier("_x")
    assert not is_identifier("1a") and not is_identifier("a-b") and not is_identifier("") and not is_identifier(None)
    assert not is_identifier("名")


# ---------------------------------------------------------------- unique_name


def test_unique_name_suffixes():
    taken = {"hFile", "hFile_2"}
    assert unique_name("count", taken.__contains__) == "count"
    assert unique_name("hFile", taken.__contains__) == "hFile_3"
    assert unique_name("char_", {"char_"}.__contains__) == "char_2"


def test_unique_name_keeps_the_length_limit():
    base = "x" * NAME_MAX_LENGTH
    name = unique_name(base, {base}.__contains__)
    assert name == "x" * (NAME_MAX_LENGTH - 2) + "_2" and len(name) == NAME_MAX_LENGTH
    taken = {base} | {"x" * (NAME_MAX_LENGTH - len(f"_{n}")) + f"_{n}" for n in range(2, 12)}
    name = unique_name(base, taken.__contains__)
    assert name == "x" * (NAME_MAX_LENGTH - 3) + "_12" and len(name) == NAME_MAX_LENGTH


def test_unique_name_refuses_generated_looking_names():
    looks_generated = lambda name: name.startswith("var_") or name == "rax"  # noqa: E731
    assert unique_name("rax", lambda name: False, looks_generated) is None
    assert unique_name("var", {"var"}.__contains__, looks_generated) is None  # var_2 would look generated
    assert unique_name("", lambda name: False) is None


def test_unique_name_gives_up_after_max_tries():
    assert unique_name("a", lambda name: True, max_tries=5) is None
    assert unique_name("a", lambda name: name != "a_6", max_tries=5) == "a_6"
    assert unique_name("a", lambda name: True, max_tries=0) is None


def test_unique_name_can_start_at_a_later_suffix():
    taken = {"hFile"}
    assert unique_name("hFile", taken.__contains__) == "hFile_2"
    assert unique_name("hFile", taken.__contains__, start=5) == "hFile_5"  # _2 to _4 are skipped unchecked
    assert unique_name("hFile", (taken | {"hFile_5"}).__contains__, start=5) == "hFile_6"
    assert unique_name("count", taken.__contains__, start=5) == "count"  # a free base needs no suffix
    assert unique_name("a", lambda name: name != "a_6", max_tries=5, start=6) == "a_6"
    assert unique_name("a", lambda name: True, max_tries=5, start=7) is None  # the limit does not move with start
    looks_generated = lambda name: name == "var_9"  # noqa: E731
    assert unique_name("var", {"var"}.__contains__, looks_generated, start=9) is None


# ------------------------------------------------------------- words, slugs


@pytest.mark.parametrize(
    "text, words",
    [
        ("GetHTTPHeader_v2", ["Get", "HTTP", "Header", "v2"]),
        ("CreateFileW", ["Create", "File", "W"]),
        ("System32", ["System32"]),
        ("x86_64", ["x86", "64"]),
        ("lpNumberOfBytesRead", ["lp", "Number", "Of", "Bytes", "Read"]),
        ("hello world!", ["hello", "world"]),
        ("", []),
        (None, []),
    ],
)
def test_split_words(text, words):
    assert split_words(text) == words


@pytest.mark.parametrize(
    "value, slug",
    [
        ("/etc/fstab", "etc_fstab"),
        ("/proc/self/maps", "proc_self_maps"),
        ("/usr/local/lib/libfoo.so.1", "lib_libfoo_so_1"),
        ("C:\\Windows\\System32\\cmd.exe", "windows_system32_cmd_exe"),
        ("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "windows_current_version_run"),
        ("http://example.com/a/b", "http_example_com_a"),
        ("Usage: %s <file>\n", "usage_file"),
        ("%s: error %d (%08x)\n", "error"),
        ("/proc/%d/maps", "proc_maps"),
        ("100%", "100"),
        ("100%% sure", "100_sure"),
        ("100% done", "100_one"),  # "% d" is a printf conversion (space flag)
        ("Hello, World", "hello_world"),
        ("CreateFileW failed", "create_file_w_failed"),
        ("%d", ""),
        ("", ""),
        ("\n\t", ""),
        ("日本語", "u" + __import__("hashlib").sha256("日本語".encode("utf-8")).hexdigest()[:6]),
        ("naïve café", "naive_cafe"),
    ],
)
def test_string_slug(value, slug):
    assert string_slug(value) == slug


def test_string_slug_limits():
    assert string_slug("one two three four five six") == "one_two_three_four"
    assert string_slug("one two three", max_words=2) == "one_two"
    assert string_slug("a" * 50) == "a" * 32
    assert string_slug("abcdefghij klmnopqrstuvwxyz abcdefghij") == "abcdefghij_klmnopqrstuvwxyz"
    assert string_slug("x", max_words=0) == "" and string_slug("x", max_length=0) == ""
    assert string_slug(None) == "" and string_slug(5) == ""
    assert len(string_slug("word " * 10_000)) <= 32


# ---------------------------------------------------------------- callees


@pytest.mark.parametrize(
    "name, stripped",
    [
        ("__imp_CreateFileW", "CreateFileW"),
        ("__imp__CreateFileW@28", "CreateFileW"),
        ("_imp__printf", "printf"),
        ("j_memcpy", "memcpy"),
        ("printf@@GLIBC_2.2.5", "printf"),
        ("memcpy@GLIBC_2.14", "memcpy"),
        ("puts@plt", "puts"),
        ("_CreateFileW@28", "CreateFileW"),
        ("@FastCall@8", "FastCall"),
        ("__isoc99_sscanf", "sscanf"),
        ("j_j_j_j_j_j_j_j_j_j_f", "j_j_f"),  # at most eight layers are removed
        (".printf", "printf"),
        ("plain", "plain"),
        ("  spaced  ", "spaced"),
        ("__imp_", "__imp_"),
        ("", ""),
        (None, ""),
    ],
)
def test_strip_decorations(name, stripped):
    assert strip_decorations(name) == stripped


@pytest.mark.parametrize(
    "target, base",
    [
        ("CreateFileW", "CreateFile"),
        ("__imp_CreateFileA", "CreateFile"),
        ("RegOpenKeyExW", "RegOpenKey"),
        ("GetModuleHandleW", "GetModuleHandle"),
        ("lstrlenW", "lstrlen"),
        ("VirtualAllocEx", "VirtualAllocEx"),
        ("_printf", "printf"),
        ("__libc_start_main", "libc_start_main"),
        ("std::vector<int>::push_back(int)", "push_back"),
        ("foo::bar", "bar"),
        ("(anonymous namespace)::helper", "helper"),
        ("parse_header", "parse_header"),
        ("SHOW", "SHOW"),
        ("GetDC", "GetDC"),
        ("printW", "printW"),
    ],
)
def test_callee_base_name(target, base):
    assert callee_base_name(target) == base


@pytest.mark.parametrize(
    "target",
    ["", None, 5, "sub_401000", "j_sub_401000", "FUN_00401000", "foo::~foo()", "operator new", "std::operator<<",
     "0x401000", "名前", "___"],
)
def test_callee_base_name_rejects_unknown_callees(target):
    assert callee_base_name(target) is None


@pytest.mark.parametrize(
    "name, stripped",
    [
        ("GetProcAddress", "ProcAddress"),
        ("GetLastError", "LastError"),
        ("CreateFile", "File"),
        ("OpenProcess", "Process"),
        ("AllocateAndInitializeSid", "AndInitializeSid"),
        ("getFoo", "Foo"),
        ("get_config", "config"),
        ("Get_Foo", "Foo"),
        ("ALLOC_BUFFER", "BUFFER"),
        ("open_file_v2", "file_v2"),
        ("GetHTTPHeader", "HTTPHeader"),
    ],
)
def test_strip_verb_prefix(name, stripped):
    assert strip_verb_prefix(name) == stripped


@pytest.mark.parametrize(
    "name",
    ["getenv", "opendir", "Getaway", "GetA", "Get2DPoint", "get_x", "get_2", "Create", "MapViewOfFile", "", None, "free"],
)
def test_strip_verb_prefix_leaves_other_names(name):
    assert strip_verb_prefix(name) is None


def test_strip_verb_prefix_custom_prefixes():
    assert strip_verb_prefix("LoadLibrary", ("load",)) == "Library"
    assert strip_verb_prefix("GetProcAddress", ("load",)) is None


# ----------------------------------------------------------------- pointers


@pytest.mark.parametrize(
    "type_hint, depth",
    [
        ("char*", 1),
        ("char**", 2),
        ("char const* const", 1),
        ("struct foo*", 1),
        ("void* __ptr64", 1),
        ("int32_t", 0),
        ("int32_t&", 0),
        ("char [16]", 0),
        ("char[0x10]", 0),
        ("char* [4]", 0),
        ("char (*)[10]", 1),
        ("void (*)(int32_t*)", 1),
        ("int32_t (**)(void)", 2),
        ("void* (*)(void*)", 1),
        ("int32_t (__stdcall*)(int32_t)", 1),
        ("LPCWSTR", 1),
        ("LPSTR", 1),
        ("PVOID", 1),
        ("PPVOID", 2),
        ("PCHAR", 1),
        ("PCSTR", 1),
        ("const LPCWSTR", 1),
        ("PPOINT", 1),
        ("PPPPPPVOID", 0),
        ("PPPPVOID", 4),
        ("POINT", 0),
        ("PROCESS_INFORMATION", 0),
        ("HANDLE", 0),
        ("uint64_t", 0),
        ("unsigned int", 0),
        ("", 0),
        (None, 0),
        (5, 0),
        ("((((", 0),
        (")))*", 1),
    ],
)
def test_pointer_depth(type_hint, depth):
    assert pointer_depth(type_hint) == depth


@pytest.mark.parametrize("name", ["pBuffer", "ppvObject", "lpFileName", "pszName", "lpszName", "hFile", "hwndMain", "phkResult",
                                  "p_buf", "pp_list", "ptr", "ptr_data", "lp_name", "buf_ptr", "dataPtr", "p", "pp"])
def test_has_pointer_prefix(name):
    assert has_pointer_prefix(name)


@pytest.mark.parametrize("name", ["path", "pathName", "buffer", "count", "hello", "phrase", "pid", "", None, "pointer"])
def test_has_no_pointer_prefix(name):
    assert not has_pointer_prefix(name)


@pytest.mark.parametrize(
    "param, name",
    [
        ("lpNumberOfBytesRead", "NumberOfBytesRead"),
        ("lpdwDisposition", "dwDisposition"),
        ("lpszName", "szName"),
        ("pdwSize", "dwSize"),
        ("pBuffer", "Buffer"),
        ("ppvObject", "pvObject"),
        ("phkResult", "hkResult"),
        ("pcbData", "cbData"),
        ("pulBytes", "ulBytes"),
        ("p_len", "len"),
        ("ptr_size", "size"),
        ("pp_list", "p_list"),
        ("size_ptr", "size"),
        ("count_p", "count"),
        ("addrlen", "addrlen"),
        ("pathName", "pathName"),
        ("hFile", "hFile"),
        ("p_", "p_"),
        (None, ""),
    ],
)
def test_pointee_name(param, name):
    assert pointee_name(param) == name


@pytest.mark.parametrize(
    "field, name",
    [("hWnd", "hWnd"), ("m_count", "count"), ("m_x", "m_x"), ("__flags", "flags"), ("next", "next"), ("ab", "ab")],
)
def test_clean_field_name(field, name):
    assert clean_field_name(field) == name


@pytest.mark.parametrize("field", ["field_8", "__offset(0x8).q", "_4", "x", "", None, "名", "m_"])
def test_clean_field_name_rejects(field):
    assert clean_field_name(field) is None
