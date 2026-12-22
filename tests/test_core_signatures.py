"""Signature model, database lookups, the C prototype parser and writer, and the built-in list."""

from __future__ import annotations

import codecs
import os
import time

import pytest

from quick_rename.core import signatures as sigmod
from quick_rename.core.builtin_signatures import BUILTIN_PROTOTYPES, BUILTIN_SIGNATURES
from quick_rename.core.errors import ModelError, ParseError
from quick_rename.core.signatures import (
    MAX_PARAMS,
    Param,
    ParseIssue,
    Signature,
    SignatureDB,
    candidate_keys,
    format_signature,
    format_signatures,
    parse_signatures,
)


def sig(name, *params, variadic=False, return_name=None, return_type="int"):
    return Signature(name, tuple(Param(p, f"int {p}" if p else "int") for p in params), variadic, return_type, return_name)


def parse_one(text):
    result = parse_signatures(text, strict=True)
    assert len(result.signatures) == 1, result
    return result.signatures[0]


# --------------------------------------------------------------- data model


def test_param_and_signature_validation():
    assert Param().name is None and Param("x", "int x").decl == "int x"
    for bad in ("1x", "a b", "", "名"):
        with pytest.raises(ModelError):
            Param(bad)
    with pytest.raises(ModelError):
        Param("x" * 300)
    with pytest.raises(ModelError):
        Param("x", 5)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Param("x", "d" * 2000)
    with pytest.raises(ModelError):
        Signature("")
    with pytest.raises(ModelError):
        Signature("   ")
    with pytest.raises(ModelError):
        Signature("bad\nname")
    with pytest.raises(ModelError):
        Signature("x" * 300)
    with pytest.raises(ModelError):
        Signature("f", "abc")  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Signature("f", ("x",))  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Signature("f", tuple(Param() for _ in range(MAX_PARAMS + 1)))
    with pytest.raises(ModelError):
        Signature("f", variadic=1)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Signature("f", return_type=None)  # type: ignore[arg-type]
    for bad in ("int", "1x", "a" * 65, "x y"):
        with pytest.raises(ModelError):
            Signature("f", return_name=bad)
    signature = Signature("operator new", [Param("size")])
    assert signature.params == (Param("size"),) and signature.param_names == ("size",)


@pytest.mark.parametrize(
    "callee, keys",
    [
        ("CreateFileA", ("CreateFileA", "CreateFile", "CreateFileW")),
        ("__imp_CreateFileW", ("__imp_CreateFileW", "CreateFileW", "CreateFile", "CreateFileA")),
        ("_printf", ("_printf", "printf")),
        ("__printf_chk", ("__printf_chk",)),
        ("printf@plt", ("printf@plt", "printf")),
        ("lstrlenW", ("lstrlenW", "lstrlen", "lstrlenA")),
        ("SHOW", ("SHOW",)),
        ("", ()),
        ("   ", ()),
        (None, ()),
    ],
)
def test_candidate_keys(callee, keys):
    assert candidate_keys(callee) == keys


def test_database_lookup_and_layers():
    base = SignatureDB([sig("CreateFileW", "lpFileName", return_name="hFile"), sig("read", "fd", "buf", "count")])
    assert base.get("CreateFileW").return_name == "hFile"
    assert base.get("CreateFileA") is None and base.lookup("CreateFileA").name == "CreateFileW"
    assert base.lookup("__imp__CreateFileW@28").name == "CreateFileW"
    assert base.lookup("_read").name == "read" and base.lookup("read@GLIBC_2.2.5").name == "read"
    assert base.lookup("unknown") is None and base.lookup(None) is None and base.get(5) is None
    layer = base.layered([sig("CreateFileW", "path"), sig("extra", "x")])
    inherited = layer.get("CreateFileW")
    assert inherited.param_names == ("path",) and inherited.return_name == "hFile"
    override = base.layered([sig("CreateFileW", "path", return_name="handle")])
    assert override.get("CreateFileW").return_name == "handle"
    assert layer.get("read").param_names == ("fd", "buf", "count")
    assert layer.names() == ["CreateFileW", "extra", "read"] and len(layer) == 3
    assert [signature.name for signature in layer] == ["CreateFileW", "extra", "read"]
    assert "extra" in layer and "extra" not in base and "nope" not in layer
    assert layer.parent is base and set(layer.own) == {"CreateFileW", "extra"}
    assert layer.depth == 2 and base.depth == 1
    assert "2 layer" in repr(layer)
    duplicate = SignatureDB([sig("f", "a"), sig("f", "b")])
    assert duplicate.get("f").param_names == ("b",)  # later entries win


def test_lookup_tries_every_name_in_a_layer_before_its_parent():
    builtin = SignatureDB([sig("fopen", "pathname", "mode", return_name="fp"),
                           sig("CreateFileW", "lpFileName", return_name="hFile")])
    types = builtin.layered([sig("_fopen", "my_path", "m"), sig("_CreateFileW@28", "my_name"),
                             sig("__imp_CreateFileW", "my_name"), sig("j_fopen", "my_path")])
    top = types.layered([sig("fopen", "from_file", "mode"), sig("CreateFileW", "from_file_w")])
    for callee in ("fopen", "_fopen", "j_fopen", "__imp_fopen", "fopen@GLIBC_2.2.5"):
        found = top.lookup(callee)
        assert found.param_names == ("from_file", "mode") and found.return_name == "fp", callee  # return name inherited
    for callee in ("CreateFileW", "_CreateFileW@28", "__imp_CreateFileW", "CreateFileA", "pfnCreateFileW"):
        found = top.lookup(callee)
        assert found.param_names == ("from_file_w",) and found.return_name == "hFile", callee
    # without the file, the decorated name Binary Ninja's types use still beats the built-in plain name
    assert types.lookup("_fopen").param_names == ("my_path", "m") and types.lookup("_fopen").return_name == "fp"
    assert types.lookup("_CreateFileW@28").return_name == "hFile"
    assert types.lookup("fopen").param_names == ("pathname", "mode")  # an exact name in a lower layer
    # inside one layer the most specific name still wins
    both = SignatureDB([sig("fopen", "plain"), sig("_fopen", "decorated")])
    assert both.lookup("_fopen").param_names == ("decorated",) and both.lookup("j__fopen").param_names == ("decorated",)
    assert top.lookup("") is None and top.lookup(None) is None and top.lookup("nothing_like_it") is None


def test_lookup_inherits_returned_argument_through_decorated_names():
    builtin = SignatureDB([Signature("strcpy", (Param("dest"), Param("src")), returns_arg=0)])
    top = builtin.layered([sig("_strcpy", "to", "from_")])
    found = top.lookup("_strcpy")
    assert found.param_names == ("to", "from_") and found.returns_arg == 0
    short = builtin.layered([sig("strcpy")])  # no parameter to return: nothing inherited
    assert short.lookup("j_strcpy").returns_arg is None
    plain = SignatureDB([sig("f", "a")]).layered([sig("_f", "b")])
    assert plain.lookup("_f").return_name is None and plain.lookup("_f").returns_arg is None


def test_database_validation(monkeypatch):
    with pytest.raises(ModelError):
        SignatureDB(["not a signature"])  # type: ignore[list-item]
    with pytest.raises(ModelError):
        SignatureDB(parent="nope")  # type: ignore[arg-type]
    database = SignatureDB()
    for _ in range(sigmod.MAX_LAYERS - 1):
        database = database.layered([])
    with pytest.raises(ModelError):
        database.layered([])
    monkeypatch.setattr(sigmod, "MAX_SIGNATURES", 2)
    with pytest.raises(ModelError):
        SignatureDB([sig("a"), sig("b"), sig("c")])


# ------------------------------------------------------------------- parser


@pytest.mark.parametrize(
    "text, name, params, variadic, return_type, return_name",
    [
        ("int f(void);", "f", (), False, "int", None),
        ("int f();", "f", (), False, "int", None),
        ("f(int x);", "f", ("x",), False, "", None),
        ("int printf(const char *format, ...);", "printf", ("format",), True, "int", None),
        ("int f(...);", "f", (), True, "int", None),
        ("int f(int, char *name, unsigned);", "f", (None, "name", None), False, "int", None),
        ("int f(HANDLE, HANDLE h, struct stat *, struct stat *st);", "f", (None, "h", None, "st"), False, "int", None),
        ("int f(char *argv[], int fds[2], char buf[MAX_PATH]);", "f", ("argv", "fds", "buf"), False, "int", None),
        ("int f(void (*handler)(int), int (*)(void));", "f", ("handler", None), False, "int", None),
        ("int f(void (__stdcall *pfn)(int), unsigned (CALLBACK *cb)(void *));", "f", ("pfn", "cb"), False, "int", None),
        ("void (*signal(int sig, void (*func)(int)))(int);", "signal", ("sig", "func"), False, "void (*)(int)", None),
        ("sighandler_t (*foo(int a))(int);", "foo", ("a",), False, "sighandler_t (*)(int)", None),
        ("const char *const f(const char *const s);", "f", ("s",), False, "const char *const", None),
        ("int f(int x = 5, char c = 'a');", "f", ("x", "c"), False, "int", None),
        ("std::string ns::Klass::method(const std::vector<int> &v, std::map<int, int> m);", "ns::Klass::method", ("v", "m"), False, "std::string", None),
        ("int ::global(int g);", "global", ("g",), False, "int", None),
        ("void *malloc(size_t size) -> mem;", "malloc", ("size",), False, "void *", "mem"),
        ("auto f(int x) -> int;", "f", ("x",), False, "auto", None),
        ("auto f(int x) -> std::vector<int>;", "f", ("x",), False, "auto", None),
        ("int f(int x) const noexcept;", "f", ("x",), False, "int const", None),
        ("int f(IN HANDLE hFile, OUT LPVOID lpBuffer OPTIONAL);", "f", ("hFile", "lpBuffer"), False, "int", None),
        ("int f(register int r, volatile int *v, int *restrict p);", "f", ("r", "v", "p"), False, "int", None),
        ("int f(enum mode m, union u uu);", "f", ("m", "uu"), False, "int", None),
        ("extern \"C\" int f(int x);", "f", ("x",), False, "extern int", None),
        ("int f(Args... args);", "f", ("args",), False, "int", None),
        ("int f(int (x));", "f", (None,), False, "int", None),
        ("int f(void (*(*handler)(int))(char), int (*(*table)[4])(void));", "f", ("handler", "table"), False, "int", None),
        ("int $odd(int a$);", "$odd", (None,), False, "int", None),
    ],
)
def test_parse_prototypes(text, name, params, variadic, return_type, return_name):
    signature = parse_one(text)
    assert signature.name == name
    assert signature.param_names == params
    assert signature.variadic is variadic
    assert signature.return_type == return_type
    assert signature.return_name == return_name


def test_parse_attributes_and_annotations():
    signature = parse_one(
        "__declspec(dllimport) _Success_(return != FALSE) BOOL WINAPI ReadFile("
        "_In_ HANDLE hFile, _Out_writes_bytes_to_opt_(nNumberOfBytesToRead, *lpNumberOfBytesRead) LPVOID lpBuffer, "
        "_In_ DWORD nNumberOfBytesToRead, __out_opt LPDWORD lpNumberOfBytesRead, __inout LPOVERLAPPED lpOverlapped) "
        "__attribute__((nonnull(1))) [[nodiscard]];"
    )
    assert signature.name == "ReadFile"
    assert signature.param_names == ("hFile", "lpBuffer", "nNumberOfBytesToRead", "lpNumberOfBytesRead", "lpOverlapped")
    assert signature.return_type == "BOOL WINAPI"
    assert parse_one("__int64 f(__int64 value);").param_names == ("value",)
    assert parse_one("int f(int x) __asm__(\"_f\");").param_names == ("x",)


def test_parse_skips_everything_that_is_not_a_prototype():
    text = """
    #include <stdio.h>
    #define MAX(a, b) \\
        ((a) > (b) ? (a) : (b))
    # pragma once
    typedef int (*callback_t)(int value);
    typedef struct point { int x; int y; } point_t;
    struct ops { int (*open)(const char *path); int (*close)(int fd); };
    extern int errno;
    using alias = int;
    template <typename T> T identity(T t);
    namespace outer { int inner(int depth); }
    extern "C" {
    int in_block(int a);
    }
    static int helper(int a, char *b) { if (a) { return call(b); } return 0; }
    int after(int z); // trailing comment
    /* a block
       comment */ int last(int w);
    """
    result = parse_signatures(text, strict=True)
    assert [signature.name for signature in result.signatures] == ["inner", "in_block", "helper", "after", "last"]
    assert result.errors == () and result.error_count == 0 and result.ok
    assert result.ignored >= 4
    assert result.database().get("helper").param_names == ("a", "b")


@pytest.mark.parametrize(
    "text, line, column, message",
    [
        ("int f(int x;", 1, 6, "unclosed '('"),
        ("int f(int x));", 1, 13, "unmatched ')'"),
        ("int f(int, , int);", 1, 6, "empty parameter"),
        ("int f(int a,);", 1, 6, "empty parameter"),
        ("int f(..., int a);", 1, 7, "'...' must be the last parameter"),
        ("int f(int 5);", 1, 11, "unexpected '5' in a parameter"),
        ("int f(\"str\");", 1, 7, "unexpected '\"str\"' in a parameter"),
        ("int f(int x : 3);", 1, 13, "unexpected ':' in a parameter"),
        ("\nint q(@);", 2, 7, "unexpected character '@'"),
        ("int f(int x) \"open;", 1, 14, "unterminated string"),
        ("int f(int x) /* open", 1, 14, "unterminated comment"),
        ("int f(" + "(" * 40 + ");", 1, 0, "brackets nest deeper"),
    ],
)
def test_parse_errors_are_located(text, line, column, message):
    lenient = parse_signatures(text)
    with pytest.raises(ParseError) as info:
        parse_signatures(text, strict=True)
    assert lenient.error_count == 1 and lenient.signatures == ()
    issue = lenient.errors[0]
    assert issue.line == line and message in issue.message
    if column:
        assert issue.column == column
    assert info.value.line == line and message in info.value.message
    assert str(issue).startswith(f"line {line}, column")


def test_statements_without_a_function_name_are_ignored():
    result = parse_signatures("int 9f(int x); int (*fp)(int); x = 5;", strict=True)
    assert result.signatures == () and result.ignored == 3 and result.ok


def test_unterminated_comment_after_a_prototype():
    result = parse_signatures("int f(int x); /* open")
    assert [signature.name for signature in result.signatures] == ["f"] and result.error_count == 1
    with pytest.raises(ParseError, match="unterminated comment"):
        parse_signatures("int f(int x); /* open", strict=True)


def test_lenient_mode_keeps_the_good_prototypes():
    result = parse_signatures("int good(int a);\nint bad(int a;\nint fine(char *s);\nint q(@);\n")
    assert [signature.name for signature in result.signatures] == ["good", "fine"]
    assert result.error_count == 2 and not result.ok
    assert [issue.line for issue in result.errors] == [2, 4]


def test_too_long_identifiers_and_statements(monkeypatch):
    result = parse_signatures("int f(int " + "x" * 300 + ");")
    assert result.error_count == 1 and "identifier too long" in result.errors[0].message
    monkeypatch.setattr(sigmod, "MAX_STATEMENT_TOKENS", 10)
    result = parse_signatures("int f(int a, int b, int c, int d);")
    assert result.error_count == 1 and "longer than 10 tokens" in result.errors[0].message


def test_oversized_parts_of_a_prototype():
    long_param = "int " + "const " * 200 + "x"
    result = parse_signatures(f"int f({long_param});")
    assert result.error_count == 1 and "parameter declaration is too long" in result.errors[0].message
    long_return = "const " * 200 + "int f(int x);"
    result = parse_signatures(long_return)
    assert result.error_count == 1 and "return type is too long" in result.errors[0].message
    long_name = "a" * 200 + "::" + "b" * 200
    result = parse_signatures(f"int {long_name}(int x);")
    assert result.error_count == 1 and "too long" in result.errors[0].message


def test_parameter_and_prototype_limits(monkeypatch):
    many = ", ".join(f"int p{index}" for index in range(MAX_PARAMS + 1))
    result = parse_signatures(f"int f({many});")
    assert result.error_count == 1 and "more than" in result.errors[0].message
    monkeypatch.setattr(sigmod, "MAX_SIGNATURES", 2)
    result = parse_signatures("int a(int x); int b(int x); int c(int x); int d(int x);")
    assert len(result.signatures) == 2 and result.error_count == 1
    with pytest.raises(ParseError, match="more than 2 prototypes"):
        parse_signatures("int a(int x); int b(int x); int c(int x);", strict=True)


def test_error_list_is_capped(monkeypatch):
    monkeypatch.setattr(sigmod, "MAX_ERRORS", 3)
    result = parse_signatures("int f(;\n" * 10)
    assert result.error_count == 10 and len(result.errors) == 3


def test_token_limit(monkeypatch):
    monkeypatch.setattr(sigmod, "MAX_TOKENS", 50)
    with pytest.raises(ParseError, match="tokens"):
        parse_signatures("int f(int x);" * 20, strict=True)
    # lenient mode keeps the prototypes that ended before the limit (7 tokens each: 7 * 7 = 49 <= 50)
    text = "".join(f"int f{index}(int x);" for index in range(20))
    result = parse_signatures(text)
    assert [signature.name for signature in result.signatures] == [f"f{index}" for index in range(7)]
    assert result.error_count == 1 and len(result.errors) == 1
    assert "rest of the file was not read" in result.errors[0].message and "50 tokens" in result.errors[0].message
    # the statement the limit cuts does not become a prototype, even when only its ";" is missing:
    # 54 tokens stop reading right after the ")" of f7 (49 + 6 = 55 tokens read)
    monkeypatch.setattr(sigmod, "MAX_TOKENS", 54)
    cut = parse_signatures(text)
    assert [signature.name for signature in cut.signatures] == [f"f{index}" for index in range(7)]
    assert cut.error_count == 1


def test_unterminated_strings_with_continuations_parse_in_linear_time():
    # backslash, quote, backslash, newline: every quote is escaped, so each literal runs on over the
    # continued lines; the literal length bound keeps the tokenizer linear (an algorithmic bound, not a benchmark)
    text = ('\\"\\\n' * 262144) + "\n;\nint f(int x);\nint g(int y @);\n"
    assert len(text) > 1024 * 1024
    start = time.perf_counter()
    result = parse_signatures(text)
    elapsed = time.perf_counter() - start
    if os.environ.get("QUICK_RENAME_PERF"):
        assert elapsed < 30
    assert "f" in [signature.name for signature in result.signatures]
    issue = result.errors[-1]
    assert issue.line == 262144 + 4 and "'@'" in issue.message  # the line count includes the continuations


def test_string_literals_are_bounded():
    result = parse_signatures('int f(int x) "' + "a" * 5000 + '";\n;\nint g(int y);\n')
    assert result.errors[0].line == 1 and result.errors[0].message == "unterminated string"
    assert [signature.name for signature in result.signatures] == ["g"]
    assert sigmod.MAX_STRING_LITERAL == 4096
    within = parse_signatures('extern "' + "a" * 4000 + '" int h(int z);', strict=True)
    assert [signature.name for signature in within.signatures] == ["h"]
    start = time.perf_counter()
    assert parse_signatures('"' + "a" * (4 * 1024 * 1024)).errors[0].message == "unterminated string"
    elapsed = time.perf_counter() - start
    if os.environ.get("QUICK_RENAME_PERF"):
        assert elapsed < 30


def test_input_size_and_encodings(monkeypatch):
    text = "int f(int x);\n"
    for data in (
        text.encode("utf-8"),
        codecs.BOM_UTF8 + text.encode("utf-8"),
        codecs.BOM_UTF16_LE + text.encode("utf-16-le"),
        codecs.BOM_UTF16_BE + text.encode("utf-16-be"),
        codecs.BOM_UTF32_LE + text.encode("utf-32-le"),
        bytearray(text.encode("utf-8")),
    ):
        assert parse_signatures(data).signatures[0].name == "f"
    bad = b"int f(int x);\nint g(int \xff);\n"
    lenient = parse_signatures(bad)
    assert [signature.name for signature in lenient.signatures] == ["f"] and lenient.error_count == 1
    with pytest.raises(ParseError):
        parse_signatures(bad, strict=True)
    monkeypatch.setattr(sigmod, "MAX_SIGNATURE_FILE_BYTES", 10)
    with pytest.raises(ParseError):
        parse_signatures(text)


def test_line_numbers_follow_multiline_tokens():
    text = 'int a(int x); /* one\ntwo */ int b(int y);\nchar *s = "multi\\\nline"; int c(int z @);'
    result = parse_signatures(text)
    assert [signature.name for signature in result.signatures] == ["a", "b"]
    assert result.errors[0].line == 4


# ------------------------------------------------------------------- writer


def test_format_signature_examples():
    assert format_signature(parse_one("int f(void);")) == "int f(void);"
    assert format_signature(parse_one("f(...);")) == "f(...);"
    assert format_signature(parse_one("char*strcpy(char*dest,const char*src);")) == "char *strcpy(char *dest, const char *src);"
    assert format_signature(parse_one("void *malloc(size_t size)->mem;")) == "void *malloc(size_t size) -> mem;"
    assert format_signature(parse_one("void (*signal(int sig, void (*func)(int)))(int);")) == (
        "void (*)(int) signal(int sig, void (*func)(int));"
    )


def test_format_signature_synthesises_what_it_cannot_write():
    signature = Signature(
        "f",
        (Param("a", ""), Param(None, ""), Param("b", "int c"), Param("d", "int d; int e"), Param("e", "int x, int e")),
        False,
        "struct { int x; }",
        None,
    )
    assert format_signature(signature) == "int f(int a, int, int b, int d, int e);"
    odd = Signature("g", (Param("a", "int (a"), Param("b", "int 5 b"), Param(None, "int 5")))
    assert format_signature(odd) == "g(int a, int b, int);"
    assert format_signature(Signature("operator new", (Param("size", "size_t size"),))) is None
    assert format_signature(Signature("int", ())) is None
    assert format_signature(Signature("f", (), False, "FOO(x)")) == "int f(void);"
    assert format_signature(Signature("f", (), False, "char*")) == "char *f(void);"
    reparsed = parse_signatures(format_signatures([signature]), strict=True).signatures[0]
    assert reparsed.param_names == ("a", None, "b", "d", "e")


def test_format_signatures_is_sorted_and_reads_back():
    signatures = [sig("zeta", "a"), sig("alpha", "b", variadic=True, return_name="res")]
    text = format_signatures(signatures)
    assert text.startswith("# Quick Rename signature file.")
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert lines == ["int alpha(int b, ...) -> res;", "int zeta(int a);"]
    assert format_signatures(signatures, header=False).splitlines() == lines
    assert format_signatures([Signature("operator new", (Param("size"),))], header=False) == "\n"
    assert parse_signatures(text, strict=True).signatures == tuple(sorted(signatures, key=lambda s: s.name))


# ----------------------------------------------------------------- built-in


def test_builtin_list_parses_strictly_and_round_trips():
    result = parse_signatures(BUILTIN_PROTOTYPES, strict=True)
    assert result.ok and len(result.signatures) == len(BUILTIN_SIGNATURES) > 500
    again = parse_signatures(format_signatures(BUILTIN_SIGNATURES), strict=True).database()
    assert again.names() == BUILTIN_SIGNATURES.names()
    for name in BUILTIN_SIGNATURES.names():
        assert again.get(name) == BUILTIN_SIGNATURES.get(name), name


# Known answers: parameter names from the Microsoft Win32 API reference,
# the Linux man-pages project and the Linux Standard Base.
KNOWN = {
    "CreateFileW": ("lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes",
                    "dwCreationDisposition", "dwFlagsAndAttributes", "hTemplateFile"),
    "ReadFile": ("hFile", "lpBuffer", "nNumberOfBytesToRead", "lpNumberOfBytesRead", "lpOverlapped"),
    "WriteFile": ("hFile", "lpBuffer", "nNumberOfBytesToWrite", "lpNumberOfBytesWritten", "lpOverlapped"),
    "VirtualAlloc": ("lpAddress", "dwSize", "flAllocationType", "flProtect"),
    "VirtualProtect": ("lpAddress", "dwSize", "flNewProtect", "lpflOldProtect"),
    "GetProcAddress": ("hModule", "lpProcName"),
    "LoadLibraryW": ("lpLibFileName",),
    "CreateRemoteThread": ("hProcess", "lpThreadAttributes", "dwStackSize", "lpStartAddress", "lpParameter",
                           "dwCreationFlags", "lpThreadId"),
    "WriteProcessMemory": ("hProcess", "lpBaseAddress", "lpBuffer", "nSize", "lpNumberOfBytesWritten"),
    "RegOpenKeyExW": ("hKey", "lpSubKey", "ulOptions", "samDesired", "phkResult"),
    "MessageBoxW": ("hWnd", "lpText", "lpCaption", "uType"),
    "WinMain": ("hInstance", "hPrevInstance", "lpCmdLine", "nShowCmd"),
    "DllMain": ("hinstDLL", "fdwReason", "lpvReserved"),
    "read": ("fd", "buf", "count"),
    "write": ("fd", "buf", "count"),
    "open": ("pathname", "flags"),
    "socket": ("domain", "type", "protocol"),
    "connect": ("sockfd", "addr", "addrlen"),
    "recv": ("sockfd", "buf", "len", "flags"),
    "fopen": ("pathname", "mode"),
    "fread": ("ptr", "size", "nmemb", "stream"),
    "memcpy": ("dest", "src", "n"),
    "strcmp": ("s1", "s2"),
    "execve": ("pathname", "argv", "envp"),
    "mmap": ("addr", "length", "prot", "flags", "fd", "offset"),
    "dlsym": ("handle", "symbol"),
    "pthread_create": ("thread", "attr", "start_routine", "arg"),
    "__memcpy_chk": ("dest", "src", "len", "destlen"),
    "main": ("argc", "argv", "envp"),
}


@pytest.mark.parametrize("name", sorted(KNOWN))
def test_builtin_known_answers(name):
    assert BUILTIN_SIGNATURES.get(name).param_names == KNOWN[name]


def test_builtin_variadic_and_return_names():
    assert BUILTIN_SIGNATURES.get("printf").variadic and BUILTIN_SIGNATURES.get("open").variadic
    assert not BUILTIN_SIGNATURES.get("read").variadic
    returns = {name: BUILTIN_SIGNATURES.get(name).return_name for name in ("malloc", "fopen", "CreateFileW", "socket", "strlen", "GetProcAddress")}
    assert returns == {"malloc": "mem", "fopen": "fp", "CreateFileW": "hFile", "socket": "sockfd", "strlen": "len", "GetProcAddress": None}
    assert BUILTIN_SIGNATURES.lookup("CreateFileA").name == "CreateFileW"
    assert BUILTIN_SIGNATURES.lookup("__imp_MessageBoxA").name == "MessageBoxW"
    assert BUILTIN_SIGNATURES.lookup("_fopen").name == "fopen"


def test_parse_issue_text():
    assert str(ParseIssue(3, 4, "boom")) == "line 3, column 4: boom"
