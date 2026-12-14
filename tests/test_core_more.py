"""Core additions: GlobalRef and Call.callee, classify_variable, naming helpers, '-> =param',
layer rebasing, wide strings, report evidence and links, engine evidence/claims/reserved globals."""

from __future__ import annotations

import hashlib

import pytest

from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.detector import (
    SOURCE_FLAG,
    SOURCE_OTHER,
    SOURCE_REGISTER,
    SOURCE_STACK,
    classify_variable,
)
from quick_rename.core.engine import Rename, RenameEngine, RenameResult, Skip
from quick_rename.core.errors import ModelError, ParseError
from quick_rename.core.models import (
    AddrOf,
    Assign,
    Call,
    Const,
    FuncModel,
    GlobalRef,
    StrConst,
    UnaryOp,
    Var,
    as_global,
    iter_nodes,
    map_vars,
)
from quick_rename.core.naming import (
    callee_base_name,
    global_base_name,
    objc_selector_name,
    singular,
    string_slug,
    strip_decorations,
)
from quick_rename.core.reader import decode_c_string, decode_wide_string
from quick_rename.core.report import (
    CANCELLED_NOTE,
    FunctionSummary,
    address_link,
    render_markdown,
    render_summary_markdown,
    render_summary_text,
    render_text,
)
from quick_rename.core.rules import Proposal, default_rules
from quick_rename.core.serialize import dumps_model, loads_model, model_from_dict, model_to_dict
from quick_rename.core.signatures import (
    MAX_LAYERS,
    Param,
    Signature,
    SignatureDB,
    candidate_keys,
    format_signature,
    format_signatures,
    parse_signatures,
)

# ------------------------------------------------------------------- models


def test_global_ref_node():
    node = GlobalRef("g_config")
    assert node.depth == 1 and node.size == 1 and node.children() == ()
    for bad in ("", 5, "x" * 2000):
        with pytest.raises(ModelError):
            GlobalRef(bad)  # type: ignore[arg-type]
    assert map_vars(node, lambda var: var) is node
    assert as_global(node) == "g_config"
    assert as_global(UnaryOp("cast", UnaryOp("deref", AddrOf(node)))) == "g_config"
    assert as_global(Var("x")) is None and as_global(UnaryOp("neg", node)) is None
    deep = node
    for _ in range(10):
        deep = UnaryOp("deref", deep)
    assert as_global(deep) is None  # only a few levels are looked through


def test_call_callee_variable():
    callee, arg, ret = Var("rax_2", True), Var("var_8", True), Var("rax_3", True)
    call = Call("", [arg], ret, callee)
    assert call.children() == (callee, arg, ret) and call.size == 4
    assert [node for node in iter_nodes(call)] == [call, callee, arg, ret]
    assert Call("", [arg], None, callee).children() == (callee, arg)
    with pytest.raises(ModelError):
        Call("", [], None, "rax")  # type: ignore[arg-type]
    renamed = map_vars(call, lambda var: Var(var.name + "_x", var.is_auto))
    assert renamed.callee == Var("rax_2_x", True) and renamed.ret == Var("rax_3_x", True)
    assert map_vars(call, lambda var: var) is call
    func = FuncModel("f", (), (Assign(ret, call),), (arg, ret))
    assert func.lookup("rax_2") == callee  # a callee reference declares the variable


def test_serialize_globals_and_callees():
    callee, arg = Var("rax_2", True, "void*"), Var("var_8", True)
    func = FuncModel("f", (), (Call("", [arg, GlobalRef("g_x")], None, callee), Call("puts", [])), (callee, arg))
    text = dumps_model(func)
    assert '"callee": "rax_2"' in text and '"k": "global"' in text
    assert loads_model(text) == func.normalized()
    plain = model_to_dict(FuncModel("f", (), (Call("puts", []),)))
    assert "callee" not in plain["stmts"][0]  # unchanged output for models without the new parts
    document = model_to_dict(func)
    document["stmts"][0]["callee"] = "ghost"
    with pytest.raises(ParseError, match="undeclared variable"):
        model_from_dict(document)
    document = model_to_dict(func)
    document["stmts"][0]["args"][1] = {"k": "global", "name": ""}
    with pytest.raises(ParseError, match="GlobalRef.name"):
        model_from_dict(document)
    document["stmts"][0]["args"][1] = {"k": "global", "name": "x", "extra": 1}
    with pytest.raises(ParseError, match="unknown key"):
        model_from_dict(document)


# ----------------------------------------------------------------- detector


@pytest.mark.parametrize(
    "name, options, expected",
    [
        # without storage information: the name decides
        ("rax_1", {}, True),
        ("hFile", {}, False),
        # stack variables: generic names only
        ("var_18", {"source": SOURCE_STACK}, True),
        ("rax", {"source": SOURCE_STACK}, False),
        ("rax", {"source": SOURCE_STACK, "user_defined": True}, False),
        ("var_18", {"source": SOURCE_STACK, "user_defined": True}, True),  # retyped: name unchanged
        # register variables on an architecture without a family list: Binary Ninja's register names
        ("o0_1", {"source": SOURCE_REGISTER, "arch_registers": {"o0", "l0", "i0"}}, True),
        ("o0_1", {"source": SOURCE_REGISTER}, False),
        ("x0", {"source": SOURCE_REGISTER, "arch": "sparc"}, False),  # no family union for unknown arches
        ("x0", {"source": SOURCE_REGISTER, "arch": "aarch64"}, True),
        ("rax", {"source": SOURCE_REGISTER, "arch": "x86_64", "storage_registers": {"rax", "eax"}}, True),
        # a person defined it: only the default name of its own storage counts
        ("eax_1", {"source": SOURCE_REGISTER, "arch": "x86_64", "storage_registers": {"rax", "eax"}, "user_defined": True}, True),
        ("rbx", {"source": SOURCE_REGISTER, "arch": "x86_64", "storage_registers": {"rax", "eax"}, "user_defined": True}, False),
        ("lo", {"source": SOURCE_REGISTER, "arch": "mips", "storage_registers": {"lo"}, "user_defined": True}, False),
        ("lo_1", {"source": SOURCE_REGISTER, "arch": "mips", "storage_registers": {"lo"}, "user_defined": True}, True),
        ("arg2", {"source": SOURCE_REGISTER, "user_defined": True}, True),
        ("arg2", {"source": SOURCE_STACK, "user_defined": True}, True),
        ("var_18", {"source": SOURCE_REGISTER, "user_defined": True}, False),  # not where it lives: chosen
        ("var_18", {"source": SOURCE_REGISTER}, True),
        ("temp0", {"source": SOURCE_REGISTER, "user_defined": True}, True),
        ("cond:1", {"source": SOURCE_FLAG, "user_defined": True}, True),
        ("var_8", {"source": SOURCE_FLAG, "user_defined": True}, False),
        ("var_8", {"source": SOURCE_OTHER, "user_defined": True}, True),
        ("cond:0", {"source": SOURCE_FLAG}, True),
        ("hFile", {"source": SOURCE_OTHER}, False),
        # names Quick Rename gave earlier, and names nobody chose
        ("hFile", {"source": SOURCE_STACK, "user_defined": True, "recorded": True}, True),
        ("lpFileName", {"source": SOURCE_STACK, "user_defined": False, "improve_auto_names": True}, True),
        ("lpFileName", {"source": SOURCE_STACK, "user_defined": None, "improve_auto_names": True}, False),
        ("lpFileName", {"source": SOURCE_STACK, "user_defined": True, "improve_auto_names": True}, False),
        ("lpFileName", {"source": SOURCE_STACK, "user_defined": False}, False),
        # a person defined it and its offset or parameter position is known: the name must be that storage's default
        ("var_18", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": -0x18}, True),
        ("var_18_1", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": -0x18}, True),
        ("var_40", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": -0x18}, False),  # chosen on purpose
        ("var_18", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": 0x18}, False),
        ("var_0", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": 0}, True),
        ("arg_8", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": 8}, True),
        ("arg_10", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": 8}, False),
        ("arg_8", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": -8}, False),
        ("var_" + "f" * 30, {"source": SOURCE_STACK, "user_defined": True, "storage_offset": -8}, False),  # absurd offset
        ("var_40", {"source": SOURCE_STACK, "user_defined": True, "storage_offset": True}, True),  # not an offset: unknown
        ("var_40", {"source": SOURCE_STACK, "user_defined": False, "storage_offset": -0x18}, True),  # Binary Ninja's own
        ("var_40", {"source": SOURCE_OTHER, "user_defined": True, "storage_offset": -0x18}, True),  # offset only for stack
        ("arg2", {"source": SOURCE_STACK, "user_defined": True, "parameter_index": 1}, True),
        ("arg2_1", {"source": SOURCE_REGISTER, "user_defined": True, "parameter_index": 1}, True),
        ("arg3", {"source": SOURCE_STACK, "user_defined": True, "parameter_index": 0}, False),
        ("arg3", {"source": SOURCE_REGISTER, "user_defined": True, "parameter_index": 0}, False),
        ("arg1", {"source": SOURCE_STACK, "user_defined": True, "parameter_index": -1}, False),  # not a parameter
        ("arg" + "9" * 30, {"source": SOURCE_STACK, "user_defined": True, "parameter_index": 2}, False),
        ("arg1", {"source": SOURCE_STACK, "user_defined": True, "parameter_index": None, "storage_offset": 4}, True),
        ("arg3", {"source": SOURCE_STACK, "user_defined": False, "parameter_index": 0}, True),
        ("temp1", {"source": SOURCE_REGISTER, "user_defined": True, "parameter_index": 0}, True),
    ],
)
def test_classify_variable(name, options, expected):
    assert classify_variable(name, **options) is expected


def test_classify_variable_odd_inputs():
    assert classify_variable("", source=SOURCE_STACK) is False
    assert classify_variable(None) is False  # type: ignore[arg-type]
    assert classify_variable("x" * 300, recorded=True) is False


# ------------------------------------------------------------------- naming


def test_string_slug_for_other_scripts():
    assert string_slug("Привет, мир") == "privet_mir"
    assert string_slug("Ελλάδα") == "ellada"
    assert string_slug("Київ") == "kiyiv"
    japanese = string_slug("こんにちは")
    assert japanese == "u" + hashlib.sha256("こんにちは".encode("utf-8")).hexdigest()[:6]
    assert string_slug("こんにちは") == japanese and string_slug("さようなら") != japanese
    assert string_slug("こんにちは", max_length=3) == japanese[:3]
    assert string_slug("%d %s") == "" and string_slug("!!!") == ""  # no letters at all: no hash
    assert string_slug("日本 test") == "test"  # Latin words win


def test_objc_and_function_pointer_callee_names():
    assert callee_base_name("-[NSString initWithFormat:]") == "string"
    assert callee_base_name("+[NSURL URLWithString:]") == "URL"
    assert callee_base_name("-[NSMutableArray(Extra) objectAtIndex:]") == "object"
    assert callee_base_name("-[Foo count]") == "count"
    assert callee_base_name("-[NSObject init]") == "object"
    assert callee_base_name("pfnVirtualAlloc") == "VirtualAlloc"
    assert callee_base_name("lpfnCreateFileW") == "CreateFile"
    assert callee_base_name("pfn_do_work") == "do_work"
    assert callee_base_name("pfnx") == "pfnx" and callee_base_name("pfn") == "pfn"
    assert callee_base_name("*int32_t (char* name)") is None
    assert callee_base_name("__builtin_memcpy") == "memcpy"
    assert strip_decorations("__builtin_strcpy") == "strcpy"


@pytest.mark.parametrize(
    "selector, class_name, name",
    [
        ("dataWithContentsOfFile:", None, "data"),
        ("objectForKey:", None, "object"),
        ("stringByAppendingString:", None, "string"),
        ("getValue:", None, "value"),
        ("URLForResource:withExtension:", None, "URL"),
        ("count", None, "count"),
        ("initWithFormat:", "NSString", "string"),
        ("alloc", "UIView", "view"),
        ("new", "MyThing", "myThing"),
        ("copy", "NSDictionary", "dictionary"),
        ("mutableCopy", "NSArray", "array"),
        ("initWithFrame:", None, None),
        ("alloc", "a", None),
        ("", None, None),
        ("1bad:", None, None),
        (None, None, None),
        ("x", None, None),
    ],
)
def test_objc_selector_name(selector, class_name, name):
    assert objc_selector_name(selector, class_name) == name


@pytest.mark.parametrize(
    "word, result",
    [("items", "item"), ("entries", "entry"), ("m_boxes", "m_box"), ("pEntries", "pEntry"), ("status", "status"),
     ("ID", "ID"), ("ITEMS", "ITEMS"), ("data", "data"), ("glasses", "glass"), ("bus", "bus"), ("axis", "axis"),
     ("handles", "handle"), ("", ""), (None, ""), ("ppNames", "ppName"), ("os", "os"), ("dishes", "dish")],
)
def test_singular(word, result):
    assert singular(word) == result


@pytest.mark.parametrize(
    "name, result",
    [("g_hInstance", "hInstance"), ("__security_cookie", "security_cookie"), ("gConfig", "Config"), ("s_count", "count"),
     ("stderr", "stderr"), ("__imp_stderr", "stderr"), ("ns::g_table", "table"), ("data_404000", None), ("g_", None),
     ("_", None), ("", None), (None, None), ("field_8", None), ("x", None)],
)
def test_global_base_name(name, result):
    assert global_base_name(name) == result


# --------------------------------------------------------------- signatures


def test_returns_argument_marker():
    result = parse_signatures("char *my_cpy(char *dst, const char *src) -> =dst;\nvoid *f(void *a, int b) -> = a;")
    first, second = result.signatures
    assert first.returns_arg == 0 and first.return_name is None and second.returns_arg == 0
    assert format_signature(first) == "char *my_cpy(char *dst, const char *src) -> =dst;"
    again = parse_signatures(format_signatures(result.signatures), strict=True).signatures
    assert sorted(again, key=lambda sig: sig.name) == sorted(result.signatures, key=lambda sig: sig.name)
    for text, message in (("int f(int a) -> =b;", "name of a parameter"), ("int f(int a) -> =;", "name of a parameter"),
                          ("int f(int a) -> = a b;", "name of a parameter")):
        with pytest.raises(ParseError, match=message):
            parse_signatures(text, strict=True)
    assert format_signature(Signature("f", (Param(None, "int"),), returns_arg=0)) == "f(int);"


def test_returns_argument_validation_and_inheritance():
    with pytest.raises(ModelError):
        Signature("f", (Param("a"),), returns_arg=1)
    with pytest.raises(ModelError):
        Signature("f", (Param("a"),), returns_arg=True)  # type: ignore[arg-type]
    with pytest.raises(ModelError):
        Signature("f", (), returns_arg=0)
    base = SignatureDB([Signature("cpy", (Param("dest"), Param("src")), returns_arg=0)])
    over = base.layered([Signature("cpy", (Param("d"), Param("s")))])
    assert over.get("cpy").returns_arg == 0 and over.get("cpy").param_names == ("d", "s")
    shorter = base.layered([Signature("cpy", ())])
    assert shorter.get("cpy").returns_arg is None  # the index would not be a parameter
    named = base.layered([Signature("cpy", (Param("d"), Param("s")), return_name="res")])
    assert named.get("cpy").returns_arg is None and named.get("cpy").return_name == "res"
    assert BUILTIN_SIGNATURES.get("strcpy").returns_arg == 0 and BUILTIN_SIGNATURES.get("memset").returns_arg == 0
    assert BUILTIN_SIGNATURES.get("__strncpy_chk").returns_arg == 0 and BUILTIN_SIGNATURES.get("lstrcpyW").returns_arg == 0


def test_rebase_shares_a_layer():
    file_layer = BUILTIN_SIGNATURES.layered([Signature("fopen", (Param("from_file"), Param("mode")))])
    types = BUILTIN_SIGNATURES.layered([Signature("fopen", (Param("from_types"), Param("m"))), Signature("only_types", (Param("x"),))])
    combined = file_layer.rebase(types)
    assert combined.get("fopen").param_names == ("from_file", "mode") and combined.get("fopen").return_name == "fp"
    assert combined.get("only_types") is not None and combined.own is file_layer.own and combined.parent is types
    assert file_layer.rebase(None).parent is None and file_layer.rebase(None).get("malloc") is None
    with pytest.raises(ModelError):
        file_layer.rebase("nope")  # type: ignore[arg-type]
    deep = SignatureDB()
    for _ in range(MAX_LAYERS - 1):
        deep = deep.layered([])
    with pytest.raises(ModelError):
        file_layer.rebase(deep)


def test_candidate_keys_strip_function_pointer_prefixes():
    assert "CreateFileW" in candidate_keys("pfnCreateFileW")
    assert candidate_keys("pfnCreateFileW")[:2] == ("pfnCreateFileW", "CreateFileW")
    assert "do_work" in candidate_keys("pfn_do_work") and candidate_keys("pfn") == ("pfn",)
    assert BUILTIN_SIGNATURES.lookup("pfnReadFile").name == "ReadFile"
    assert BUILTIN_SIGNATURES.lookup("__builtin_memcpy").name == "memcpy"


def test_new_builtin_prototypes():
    for name, params in {
        "wmemcpy": ("dest", "src", "n"),
        "swprintf": ("wcs", "maxlen", "format"),
        "dlvsym": ("handle", "symbol", "version"),
        "MmGetSystemRoutineAddress": ("SystemRoutineName",),
        # undocumented: named after the documented GetProcAddress (hModule, lpProcName) and plain words
        "LdrGetProcedureAddress": ("hModule", "lpProcName", "Ordinal", "lpProcAddress"),
        "RtlCreateUnicodeString": ("DestinationString", "SourceString"),
        "StringCchPrintfExW": ("pszDest", "cchDest", "ppszDestEnd", "pcchRemaining", "dwFlags", "pszFormat"),
        "GetProcAddressForCaller": ("hModule", "lpProcName", "Caller"),
    }.items():
        assert BUILTIN_SIGNATURES.get(name).param_names == params, name


def test_builtin_list_holds_interface_facts_only():
    """No header-file or documentation markup (SAL annotations, calling-convention macros, notices) is in the list."""
    from quick_rename.core.builtin_signatures import BUILTIN_PROTOTYPES

    for marker in ("_In_", "_Out_", "_Inout_", "[in]", "[out]", "WINAPI", "NTAPI", "NTSYSAPI", "__kernel_entry",
                   "__declspec", "__attribute__", "restrict", "copyright", "(c)", "license"):
        assert marker.lower() not in BUILTIN_PROTOTYPES.lower(), marker
    comments = [line for line in BUILTIN_PROTOTYPES.splitlines() if line.startswith("/*")]
    assert comments and all(len(line) < 90 for line in comments)  # only the plugin's own section headings


def test_undocumented_loader_functions_name_arguments_like_getprocaddress():
    module, name, address = Var("var_40", True), Var("var_48", True), Var("rcx_1", True)
    call = Call("LdrGetProcedureAddress", [module, AddrOf(name), Const(0), AddrOf(address)])
    mapping = RenameEngine(default_rules()).run(FuncModel("f", (), (call,), (module, name, address), "x86_64")).mapping
    assert mapping == {"var_40": "hModule", "var_48": "ProcName", "rcx_1": "ProcAddress"}
    documented = BUILTIN_SIGNATURES.get("GetProcAddress").param_names
    assert documented == ("hModule", "lpProcName")
    assert BUILTIN_SIGNATURES.get("GetProcAddressForCaller").param_names[:2] == documented
    assert BUILTIN_SIGNATURES.get("LdrGetProcedureAddress").param_names[:2] == documented


# ------------------------------------------------------------------- reader


def test_decode_wide_string():
    assert decode_wide_string("Привет".encode("utf-16-le") + b"\x00\x00junk") == "Привет"
    assert decode_wide_string("こんにちは".encode("utf-16-le")) == "こんにちは"
    assert decode_wide_string("😀😀".encode("utf-16-le")) == "😀😀"
    assert decode_wide_string("😀😀😀".encode("utf-16-le"), max_chars=1) == "😀"  # a cut surrogate pair is dropped
    assert decode_wide_string(b"\x00\xd8a\x00") is None  # unpaired surrogate
    assert decode_wide_string(b"\x07\x00") is None and decode_wide_string(b"") is None and decode_wide_string("x") is None


@pytest.mark.parametrize(
    "data, text",
    [
        ("Привет".encode("utf-16-le") + b"\x00\x00", "Привет"),
        ("こんにちは".encode("utf-16-le") + b"\x00\x00", "こんにちは"),
        ("Grüße".encode("utf-16-le") + b"\x00\x00", "Grüße"),  # Latin-1 range: zero high bytes
        ("Привет - мир".encode("utf-16-le") + b"\x00\x00", "Привет - мир"),  # punctuation belongs to no script
        ("«Привет» мир".encode("utf-16-le") + b"\x00\x00", "«Привет» мир"),  # non-ASCII punctuation too
    ],
)
def test_decode_c_string_accepts_wide_text_in_any_script(data, text):
    assert decode_c_string(data) == text


@pytest.mark.parametrize(
    "data",
    [
        "Привет".encode("utf-16-le"),  # no terminator
        "П".encode("utf-16-le") + b"\x00\x00",  # one character
        b"\x01\x02\x03\x04\x00\x00",  # Latin and Cyrillic letters from random bytes
        b"\x78\x56\x34\x12\x00\x00",  # CJK and Ethiopic letters from an integer
    ],
)
def test_decode_c_string_wide_needs_terminator_two_characters_and_one_script(data):
    assert decode_c_string(data) is None


# ------------------------------------------------------------------- report


def sample_result():
    return RenameResult(
        "sub_401000",
        (Rename("var_8", "hFile", ("callee_param",), ("argument 1 (hFile) of ReadFile",)),
         Rename("rax_1", "p_buf", ("field_source", "pointer_prefix"), ("loaded from member buf", "pointer type char*"))),
        2,
        True,
        (Skip("callee_param", "count", "x", "variable was named by a person"),),
    )


def test_markdown_evidence_labels_legend_and_link():
    labels = {"callee_param": "Name Arguments After Parameters", "field_source": "Name Structure Loads"}
    settings = {"callee_param": "quick_rename.rules.calleeParam", "field_source": "quick_rename.rules.fieldSource"}
    text = render_markdown(sample_result(), rule_labels=labels, rule_settings=settings, address=0x401000)
    assert "| Variable | New name | Rule | Evidence |" in text
    assert "| `var_8` | `hFile` | Name Arguments After Parameters | argument 1 \\(hFile\\) of ReadFile |" in text
    assert "Name Structure Loads, pointer\\_prefix | loaded from member buf; pointer type char\\* |" in text
    assert "- Name Arguments After Parameters: `quick_rename.rules.calleeParam`" in text
    assert "- Name Structure Loads: `quick_rename.rules.fieldSource`" in text
    assert "Function `sub_401000` at [0x401000](binaryninja://?expr=0x401000)." in text
    assert "| Name Arguments After Parameters | `count` | `x` |" in text  # skipped proposals use the labels too
    plain = render_markdown(sample_result())
    assert "Each rule can be turned off" not in plain and "binaryninja://" not in plain
    assert "Each rule can be turned off" not in render_markdown(sample_result(), rule_settings={"other": "k"})
    many = render_markdown(sample_result(), not_applied=[("a", "b", "why")] * 60)
    assert "| ... | 10 more | |" in many


def test_text_report_evidence():
    text = render_text(sample_result(), rule_labels={"callee_param": "Name Arguments After Parameters"})
    assert "  var_8  ->  hFile  (Name Arguments After Parameters: argument 1 (hFile) of ReadFile)" in text
    assert "(field_source, pointer_prefix: loaded from member buf; pointer type char*)" in text


def test_address_link():
    assert address_link(None) == "" and address_link(0x10) == "[0x10](binaryninja://?expr=0x10)"


def test_summary_preview_links_failures_notes_and_cancel_note():
    entries = [
        FunctionSummary("main", 0x401000, 3, 3),
        FunctionSummary("big", 0x402000, 5, 2, "", (("var_8", "hFile", "the name is already in use"),)),
        FunctionSummary("none", 0x403000, 0, 0),
    ]
    markdown = render_summary_markdown(entries, cancelled=True, links=True, notes=["2 library function(s) were left alone."])
    assert "| `main` | [0x401000](binaryninja://?expr=0x401000) | 3 of 3 |  |" in markdown
    assert CANCELLED_NOTE in markdown
    assert "## Not applied" in markdown and "| `big` | `var_8` | `hFile` | the name is already in use |" in markdown
    assert "## Notes" in markdown and "library function\\(s\\)" in markdown and "`none`" not in markdown
    preview = render_summary_markdown(entries, preview=True, cancelled=True)
    assert "8 variables would be renamed in 2 functions (3 functions processed, cancelled)." in preview
    assert "| Function | Address | Proposed | Note |" in preview and "| `big` | 0x402000 | 5 |" in preview
    assert CANCELLED_NOTE not in preview
    text = render_summary_text(entries, cancelled=True, notes=["n1"])
    assert CANCELLED_NOTE in text and "  not applied: big: var_8 -> hFile: the name is already in use" in text
    assert "  note: n1" in text
    preview_text = render_summary_text(entries, preview=True)
    assert "  big 0x402000: 5" in preview_text and CANCELLED_NOTE not in preview_text
    many = [FunctionSummary("f", 1, 1, 0, "", (("a", "b", "c"),) * 60)]
    assert "| ... | 10 more | | |" in render_summary_markdown(many)


# ------------------------------------------------------------------- engine


def test_engine_records_evidence_and_kept_names():
    handle = Var("var_20", True)
    func = FuncModel("f", (), (Call("ReadFile", [handle]),), (handle,))
    result = RenameEngine(default_rules()).run(func)
    assert result.renames[0].evidence == ("argument 1 (hFile) of ReadFile",)
    assert result.renames[0] == Rename("var_20", "hFile", ("callee_param",))  # evidence does not affect equality

    class Plain:
        name = "plain"
        enabled = True

        def apply(self, model):
            return {"var_20": "plainName"} if model.is_unnamed("var_20") else {}

    plain = RenameEngine([Plain()]).run(func)
    assert plain.renames[0].evidence == ("",)

    class Odd:
        name = "odd"
        enabled = True

        def apply(self, model):
            proposal = Proposal("oddName")
            proposal.evidence = 42  # not a string: ignored
            return {"var_20": proposal} if model.is_unnamed("var_20") else {}

    assert RenameEngine([Odd()]).run(func).renames[0].evidence == ("",)
    named = Var("hFile", True)
    kept = RenameEngine(default_rules()).run(FuncModel("f", (), (Call("ReadFile", [named]),), (named,)))
    assert kept.renames == () and kept.kept == ("hFile",)
    committed = kept.apply(FuncModel("f", (), (Call("ReadFile", [named]),), (named,)))
    assert committed.lookup("hFile").is_auto is False


def test_globals_are_reserved_names():
    a, b = Var("var_8", True), Var("var_10", True)
    func = FuncModel("f", (), (Assign(a, GlobalRef("__imp_environ")), Call("x", [b])), (a, b))

    class Fixed:
        name = "fixed"
        enabled = True

        def apply(self, model):
            return {name: wanted for name, wanted in (("var_8", "environ"), ("var_10", "__imp_environ")) if model.is_unnamed(name)}

    assert RenameEngine([Fixed()]).run(func).mapping == {"var_8": "environ_2", "var_10": "imp_environ"}
