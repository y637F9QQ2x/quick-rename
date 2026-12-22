"""The README only describes behaviour that the code actually has."""

from __future__ import annotations

import os
import re

from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.engine import MAX_PASSES, RenameEngine
from quick_rename.core.models import AddrOf, Assign, Call, Const, FuncModel, StrConst, Var
from quick_rename.core import signatures as sigmod
from quick_rename.core.rules import ReturnValueRule, default_rules
from quick_rename.core.signatures import parse_signatures

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _readme() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def _code_blocks(text: str) -> list:
    return re.findall(r"```c\n(.*?)```", text, re.S)


def test_before_and_after_example_is_what_the_engine_produces():
    before, after = _code_blocks(_readme())[:2]
    path, handle, copy = Var("var_18", True), Var("rax_1", True), Var("var_20", True)
    buffer, count, length = Var("var_118", True), Var("var_24", True), Var("rax_2", True)
    func = FuncModel(
        "sub_401000",
        (),
        (
            Assign(path, StrConst("C:\\Windows\\win.ini")),
            Assign(handle, Call("CreateFileA", [path, Const(0x80000000), Const(1), Const(0), Const(3), Const(0x80), Const(0)])),
            Assign(copy, handle),
            Call("ReadFile", [copy, AddrOf(buffer), Const(0x100), AddrOf(count), Const(0)]),
            Call("CloseHandle", [copy]),
            Assign(length, Call("strlen", [AddrOf(buffer)])),
        ),
        (path, handle, copy, buffer, count, length),
        "x86",
    )
    mapping = RenameEngine(default_rules()).run(func).mapping
    pattern = re.compile(r"\b(" + "|".join(re.escape(name) for name in mapping) + r")\b")
    assert pattern.sub(lambda match: mapping[match.group(1)], before) == after


def test_signature_file_example_parses_as_described():
    block = next(block for block in _code_blocks(_readme()) if "MyOpen" in block)
    result = parse_signatures(block, strict=True)
    by_name = {signature.name: signature for signature in result.signatures}
    assert set(by_name) == {"MyOpen", "parse_config", "set_handler", "my_strcpy"}
    assert by_name["my_strcpy"].returns_arg == 0 and by_name["my_strcpy"].return_name is None
    assert by_name["MyOpen"].param_names == ("lpPath", "dwMode") and by_name["MyOpen"].return_name == "hThing"
    assert by_name["parse_config"].param_names == ("config_path", "out_config")
    assert by_name["set_handler"].param_names == ("sig", "handler")


def test_numbers_and_examples_in_the_text():
    text = _readme()
    assert f"built-in list of {len(BUILTIN_SIGNATURES)} " in text
    assert f"at most {MAX_PASSES} passes" in text
    assert ReturnValueRule().name_for("GetWindowRect") == "WindowRect" and "`WindowRect`" in text
    for target, name in (("malloc", "mem"), ("fopen", "fp"), ("CreateFileW", "hFile"), ("GetProcAddress", "ProcAddress")):
        assert ReturnValueRule().name_for(target) == name
        assert f"`{target}` gives `{name}`" in text
    for entry in ("main", "wmain", "WinMain", "wWinMain", "DllMain", "DllEntryPoint", "ServiceMain", "DriverEntry"):
        assert BUILTIN_SIGNATURES.get(entry) is not None and f"`{entry}`" in text


def _prior_art() -> str:
    text = _readme()
    assert "## Prior art" in text and text.index("## Prior art") < text.index("## Development")
    return " ".join(text[text.index("## Prior art"):text.index("## Development")].split())


def test_prior_art_is_credited():
    section = _prior_art()
    for credited in (
        "IDA Pro", "Hex-Rays SA", "proprietary license", "Igor Skochinsky",
        "https://hex-rays.com/blog/igors-tip-of-the-week-76-quick-rename", "IDA 7.6",
        "Binary Ninja", "Vector 35 Inc.", "Automatic Variable Naming", "Sidekick",
        "https://github.com/Vector35/binaryninja-api/issues/2967", "agnosticlines",
        "Linux man-pages project", "Linux Standard Base", "Microsoft",
        "No code from these projects is used; this implementation follows the public",
        "not affiliated with or endorsed by Hex-Rays SA, Vector 35 Inc.",
    ):
        assert credited in section, credited


def test_prior_art_claims_no_superiority():
    section = _prior_art().lower()
    for claim in ("first", "only tool", "best", "better", "faster", "superior", "unique", "unlike"):
        assert not re.search(r"\b" + re.escape(claim) + r"\b", section), claim
    assert "small, independent helper that covers only part" in section


def test_intro_points_to_the_prior_art():
    intro = " ".join(_readme().split("## Where the commands are")[0].split())
    assert "Hex-Rays describes for the IDA Pro decompiler (see [Prior art](#prior-art))" in intro


def test_builtin_parameter_name_sources_are_stated():
    text = " ".join(_readme().split())
    assert "Its parameter names follow the public documentation" in text
    assert "`LdrGetProcedureAddress` and `GetProcAddressForCaller` use the parameter names of the documented `GetProcAddress`" in text
    assert "The list holds only function names, parameter types and parameter names, written for this plugin." in text


def test_auto_run_state_key_and_its_migration_are_documented():
    from quick_rename import bn_adapter

    text = " ".join(_readme().split())
    assert f"view metadata `{bn_adapter.STATE_KEY}`" in text
    assert f"stored as `{bn_adapter.LEGACY_AUTO_RUN_KEY}` is still honoured" in text


def test_copied_release_workflow_is_credited():
    development = " ".join(_readme()[_readme().index("## Development"):_readme().index("## License")].split())
    assert ("`.github/workflows/release.yml` is the release workflow of Vector 35's "
            "[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license)") in development
    with open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8") as handle:
        assert "Vector35/plugin_actions@v1" in handle.read()


def test_development_lists_the_environment_variables():
    text = _readme()
    development = text[text.index("## Development"):]
    assert "| `BN_API_PATH` |" in development and "tests/test_api_conformance.py" in development
    assert "| `QUICK_RENAME_PERF` |" in development


def test_installation_section_comes_before_the_commands():
    text = _readme()
    assert "## Installation" in text and text.index("## Installation") < text.index("## Where the commands are")
    installation = text[text.index("## Installation"):text.index("## Where the commands are")]
    assert "Plugins > Manage Extensions" in installation and "user plugins folder" in installation
    assert os.path.isfile(os.path.join(ROOT, "tests", "test_api_conformance.py"))


def test_signature_file_limits_in_the_text():
    text = " ".join(_readme().split())
    assert f"A string literal longer than {sigmod.MAX_STRING_LITERAL} characters counts as unterminated" in text
    assert f"at most {sigmod.MAX_TOKENS:,} tokens" in text
    assert f"may be up to {sigmod.MAX_SIGNATURE_FILE_BYTES // (1024 * 1024)} MiB" in text


def test_generic_names_are_fallbacks_as_described():
    text = " ".join(_readme().split())
    assert "`rax_1 = CreateFileW(...); CloseHandle(rax_1)` the return value name `hFile` wins over `hObject`" in text
    assert "`rax = malloc(n); free(rax)` gives `mem`, not `ptr`" in text
    assert "`x = VirtualAlloc(...); memcpy(x, ...)` gives `mem`, not `dest`" in text
    handle, block, region = Var("rax_1", True), Var("rax", True), Var("x", True)
    cases = (
        ((Assign(handle, Call("CreateFileW", [StrConst("a.txt")])), Call("CloseHandle", [handle])), handle, "hFile"),
        ((Assign(block, Call("malloc", [Var("n", False)])), Call("free", [block])), block, "mem"),
        ((Assign(region, Call("VirtualAlloc", [Const(0), Const(16), Const(0x3000), Const(4)])),
          Call("memcpy", [region, Var("src", False), Const(16)])), region, "mem"),
    )
    for stmts, var, expected in cases:
        func = FuncModel("f", (), stmts, (var,), "x86_64")
        assert RenameEngine(default_rules()).run(func).mapping == {var.name: expected}
