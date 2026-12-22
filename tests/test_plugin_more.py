"""Plugin UX: feedback, reports, line and selective renames, all-function runs, reset, settings."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from binaryninja import HLIL, Symbol, SymbolType, Type, VariableSourceType

from quick_rename import bn_adapter as adapter
from quick_rename import plugin
from quick_rename.core import report as report_module
from quick_rename.core.report import CANCELLED_NOTE
from quick_rename.core.rules import DEFAULT_GENERIC_PARAMETER_NAMES

REG = VariableSourceType.RegisterVariableSourceType
YES = bn.MessageBoxButtonResult.YesButton
NO = bn.MessageBoxButtonResult.NoButton


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_RUNNING", set())
    assert plugin.register() is True
    return plugin


@pytest.fixture
def view():
    return bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture("x86_64"))


def make_function(bv, start=0x1000, name=None, symbol=None):
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.pointer(Type.void()), [(Type.int(8), "size")])), "malloc")
    func = bv.add_function(start, name, symbol=symbol)
    mem = func.add_var("rax_1", Type.pointer(Type.void()), source_type=REG)
    path = func.add_var("var_18", Type.pointer(Type.char()))
    func.root = HLIL.block(
        HLIL.var_init(mem, HLIL.call(HLIL.import_(0x100), HLIL.const(16))),
        HLIL.var_init(path, HLIL.const_ptr(0x2000, "/etc/passwd")),
    )
    return func


def command(name):
    return bn.PluginCommand.find(plugin.MENU + name)


def markdown_reports():
    return [report for report in bn.reports if report["kind"] == "markdown"]


def rename_all_runs():
    """The runs over several functions started so far (single-function commands start tasks too)."""
    return [task for task in bn.BackgroundTaskThread.started if isinstance(task, plugin.RenameAllTask)]


def escaped(text):
    """``text`` as it appears in the Markdown of a report (notes and footers are escaped there)."""
    return report_module._plain(text)


# ---------------------------------------------------------------- settings


def test_new_settings_and_scopes(registered):
    schema = bn.Settings.schema
    assert all("ignore" not in properties for properties in schema.values())  # every scope is allowed
    assert schema[plugin.SETTING_GENERIC_NAMES]["type"] == "array" and schema[plugin.SETTING_GENERIC_NAMES]["elementType"] == "string"
    assert schema[plugin.SETTING_GENERIC_NAMES]["default"] == list(DEFAULT_GENERIC_PARAMETER_NAMES)
    assert schema[plugin.SETTING_RESOLVED_PREFIX]["default"] == "pfn"
    assert schema[plugin.SETTING_SWEEPS]["minValue"] == 1 and schema[plugin.SETTING_SWEEPS]["maxValue"] == plugin.MAX_SWEEPS
    defaults = {key: properties["default"] for key, properties in schema.items()}
    assert defaults[plugin.SETTING_IMPROVE_AUTO] is False and defaults[plugin.SETTING_AFTER_ANALYSIS] is False
    assert defaults[plugin.SETTING_CONFIRM_ALL] is True and defaults[plugin.SETTING_SKIP_LIBRARY] is True
    assert defaults["quick_rename.rules.fieldSink"] is True and defaults["quick_rename.rules.resolvedImport"] is True
    assert [rule for rule, _, _, _ in plugin.RULE_SETTINGS][0] == "self_signature"
    assert "signature file comes first" in schema[plugin.SETTING_USE_TYPES]["description"]


def test_config_reads_the_new_settings(registered, view):
    settings = bn.Settings()
    settings.set_string_list(plugin.SETTING_GENERIC_NAMES, ["Foo"])
    settings.set_string(plugin.SETTING_RESOLVED_PREFIX, "  fp ")
    settings.set_bool(plugin.SETTING_COPY_BACKWARD, False)
    settings.set_bool(plugin.SETTING_IMPROVE_AUTO, True)
    config = plugin._config(view)
    assert config.generic_names == ("Foo",) and config.resolved_prefix == "fp"
    assert config.copy_backward is False and config.improve_auto_names is True
    rules = {rule.name: rule for rule in config.engine().rules}
    assert rules["callee_param"].generic_names == frozenset({"foo"}) and rules["resolved_import"].prefix == "fp"


def test_setting_list_survives_broken_settings(view):
    class Broken:
        def contains(self, key):
            return True

        def get_string_list(self, key, resource):
            raise RuntimeError

    assert plugin._setting_list(Broken(), "k", ("a",), view) == ("a",)
    assert plugin._setting_str(Broken(), "k", view, "fallback") == "fallback"


def test_signature_file_beats_binary_ninja_types_end_to_end(registered, view, tmp_path):
    view.define_data_var(0x300, Type.pointer(Type.function(Type.int(4), [(Type.pointer(Type.char()), "my_path")])), "fopen")
    func = view.add_function(0x1000)
    path = func.add_var("var_8", Type.pointer(Type.char()))
    func.root = HLIL.block(HLIL.call(HLIL.import_(0x300), HLIL.var(path)))
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text("FILE *fopen(const char *from_sigfile, const char *mode);\n", encoding="utf-8")
    bn.Settings().set_string(plugin.SETTING_SIGNATURE_FILE, str(signature_file))
    command("Rename Variables").action(view, func)
    assert path.name == "from_sigfile"


# --------------------------------------------------------- single function


def test_nothing_to_rename_says_why(registered, view):
    bn.set_ui_enabled(True)
    named = view.add_function(0x1000)
    named.add_var("count")
    named.root = HLIL.block()
    command("Rename Variables").action(view, named)
    assert "has no automatically named variables" in bn.message_boxes[-1]["text"]
    assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.InformationIcon
    unmatched = view.add_function(0x2000)
    unmatched.add_var("var_8")
    unmatched.root = HLIL.block(HLIL.assign(HLIL.var(unmatched.vars[0]), HLIL.const(1)))
    command("Rename Variables").action(view, unmatched)
    assert "No rule found a name for any of its 1 automatically named variable(s)." in bn.message_boxes[-1]["text"]
    assert markdown_reports() == []


def test_a_second_run_says_the_names_are_already_right(registered, view, tmp_path):
    bn.set_ui_enabled(True)
    func = make_function(view)
    extra = func.add_var("var_30")
    func.root.body.append(HLIL.assign(HLIL.var(extra), HLIL.const(1)))
    command("Rename Variables").action(view, func)
    command("Rename Variables").action(view, func)
    text = bn.message_boxes[-1]["text"]
    assert "2 variable(s) already have the names the rules give; no rule found a name for the other 1." in text
    only = make_function(view, 0x2000)
    command("Rename Variables").action(view, only)
    bn.Settings().set_string(plugin.SETTING_SIGNATURE_FILE, str(tmp_path / "missing.h"))
    command("Rename Variables").action(view, only)
    text = bn.message_boxes[-1]["text"]
    assert "Its 2 variable(s) already have the names the rules give." in text and "missing.h was not used" in text
    command("Preview Renames").action(view, only)
    contents = markdown_reports()[-1]["contents"]
    assert contents.count("was not used") == 1  # notes are listed once


def test_rejected_proposals_are_mentioned(registered, view):
    bn.set_ui_enabled(True)
    func = view.add_function(0x1000)
    x = func.add_var("var_8")
    func.root = HLIL.block(HLIL.var_init(x, HLIL.call(HLIL.const_ptr(0x10))))

    def fake_process(func, config, **kwargs):
        from quick_rename.core.engine import RenameResult, Skip

        outcome = adapter.FunctionOutcome("f", 0x1000, RenameResult("f", (), 1, True, (Skip("r", "var_8", "rax", "name looks generated"),)))
        outcome.auto_count = 1
        outcome.notes.append("a note")
        return outcome

    plugin_process = adapter.process_function
    try:
        adapter.process_function = fake_process
        command("Rename Variables").action(view, func)
    finally:
        adapter.process_function = plugin_process
    text = bn.message_boxes[-1]["text"]
    assert "1 proposal(s) were rejected; Preview Renames lists them." in text and "Notes: a note" in text


def test_failures_and_notes_open_a_report(registered, view, tmp_path):
    bn.set_ui_enabled(True)
    func = make_function(view)
    func.rejected_names.add("mem")
    command("Rename Variables").action(view, func)
    report = markdown_reports()[-1]
    assert report["view"] is view and "## Not applied" in report["contents"] and "Binary Ninja rejected the name" in report["contents"]
    assert "1 variable renamed" in report["contents"]
    other = make_function(view, 0x2000)
    bn.Settings().set_string(plugin.SETTING_SIGNATURE_FILE, str(tmp_path / "missing.h"))
    command("Rename Variables").action(view, other)
    assert "## Notes" in markdown_reports()[-1]["contents"] and escaped("missing.h") in markdown_reports()[-1]["contents"]


def test_signature_file_problems_are_reported_once_per_version_of_the_file(registered, view, tmp_path):
    bn.set_ui_enabled(True)
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text("void *malloc(size_t size) -> block;\nint broken(int a,, int b);\n", encoding="utf-8")
    bn.Settings().set_string(plugin.SETTING_SIGNATURE_FILE, str(signature_file))
    first = make_function(view)
    command("Rename Variables").action(view, first)
    assert first.vars[0].name == "block"  # the good prototypes are used
    assert len(markdown_reports()) == 1 and escaped("1 problem(s)") in markdown_reports()[-1]["contents"]
    for start in (0x2000, 0x3000):  # later runs do not open the report again ...
        command("Rename Variables").action(view, make_function(view, start))
    line_func = make_function(view, 0x4000)
    line = line_func.root.body[0]  # rax_1 = malloc(16)
    line.function = bn.HighLevelILFunction(line_func.root, line_func)
    command("Rename Variables on This Line").action(view, line)
    assert line_func.vars[0].name == "block"
    assert len(markdown_reports()) == 1 and bn.message_boxes == []
    assert sum("1 problem(s)" in text for text in bn.logged("warn")) >= 4  # ... but the log has it every time
    nothing = make_function(view, 0x5000)
    command("Rename Variables").action(view, nothing)
    command("Rename Variables").action(view, nothing)  # nothing left: the message does not repeat the problem
    assert "problem(s)" not in bn.message_boxes[-1]["text"]
    command("Preview Renames").action(view, nothing)  # an explicit report still lists it
    assert escaped("1 problem(s)") in markdown_reports()[-1]["contents"]
    # a changed file is a new version: its problems are shown again
    signature_file.write_text("void *malloc(size_t size) -> block;\nint broken(;\nint worse(int,, int);\n", encoding="utf-8")
    command("Rename Variables").action(view, make_function(view, 0x6000))
    assert escaped("2 problem(s)") in markdown_reports()[-1]["contents"]
    reports = len(markdown_reports())
    command("Rename Variables").action(view, make_function(view, 0x7000))
    assert len(markdown_reports()) == reports
    # what concerns the function itself still opens the report
    failing = make_function(view, 0x8000)
    failing.rejected_names.add("block")
    command("Rename Variables").action(view, failing)
    assert len(markdown_reports()) == reports + 1 and "## Not applied" in markdown_reports()[-1]["contents"]
    assert escaped("2 problem(s)") in markdown_reports()[-1]["contents"]  # listed along, for context


def test_notes_shown_once_also_for_messages_and_selected_renames(registered, view, tmp_path):
    bn.Settings().set_string(plugin.SETTING_SIGNATURE_FILE, str(tmp_path / "missing.h"))
    func = view.add_function(0x1000)
    func.add_var("count")
    func.root = HLIL.block()
    command("Rename Variables").action(view, func)  # headless: only logged, so not counted as shown
    bn.set_ui_enabled(True)
    command("Apply Selected Renames...").action(view, func)
    assert "missing.h was not used" in bn.message_boxes[-1]["text"]
    command("Apply Selected Renames...").action(view, func)
    command("Rename Variables").action(view, func)
    assert all("missing.h" not in box["text"] for box in bn.message_boxes[1:])
    plugin.forget_shown_notes()
    command("Rename Variables").action(view, func)
    assert "missing.h was not used" in bn.message_boxes[-1]["text"]


def test_shown_notes_are_bounded(registered, view, monkeypatch):
    monkeypatch.setattr(plugin, "_MAX_SHOWN_NOTES", 3)
    bn.set_ui_enabled(True)
    config = adapter.RenameConfig(notes=("a", "b"), notes_version=("f", 1, 2))
    plugin._notes_shown(config, config.notes)
    assert plugin._unshown_notes(config) == []
    other = adapter.RenameConfig(notes=("a", "c"), notes_version=("f", 1, 3))
    assert plugin._unshown_notes(other) == ["a", "c"]
    plugin._notes_shown(other, other.notes)  # over the bound: the oldest are forgotten
    assert plugin._unshown_notes(other) == [] and plugin._unshown_notes(config) == ["a", "b"]


def test_signature_file_version(tmp_path):
    path = tmp_path / "s.h"
    missing = adapter.signature_file_version(str(path))
    assert missing[0].endswith("s.h") and missing[1:] == (None, None)
    path.write_text("int f(int a);\n", encoding="utf-8")
    present = adapter.signature_file_version(f"  {path}  ")
    assert present[0] == missing[0] and present[2] == path.stat().st_size and present[1] is not None
    assert adapter.signature_file_version("bad\x00path")[1:] == (None, None)


def test_all_failed_shows_a_message_and_the_report(registered, view):
    bn.set_ui_enabled(True)
    func = make_function(view)
    func.rejected_names.update({"mem", "str_etc_passwd"})
    command("Rename Variables").action(view, func)
    assert "2 new name(s) could not be applied." in bn.message_boxes[-1]["text"]
    assert "## Not applied" in markdown_reports()[-1]["contents"]


def test_successful_rename_is_quiet_unless_asked(registered, view):
    bn.set_ui_enabled(True)
    func = make_function(view)
    command("Rename Variables").action(view, func)
    assert bn.message_boxes == [] and markdown_reports() == []
    assert any("renamed 2 of 2" in text for text in bn.logged("info"))
    bn.Settings().set_bool(plugin.SETTING_SHOW_REPORT, True)
    second = make_function(view, 0x2000)
    command("Rename Variables").action(view, second)
    report = markdown_reports()[-1]
    assert "2 variables renamed" in report["contents"] and "Name Return Values" in report["contents"]


def test_skipped_analysis_can_be_forced(registered, view):
    func = make_function(view)
    func.analysis_skipped = True
    command("Rename Variables").action(view, func)  # headless: an error with the remedy
    assert any("Reanalyze Function" in text for text in bn.logged("error"))
    bn.set_ui_enabled(True)
    bn.queue_answers("show_message_box", NO)
    command("Rename Variables").action(view, func)
    assert "Analyze this function now?" in bn.message_boxes[-1]["text"] and func.analysis_skipped is True
    bn.queue_answers("show_message_box", YES)
    command("Preview Renames").action(view, func)
    assert func.analysis_skipped is False and func.reanalyzed == 1
    assert any("analysis requested" in text for text in bn.logged("info"))


def test_forced_analysis_refused(registered, view, monkeypatch):
    func = make_function(view)
    func.analysis_skipped = True
    bn.set_ui_enabled(True)
    monkeypatch.setattr(adapter, "force_analysis", lambda func: False)
    bn.queue_answers("show_message_box", YES)
    command("Rename Variables").action(view, func)
    assert "did not accept the analysis request" in bn.message_boxes[-1]["text"]


def test_rename_variables_on_this_line(registered, view):
    func = make_function(view)
    line = func.root.body[1]  # var_18 = "/etc/passwd"
    line.function = bn.HighLevelILFunction(func.root, func)
    command("Rename Variables on This Line").action(view, line)
    assert [var.name for var in func.vars] == ["rax_1", "str_etc_passwd"]
    assert view.transactions == ["begin", "commit"]
    bn.set_ui_enabled(True)
    command("Rename Variables on This Line").action(view, line)
    assert "No variable on this line was renamed." in bn.message_boxes[-1]["text"]
    orphan = HLIL.nop()
    command("Rename Variables on This Line").action(view, orphan)
    assert "does not belong to a function" in bn.message_boxes[-1]["text"]
    func.hlil_available = False
    command("Rename Variables on This Line").action(view, line)
    assert "HLIL is not available" in bn.message_boxes[-1]["text"]


def test_preview_shows_evidence_and_a_hint(registered, view):
    func = make_function(view)
    command("Preview Renames").action(view, func)
    report = markdown_reports()[-1]
    assert "| `var_18` | `str_etc_passwd` | Name String Variables | assigned \"/etc/passwd\" |" in report["contents"]
    assert escaped("Apply Selected Renames... lets you choose") in report["contents"] and report["view"] is view
    empty = view.add_function(0x2000)
    empty.add_var("count")
    empty.root = HLIL.block()
    command("Preview Renames").action(view, empty)
    report = markdown_reports()[-1]
    assert escaped("No variable in sub_2000 would be renamed.") in report["contents"]
    assert "No variable in sub_2000 would be renamed." in report["plaintext"]


def test_apply_selected_renames(registered, view):
    func = make_function(view)
    bn.queue_answers("get_form_input", [False, True])
    command("Apply Selected Renames...").action(view, func)
    form = [call for call in bn.interaction_calls if call[0] == "get_form_input"][-1][1][0]
    boxes = [field for field in form if isinstance(field, bn.CheckboxField)]
    assert [box.prompt.split("   ")[0] for box in boxes] == ["rax_1  ->  mem", "var_18  ->  str_etc_passwd"]
    assert "Name Return Values: return value of malloc" in boxes[0].prompt
    assert [var.name for var in func.vars] == ["rax_1", "str_etc_passwd"] and view.transactions == ["begin", "commit"]
    bn.queue_answers("get_form_input", False)  # cancelled
    command("Apply Selected Renames...").action(view, func)
    assert func.vars[0].name == "rax_1"
    bn.queue_answers("get_form_input", [False])  # nothing checked
    command("Apply Selected Renames...").action(view, func)
    assert func.vars[0].name == "rax_1" and any("no rename selected" in text for text in bn.logged("info"))
    command("Apply Selected Renames...").action(view, func)  # defaults: everything checked
    assert func.vars[0].name == "mem"
    bn.set_ui_enabled(True)
    command("Apply Selected Renames...").action(view, func)
    assert "No variable in sub_1000 needs a new name." in bn.message_boxes[-1]["text"]
    func.hlil_available = False
    command("Apply Selected Renames...").action(view, func)
    assert "HLIL is not available" in bn.message_boxes[-1]["text"]


def test_apply_selected_with_more_renames_than_the_form_lists(registered, view, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_FORM_ROWS", 1)
    func = make_function(view)
    bn.queue_answers("get_form_input", [False, True])  # skip the listed one, apply the rest
    command("Apply Selected Renames...").action(view, func)
    form = [call for call in bn.interaction_calls if call[0] == "get_form_input"][-1][1][0]
    assert form[-1].prompt == "Also apply the 1 renames not listed here"
    assert [var.name for var in func.vars] == ["rax_1", "str_etc_passwd"]
    assert len(plugin._form_label(type("R", (), {"old": "x" * 200, "new": "y", "rules": ("r",), "evidence": ("",)})())) == 160


# -------------------------------------------------------------- all functions


def test_rename_all_asks_first(registered, view):
    make_function(view)
    library = make_function(view, 0x2000, symbol=Symbol(SymbolType.LibraryFunctionSymbol, 0x2000, "libfunc"))
    bn.set_ui_enabled(True)
    bn.queue_answers("show_message_box", NO)
    command("Rename Variables in All Functions").action(view)
    assert "in 1 function(s)?" in bn.message_boxes[-1]["text"]
    # only the counting task ran (off the UI thread); no rename task started
    assert [type(task) for task in bn.BackgroundTaskThread.started] == [plugin._CommandTask]
    assert plugin._RUNNING == set()
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, False)
    command("Rename Variables in All Functions").action(view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task.skipped_library == 1 and [var.name for var in library.vars] == ["rax_1", "var_18"]
    report = markdown_reports()[-1]
    assert "1 library function(s) were left alone" in report["plaintext"] and "[0x1000](binaryninja://?expr=0x1000)" in report["contents"]
    bn.Settings().set_bool(plugin.SETTING_SKIP_LIBRARY, False)
    command("Rename Variables in All Functions").action(view)
    assert [var.name for var in library.vars] == ["mem", "str_etc_passwd"]


def test_preview_all_changes_nothing(registered, view):
    first = make_function(view)
    make_function(view, 0x2000)
    bn.set_ui_enabled(True)
    command("Preview Renames in All Functions").action(view)
    assert [var.name for var in first.vars] == ["rax_1", "var_18"] and view.transactions == [] and view.analysis_updates == 0
    report = markdown_reports()[-1]
    assert report["title"] == "Quick Rename preview: all functions"
    assert "4 variables would be renamed in 2 functions (2 functions processed)." in report["contents"]
    assert "Nothing was changed." in report["plaintext"] and bn.message_boxes == []
    assert any("would be renamed" in text for text in bn.logged("info"))


def test_rename_all_processes_callees_first_and_sweeps(registered, view):
    bn.Settings().set_integer(plugin.SETTING_SWEEPS, 3)
    view.define_data_var(0x500, Type.pointer(Type.function(Type.int(4), [(Type.int(8), "hFile")])), "CloseHandle")
    caller = view.add_function(0x1000)
    value = caller.add_var("var_8")
    caller.root = HLIL.block(HLIL.call(HLIL.const_ptr(0x2000), HLIL.var(value)))
    callee = view.add_function(0x2000, "helper")
    param = callee.add_var("arg1", param=True, source_type=REG)
    callee.root = HLIL.block(HLIL.call(HLIL.const_ptr(0x500), HLIL.var(param)))
    command("Rename Variables in All Functions").action(view)
    assert param.name == "hFile" and value.name == "hFile"  # the caller learned helper's new parameter name
    task = bn.BackgroundTaskThread.started[-1]
    assert task.sweeps == 3 and [entry.address for entry in task.entries] == [0x1000, 0x2000]
    assert any("(sweep 1 of 3)" in text for text in task.progress_history)


def test_rename_all_cancel_note_and_failure_details(registered, view):
    for index in range(40):
        make_function(view, 0x1000 + index * 0x100)
    view.functions[0].rejected_names.add("mem")
    bn.BackgroundTaskThread.cancel_after_updates = 2
    bn.set_ui_enabled(True)
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, False)
    command("Rename Variables in All Functions").action(view)
    report = markdown_reports()[-1]
    assert CANCELLED_NOTE in report["contents"] and "## Not applied" in report["contents"]
    assert any("mem not applied" in text for text in bn.logged("warn"))


def test_rename_all_fatal_errors_are_shown_and_rolled_back(registered, view, monkeypatch):
    func = make_function(view)
    bn.set_ui_enabled(True)
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, False)

    def broken_merge(*args, **kwargs):
        raise RuntimeError("bookkeeping broke")

    monkeypatch.setattr(plugin.RenameAllTask, "_merge", staticmethod(broken_merge))
    command("Rename Variables in All Functions").action(view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task.error == "bookkeeping broke" and plugin._RUNNING == set()
    assert "the changes made so far were rolled back" in bn.message_boxes[-1]["text"]
    assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon
    assert [var.name for var in func.vars] == ["rax_1", "var_18"] and view.transactions == ["begin", "revert"]
    command("Preview Renames in All Functions").action(view)
    assert "Preview Renames in All Functions failed" in bn.message_boxes[-1]["text"]
    assert "rolled back" not in bn.message_boxes[-1]["text"]


def test_errors_after_the_renames_were_committed_say_so(registered, view, monkeypatch):
    func = make_function(view)
    bn.set_ui_enabled(True)
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, False)

    def broken_report(self):
        raise RuntimeError("report broke")

    monkeypatch.setattr(plugin.RenameAllTask, "_report", broken_report)
    command("Rename Variables in All Functions").action(view)
    text = bn.message_boxes[-1]["text"]
    assert "The renames were kept; Edit > Undo reverts them in one step." in text and "rolled back" not in text
    assert [var.name for var in func.vars] == ["mem", "str_etc_passwd"] and view.transactions == ["begin", "commit"]


def test_rename_this_function_and_its_callees(registered, view):
    top = make_function(view, 0x1000, "top")
    middle = make_function(view, 0x2000, "middle")
    leaf = make_function(view, 0x3000, "leaf")
    unrelated = make_function(view, 0x4000, "unrelated")
    top.callee_starts = [0x2000]
    middle.callee_starts = [0x3000, 0x1000]  # recursion is fine
    leaf.callee_starts = []
    assert sorted(func.start for func in plugin.callee_closure(top)) == [0x1000, 0x2000, 0x3000]
    bn.set_ui_enabled(True)
    bn.queue_answers("show_message_box", NO)
    command("Rename Variables in This Function and Its Callees").action(view, top)
    assert "in 3 function(s)?" in bn.message_boxes[-1]["text"]
    assert bn.message_boxes[-1]["title"] == "Quick Rename: Rename Variables in This Function and Its Callees"
    assert top.vars[0].name == "rax_1" and plugin._RUNNING == set()
    bn.queue_answers("show_message_box", YES)
    command("Rename Variables in This Function and Its Callees").action(view, top)
    assert [func.vars[0].name for func in (top, middle, leaf, unrelated)] == ["mem", "mem", "mem", "rax_1"]
    report = markdown_reports()[-1]
    assert report["title"] == "Quick Rename: top and its callees" and "3 functions processed" in report["contents"]


def test_callee_closure_tolerates_broken_functions():
    class Broken:
        start = 0x10

        @property
        def callees(self):
            raise RuntimeError

    class Nameless:
        start = None
        callees = []

    assert [func.start for func in plugin.callee_closure(Broken())] == [0x10]
    assert plugin.callee_closure(Nameless()) == []


def test_rename_after_initial_analysis(registered, view):
    make_function(view)
    callback = bn.BinaryViewType.initial_analysis_callbacks[-1]
    callback(view)
    assert bn.BackgroundTaskThread.started == []
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    bn.set_ui_enabled(True)
    callback(view)  # no confirmation
    assert bn.BackgroundTaskThread.started and view.functions[0].vars[0].name == "mem" and bn.message_boxes == []
    assert len(markdown_reports()) == 1  # names were given: the report is shown
    assert view.metadata[adapter.STATE_KEY] == {"version": 1, "autoRan": True} and adapter.auto_run_done(view)
    callback(view)  # e.g. the database is opened again: it already ran for this file, so nothing runs
    assert len(bn.BackgroundTaskThread.started) == 1 and len(markdown_reports()) == 1
    assert any("already ran for this file" in text for text in bn.logged("info"))


def test_rename_after_initial_analysis_does_not_undo_a_reset(registered, view):
    func = make_function(view)
    callback = bn.BinaryViewType.initial_analysis_callbacks[-1]
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    callback(view)
    assert func.vars[0].name == "mem"
    command("Reset Quick Rename Names in All Functions").action(view)
    assert func.vars[0].name == "rax_1" and adapter.recorded_names(func) == {}
    callback(view)  # the saved database is reopened
    assert func.vars[0].name == "rax_1" and len(rename_all_runs()) == 1  # (the reset ran in tasks of its own)
    # a new file (no mark in its metadata) is renamed once
    other = bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture("x86_64"))
    second = make_function(other)
    callback(other)
    assert second.vars[0].name == "mem" and len(rename_all_runs()) == 2


def test_rename_after_initial_analysis_failures(registered, view, monkeypatch):
    make_function(view)
    callback = bn.BinaryViewType.initial_analysis_callbacks[-1]
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    plugin._RUNNING.add(plugin._view_key(view))
    callback(view)  # cannot start: the mark is taken back so a later analysis may try again
    assert any("Rename After Initial Analysis failed" in text for text in bn.logged("error"))
    assert not adapter.auto_run_done(view) and adapter.STATE_KEY not in view.metadata
    plugin._RUNNING.discard(plugin._view_key(view))

    def refuse(key, md, flags=None, isAuto=None):  # noqa: N803 - real API name
        raise RuntimeError("read-only metadata")

    monkeypatch.setattr(view, "store_metadata", refuse)
    callback(view)  # without a way to remember the run it would repeat on every reopening: it does not run
    assert bn.BackgroundTaskThread.started == []
    assert any("cannot record the run" in text for text in bn.logged("warn"))


def test_rename_after_initial_analysis_retries_after_a_rolled_back_failure(registered, view, monkeypatch):
    func = make_function(view)
    callback = bn.BinaryViewType.initial_analysis_callbacks[-1]
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    bn.set_ui_enabled(True)

    def broken_merge(*args, **kwargs):
        raise RuntimeError("bookkeeping broke")

    with monkeypatch.context() as patch:
        patch.setattr(plugin.RenameAllTask, "_merge", staticmethod(broken_merge))
        callback(view)  # the background task fails after it started: its renames are rolled back
    task = bn.BackgroundTaskThread.started[-1]
    assert task.error == "bookkeeping broke" and task.auto_run and not task.committed
    assert [var.name for var in func.vars] == ["rax_1", "var_18"] and view.transactions == ["begin", "revert"]
    assert not adapter.auto_run_done(view) and adapter.STATE_KEY not in view.metadata
    assert "tries again after the next initial analysis" in bn.message_boxes[-1]["text"]
    callback(view)  # the next initial analysis (e.g. the file is opened again) retries and succeeds
    assert len(bn.BackgroundTaskThread.started) == 2 and func.vars[0].name == "mem" and adapter.auto_run_done(view)


def test_rename_after_initial_analysis_keeps_the_mark_once_renames_were_committed(registered, view, monkeypatch):
    func = make_function(view)
    callback = bn.BinaryViewType.initial_analysis_callbacks[-1]
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    bn.set_ui_enabled(True)

    def broken_report(self):
        raise RuntimeError("report broke")

    monkeypatch.setattr(plugin.RenameAllTask, "_report", broken_report)
    callback(view)  # the renames were committed before the failure: the file counts as renamed
    assert func.vars[0].name == "mem" and view.transactions == ["begin", "commit"] and adapter.auto_run_done(view)
    assert "tries again" not in bn.message_boxes[-1]["text"]
    callback(view)
    assert len(bn.BackgroundTaskThread.started) == 1
    # a failing manual command never touches the mark
    other = bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture("x86_64"))
    make_function(other)
    monkeypatch.setattr(plugin.RenameAllTask, "_merge", staticmethod(lambda *args, **kwargs: 1 / 0))
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, False)
    other.store_metadata(adapter.STATE_KEY, {"version": 1, "autoRan": True})
    command("Rename Variables in All Functions").action(other)
    assert bn.BackgroundTaskThread.started[-1].error and adapter.auto_run_done(other)

def test_auto_run_marks_survive_odd_metadata(view):
    assert adapter.auto_run_done(view) is False
    view.metadata[adapter.STATE_KEY] = {"version": 1, "autoRan": False}
    assert adapter.auto_run_done(view) is False
    assert adapter.mark_auto_run(view) is True and adapter.auto_run_done(view) is True
    adapter.clear_auto_run(view)
    assert adapter.auto_run_done(view) is False
    adapter.clear_auto_run(object())  # no metadata API: ignored
    assert adapter.auto_run_done(object()) is False and adapter.mark_auto_run(object()) is False


def test_auto_run_state_key_follows_the_package_name():
    assert adapter.STATE_KEY == "quick_rename.state" and adapter.STATE_VERSION == 1
    assert adapter.LEGACY_AUTO_RUN_KEY == "quick_rename.autoRan"


def test_auto_run_mark_of_version_1_0_0_is_carried_over(view):
    view.metadata[adapter.LEGACY_AUTO_RUN_KEY] = 1  # a database saved by the first release
    assert adapter.auto_run_done(view) is True
    assert adapter.LEGACY_AUTO_RUN_KEY in view.metadata  # reading changes nothing
    assert adapter.mark_auto_run(view) is True  # the next write moves the mark to the new key
    assert view.metadata == {adapter.STATE_KEY: {"version": 1, "autoRan": True}}
    view.metadata = {adapter.LEGACY_AUTO_RUN_KEY: 1}
    adapter.clear_auto_run(view)  # forgetting the run forgets the old mark too
    assert view.metadata == {} and adapter.auto_run_done(view) is False
    view.metadata = {adapter.LEGACY_AUTO_RUN_KEY: 0}
    assert adapter.auto_run_done(view) is False


def test_auto_run_mark_of_version_1_0_0_survives_a_failed_write(view, monkeypatch):
    view.metadata[adapter.LEGACY_AUTO_RUN_KEY] = 1

    def refuse(key, md, flags=None, isAuto=None):  # noqa: N803 - real API name
        raise RuntimeError("read-only metadata")

    monkeypatch.setattr(view, "store_metadata", refuse)
    assert adapter.mark_auto_run(view) is False
    assert view.metadata == {adapter.LEGACY_AUTO_RUN_KEY: 1} and adapter.auto_run_done(view) is True


def test_auto_run_after_upgrade_does_not_rename_again(registered, view):
    func = make_function(view)
    view.metadata[adapter.LEGACY_AUTO_RUN_KEY] = 1  # renamed automatically by the first release, then reset by hand
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    bn.BinaryViewType.initial_analysis_callbacks[-1](view)
    assert bn.BackgroundTaskThread.started == [] and func.vars[0].name == "rax_1"
    assert any("already ran for this file" in text for text in bn.logged("info"))


@pytest.mark.parametrize(
    "stored",
    ["text", ["version", 1], {"autoRan": True}, {"version": "1", "autoRan": True}, {"version": True, "autoRan": True},
     {"version": 0, "autoRan": True}, {"version": 1, "autoRan": "yes"}, None],
)
def test_corrupt_auto_run_state_reads_as_not_run_and_is_replaced(view, stored):
    view.metadata[adapter.STATE_KEY] = stored
    view.metadata[adapter.LEGACY_AUTO_RUN_KEY] = 1  # ignored: the new key is present
    assert adapter.auto_run_done(view) is False
    assert adapter.mark_auto_run(view) is True
    assert view.metadata == {adapter.STATE_KEY: {"version": 1, "autoRan": True}}


def test_auto_run_state_of_a_newer_version_is_read_but_never_overwritten(registered, view):
    newer = {"version": 2, "autoRan": True, "future": [1, 2]}
    view.metadata[adapter.STATE_KEY] = newer
    assert adapter.auto_run_done(view) is True
    assert adapter.mark_auto_run(view) is False
    adapter.clear_auto_run(view)
    assert view.metadata[adapter.STATE_KEY] == newer
    unknown = {"version": 3, "future": True}  # no mark this version understands: the run cannot be recorded
    view.metadata[adapter.STATE_KEY] = unknown
    make_function(view)
    bn.Settings().set_bool(plugin.SETTING_AFTER_ANALYSIS, True)
    bn.BinaryViewType.initial_analysis_callbacks[-1](view)
    assert bn.BackgroundTaskThread.started == [] and view.metadata[adapter.STATE_KEY] == unknown
    assert any("cannot record the run" in text for text in bn.logged("warn"))


# -------------------------------------------------------------------- reset


def test_reset_names(registered, view):
    func = make_function(view)
    bn.set_ui_enabled(True)
    command("Reset Quick Rename Names").action(view, func)
    assert "has not renamed any variable in sub_1000" in bn.message_boxes[-1]["text"]
    command("Rename Variables").action(view, func)
    command("Reset Quick Rename Names").action(view, func)
    assert [var.name for var in func.vars] == ["rax_1", "var_18"]
    assert "Restored the earlier names of 2 variable(s) in sub_1000." in bn.message_boxes[-1]["text"]
    command("Rename Variables").action(view, func)
    func.create_user_var(func.vars[0], func.vars[0].type, "chosen")
    command("Reset Quick Rename Names").action(view, func)
    assert "Kept 1: chosen (renamed since Quick Rename named it)." in bn.message_boxes[-1]["text"]


def test_reset_all(registered, view):
    first, second = make_function(view), make_function(view, 0x2000)
    bn.set_ui_enabled(True)
    command("Reset Quick Rename Names in All Functions").action(view)
    assert "has not renamed any variable in this file" in bn.message_boxes[-1]["text"]
    command("Rename Variables").action(view, first)
    command("Rename Variables").action(view, second)
    second.create_user_var(second.vars[1], second.vars[1].type, "mine")
    bn.queue_answers("show_message_box", NO)
    command("Reset Quick Rename Names in All Functions").action(view)
    assert first.vars[0].name == "mem"
    bn.queue_answers("show_message_box", YES)
    command("Reset Quick Rename Names in All Functions").action(view)
    assert [var.name for var in first.vars] == ["rax_1", "var_18"] and [var.name for var in second.vars] == ["rax_1", "mine"]
    text = bn.message_boxes[-1]["text"]
    assert "Restored the earlier names of 3 variable(s) in 2 function(s)." in text and "1 variable(s) renamed since were kept." in text


def test_reset_text_lists_at_most_ten_kept_names():
    outcome = adapter.ResetOutcome([], [(f"v{index}", "why") for index in range(12)])
    assert _ends_with_ellipsis(plugin._reset_text("f", outcome))


def _ends_with_ellipsis(text):
    return text.endswith(" ....") and "Kept 12:" in text


# ------------------------------------------------------ signature file, exports


def test_check_signature_file_can_set_the_setting(registered, view, tmp_path):
    chosen = tmp_path / "chosen.h"
    chosen.write_text("int a(int x);\n", encoding="utf-8")
    bn.set_ui_enabled(True)
    bn.queue_answers("get_open_filename_input", str(chosen))
    bn.queue_answers("show_message_box", NO)
    command("Check Signature File...").action(view)
    assert "Use this file as the signature file" in bn.message_boxes[-1]["text"]
    assert bn.Settings().get_string(plugin.SETTING_SIGNATURE_FILE) == ""
    bn.queue_answers("get_open_filename_input", str(chosen))
    bn.queue_answers("show_message_box", YES)
    command("Check Signature File...").action(view)
    assert bn.Settings().get_string(plugin.SETTING_SIGNATURE_FILE) == str(chosen)
    assert bn.Settings.scopes[plugin.SETTING_SIGNATURE_FILE] == bn.SettingsScope.SettingsUserScope
    command("Check Signature File...").action(view)  # configured now: checked without asking
    assert bn.message_boxes[-1]["buttons"] == bn.MessageBoxButtonSet.OKButtonSet


def test_check_signature_file_setting_failure(registered, view, tmp_path, monkeypatch):
    chosen = tmp_path / "chosen.h"
    chosen.write_text("int a(int x);\n", encoding="utf-8")
    bn.set_ui_enabled(True)
    monkeypatch.setattr(bn.Settings, "set_string", lambda self, *args: False)
    bn.queue_answers("get_open_filename_input", str(chosen))
    bn.queue_answers("show_message_box", YES)
    command("Check Signature File...").action(view)
    assert "could not set quick_rename.signatureFile" in bn.message_boxes[-1]["text"]
    empty = tmp_path / "empty.h"
    empty.write_text("typedef int t;\n", encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(empty))
    command("Check Signature File...").action(view)  # no prototypes: nothing to offer
    assert bn.message_boxes[-1]["buttons"] == bn.MessageBoxButtonSet.OKButtonSet


def test_exports_confirm_what_they_wrote(registered, view, tmp_path):
    bn.set_ui_enabled(True)
    signatures = tmp_path / "builtin.h"
    bn.queue_answers("get_save_filename_input", str(signatures))
    command("Export Built-in Signatures...").action(view)
    assert f"signatures to {signatures}." in bn.message_boxes[-1]["text"]
    func = make_function(view)
    model = tmp_path / "model.json"
    bn.queue_answers("get_save_filename_input", str(model))
    command("Export Function Model...").action(view, func)
    text = bn.message_boxes[-1]["text"]
    assert str(model) in text and "string literals" in text and "Review it before sharing" in text
    assert json.loads(model.read_text(encoding="utf-8"))["name"] == "sub_1000"


def test_registration_survives_a_missing_analysis_event(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)

    class NoEvents:
        @staticmethod
        def add_binaryview_initial_analysis_completion_event(callback):
            raise RuntimeError("License is not valid")

    monkeypatch.setattr(bn, "BinaryViewType", NoEvents)
    assert plugin.register() is True
    assert any("Rename After Initial Analysis is unavailable" in text for text in bn.logged("warn"))


# ------------------------------------------- work over many functions stays off the UI thread


def _chain(view, count):
    functions = [make_function(view, 0x1000 + index * 0x100, f"f{index}") for index in range(count)]
    for caller, callee in zip(functions, functions[1:]):
        caller.callee_starts = [callee.start]
    functions[-1].callee_starts = []
    return functions


@pytest.mark.parametrize("confirm", [True, False])
def test_callees_and_library_checks_are_read_in_background_tasks(registered, view, monkeypatch, confirm):
    functions = _chain(view, 3)
    reads = []
    real_callees = type(functions[0]).callees

    def spy_callees(self):
        reads.append(("callees", len(bn.BackgroundTaskThread.started)))
        return real_callees.fget(self)

    real_library = adapter.is_library_function

    def spy_library(func):
        reads.append(("library", len(bn.BackgroundTaskThread.started)))
        return real_library(func)

    monkeypatch.setattr(type(functions[0]), "callees", property(spy_callees))
    monkeypatch.setattr(adapter, "is_library_function", spy_library)
    bn.set_ui_enabled(True)
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, confirm)
    bn.queue_answers("show_message_box", YES)
    command("Rename Variables in This Function and Its Callees").action(view, functions[0])
    # nothing walked the call graph or classified a function before a background task had started
    assert reads and all(started > 0 for _, started in reads)
    assert {kind for kind, _ in reads} == {"callees", "library"}
    assert [func.vars[0].name for func in functions] == ["mem", "mem", "mem"] and plugin._RUNNING == set()
    run = rename_all_runs()[-1]
    assert run._title() == "Rename Variables in This Function and Its Callees" and len(run.entries) == 3
    if confirm:
        assert "in 3 function(s)?" in bn.message_boxes[0]["text"]
        assert isinstance(bn.BackgroundTaskThread.started[0], plugin._CommandTask)  # the counting task


def test_rename_all_counts_in_a_background_task(registered, view, monkeypatch):
    make_function(view)
    seen = []
    real_library = adapter.is_library_function
    monkeypatch.setattr(adapter, "is_library_function",
                        lambda func: seen.append(len(bn.BackgroundTaskThread.started)) or real_library(func))
    bn.set_ui_enabled(True)
    bn.queue_answers("show_message_box", YES)
    command("Rename Variables in All Functions").action(view)
    assert seen and all(started > 0 for started in seen)
    assert "in 1 function(s)?" in bn.message_boxes[0]["text"] and rename_all_runs()[-1]._title() == "Rename Variables in All Functions"
    assert plugin._RUNNING == set()


def test_cancelling_the_count_asks_nothing_and_releases_the_file(registered, view):
    _chain(view, 3)
    bn.set_ui_enabled(True)
    bn.BackgroundTaskThread.cancel_after_updates = 1
    command("Rename Variables in This Function and Its Callees").action(view, view.functions[0])
    assert bn.message_boxes == [] and rename_all_runs() == [] and plugin._RUNNING == set()
    command("Rename Variables in All Functions").action(view)
    assert bn.message_boxes == [] and rename_all_runs() == [] and plugin._RUNNING == set()


def test_the_file_stays_busy_until_the_question_is_answered(registered, view, monkeypatch):
    make_function(view)
    bn.set_ui_enabled(True)
    busy = []
    real_confirm = plugin._confirm_all

    def confirm(bv, key, *args):
        busy.append(key in plugin._RUNNING)  # the count handed the file over to the question
        with pytest.raises(plugin._UserError):
            plugin._start_all(bv, apply=True, confirm=True)
        real_confirm(bv, key, *args)

    monkeypatch.setattr(plugin, "_confirm_all", confirm)
    bn.queue_answers("show_message_box", NO)
    command("Rename Variables in All Functions").action(view)
    assert busy == [True] and rename_all_runs() == [] and plugin._RUNNING == set()


def test_cancelling_the_callee_search_in_the_run_renames_nothing(registered, view):
    functions = _chain(view, 3)
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, False)
    bn.BackgroundTaskThread.cancel_after_updates = 1
    command("Rename Variables in This Function and Its Callees").action(view, functions[0])
    run = rename_all_runs()[-1]
    assert run.was_cancelled and run.entries == [] and functions[0].vars[0].name == "rax_1"
    assert plugin._RUNNING == set()


@pytest.mark.parametrize("confirm", [True, False])
def test_callee_search_cap_is_logged_and_reported(registered, view, monkeypatch, confirm):
    functions = _chain(view, 4)
    monkeypatch.setattr(plugin, "MAX_CALLEES", 2)
    bn.set_ui_enabled(True)
    bn.Settings().set_bool(plugin.SETTING_CONFIRM_ALL, confirm)
    bn.queue_answers("show_message_box", YES)
    command("Rename Variables in This Function and Its Callees").action(view, functions[0])
    assert any("stopped at 2 functions" in text and "f0" in text for text in bn.logged("warn"))
    report = markdown_reports()[-1]
    assert "at least 2 functions are reached and the others were not processed" in report["plaintext"]
    assert [func.vars[0].name for func in functions] == ["mem", "mem", "rax_1", "rax_1"]


def test_callee_closure_reports_truncation_only_when_functions_are_left():
    class Node:
        def __init__(self, start, callees=()):
            self.start = start
            self.callees = list(callees)
            self.name = f"n{start}"

    leaf = Node(3)
    loop = Node(1)
    middle = Node(2, [leaf, loop])
    loop.callees = [middle]
    found, truncated = plugin._callee_closure(loop, 3)
    assert sorted(node.start for node in found) == [1, 2, 3] and truncated is False
    found, truncated = plugin._callee_closure(loop, 2)
    assert len(found) == 2 and truncated is True
    # only already found functions are left on the stack: nothing was dropped
    back = Node(5)
    top = Node(4, [back])
    back.callees = [top]
    assert plugin._callee_closure(top, 2)[1] is False
    many = Node(0, [Node(10 + index) for index in range(600)])
    counts = []
    found, truncated = plugin._callee_closure(many, 10_000, should_stop=lambda: True, progress=counts.append)
    assert truncated is False and counts and len(found) < 601
    assert len(plugin.callee_closure(many)) == 601


def test_more_rejected_proposals_than_recorded_say_at_least(registered, view):
    bn.set_ui_enabled(True)
    func = view.add_function(0x1000)
    x = func.add_var("var_8")
    func.root = HLIL.block(HLIL.var_init(x, HLIL.call(HLIL.const_ptr(0x10))))

    def fake_process(func, config, **kwargs):
        from quick_rename.core.engine import RenameResult, Skip

        result = RenameResult("f", (), 1, True, (Skip("r", "var_8", "rax", "name looks generated"),), skips_truncated=True)
        outcome = adapter.FunctionOutcome("f", 0x1000, result)
        outcome.auto_count = 1
        outcome.variables = {"var_8": x}
        return outcome

    plugin_process = adapter.process_function
    try:
        adapter.process_function = fake_process
        command("Rename Variables").action(view, func)
        assert "At least 1 proposal(s) were rejected; Preview Renames lists them." in bn.message_boxes[-1]["text"]
        line = func.root.body[0]
        line.function = bn.HighLevelILFunction(func.root, func)
        bn.message_boxes.clear()
        command("Rename Variables on This Line").action(view, line)  # the line's result keeps the mark
        assert "At least 1 proposal(s) were rejected" in bn.message_boxes[-1]["text"]
    finally:
        adapter.process_function = plugin_process
