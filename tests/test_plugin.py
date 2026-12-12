"""Plugin commands and settings against the fake API."""

from __future__ import annotations

import json
import re

import binaryninja as bn
import pytest
from binaryninja import HLIL, Type, VariableSourceType

from quick_rename import bn_adapter as adapter
from quick_rename import plugin
from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES
from quick_rename.core.serialize import loads_model
from quick_rename.core.signatures import parse_signatures


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_RUNNING", set())
    assert plugin.register() is True
    return plugin


def make_function(bv, start=0x1000, name=None):
    bv.define_data_var(0x100, Type.pointer(Type.function(Type.pointer(Type.void()), [(Type.int(8), "size")])), "malloc")
    func = bv.add_function(start, name)
    mem = func.add_var("rax_1", Type.pointer(Type.void()), source_type=VariableSourceType.RegisterVariableSourceType)
    path = func.add_var("var_18", Type.pointer(Type.char()))
    func.root = HLIL.block(
        HLIL.var_init(mem, HLIL.call(HLIL.import_(0x100), HLIL.const(16))),
        HLIL.var_init(path, HLIL.const_ptr(0x2000, "/etc/passwd")),
    )
    return func


@pytest.fixture
def view():
    return bn.BinaryView(b"\x00" * 0x100, arch=bn.Architecture("x86_64"))


def command(name):
    return bn.PluginCommand.find(plugin.MENU + name)


# ---------------------------------------------------------------- settings


def test_settings_are_registered(registered):
    assert bn.Settings.groups == {"quick_rename": "Quick Rename"}
    # one group named after the package, every key inside it (the names the first release already used)
    assert plugin.SETTINGS_GROUP == "quick_rename"
    assert all(key.startswith(plugin.SETTINGS_GROUP + ".") for key, _ in plugin.SETTINGS)
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert bn.Settings.rejected == []
    schema = bn.Settings.schema
    assert schema["quick_rename.rules.pointerPrefix"]["default"] is False
    assert schema["quick_rename.rules.calleeParam"]["default"] is True
    assert schema["quick_rename.maxPasses"]["maxValue"] == 10 and schema["quick_rename.maxPasses"]["minValue"] == 1
    assert schema["quick_rename.signatureFile"]["uiSelectionAction"] == "file"
    for _, properties in plugin.SETTINGS:
        assert properties["description"] and properties["title"]


def test_config_defaults_and_overrides(registered, view, tmp_path):
    config = plugin._config(view)
    assert config.enabled["pointer_prefix"] is False and config.enabled["string_const"] is True
    assert config.return_fallback and config.use_binary_types and config.max_passes == 10
    assert config.signatures is BUILTIN_SIGNATURES and config.notes == ()
    settings = bn.Settings()
    settings.set_bool("quick_rename.rules.pointerPrefix", True)
    settings.set_bool("quick_rename.rules.copyPropagation", False)
    settings.set_bool("quick_rename.returnValueFallback", False)
    settings.set_bool("quick_rename.useBinaryNinjaTypes", False)
    settings.set_integer("quick_rename.maxPasses", 99)
    signature_file = tmp_path / "mine.h"
    signature_file.write_text("int mine(int alpha);\nint broken(;\n", encoding="utf-8")
    settings.set_string("quick_rename.signatureFile", str(signature_file))
    config = plugin._config(view)
    assert config.enabled["pointer_prefix"] and not config.enabled["copy_prop"]
    assert not config.return_fallback and not config.use_binary_types and config.max_passes == 10
    assert config.signatures is BUILTIN_SIGNATURES and config.file_layer.get("mine").param_names == ("alpha",)
    assert config.database().get("mine").param_names == ("alpha",) and config.database().get("malloc") is not None
    assert len(config.notes) == 1 and "1 problem(s)" in config.notes[0] and "line 2" in config.notes[0]
    settings.set_integer("quick_rename.maxPasses", 0)
    settings.set_string("quick_rename.signatureFile", str(tmp_path / "missing.h"))
    config = plugin._config(view)
    assert config.max_passes == 1 and config.file_layer is None and "was not used" in config.notes[0]


def test_config_without_registered_settings(view):
    config = plugin._config(view)
    assert config.max_passes == 10 and config.enabled["callee_param"] and config.signatures is BUILTIN_SIGNATURES


def test_setting_helpers_survive_broken_settings(view):
    class Broken:
        def contains(self, key):
            raise RuntimeError

    assert plugin._setting_bool(Broken(), "k", True, view) is True
    assert plugin._setting_int(Broken(), "k", 5, view) == 5
    assert plugin._setting_str(Broken(), "k", view) == ""


# ---------------------------------------------------------------- commands


def test_rename_variables_command(registered, view):
    func = make_function(view)
    command("Rename Variables").action(view, func)
    assert [var.name for var in func.vars] == ["mem", "str_etc_passwd"]
    assert view.transactions == ["begin", "commit"] and view.analysis_updates == 1
    assert any("renamed 2 of 2" in text for text in bn.logged("info"))
    command("Rename Variables").action(view, func)  # nothing left to do
    assert any("renamed 0 of 0" in text for text in bn.logged("info"))
    assert view.analysis_updates == 1


def test_rename_variables_reports_failures(registered, view):
    func = make_function(view)
    func.rejected_names.add("mem")
    command("Rename Variables").action(view, func)
    assert [var.name for var in func.vars] == ["rax_1", "str_etc_passwd"]
    assert any("not applied" in text for text in bn.logged("warn"))


def test_rename_variables_without_hlil(registered, view):
    func = make_function(view)
    func.hlil_available = False
    bn.set_ui_enabled(True)
    command("Rename Variables").action(view, func)
    assert bn.message_boxes and "HLIL is not available" in bn.message_boxes[-1]["text"]
    assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon


def test_preview_command(registered, view, tmp_path):
    func = make_function(view)
    bn.Settings().set_string("quick_rename.signatureFile", str(tmp_path / "missing.h"))
    command("Preview Renames").action(view, func)
    report = bn.reports[-1]
    assert report["title"] == "Quick Rename preview: sub_1000"
    assert "| `rax_1` | `mem` | Name Return Values | return value of malloc |" in report["contents"]
    assert "`quick_rename.rules.returnValue`" in report["contents"]  # the setting that turns the rule off
    assert "[0x1000](binaryninja://?expr=0x1000)" in report["contents"] and report["view"] is view
    assert "## Notes" in report["contents"] and "missing.h" in report["plaintext"]
    assert [var.name for var in func.vars] == ["rax_1", "var_18"] and view.transactions == []
    func.hlil_available = False
    command("Preview Renames").action(view, func)
    assert any("HLIL is not available" in text for text in bn.logged("error"))


def test_rename_all_functions(registered, view):
    first = make_function(view, 0x1000)
    second = make_function(view, 0x2000, "second")
    broken = view.add_function(0x3000)
    broken.hlil_available = False
    bn.set_ui_enabled(True)
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # the confirmation
    command("Rename Variables in All Functions").action(view)
    assert "Rename the automatically named variables in 3 function(s)?" in bn.message_boxes[0]["text"]
    assert [var.name for var in first.vars] == ["mem", "str_etc_passwd"]
    assert [var.name for var in second.vars] == ["mem", "str_etc_passwd"]
    assert view.transactions == ["begin", "commit"] and view.analysis_updates == 1
    task = bn.BackgroundTaskThread.started[-1]
    assert task.finished and not task.was_cancelled and len(task.entries) == 3
    report = bn.reports[-1]
    assert "4 variables renamed in 2 functions (3 functions processed)." in report["contents"]
    assert "HLIL is not available" in report["contents"]
    assert plugin._RUNNING == set()


def test_rename_all_can_be_cancelled(registered, view):
    for index in range(40):
        make_function(view, 0x1000 + index * 0x100)
    bn.BackgroundTaskThread.cancel_after_updates = 2
    command("Rename Variables in All Functions").action(view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task.was_cancelled and 16 <= len(task.entries) < 40
    assert any("renamed" in text for text in bn.logged("info"))


def test_rename_all_refuses_to_run_twice(registered, view):
    plugin._RUNNING.add(plugin._view_key(view))
    command("Rename Variables in All Functions").action(view)
    assert any("already running" in text for text in bn.logged("error"))
    assert bn.BackgroundTaskThread.started == []


class OtherWrapper:
    """Another Python object for the same view, as the real API makes one for every command and event:
    attributes come from the view, and it hashes and compares like the view (by its core handle)."""

    def __init__(self, wrapped):
        self._wrapped = wrapped

    def __getattr__(self, name):
        return getattr(self._wrapped, name)

    def __hash__(self):
        return hash(self._wrapped)

    def __eq__(self, other):
        return self._wrapped is getattr(other, "_wrapped", other)


def test_the_running_guard_knows_every_wrapper_of_a_view(registered, view):
    func = make_function(view)
    assert plugin._view_key(OtherWrapper(view)) == plugin._view_key(view)
    plugin._RUNNING.add(plugin._view_key(view))
    command("Rename Variables in All Functions").action(OtherWrapper(view))
    assert any("already running" in text for text in bn.logged("error"))
    assert bn.BackgroundTaskThread.started == []
    command("Rename Variables").action(OtherWrapper(view), func)  # a single-function writer waits as well
    assert bn.BackgroundTaskThread.started == [] and func.vars[0].name == "rax_1"
    plugin._RUNNING.clear()
    command("Rename Variables in All Functions").action(OtherWrapper(view))
    assert len(bn.BackgroundTaskThread.started) == 1 and func.vars[0].name == "mem"
    assert plugin._RUNNING == set()

    class Unhashable:
        __hash__ = None

    odd = Unhashable()
    assert plugin._view_key(odd) == ("id", id(odd))


def test_rename_all_survives_unexpected_errors(registered, view, monkeypatch):
    # an error in one function is reported for that function; the others are still renamed
    make_function(view)
    good = make_function(view, 0x2000)
    original = adapter.process_function

    def explode(func, *args, **kwargs):
        if func.start == 0x1000:
            raise RuntimeError("kaboom")
        return original(func, *args, **kwargs)

    monkeypatch.setattr(adapter, "process_function", explode)
    command("Rename Variables in All Functions").action(view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task.error is None and plugin._RUNNING == set()
    assert [entry.note for entry in task.entries] == ["failed: kaboom", ""]
    assert [var.name for var in good.vars] == ["mem", "str_etc_passwd"] and view.transactions == ["begin", "commit"]
    assert any("kaboom" in text and "Traceback" in text for text in bn.logged("error"))


def test_rename_all_releases_the_lock_when_start_fails(registered, view, monkeypatch):
    monkeypatch.setattr(plugin.RenameAllTask, "start", lambda self: (_ for _ in ()).throw(RuntimeError("no thread")))
    command("Rename Variables in All Functions").action(view)
    assert plugin._RUNNING == set() and any("no thread" in text for text in bn.logged("error"))


def test_check_signature_file(registered, view, tmp_path):
    good = tmp_path / "good.h"
    good.write_text("int a(int x);\ntypedef int t;\n", encoding="utf-8")
    bn.Settings().set_string("quick_rename.signatureFile", str(good))
    bn.set_ui_enabled(True)
    command("Check Signature File...").action(view)
    box = bn.message_boxes[-1]
    assert "1 prototype(s) read, 1 other declaration(s) skipped, 0 problem(s)." in box["text"]
    assert box["icon"] == bn.MessageBoxIcon.InformationIcon
    bad = tmp_path / "bad.h"
    bad.write_text("".join(f"int f{index}(;\n" for index in range(25)), encoding="utf-8")
    bn.Settings().set_string("quick_rename.signatureFile", "")
    bn.queue_answers("get_open_filename_input", str(bad))
    command("Check Signature File...").action(view)
    box = bn.message_boxes[-1]
    assert "25 problem(s)" in box["text"] and "... and 5 more" in box["text"] and box["icon"] == bn.MessageBoxIcon.ErrorIcon
    count = len(bn.message_boxes)
    command("Check Signature File...").action(view)  # the open dialog is cancelled
    assert len(bn.message_boxes) == count


def test_export_builtin_signatures(registered, view, tmp_path):
    target = tmp_path / "builtin.h"
    bn.queue_answers("get_save_filename_input", str(target))
    command("Export Built-in Signatures...").action(view)
    text = target.read_text(encoding="utf-8")
    assert parse_signatures(text, strict=True).database().names() == BUILTIN_SIGNATURES.names()
    assert "\r" not in target.read_bytes().decode("utf-8")
    command("Export Built-in Signatures...").action(view)  # cancelled: nothing happens
    assert bn.interaction_calls[-1][0] == "get_save_filename_input"


def test_export_function_model(registered, view, tmp_path):
    func = make_function(view)
    target = tmp_path / "model.json"
    bn.queue_answers("get_save_filename_input", str(target))
    command("Export Function Model...").action(view, func)
    model = loads_model(target.read_bytes())
    assert model.name == "sub_1000" and [var.name for var in model.vars] == ["rax_1", "var_18"]
    assert bn.interaction_calls[-1][1][2] == "sub_1000.quick_rename.json"
    assert json.loads(target.read_text(encoding="utf-8"))["format"] == "quick-rename/function-model"


def test_unexpected_errors_are_logged_with_a_traceback(registered, view, monkeypatch):
    func = make_function(view)
    monkeypatch.setattr(adapter, "process_function", lambda *args, **kwargs: 1 / 0)
    bn.set_ui_enabled(True)
    command("Rename Variables").action(view, func)
    assert any("Traceback" in text and "ZeroDivisionError" in text for text in bn.logged("error"))
    assert "failed unexpectedly" in bn.message_boxes[-1]["text"]


def test_bytes_from_dialogs_are_decoded(registered, view, tmp_path):
    target = tmp_path / "bytes.h"
    bn.queue_answers("get_save_filename_input", str(target).encode("utf-8"))
    command("Export Built-in Signatures...").action(view)
    assert target.exists()


def test_validity_checks(registered, view):
    func = make_function(view)
    line = HLIL.var(func.vars[0])
    line.function = bn.HighLevelILFunction(func.root, func)
    for entry in bn.PluginCommand.registered:
        if entry.kind in ("function", "hlil_instruction"):
            target = func if entry.kind == "function" else line
            assert entry.is_valid(view, target) is True
            assert entry.is_valid(view, None) is False
            assert entry.is_valid() is False  # wrong arity must not raise
        else:
            assert entry.is_valid(view) is True
            assert entry.is_valid(None) is False


def test_message_without_ui_only_logs(view):
    plugin._message("t", "hello")
    assert bn.message_boxes == [] and bn.logged("info") == ["hello"]


def test_main_thread_helper_without_ui():
    calls = []
    plugin._on_main_thread(lambda: calls.append(1))
    bn.set_ui_enabled(True)
    plugin._on_main_thread(lambda: calls.append(2))
    assert calls == [1, 2]


# ------------------------------------------------------ background work


@pytest.mark.parametrize(
    "name, target",
    [
        ("Rename Variables", "function"),
        ("Rename Variables on This Line", "line"),
        ("Preview Renames", "function"),
        ("Reset Quick Rename Names", "function"),
        ("Export Function Model...", "function"),
        ("Check Signature File...", "view"),
    ],
)
def test_commands_work_in_one_cancellable_background_task(registered, view, tmp_path, name, target):
    func = make_function(view)
    signature_file = tmp_path / "sigs.h"
    signature_file.write_text("int mine(int alpha);\n", encoding="utf-8")
    bn.Settings().set_string("quick_rename.signatureFile", str(signature_file))
    bn.queue_answers("get_save_filename_input", str(tmp_path / "model.json"))
    if target == "line":
        line = func.root.body[1]
        line.function = bn.HighLevelILFunction(func.root, func)
        args = (view, line)
    else:
        args = (view, func) if target == "function" else (view,)
    command(name).action(*args)
    (task,) = bn.BackgroundTaskThread.started
    assert task.can_cancel is True and task.finished and len(task.progress_history) > 1
    assert plugin._RUNNING == set() and not bn.logged("error")


def test_a_cancelled_command_writes_nothing(registered, view):
    func = make_function(view)
    for updates in (1, 2, 3):  # cancelled after reading the settings, after the rules ran, before writing
        bn.BackgroundTaskThread.cancel_after_updates = updates
        command("Rename Variables").action(view, func)
        assert bn.BackgroundTaskThread.started[-1].cancelled
        assert [var.name for var in func.vars] == ["rax_1", "var_18"] and view.transactions == []
        assert plugin._RUNNING == set()
    assert sum("Rename Variables was cancelled" in text for text in bn.logged("info")) == 3
    bn.BackgroundTaskThread.cancel_after_updates = None
    command("Rename Variables").action(view, func)
    assert [var.name for var in func.vars] == ["mem", "str_etc_passwd"] and view.transactions == ["begin", "commit"]


def test_apply_selected_asks_on_the_main_thread_between_two_tasks(registered, view, monkeypatch):
    func = make_function(view)
    queued = []
    monkeypatch.setattr(bn, "execute_on_main_thread", queued.append)  # a main thread that runs the calls later
    bn.set_ui_enabled(True)
    command("Apply Selected Renames...").action(view, func)
    tasks = bn.BackgroundTaskThread.started
    assert len(tasks) == 1 and tasks[0].finished and tasks[0].can_cancel and len(queued) == 1
    assert [call for call in bn.interaction_calls if call[0] == "get_form_input"] == []  # not shown in the task
    assert view.transactions == []
    queued.pop(0)()  # the main thread shows the form and starts the task that writes the names
    assert [call[0] for call in bn.interaction_calls] == ["get_form_input"]
    assert len(tasks) == 2 and tasks[1].finished and tasks[1].can_cancel
    assert [var.name for var in func.vars] == ["mem", "str_etc_passwd"] and view.transactions == ["begin", "commit"]
    while queued:
        queued.pop(0)()
    assert plugin._RUNNING == set() and not bn.logged("error")


def test_reset_all_counts_in_a_task_and_resets_in_another(registered, view):
    first, second = make_function(view), make_function(view, 0x2000)
    command("Rename Variables").action(view, first)
    command("Rename Variables").action(view, second)
    started = len(bn.BackgroundTaskThread.started)
    command("Reset Quick Rename Names in All Functions").action(view)
    tasks = bn.BackgroundTaskThread.started[started:]
    assert len(tasks) == 2 and all(task.can_cancel and task.finished for task in tasks)
    assert [var.name for var in first.vars] == ["rax_1", "var_18"] and [var.name for var in second.vars] == ["rax_1", "var_18"]
    assert any("Restored the earlier names of 4 variable(s) in 2 function(s)." in text for text in bn.logged("info"))


@pytest.mark.parametrize("path", [r"\\attacker\share\sigs.h", "//attacker/share/sigs.h", "a\x00b.h"])
def test_unusable_signature_file_paths_are_noted_and_renaming_goes_on(registered, view, path):
    # e.g. a signature file path stored in a database (resource scope) that points at a network share
    func = make_function(view)
    bn.Settings().set_string("quick_rename.signatureFile", path)
    bn.set_ui_enabled(True)
    command("Rename Variables").action(view, func)
    assert [var.name for var in func.vars] == ["mem", "str_etc_passwd"]
    assert any("was not used" in text for text in bn.logged("warn"))
    assert not any("failed" in box["text"] for box in bn.message_boxes) and not bn.logged("error")
    config = plugin._config(view)
    assert config.file_layer is None and config.notes_version[1:] == (None, None)


def test_registering_again_does_not_warn_about_existing_settings(registered, monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    assert plugin.register() is True  # a second copy of the plugin, or a reload: the keys exist already
    assert not any("could not register setting" in text for text in bn.logged("warn"))
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    bn.Settings.reset_all_state()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()  # refused and not there: that is worth a warning
    warnings = [text for text in bn.logged("warn") if "could not register setting" in text]
    assert len(warnings) == len(plugin.SETTINGS)


def _outside_code_spans(markdown):
    """``markdown`` without its code spans (a run of backticks up to the next run of the same length)."""
    return re.sub(r"(`+)(?!`).*?(?<!`)\1(?!`)", "", markdown)


def test_reports_cannot_be_given_links_through_names(registered, view):
    func = make_function(view, 0x1000, "a``[x](https://e)``")
    command("Preview Renames").action(view, func)
    contents = bn.reports[-1]["contents"]
    assert "``` a``[x](https://e)`` ```" in contents  # the name, in a code span it cannot close
    assert "[x](" not in _outside_code_spans(contents)
    assert "[0x1000](binaryninja://?expr=0x1000)" in contents  # the report's own link stays
