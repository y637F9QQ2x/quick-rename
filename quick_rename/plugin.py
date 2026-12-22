"""Binary Ninja registration for Quick Rename: settings and plugin commands."""

from __future__ import annotations

import contextlib
import functools
import json
import threading
import traceback
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.builtin_signatures import BUILTIN_SIGNATURES
from .core.engine import MAX_PASSES, RenameResult
from .core.errors import QuickRenameError
from .core.report import (
    FunctionSummary,
    render_markdown,
    render_summary_markdown,
    render_summary_text,
    render_text,
)
from .core.rules import DEFAULT_ENABLED, DEFAULT_GENERIC_PARAMETER_NAMES, DEFAULT_RESOLVED_PREFIX, RULE_TITLES
from .core.serialize import dumps_model
from .core.signatures import format_signatures

__all__ = ["COMMANDS", "SETTINGS", "register"]

TITLE = "Quick Rename"
MENU = "Quick Rename\\"
SETTINGS_GROUP = "quick_rename"

RULE_SETTINGS: Tuple[Tuple[str, str, str, str], ...] = (
    (
        "self_signature",
        "quick_rename.rules.selfSignature",
        RULE_TITLES["self_signature"],
        "Name the parameters of functions whose own signature is known (main, WinMain, DllMain, "
        "DriverEntry, and functions in the signature file). This rule comes first, so hinstDLL beats "
        "a name from a function the parameter is passed to.",
    ),
    (
        "resolved_import",
        "quick_rename.rules.resolvedImport",
        RULE_TITLES["resolved_import"],
        "Name a variable that receives a function looked up by name (GetProcAddress, dlsym, dlvsym, "
        "MmGetSystemRoutineAddress, LdrGetProcedureAddress) after that function (pfnVirtualAlloc), and "
        "use the function's parameter and return names for calls through the variable.",
    ),
    (
        "string_const",
        "quick_rename.rules.stringConst",
        RULE_TITLES["string_const"],
        "Name a variable that is assigned a string literal, or receives one from strcpy, memcpy, "
        "sprintf and similar functions, after the string (for example str_etc_fstab).",
    ),
    (
        "callee_param",
        "quick_rename.rules.calleeParam",
        RULE_TITLES["callee_param"],
        "Name a variable passed to a function with known parameter names after the parameter "
        "(for &x the pointer prefix is removed: lpNumberOfBytesRead gives NumberOfBytesRead). When the "
        "variable is passed to several functions, specific names beat generic ones (see Generic "
        "Parameter Names), then the most frequent name wins.",
    ),
    (
        "return_value",
        "quick_rename.rules.returnValue",
        RULE_TITLES["return_value"],
        "Name a variable that receives a call's return value after the function: a known return "
        "name (malloc gives mem), or the name without Get/Create/Alloc/Allocate/Open. A function that "
        "returns an argument (strcpy returns dest) makes the variable a copy of that argument.",
    ),
    (
        "field_source",
        "quick_rename.rules.fieldSource",
        RULE_TITLES["field_source"],
        "Name a variable loaded from a named structure member after the member (also an element "
        "of a member array, in the singular, and a value loaded through a pointer member).",
    ),
    (
        "copy_prop",
        "quick_rename.rules.copyPropagation",
        RULE_TITLES["copy_prop"],
        "Give a variable that is a copy of a named variable the same name (with a numeric suffix, since the "
        "name is taken). A copy of a named global gets the global's name without g_ or import decorations.",
    ),
    (
        "field_sink",
        "quick_rename.rules.fieldSink",
        RULE_TITLES["field_sink"],
        "Name a variable that is stored in a named structure member (ctx->hFile = x) after the "
        "member. Loads from members have priority.",
    ),
    (
        "pointer_prefix",
        "quick_rename.rules.pointerPrefix",
        RULE_TITLES["pointer_prefix"],
        "Add p_ (pp_ for pointers to pointers) to new names of pointer variables, unless the name "
        "already starts with a pointer or handle prefix such as p, lp or h.",
    ),
)
RULE_LABELS: Dict[str, str] = {rule: title for rule, _, title, _ in RULE_SETTINGS}
RULE_KEYS: Dict[str, str] = {rule: key for rule, key, _, _ in RULE_SETTINGS}

SETTING_COPY_BACKWARD = "quick_rename.copyPropagationBackward"
SETTING_GENERIC_NAMES = "quick_rename.genericParameterNames"
SETTING_RESOLVED_PREFIX = "quick_rename.resolvedFunctionPrefix"
SETTING_RETURN_FALLBACK = "quick_rename.returnValueFallback"
SETTING_USE_TYPES = "quick_rename.useBinaryNinjaTypes"
SETTING_SIGNATURE_FILE = "quick_rename.signatureFile"
SETTING_IMPROVE_AUTO = "quick_rename.renameAnalysisNames"
SETTING_MAX_PASSES = "quick_rename.maxPasses"
SETTING_SHOW_REPORT = "quick_rename.showReportAfterRenaming"
SETTING_CONFIRM_ALL = "quick_rename.confirmAllFunctions"
SETTING_SKIP_LIBRARY = "quick_rename.skipLibraryFunctions"
SETTING_SWEEPS = "quick_rename.allFunctionsSweeps"
SETTING_AFTER_ANALYSIS = "quick_rename.renameAfterAnalysis"

MAX_SWEEPS = 3
MAX_FORM_ROWS = 40


def _settings_table() -> Tuple[Tuple[str, Dict[str, Any]], ...]:
    rows: List[Tuple[str, Dict[str, Any]]] = []
    for rule, key, title, description in RULE_SETTINGS:
        rows.append((key, {"title": title, "type": "boolean", "default": bool(DEFAULT_ENABLED[rule]), "description": description}))
    rows += [
        (
            SETTING_COPY_BACKWARD,
            {
                "title": "Propagate Names Backward Through Copies",
                "type": "boolean",
                "default": True,
                "description": "For x = y where x has a name and y is written only once, give y the name too "
                "(rax_1 = sub_401000(); var_20 = rax_1; ReadFile(var_20, ...) also names rax_1).",
            },
        ),
        (
            SETTING_GENERIC_NAMES,
            {
                "title": "Generic Parameter Names",
                "type": "array",
                "elementType": "string",
                "default": list(DEFAULT_GENERIC_PARAMETER_NAMES),
                "description": "Parameter names (case-insensitive) that are only a fallback: a more specific "
                "parameter name, a return value name or a structure member name wins (CloseHandle's hObject loses "
                "to ReadFile's hFile and to CreateFileW's return value hFile).",
            },
        ),
        (
            SETTING_RESOLVED_PREFIX,
            {
                "title": "Resolved Function Prefix",
                "type": "string",
                "default": DEFAULT_RESOLVED_PREFIX,
                "description": "Prefix for variables holding a function looked up by name (pfnVirtualAlloc). "
                "Empty names the variable after the function itself.",
            },
        ),
        (
            SETTING_RETURN_FALLBACK,
            {
                "title": "Fallback Return Value Names",
                "type": "boolean",
                "default": True,
                "description": "When a called function has no known return name and no Get/Create/... "
                "prefix, name the variable <function>_result.",
            },
        ),
        (
            SETTING_USE_TYPES,
            {
                "title": "Use Parameter Names From Types",
                "type": "boolean",
                "default": True,
                "description": "Use the parameter names in Binary Ninja's types of called functions (type libraries, "
                "prototypes you set, function pointer and vtable member types). The signature file comes first, "
                "these types second, the built-in list last.",
            },
        ),
        (
            SETTING_SIGNATURE_FILE,
            {
                "title": "Signature File",
                "type": "string",
                "default": "",
                "description": "Path of a file with C prototypes (optionally followed by '-> name' for the return "
                "value) whose parameter names override Binary Ninja's types and the built-in list.",
                "uiSelectionAction": "file",
            },
        ),
        (
            SETTING_IMPROVE_AUTO,
            {
                "title": "Also Rename Names Binary Ninja Chose",
                "type": "boolean",
                "default": False,
                "description": "Also rename variables whose names neither you nor the function's prototype gave, "
                "such as names Binary Ninja derived itself. Caution: names from debug information (DWARF, PDB) "
                "are such names too.",
            },
        ),
        (
            SETTING_MAX_PASSES,
            {
                "title": "Maximum Passes",
                "type": "number",
                "default": MAX_PASSES,
                "minValue": 1,
                "maxValue": MAX_PASSES,
                "description": "How often the rules run over a function at most while they still find new names.",
            },
        ),
        (
            SETTING_SHOW_REPORT,
            {
                "title": "Show Report After Renaming",
                "type": "boolean",
                "default": False,
                "description": "Show the report of Rename Variables even when every name was applied. A report is "
                "always shown when some names could not be applied or there are notes.",
            },
        ),
        (
            SETTING_CONFIRM_ALL,
            {
                "title": "Confirm Renaming All Functions",
                "type": "boolean",
                "default": True,
                "description": "Ask before Rename Variables in All Functions and Reset Quick Rename Names in All "
                "Functions change anything.",
            },
        ),
        (
            SETTING_SKIP_LIBRARY,
            {
                "title": "Skip Library Functions",
                "type": "boolean",
                "default": True,
                "description": "Leave functions Binary Ninja identified as library code (signature or WARP matches) "
                "alone when renaming or previewing all functions.",
            },
        ),
        (
            SETTING_SWEEPS,
            {
                "title": "Sweeps Over All Functions",
                "type": "number",
                "default": 1,
                "minValue": 1,
                "maxValue": MAX_SWEEPS,
                "description": "How often Rename Variables in All Functions goes over the functions at most. Functions "
                "are processed callees first, so parameter names found in a function reach its callers; another "
                "sweep helps with recursive functions. Stops early when a sweep renames nothing.",
            },
        ),
        (
            SETTING_AFTER_ANALYSIS,
            {
                "title": "Rename After Initial Analysis",
                "type": "boolean",
                "default": False,
                "description": "Run Rename Variables in All Functions automatically, without asking, when the initial "
                "analysis of a file finishes. The renames are one undo step. It runs once per file: a database "
                "saved afterwards remembers it, so reopening the database does not rename again.",
            },
        ),
    ]
    return tuple(rows)


SETTINGS = _settings_table()

_REGISTERED = False
_RUNNING: set = set()
"""Keys (see :func:`_view_key`) of the views a background task of Quick Rename is changing."""
_RUNNING_LOCK = threading.Lock()


def _view_key(bv: Any) -> Tuple[str, int]:
    """The key of ``bv`` in ``_RUNNING``.

    Binary Ninja makes a new Python wrapper of the view for every command and
    event, so ``id(bv)`` differs between them; a ``BinaryView`` hashes (and
    compares) by its core handle, which every wrapper of one view shares.
    """
    try:
        return ("view", hash(bv))
    except Exception:
        return ("id", id(bv))


class _Cancelled(Exception):
    """The user dismissed a prompt."""


class _UserError(Exception):
    """A problem to report to the user without a traceback."""


# ------------------------------------------------------------------ helpers


def _ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def _message(title: str, text: str, *, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if _ui_enabled():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def _ask_yes_no(title: str, text: str, *, warning: bool = False) -> bool:
    """True when the user answers Yes (or when there is no UI to ask in)."""
    if not _ui_enabled():
        return True
    icon = bn.MessageBoxIcon.WarningIcon if warning else bn.MessageBoxIcon.QuestionIcon
    answer = bn.show_message_box(title, text, bn.MessageBoxButtonSet.YesNoButtonSet, icon)
    return answer == bn.MessageBoxButtonResult.YesButton


def _on_main_thread(func: Callable[[], None]) -> None:
    runner = getattr(bn, "execute_on_main_thread", None)
    if _ui_enabled() and callable(runner):
        runner(func)
    else:
        func()


def _show_report(bv: Any, title: str, markdown: str, text: str) -> None:
    """A Markdown report tied to ``bv`` (so its links navigate in that view)."""
    show = getattr(bv, "show_markdown_report", None)
    if callable(show):
        show(title, markdown, text)
    else:  # pragma: no cover - every BinaryView has show_markdown_report
        bn.show_markdown_report(title, markdown, text)


def _as_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _ask_save(prompt: str, extension: str, default_name: str) -> str:
    path = _as_text(bn.get_save_filename_input(prompt, extension, default_name))
    if not path:
        raise _Cancelled()
    return path


def _ask_open(prompt: str, extension: str) -> str:
    path = _as_text(bn.get_open_filename_input(prompt, extension))
    if not path:
        raise _Cancelled()
    return path


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _setting_bool(settings: Any, key: str, default: bool, bv: Any) -> bool:
    try:
        if not settings.contains(key):
            return default
        return bool(settings.get_bool(key, bv))
    except Exception:
        return default


def _setting_int(settings: Any, key: str, default: int, bv: Any) -> int:
    try:
        if not settings.contains(key):
            return default
        return int(settings.get_integer(key, bv))
    except Exception:
        return default


def _setting_str(settings: Any, key: str, bv: Any, default: str = "") -> str:
    try:
        if not settings.contains(key):
            return default
        return str(settings.get_string(key, bv) or "")
    except Exception:
        return default


def _setting_list(settings: Any, key: str, default: Sequence[str], bv: Any) -> Tuple[str, ...]:
    try:
        if not settings.contains(key):
            return tuple(default)
        return tuple(str(item) for item in settings.get_string_list(key, bv))
    except Exception:
        return tuple(default)


def _config(bv: Any) -> adapter.RenameConfig:
    """The rename configuration from the current settings (of ``bv``'s scope)."""
    settings = bn.Settings()
    enabled = {rule: _setting_bool(settings, key, bool(DEFAULT_ENABLED[rule]), bv) for rule, key, _, _ in RULE_SETTINGS}
    passes = min(MAX_PASSES, max(1, _setting_int(settings, SETTING_MAX_PASSES, MAX_PASSES, bv)))
    file_layer = None
    notes: List[str] = []
    path = _setting_str(settings, SETTING_SIGNATURE_FILE, bv).strip()
    version: Tuple[Any, ...] = ()
    if path:
        version = adapter.signature_file_version(path)
        try:
            file_layer, parsed = adapter.load_signature_file(path)
            if parsed.error_count:
                notes.append(
                    f"signature file {path}: {parsed.error_count} problem(s), first: {parsed.errors[0]}"
                    if parsed.errors
                    else f"signature file {path}: {parsed.error_count} problem(s)"
                )
        except (OSError, ValueError, QuickRenameError) as exc:
            notes.append(f"signature file {path} was not used: {exc}")
    return adapter.RenameConfig(
        enabled=enabled,
        return_fallback=_setting_bool(settings, SETTING_RETURN_FALLBACK, True, bv),
        max_passes=passes,
        use_binary_types=_setting_bool(settings, SETTING_USE_TYPES, True, bv),
        signatures=BUILTIN_SIGNATURES,
        notes=tuple(notes),
        file_layer=file_layer,
        notes_version=version,
        generic_names=_setting_list(settings, SETTING_GENERIC_NAMES, DEFAULT_GENERIC_PARAMETER_NAMES, bv),
        resolved_prefix=_setting_str(settings, SETTING_RESOLVED_PREFIX, bv, DEFAULT_RESOLVED_PREFIX).strip(),
        copy_backward=_setting_bool(settings, SETTING_COPY_BACKWARD, True, bv),
        improve_auto_names=_setting_bool(settings, SETTING_IMPROVE_AUTO, False, bv),
    )


def _update_analysis(bv: Any) -> None:
    try:
        bv.update_analysis()
    except Exception:
        pass


def _report_errors(title: str, work: Callable[[], None]) -> None:
    """Run ``work``: cancelled prompts are silent, errors are logged and shown."""
    try:
        work()
    except _Cancelled:
        return
    except (_UserError, QuickRenameError, OSError) as exc:
        _message(f"{TITLE}: {title}", f"{title}: {exc}", error=True)
    except Exception as exc:
        adapter.log("error", f"{title} failed:\n{traceback.format_exc()}")
        _message(f"{TITLE}: {title}", f"{title} failed unexpectedly: {exc}", error=True)


def _command(title: str) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Wrap a command: cancelled prompts are silent, errors are logged and shown."""

    def decorate(func: Callable[..., None]) -> Callable[..., None]:
        @functools.wraps(func)
        def wrapper(bv: Any, *args: Any) -> None:
            _report_errors(title, lambda: func(bv, *args))

        return wrapper

    return decorate


def _later(title: str, work: Callable[[], None]) -> None:
    """Run ``work`` (feedback, dialogs) on the main thread, with the error handling of a command."""
    _on_main_thread(lambda: _report_errors(title, work))


class _CommandTask(bn.BackgroundTaskThread):
    """The work of a command, done off the main thread with progress and cancellation.

    ``work`` receives the task, sets its progress, polls :meth:`stopped` between
    its steps and hands what it shows to the main thread (:func:`_later`).
    Errors are logged and shown like those of a command.  ``running_key`` (see
    :func:`_view_key`) is released when the task ends.
    """

    def __init__(self, title: str, work: Callable[["_CommandTask"], None], *, running_key: Any = None) -> None:
        super().__init__(f"{TITLE}: {title}", True)
        self.title = title
        self.work = work
        self.running_key = running_key

    def stopped(self) -> bool:
        """True (and logged) when the task was cancelled: the work stops before its next step."""
        if not self.cancelled:
            return False
        adapter.log("info", f"{self.title} was cancelled")
        return True

    def run(self) -> None:
        try:
            self.work(self)
        except _Cancelled:
            pass
        except (_UserError, QuickRenameError, OSError) as exc:
            text = f"{self.title}: {exc}"
            _on_main_thread(lambda: _message(f"{TITLE}: {self.title}", text, error=True))
        except Exception as exc:
            adapter.log("error", f"{self.title} failed:\n{traceback.format_exc()}")
            text = f"{self.title} failed unexpectedly: {exc}"
            _on_main_thread(lambda: _message(f"{TITLE}: {self.title}", text, error=True))
        finally:
            if self.running_key is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.running_key)


def _start_task(bv: Any, title: str, work: Callable[[_CommandTask], None], *, changes_view: bool) -> None:
    """Start ``work`` in a background task.

    A task that changes the view is refused while another task of Quick Rename
    changes the same view, so two of them never write names in parallel.
    """
    key = None
    if changes_view:
        key = _view_key(bv)
        with _RUNNING_LOCK:
            if key in _RUNNING:
                raise _UserError("Quick Rename is already running on this file; try again when it has finished")
            _RUNNING.add(key)
    try:
        _CommandTask(title, work, running_key=key).start()
    except BaseException:
        if key is not None:
            with _RUNNING_LOCK:
                _RUNNING.discard(key)
        raise


def _analyse(task: _CommandTask, bv: Any, func: Any, *, log_notes: bool = True
             ) -> Optional[Tuple[adapter.RenameConfig, adapter.FunctionOutcome]]:
    """Read the settings and run the rules over ``func`` without writing anything; None when cancelled."""
    task.progress = f"{TITLE}: reading the settings"
    config = _config(bv)
    if task.stopped():
        return None
    if log_notes:
        _log_notes(config)
    task.progress = f"{TITLE}: analysing {adapter.function_label(func)}"
    outcome = adapter.process_function(func, config, apply=False, should_stop=lambda: bool(task.cancelled))
    if task.stopped():
        return None
    return config, outcome


def _write_names(task: _CommandTask, bv: Any, func: Any, outcome: adapter.FunctionOutcome,
                 only: Optional[Set[str]] = None) -> bool:
    """Write the renames of ``outcome`` (those of the variables in ``only``) as one undo step; False when cancelled."""
    task.progress = f"{TITLE}: renaming variables in {outcome.function}"
    if task.stopped():
        return False
    with adapter.undo_group(bv):
        if outcome.result is not None and outcome.result.renames:
            applied = adapter.apply_renames(func, outcome.result, outcome.variables, only=only)
            outcome.applied, outcome.failed = applied.applied, applied.failed
    return True


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    """is_valid callbacks must never raise."""

    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper


def _describe(outcome: adapter.FunctionOutcome) -> str:
    text = f"{outcome.function}: renamed {len(outcome.applied)} of {outcome.proposed} variable(s)"
    if outcome.failed:
        text += f", {len(outcome.failed)} not applied"
    if outcome.notes:
        text += " (" + "; ".join(outcome.notes) + ")"
    return text


def _log_notes(config: adapter.RenameConfig) -> None:
    for note in config.notes:
        adapter.log("warn", note)


_SHOWN_NOTES: Set[Tuple[Tuple[Any, ...], str]] = set()
_SHOWN_NOTES_LOCK = threading.Lock()
_MAX_SHOWN_NOTES = 256


def _unshown_notes(config: adapter.RenameConfig) -> List[str]:
    """The configuration notes (signature file problems) not yet shown for this version of the file."""
    with _SHOWN_NOTES_LOCK:
        return [note for note in config.notes if (config.notes_version, note) not in _SHOWN_NOTES]


def _notes_shown(config: adapter.RenameConfig, notes: Sequence[str]) -> None:
    """Remember that ``notes`` were shown; they come back only when the signature file changes."""
    if not _ui_enabled():
        return  # nothing was shown, only logged
    with _SHOWN_NOTES_LOCK:
        if len(_SHOWN_NOTES) + len(notes) > _MAX_SHOWN_NOTES:
            _SHOWN_NOTES.clear()
        _SHOWN_NOTES.update((config.notes_version, note) for note in notes)


def forget_shown_notes() -> None:
    """Show every configuration note again on the next run."""
    with _SHOWN_NOTES_LOCK:
        _SHOWN_NOTES.clear()


def _nothing_renamed(
    outcome: adapter.FunctionOutcome, where: str, verb: str = "was renamed", notes: Sequence[str] = (),
    *, include_notes: bool = True,
) -> str:
    """Why nothing was renamed, for a message box ("No variable <where> <verb>. <reason>")."""
    text = f"No variable {where} {verb}. "
    result = outcome.result
    if outcome.auto_count == 0:
        text += (
            "It has no automatically named variables: names you gave, names from the function's prototype and "
            "names from debug information are never changed."
        )
    elif result is not None and result.renames:
        text += f"{len(outcome.failed)} new name(s) could not be applied."
    else:
        kept = len(result.kept) if result is not None else 0
        unmatched = max(0, outcome.auto_count - kept)
        if kept and unmatched:
            text += f"{kept} variable(s) already have the names the rules give; no rule found a name for the other {unmatched}."
        elif kept:
            text += f"Its {kept} variable(s) already have the names the rules give."
        else:
            text += f"No rule found a name for any of its {unmatched} automatically named variable(s)."
        if result is not None and result.skipped:
            least = "At least " if result.skips_truncated else ""
            text += f" {least}{len(result.skipped)} proposal(s) were rejected; Preview Renames lists them."
    all_notes = list(notes) + [note for note in outcome.notes if note not in notes]
    if all_notes and include_notes:
        text +="\n\nNotes: " + "; ".join(all_notes)
    return text


def _unavailable(bv: Any, func: Any, outcome: adapter.FunctionOutcome, title: str) -> None:
    """The function could not be analysed: offer forced analysis when it was skipped, else report why."""
    if outcome.analysis_skipped and _ui_enabled():
        question = (
            f"Binary Ninja skipped the analysis of {outcome.function} (it may be too large), so it has no High Level IL "
            "to name variables from.\n\nAnalyze this function now? Binary Ninja analyzes it in the background; run "
            f"{title} again when it is done."
        )
        if _ask_yes_no(f"{TITLE}: {title}", question, warning=True):
            if adapter.force_analysis(func):
                adapter.log("info", f"{outcome.function}: analysis requested")
            else:
                raise _UserError(f"{outcome.function}: Binary Ninja did not accept the analysis request")
        return
    raise _UserError("; ".join(outcome.notes) or "the function could not be analysed")


def _function_report(
    outcome: adapter.FunctionOutcome,
    title: str,
    notes: Sequence[str],
    *,
    applied: Optional[int],
    failed: Sequence[Tuple[str, str, str]] = (),
    result: Optional[RenameResult] = None,
    footer: str = "",
) -> Tuple[str, str]:
    shown = result if result is not None else outcome.result
    assert shown is not None
    # notes and the footer quote file paths, signature-file text and names: render_markdown escapes them
    markdown = render_markdown(
        shown, title=title, applied=applied, not_applied=failed, rule_labels=RULE_LABELS,
        rule_settings=RULE_KEYS, address=outcome.address, notes=notes, footer=footer,
    )
    text = render_text(shown, title=title, applied=applied, not_applied=failed, rule_labels=RULE_LABELS)
    if notes:
        text += "".join(f"  note: {note}\n" for note in notes)
    if footer:
        text += footer + "\n"
    return markdown, text


def _after_apply(bv: Any, outcome: adapter.FunctionOutcome, config: adapter.RenameConfig, title: str, what: str,
                 result: Optional[RenameResult] = None) -> None:
    """Feedback after renaming: a message when nothing changed, a report when something needs attention."""
    if outcome.applied:
        _update_analysis(bv)
    adapter.log("info", _describe(outcome))
    for old, new, reason in outcome.failed:
        adapter.log("warn", f"{outcome.function}: {old} -> {new} not applied: {reason}")
    # signature file problems are shown once per version of the file (they are logged on every run);
    # the report opens for what concerns this function: names not applied, notes about the function
    unshown = _unshown_notes(config)
    notes = list(config.notes) + outcome.notes
    if not outcome.applied:
        _message(f"{TITLE}: {title}", _nothing_renamed(outcome, what, notes=unshown))
        _notes_shown(config, unshown)
        if not outcome.failed:
            return
        unshown = []
    show = outcome.failed or outcome.notes or unshown or _setting_bool(bn.Settings(), SETTING_SHOW_REPORT, False, bv)
    if show and _ui_enabled():
        report_title = f"Quick Rename: {outcome.function}"
        markdown, text = _function_report(outcome, report_title, notes, applied=len(outcome.applied),
                                          failed=outcome.failed, result=result)
        _show_report(bv, report_title, markdown, text)
        _notes_shown(config, config.notes)


# ------------------------------------------------------------------ commands


# Each command asks its questions on the main thread, does its work (reading the signature file, building
# the model, running the rules, writing names) in a cancellable background task and shows the result on
# the main thread again.


@_command("Rename Variables")
def rename_function(bv: Any, func: Any) -> None:
    title = "Rename Variables"

    def work(task: _CommandTask) -> None:
        steps = _analyse(task, bv, func)
        if steps is None:
            return
        config, outcome = steps
        if outcome.result is None:
            _later(title, lambda: _unavailable(bv, func, outcome, title))
            return
        if _write_names(task, bv, func, outcome):
            _later(title, lambda: _after_apply(bv, outcome, config, title, f"in {outcome.function}"))

    _start_task(bv, title, work, changes_view=True)


def _instruction_function(instr: Any) -> Any:
    hlil = getattr(instr, "function", None)
    func = getattr(hlil, "source_function", None)
    if func is None:
        raise _UserError("the line does not belong to a function")
    return func


@_command("Rename Variables on This Line")
def rename_line(bv: Any, instr: Any) -> None:
    title = "Rename Variables on This Line"
    func = _instruction_function(instr)

    def work(task: _CommandTask) -> None:
        task.progress = f"{TITLE}: reading the line"
        names = adapter.line_variables(func, instr)
        steps = _analyse(task, bv, func)
        if steps is None:
            return
        config, outcome = steps
        if outcome.result is None:
            _later(title, lambda: _unavailable(bv, func, outcome, title))
            return
        if not _write_names(task, bv, func, outcome, only=names):
            return
        line = RenameResult(
            outcome.result.function,
            tuple(rename for rename in outcome.result.renames if rename.old in names),
            outcome.result.passes,
            outcome.result.converged,
            tuple(skip for skip in outcome.result.skipped if skip.var in names),
            outcome.result.errors,
            skips_truncated=outcome.result.skips_truncated,
        )
        line_outcome = adapter.FunctionOutcome(
            outcome.function, outcome.address, line, outcome.applied, outcome.failed, outcome.notes,
            auto_count=sum(1 for name in names if name in outcome.variables),
        )
        _later(title, lambda: _after_apply(bv, line_outcome, config, title, "on this line", result=line))

    _start_task(bv, title, work, changes_view=True)


@_command("Preview Renames")
def preview_renames(bv: Any, func: Any) -> None:
    def work(task: _CommandTask) -> None:
        steps = _analyse(task, bv, func, log_notes=False)
        if steps is not None:
            config, outcome = steps
            _later("Preview Renames", lambda: _show_preview(bv, func, config, outcome))

    _start_task(bv, "Preview Renames", work, changes_view=False)


def _show_preview(bv: Any, func: Any, config: adapter.RenameConfig, outcome: adapter.FunctionOutcome) -> None:
    if outcome.result is None:
        _unavailable(bv, func, outcome, "Preview Renames")
        return
    title = f"Quick Rename preview: {outcome.function}"
    footer = (
        "Rename Variables applies these names; Apply Selected Renames... lets you choose which ones."
        if outcome.result.renames else ""
    )
    if not outcome.result.renames:
        footer = _nothing_renamed(outcome, f"in {outcome.function}", "would be renamed", include_notes=False)
    markdown, text = _function_report(outcome, title, list(config.notes) + outcome.notes, applied=None, footer=footer)
    _show_report(bv, title, markdown, text)
    _notes_shown(config, config.notes)


def _form_label(rename: Any) -> str:
    rules = ", ".join(dict.fromkeys(RULE_LABELS.get(rule, rule) for rule in rename.rules))
    evidence = "; ".join(item for item in rename.evidence if item)
    text = f"{rename.old}  ->  {rename.new}   ({rules}{': ' + evidence if evidence else ''})"
    return text if len(text) <= 160 else text[:157] + "..."


@_command("Apply Selected Renames")
def apply_selected(bv: Any, func: Any) -> None:
    def work(task: _CommandTask) -> None:
        steps = _analyse(task, bv, func)
        if steps is not None:
            config, outcome = steps
            _later("Apply Selected Renames", lambda: _choose_renames(bv, func, config, outcome))

    _start_task(bv, "Apply Selected Renames", work, changes_view=False)


def _choose_renames(bv: Any, func: Any, config: adapter.RenameConfig, outcome: adapter.FunctionOutcome) -> None:
    """The form of Apply Selected Renames (on the main thread); the chosen names are written in another task."""
    title = "Apply Selected Renames"
    if outcome.result is None:
        _unavailable(bv, func, outcome, title)
        return
    result = outcome.result
    renames = list(result.renames)
    if not renames:
        unshown = _unshown_notes(config)
        _message(f"{TITLE}: Apply Selected Renames", _nothing_renamed(outcome, f"in {outcome.function}", "needs a new name",
                                                                             notes=unshown))
        _notes_shown(config, unshown)
        return
    listed = renames[:MAX_FORM_ROWS]
    boxes = [bn.CheckboxField(_form_label(rename), True) for rename in listed]
    fields: List[Any] = [bn.LabelField(f"Names for the variables of {outcome.function} (uncheck the ones to skip):")]
    fields += boxes
    rest = None
    if len(renames) > MAX_FORM_ROWS:
        rest = bn.CheckboxField(f"Also apply the {len(renames) - MAX_FORM_ROWS} renames not listed here", False)
        fields += [bn.SeparatorField(), rest]
    if not bn.get_form_input(fields, f"{TITLE}: Apply Selected Renames"):
        raise _Cancelled()
    chosen = {rename.old for rename, box in zip(listed, boxes) if box.result}
    if rest is not None and rest.result:
        chosen |= {rename.old for rename in renames[MAX_FORM_ROWS:]}
    if not chosen:
        adapter.log("info", f"{outcome.function}: no rename selected")
        return

    def work(task: _CommandTask) -> None:
        if not _write_names(task, bv, func, outcome, only=chosen):
            return
        selected = RenameResult(
            result.function,
            tuple(rename for rename in renames if rename.old in chosen),
            result.passes,
            result.converged,
        )
        _later(title, lambda: _after_apply(bv, outcome, config, title, f"in {outcome.function}", result=selected))

    _start_task(bv, title, work, changes_view=True)


MAX_CALLEES = 100_000
"""Rename Variables in This Function and Its Callees processes at most this many functions."""


def callee_closure(func: Any, limit: int = MAX_CALLEES) -> List[Any]:
    """``func`` and every function it calls, directly or indirectly (each once)."""
    return _callee_closure(func, limit)[0]


def _callee_closure(
    func: Any, limit: int = MAX_CALLEES, *, should_stop: Optional[Callable[[], bool]] = None,
    progress: Optional[Callable[[int], None]] = None,
) -> Tuple[List[Any], bool]:
    """:func:`callee_closure` and whether it stopped at ``limit`` with functions left (logged as a warning).

    ``should_stop`` is polled (and ``progress`` told the count so far) every 256 functions; once it
    returns True the functions found so far come back.
    """
    found: Dict[int, Any] = {}
    stack = [func]
    steps = 0
    while stack and len(found) < limit:
        steps += 1
        if steps % 256 == 0:
            if progress is not None:
                progress(len(found))
            if should_stop is not None and should_stop():
                return list(found.values()), False
        current = stack.pop()
        start = getattr(current, "start", None)
        if not isinstance(start, int) or start in found:
            continue
        found[start] = current
        try:
            stack.extend(current.callees)
        except Exception:
            pass
    truncated = any(isinstance(getattr(item, "start", None), int) and item.start not in found for item in stack)
    if truncated:
        adapter.log("warn", f"{_callees_note(limit)} ({adapter.function_label(func)})")
    return list(found.values()), truncated


def _callees_note(limit: int) -> str:
    return (f"the search for callees stopped at {limit} functions: at least {limit} functions are reached "
            "and the others were not processed")


class RenameAllTask(bn.BackgroundTaskThread):
    """Renames (or, without ``apply``, previews) the variables of many functions, cancellable, as one undo step.

    ``functions`` limits the run (all functions of the view by default); ``scope`` names it in reports.
    ``auto_run`` marks the run of Rename After Initial Analysis: when it fails before its renames were
    committed (the transaction rolled them back), the file's auto-run mark is removed again, so the next
    initial analysis of the file retries instead of the file never being renamed automatically.
    ``running_key`` (see :func:`_view_key`) is released from ``_RUNNING`` when the run ends.
    Without ``config`` the task reads the settings (and the signature file) itself, off the UI thread.
    """

    def __init__(
        self,
        bv: Any,
        config: Optional[adapter.RenameConfig],
        *,
        apply: bool = True,
        sweeps: int = 1,
        skip_library: bool = True,
        functions: Optional[List[Any]] = None,
        scope: str = "all functions",
        quiet: bool = False,
        auto_run: bool = False,
        running_key: Any = None,
        closure_root: Any = None,
        notes: Sequence[str] = (),
    ) -> None:
        verb = "renaming" if apply else "previewing"
        super().__init__(f"Quick Rename: {verb} variables", True)
        self.bv = bv
        self.config = config
        self.apply = apply
        self.sweeps = max(1, min(MAX_SWEEPS, int(sweeps))) if apply else 1
        self.skip_library = skip_library
        self.selection = functions
        self.scope = scope
        self.quiet = quiet
        self.auto_run = auto_run
        self.running_key = running_key
        self.closure_root = closure_root
        self.extra_notes: List[str] = list(notes)
        self.entries: List[FunctionSummary] = []
        self.skipped_library = 0
        self.was_cancelled = False
        self.committed = False
        self.error: Optional[str] = None

    def _functions(self) -> List[Any]:
        if self.closure_root is not None and self.selection is None:
            self.progress = "Quick Rename: finding the callees"
            self.selection, truncated = _callee_closure(
                self.closure_root, MAX_CALLEES, should_stop=lambda: self.cancelled,
                progress=lambda count: setattr(self, "progress", f"Quick Rename: finding the callees ({count} found)"),
            )
            if self.cancelled:
                return []
            if truncated:
                self.extra_notes.append(_callees_note(MAX_CALLEES) + ".")
        functions = list(self.bv.functions) if self.selection is None else list(self.selection)
        if self.skip_library:
            kept = []
            for func in functions:
                if self.cancelled:
                    return []
                if not adapter.is_library_function(func):
                    kept.append(func)
            self.skipped_library = len(functions) - len(kept)
            functions = kept
        return adapter.call_order(functions, should_stop=lambda: self.cancelled)

    def _process(self, func: Any, learned: Dict[str, Any]) -> adapter.FunctionOutcome:
        try:
            return adapter.process_function(func, self.config, apply=self.apply, learned=learned,
                                            should_stop=lambda: self.cancelled)
        except Exception as exc:  # one broken function must not stop (and roll back) the others
            label = adapter.function_label(func)
            adapter.log("error", f"{label}: Quick Rename failed:\n{traceback.format_exc()}")
            start = getattr(func, "start", None)
            outcome = adapter.FunctionOutcome(label, start if isinstance(start, int) else None)
            outcome.notes.append(f"failed: {exc}"[:200])
            return outcome

    def run(self) -> None:
        try:
            if self.config is None:
                self.config = _config(self.bv)
                _log_notes(self.config)
            functions = self._functions()
            if self.cancelled:
                self.was_cancelled = True
                functions = []
            total = len(functions)
            summaries: Dict[int, FunctionSummary] = {}
            context = adapter.undo_group(self.bv) if self.apply else contextlib.nullcontext()
            learned: Dict[str, Any] = {}
            with context:
                for sweep in range(self.sweeps):
                    renamed = 0
                    for index, func in enumerate(functions):
                        if self.cancelled:
                            self.was_cancelled = True
                            break
                        if index % 16 == 0:
                            suffix = f" (sweep {sweep + 1} of {self.sweeps})" if self.sweeps > 1 else ""
                            self.progress = f"Quick Rename: {index} of {total} functions{suffix}"
                        outcome = self._process(func, learned)
                        renamed += len(outcome.applied)
                        for old, new, reason in outcome.failed:
                            adapter.log("warn", f"{outcome.function}: {old} -> {new} not applied: {reason}")
                        self._merge(summaries, index, outcome, first=sweep == 0)
                    if self.was_cancelled or renamed == 0:
                        break
            self.committed = self.apply
            self.entries = sorted(summaries.values(), key=lambda entry: (entry.address is None, entry.address or 0))
            if self.apply:
                _update_analysis(self.bv)
            self._report()
        except Exception as exc:
            self.error = str(exc)
            adapter.log("error", f"{self._title()} failed:\n{traceback.format_exc()}")
            if self.committed:
                consequence = " The renames were kept; Edit > Undo reverts them in one step."
            elif self.apply:
                consequence = " No variable was renamed: the changes made so far were rolled back."
            else:
                consequence = ""
            if self.auto_run and not self.committed:
                # nothing was renamed: forget the run so the next initial analysis of the file tries again
                adapter.clear_auto_run(self.bv)
                if not adapter.auto_run_done(self.bv):
                    consequence += " Rename After Initial Analysis tries again after the next initial analysis of this file."
            text = f"{self._title()} failed: {exc}.{consequence}"
            _on_main_thread(lambda: _message(f"{TITLE}: {self._title()}", text, error=True))
        finally:
            if self.running_key is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.running_key)

    def _title(self) -> str:
        if self.selection is not None or self.closure_root is not None:
            return "Rename Variables in This Function and Its Callees"
        return "Rename Variables in All Functions" if self.apply else "Preview Renames in All Functions"

    @staticmethod
    def _merge(summaries: Dict[int, FunctionSummary], index: int, outcome: adapter.FunctionOutcome, *, first: bool) -> None:
        slot = outcome.address if outcome.address is not None else -1 - index
        note = "; ".join(outcome.notes)
        previous = summaries.get(slot)
        if previous is None or first:
            summaries[slot] = FunctionSummary(outcome.function, outcome.address, outcome.proposed, len(outcome.applied),
                                              note, tuple(outcome.failed))
            return
        summaries[slot] = FunctionSummary(
            previous.function, previous.address, previous.proposed + outcome.proposed,
            previous.applied + len(outcome.applied), previous.note or note, previous.failed + tuple(outcome.failed),
        )

    def _report(self) -> None:
        title = f"Quick Rename: {self.scope}" if self.apply else f"Quick Rename preview: {self.scope}"
        notes = list(self.config.notes) + self.extra_notes
        if self.skipped_library:
            notes.append(f"{self.skipped_library} library function(s) were left alone (setting {SETTING_SKIP_LIBRARY}).")
        if not self.apply:
            notes.append("Nothing was changed. Rename Variables in All Functions applies these names.")
        preview = not self.apply
        markdown = render_summary_markdown(self.entries, title=title, cancelled=self.was_cancelled, preview=preview,
                                           links=True, notes=notes)
        text = render_summary_text(self.entries, title=title, cancelled=self.was_cancelled, preview=preview, notes=notes)
        if self.apply:
            total = sum(entry.applied for entry in self.entries)
            adapter.log("info", f"renamed {total} variable(s) in {len(self.entries)} function(s)")
        else:
            total = sum(entry.proposed for entry in self.entries)
            adapter.log("info", f"{total} variable(s) would be renamed in {len(self.entries)} function(s)")
        if self.quiet and not any(entry.applied or entry.failed for entry in self.entries):
            return  # an automatic run that changed nothing does not interrupt
        if _ui_enabled():
            _on_main_thread(lambda: _show_report(self.bv, title, markdown, text))
            _notes_shown(self.config, self.config.notes)


def _start_all(
    bv: Any,
    *,
    apply: bool,
    confirm: bool,
    functions: Optional[List[Any]] = None,
    closure_root: Any = None,
    scope: str = "all functions",
    quiet: bool = False,
    auto_run: bool = False,
) -> bool:
    """Start a run over all functions (or ``functions``, or ``closure_root`` and its callees).

    With a confirmation the functions are found and counted in a cancellable background task and
    the question is asked on the main thread afterwards (:func:`_confirm_all`), so a large file
    does not freeze the UI before the question appears.
    """
    key = _view_key(bv)
    with _RUNNING_LOCK:
        if key in _RUNNING:
            raise _UserError("Quick Rename is already running over several functions of this file")
        _RUNNING.add(key)
    try:
        settings = bn.Settings()
        skip_library = _setting_bool(settings, SETTING_SKIP_LIBRARY, True, bv)
        if apply and confirm and _setting_bool(settings, SETTING_CONFIRM_ALL, True, bv) and _ui_enabled():
            selected = functions is not None or closure_root is not None
            name = "Rename Variables in This Function and Its Callees" if selected else "Rename Variables in All Functions"

            def scan(task: _CommandTask) -> None:
                handed_over = False
                try:
                    found = _scan_all(task, bv, functions, closure_root, skip_library)
                    if found is not None:
                        candidates, count, notes = found
                        _later(name, lambda: _confirm_all(bv, key, name, count, candidates, scope, skip_library, notes))
                        handed_over = True
                finally:
                    if not handed_over:
                        with _RUNNING_LOCK:
                            _RUNNING.discard(key)

            # the task does not hold the key itself: _confirm_all (or scan, when it ends early) releases it
            _CommandTask(name, scan).start()
            return True
        sweeps = _setting_int(settings, SETTING_SWEEPS, 1, bv)
        # the configuration (signature file I/O and parsing) is built inside the background task
        RenameAllTask(bv, None, apply=apply, sweeps=sweeps, skip_library=skip_library, functions=functions,
                      scope=scope, quiet=quiet, auto_run=auto_run, running_key=key, closure_root=closure_root).start()
        return True
    except BaseException:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise


def _scan_all(
    task: _CommandTask, bv: Any, functions: Optional[List[Any]], closure_root: Any, skip_library: bool,
) -> Optional[Tuple[Optional[List[Any]], int, List[str]]]:
    """(functions to pass on, how many are not library functions, report notes); None when cancelled."""
    notes: List[str] = []
    if closure_root is not None and functions is None:
        task.progress = f"{TITLE}: finding the callees"
        functions, truncated = _callee_closure(
            closure_root, MAX_CALLEES, should_stop=lambda: bool(task.cancelled),
            progress=lambda found: setattr(task, "progress", f"{TITLE}: finding the callees ({found} found)"),
        )
        if task.stopped():
            return None
        if truncated:
            notes.append(_callees_note(MAX_CALLEES) + ".")
    candidates = list(bv.functions) if functions is None else list(functions)
    count = 0
    for index, func in enumerate(candidates):
        if index % 256 == 0:
            task.progress = f"{TITLE}: counting the functions ({index} of {len(candidates)})"
            if task.stopped():
                return None
        if not (skip_library and adapter.is_library_function(func)):
            count += 1
    return functions, count, notes


def _confirm_all(
    bv: Any, key: Any, name: str, count: int, functions: Optional[List[Any]], scope: str, skip_library: bool,
    notes: Sequence[str],
) -> None:
    """Ask (on the main thread), then start the run that holds ``key``; ``key`` is released when it does not start."""
    try:
        question = (
            f"Rename the automatically named variables in {count} function(s)?\n\n"
            "This runs in the background and can be cancelled. All renames form one undo step (Edit > Undo). "
            "Preview Renames in All Functions shows the names without changing anything."
        )
        if not _ask_yes_no(f"{TITLE}: {name}", question):
            with _RUNNING_LOCK:
                _RUNNING.discard(key)
            return
        sweeps = _setting_int(bn.Settings(), SETTING_SWEEPS, 1, bv)
        RenameAllTask(bv, None, apply=True, sweeps=sweeps, skip_library=skip_library, functions=functions,
                      scope=scope, running_key=key, notes=notes).start()
    except BaseException:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise


@_command("Rename Variables in All Functions")
def rename_all(bv: Any) -> None:
    _start_all(bv, apply=True, confirm=True)


@_command("Preview Renames in All Functions")
def preview_all(bv: Any) -> None:
    _start_all(bv, apply=False, confirm=False)


@_command("Rename Variables in This Function and Its Callees")
def rename_with_callees(bv: Any, func: Any) -> None:
    # the callees are found in a background task: walking a large call graph here would freeze the UI
    _start_all(bv, apply=True, confirm=True, closure_root=func,
               scope=f"{adapter.function_label(func)} and its callees")


def _reset_text(label: str, outcome: adapter.ResetOutcome) -> str:
    if not outcome.restored and not outcome.kept:
        return f"Quick Rename has not renamed any variable in {label}."
    text = f"Restored the earlier names of {len(outcome.restored)} variable(s) in {label}."
    if outcome.kept:
        kept = ", ".join(f"{name} ({why})" for name, why in outcome.kept[:10])
        text += f" Kept {len(outcome.kept)}: {kept}" + (" ..." if len(outcome.kept) > 10 else "") + "."
    return text


@_command("Reset Quick Rename Names")
def reset_names(bv: Any, func: Any) -> None:
    title = "Reset Quick Rename Names"

    def work(task: _CommandTask) -> None:
        label = adapter.function_label(func)
        task.progress = f"{TITLE}: restoring the earlier names in {label}"
        if task.stopped():
            return
        with adapter.undo_group(bv):
            outcome = adapter.reset_function(func)
        if outcome.restored:
            _update_analysis(bv)
        text = _reset_text(label, outcome)
        _later(title, lambda: _message(f"{TITLE}: {title}", text))

    _start_task(bv, title, work, changes_view=True)


_RESET_ALL = "Reset Quick Rename Names in All Functions"


@_command(_RESET_ALL)
def reset_all(bv: Any) -> None:
    def scan(task: _CommandTask) -> None:
        functions = list(bv.functions)
        found: List[Any] = []
        for index, func in enumerate(functions):
            if index % 256 == 0:
                task.progress = f"{TITLE}: looking for renamed variables ({index} of {len(functions)} functions)"
                if task.stopped():
                    return
            if adapter.recorded_names(func):
                found.append(func)
        _later(_RESET_ALL, lambda: _confirm_reset_all(bv, found))

    _start_task(bv, _RESET_ALL, scan, changes_view=False)


def _confirm_reset_all(bv: Any, functions: List[Any]) -> None:
    """Ask (on the main thread), then restore the names in ``functions`` in a task, as one undo step."""
    if not functions:
        _message(f"{TITLE}: {_RESET_ALL}", "Quick Rename has not renamed any variable in this file.")
        return
    if _setting_bool(bn.Settings(), SETTING_CONFIRM_ALL, True, bv):
        question = (
            f"Restore the names the variables of {len(functions)} function(s) had before Quick Rename renamed them?\n\n"
            "Names you changed since are kept. This is one undo step (Edit > Undo)."
        )
        if not _ask_yes_no(f"{TITLE}: {_RESET_ALL}", question):
            return

    def work(task: _CommandTask) -> None:
        restored = 0
        kept = 0
        done = 0
        with adapter.undo_group(bv):
            for index, func in enumerate(functions):
                if index % 64 == 0:
                    task.progress = f"{TITLE}: restoring the earlier names ({index} of {len(functions)} functions)"
                    if task.stopped():
                        break
                outcome = adapter.reset_function(func)
                restored += len(outcome.restored)
                kept += len(outcome.kept)
                done += 1
        if restored:
            _update_analysis(bv)
        text = f"Restored the earlier names of {restored} variable(s) in {done} function(s)."
        if kept:
            text += f" {kept} variable(s) renamed since were kept."
        if done < len(functions):
            text += (f" Cancelled: the other {len(functions) - done} function(s) were left as they are; "
                     "Edit > Undo reverts the names restored so far in one step.")
        _later(_RESET_ALL, lambda: _message(f"{TITLE}: {_RESET_ALL}", text))

    _start_task(bv, _RESET_ALL, work, changes_view=True)


@_command("Check Signature File")
def check_signature_file(bv: Any) -> None:
    configured = _setting_str(bn.Settings(), SETTING_SIGNATURE_FILE, bv).strip()
    path = configured or _ask_open("Signature file to check", "Signature files (*.h *.txt);;All Files (*)")

    def work(task: _CommandTask) -> None:
        task.progress = f"{TITLE}: reading the signature file"
        _, parsed = adapter.load_signature_file(path)
        if not task.stopped():
            _later("Check Signature File", lambda: _show_signature_check(path, bool(configured), parsed))

    _start_task(bv, "Check Signature File", work, changes_view=False)


def _show_signature_check(path: str, configured: bool, parsed: Any) -> None:
    """The result of Check Signature File (on the main thread); a file the user chose may become the setting."""
    lines = [
        f"{path}: {len(parsed.signatures)} prototype(s) read, {parsed.ignored} other declaration(s) skipped, "
        f"{parsed.error_count} problem(s)."
    ]
    lines += [str(issue) for issue in parsed.errors[:20]]
    if parsed.error_count > 20:
        lines.append(f"... and {parsed.error_count - 20} more")
    text = "\n".join(lines)
    title = f"{TITLE}: Check Signature File"
    if configured or not parsed.signatures or not _ui_enabled():
        _message(title, text, error=not parsed.ok)
        return
    adapter.log("error" if not parsed.ok else "info", text)
    icon = bn.MessageBoxIcon.ErrorIcon if not parsed.ok else bn.MessageBoxIcon.QuestionIcon
    question = text + f"\n\nUse this file as the signature file ({SETTING_SIGNATURE_FILE})?"
    answer = bn.show_message_box(title, question, bn.MessageBoxButtonSet.YesNoButtonSet, icon)
    if answer == bn.MessageBoxButtonResult.YesButton:
        if bn.Settings().set_string(SETTING_SIGNATURE_FILE, path, None, bn.SettingsScope.SettingsUserScope):
            adapter.log("info", f"{SETTING_SIGNATURE_FILE} set to {path}")
        else:
            raise _UserError(f"could not set {SETTING_SIGNATURE_FILE}")


@_command("Export Built-in Signatures")
def export_builtin_signatures(bv: Any) -> None:
    path = _ask_save("Save the built-in signatures as", "Signature files (*.h *.txt);;All Files (*)", "quick_rename_signatures.h")
    _write_text(path, format_signatures(BUILTIN_SIGNATURES))
    _message(f"{TITLE}: Export Built-in Signatures", f"Wrote {len(BUILTIN_SIGNATURES)} signatures to {path}.")


@_command("Export Function Model")
def export_function_model(bv: Any, func: Any) -> None:
    title = "Export Function Model"
    label = adapter.function_label(func)  # the model's name
    name = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in label)[:64] or "function"
    path = _ask_save("Save the function model as", "JSON (*.json);;All Files (*)", f"{name}.quick_rename.json")

    def work(task: _CommandTask) -> None:
        task.progress = f"{TITLE}: reading the settings"
        config = _config(bv)
        if task.stopped():
            return
        task.progress = f"{TITLE}: building the model of {label}"
        build = adapter.build_model(func, use_binary_types=config.use_binary_types, improve_auto_names=config.improve_auto_names)
        if task.stopped():
            return
        _write_text(path, dumps_model(build.model, indent=1))
        text = (
            f"Wrote the model of {build.model.name} ({len(build.model.vars)} variables, {len(build.model.stmts)} statements) "
            f"to {path}.\n\nIt contains the function's string literals, the names of the functions and globals it uses and "
            "its variable types. Review it before sharing it."
        )
        _later(title, lambda: _message(f"{TITLE}: {title}", text))

    _start_task(bv, title, work, changes_view=False)


def _on_initial_analysis(bv: Any) -> None:
    """Initial analysis of a file finished: rename all functions when the setting asks for it.

    This runs once per file: the view's metadata (saved with its database)
    remembers the run, so reopening the database (which ends another initial
    analysis) does not rename again, not even after Reset Quick Rename Names in
    All Functions.  A run that could not start, or whose background task failed
    before its renames were committed (they are rolled back), takes the mark
    back, so the next initial analysis tries again.
    """
    try:
        if not _setting_bool(bn.Settings(), SETTING_AFTER_ANALYSIS, False, bv):
            return
        if adapter.auto_run_done(bv):
            adapter.log("info", "initial analysis finished; Rename After Initial Analysis already ran for this file")
            return
        if not adapter.mark_auto_run(bv):
            # without the mark every reopening would rename again: leave it to the commands
            adapter.log("warn", "Rename After Initial Analysis skipped: the file's metadata cannot record the run")
            return
        adapter.log("info", "initial analysis finished; renaming variables in all functions")
        try:
            _start_all(bv, apply=True, confirm=False, quiet=True, auto_run=True)
        except BaseException:
            adapter.clear_auto_run(bv)  # it did not run: the next initial analysis may try again
            raise
    except Exception as exc:
        adapter.log("error", f"Rename After Initial Analysis failed: {exc}")


# ---------------------------------------------------------------- validity


@_guard
def _has_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


@_guard
def _has_line(bv: Any, instr: Any) -> bool:
    return bv is not None and instr is not None and getattr(getattr(instr, "function", None), "source_function", None) is not None


@_guard
def _has_view(bv: Any) -> bool:
    return bv is not None


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., None], Callable[..., bool]], ...] = (
    (
        "function",
        MENU + "Rename Variables",
        "Rename the automatically named variables of this function from their context (one undo step)",
        rename_function,
        _has_function,
    ),
    (
        "hlil_instruction",
        MENU + "Rename Variables on This Line",
        "Rename the automatically named variables used on the selected line of the decompilation",
        rename_line,
        _has_line,
    ),
    (
        "function",
        MENU + "Preview Renames",
        "Show the names Quick Rename would give the variables of this function, and why, without changing anything",
        preview_renames,
        _has_function,
    ),
    (
        "function",
        MENU + "Apply Selected Renames...",
        "Choose which of the proposed names to apply to the variables of this function",
        apply_selected,
        _has_function,
    ),
    (
        "global",
        MENU + "Rename Variables in All Functions",
        "Rename the automatically named variables of every function (asks first; background task, one undo step)",
        rename_all,
        _has_view,
    ),
    (
        "function",
        MENU + "Rename Variables in This Function and Its Callees",
        "Rename the automatically named variables of this function and of every function it calls (asks first; one undo step)",
        rename_with_callees,
        _has_function,
    ),
    (
        "global",
        MENU + "Preview Renames in All Functions",
        "Show how many variables Quick Rename would rename in every function, without changing anything",
        preview_all,
        _has_view,
    ),
    (
        "function",
        MENU + "Reset Quick Rename Names",
        "Restore the names the variables of this function had before Quick Rename renamed them",
        reset_names,
        _has_function,
    ),
    (
        "global",
        MENU + "Reset Quick Rename Names in All Functions",
        "Restore the names variables had before Quick Rename renamed them, in every function",
        reset_all,
        _has_view,
    ),
    (
        "global",
        MENU + "Check Signature File...",
        "Read the configured signature file (or choose one) and report problems",
        check_signature_file,
        _has_view,
    ),
    (
        "global",
        MENU + "Export Built-in Signatures...",
        "Save the built-in parameter names as a signature file",
        export_builtin_signatures,
        _has_view,
    ),
    (
        "function",
        MENU + "Export Function Model...",
        "Save the model Quick Rename sees for this function as JSON (contains its strings; review before sharing)",
        export_function_model,
        _has_function,
    ),
)


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        # False for a key that is already registered (another copy of the plugin, a reload): that is fine
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")


_REGISTRARS: Dict[str, str] = {
    "function": "register_for_function",
    "hlil_instruction": "register_for_high_level_il_instruction",
    "global": "register",
}


def register() -> bool:
    """Register settings, commands and the analysis event once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    for kind, name, description, action, is_valid in COMMANDS:
        getattr(bn.PluginCommand, _REGISTRARS[kind])(name, description, action, is_valid)
    try:
        bn.BinaryViewType.add_binaryview_initial_analysis_completion_event(_on_initial_analysis)
    except Exception as exc:  # pragma: no cover - depends on the core (license, headless builds)
        adapter.log("warn", f"Rename After Initial Analysis is unavailable: {exc}")
    return True
