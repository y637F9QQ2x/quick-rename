"""Markdown and plain-text reports of rename results."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Mapping, Optional, Sequence, Tuple

from .engine import Rename, RenameResult

__all__ = [
    "FunctionSummary",
    "address_link",
    "render_markdown",
    "render_summary_markdown",
    "render_summary_text",
    "render_text",
]

MAX_ROWS = 2000
MAX_DETAIL_ROWS = 50

CANCELLED_NOTE = "Renames made before cancelling were kept; Edit > Undo reverts them all in one step."


def _clean(text: object, limit: int = 200) -> str:
    value = str(text)
    value = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}" for ch in value)
    return value if len(value) <= limit else value[: limit - 3] + "..."


_BACKTICK_RUN = re.compile(r"`+")


def _code(text: object) -> str:
    """``text`` as an inline code span that is safe inside a table cell.

    The fence is one backtick longer than the longest run of backticks in the
    value (CommonMark), so no value can end the span early.
    """
    value = _clean(text).replace("|", "\\|")
    longest = max((len(run) for run in _BACKTICK_RUN.findall(value)), default=0)
    if longest == 0:
        return "`" + value + "`"
    fence = "`" * (longest + 1)
    return f"{fence} {value} {fence}"


_MD_SPECIAL = "\\`*_{}[]<>()#+-.!|~"


MAX_NOTE_LENGTH = 2000


def _plain(text: object, limit: int = 200) -> str:
    """``text`` with Markdown punctuation escaped (shortened to ``limit`` characters first)."""
    return "".join("\\" + ch if ch in _MD_SPECIAL else ch for ch in _clean(text, limit))


def _plural(count: int, word: str, plural: Optional[str] = None) -> str:
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def address_link(address: Optional[int]) -> str:
    """A Markdown link that navigates Binary Ninja to ``address`` ("" for None)."""
    if address is None:
        return ""
    return f"[{address:#x}](binaryninja://?expr={address:#x})"


def _address(value: Optional[int]) -> str:
    return "" if value is None else f"{value:#x}"


def _summary_line(result: RenameResult, applied: Optional[int]) -> str:
    parts = [f"{_plural(len(result.renames), 'variable')} to rename" if applied is None else
             f"{_plural(applied, 'variable')} renamed"]
    parts.append(f"{_plural(result.passes, 'pass', 'passes')}")
    if not result.converged:
        parts.append("stopped at the pass limit")
    return ", ".join(parts)


def _rules(rename: Rename, labels: Optional[Mapping[str, str]]) -> str:
    names = [labels.get(rule, rule) if labels else rule for rule in rename.rules]
    return ", ".join(dict.fromkeys(names))


def _evidence(rename: Rename) -> str:
    return "; ".join(item for item in rename.evidence if item)


def _legend(results_rules: Sequence[str], labels: Optional[Mapping[str, str]], settings: Optional[Mapping[str, str]]) -> List[str]:
    if not settings:
        return []
    used = [rule for rule in dict.fromkeys(results_rules) if rule in settings]
    if not used:
        return []
    lines = ["Each rule can be turned off in Settings:", ""]
    for rule in used:
        label = labels.get(rule, rule) if labels else rule
        lines.append(f"- {_plain(label)}: {_code(settings[rule])}")
    lines.append("")
    return lines


def render_markdown(
    result: RenameResult,
    *,
    title: Optional[str] = None,
    applied: Optional[int] = None,
    not_applied: Sequence[Tuple[str, str, str]] = (),
    rule_labels: Optional[Mapping[str, str]] = None,
    rule_settings: Optional[Mapping[str, str]] = None,
    address: Optional[int] = None,
    notes: Sequence[str] = (),
    footer: str = "",
) -> str:
    """A Markdown report.  ``applied`` is the number of renames written back (None for a preview);
    ``not_applied`` lists (old, new, reason) for renames that could not be written.

    ``rule_labels`` maps rule names to the titles shown, ``rule_settings`` rule
    names to the settings that turn them off (listed below the table);
    ``address`` adds a link to the function.  ``notes`` (a Notes section) and
    ``footer`` (a closing paragraph) are plain text: Markdown in them is escaped.
    """
    lines: List[str] = [f"# {_plain(title or 'Quick Rename: ' + result.function)}", ""]
    if address is not None:
        lines += [f"Function {_code(result.function)} at {address_link(address)}.", ""]
    lines += [_summary_line(result, applied) + ".", ""]
    if result.renames:
        lines += ["| Variable | New name | Rule | Evidence |", "|---|---|---|---|"]
        for rename in result.renames[:MAX_ROWS]:
            lines.append(
                f"| {_code(rename.old)} | {_code(rename.new)} | {_plain(_rules(rename, rule_labels))} | {_plain(_evidence(rename))} |"
            )
        if len(result.renames) > MAX_ROWS:
            lines.append(f"| ... | {len(result.renames) - MAX_ROWS} more | | |")
        lines.append("")
        lines += _legend([rule for rename in result.renames for rule in rename.rules], rule_labels, rule_settings)
    else:
        lines += ["No variable needs a new name.", ""]
    if not_applied:
        lines += ["## Not applied", "", "| Variable | New name | Reason |", "|---|---|---|"]
        for old, new, reason in list(not_applied)[:MAX_DETAIL_ROWS]:
            lines.append(f"| {_code(old)} | {_code(new)} | {_plain(reason)} |")
        if len(not_applied) > MAX_DETAIL_ROWS:
            lines.append(f"| ... | {len(not_applied) - MAX_DETAIL_ROWS} more | |")
        lines.append("")
    if result.skipped:
        lines += ["## Skipped proposals", "", "| Rule | Variable | Proposed | Reason |", "|---|---|---|---|"]
        for skip in result.skipped[:MAX_DETAIL_ROWS]:
            label = rule_labels.get(skip.rule, skip.rule) if rule_labels else skip.rule
            lines.append(f"| {_plain(label)} | {_code(skip.var)} | {_code(skip.wanted)} | {_plain(skip.reason)} |")
        if len(result.skipped) > MAX_DETAIL_ROWS:
            more = len(result.skipped) - MAX_DETAIL_ROWS
            lines.append(f"| ... | {'at least ' if result.skips_truncated else ''}{more} more | | |")
        lines.append("")
        if result.skips_truncated:
            lines += [f"At least {len(result.skipped)} proposals were skipped; only the first {len(result.skipped)} were recorded.", ""]
    if result.errors:
        lines += ["## Rule errors", ""]
        lines += [f"- {_plain(error)}" for error in result.errors[:MAX_DETAIL_ROWS]]
        lines.append("")
    if notes:
        lines += ["## Notes", ""] + [f"- {_plain(note, MAX_NOTE_LENGTH)}" for note in notes] + [""]
    if footer:
        lines += [_plain(footer, MAX_NOTE_LENGTH), ""]
    return "\n".join(lines)


def render_text(
    result: RenameResult,
    *,
    title: Optional[str] = None,
    applied: Optional[int] = None,
    not_applied: Sequence[Tuple[str, str, str]] = (),
    rule_labels: Optional[Mapping[str, str]] = None,
) -> str:
    """The same report as plain text."""
    lines: List[str] = [_clean(title or "Quick Rename: " + result.function), _summary_line(result, applied) + "."]
    width = max((len(_clean(rename.old)) for rename in result.renames[:MAX_ROWS]), default=0)
    for rename in result.renames[:MAX_ROWS]:
        evidence = _evidence(rename)
        detail = _rules(rename, rule_labels) + (f": {_clean(evidence)}" if evidence else "")
        lines.append(f"  {_clean(rename.old):<{width}}  ->  {_clean(rename.new)}  ({detail})")
    if len(result.renames) > MAX_ROWS:
        lines.append(f"  ... {len(result.renames) - MAX_ROWS} more")
    for old, new, reason in list(not_applied)[:MAX_DETAIL_ROWS]:
        lines.append(f"  not applied: {_clean(old)} -> {_clean(new)}: {_clean(reason)}")
    for skip in result.skipped[:MAX_DETAIL_ROWS]:
        lines.append(f"  skipped: {skip.rule}: {_clean(skip.var)} -> {_clean(skip.wanted)}: {skip.reason}")
    if result.skips_truncated:
        lines.append(f"  at least {len(result.skipped)} proposals were skipped; only the first {len(result.skipped)} were recorded")
    for error in result.errors[:MAX_DETAIL_ROWS]:
        lines.append(f"  error: {_clean(error)}")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class FunctionSummary:
    """One line of a multi-function report; ``failed`` lists (old, new, reason) for renames not written."""

    function: str
    address: Optional[int]
    proposed: int
    applied: int
    note: str = ""
    failed: Tuple[Tuple[str, str, str], ...] = ()


def _headline(entries: Sequence[FunctionSummary], cancelled: bool, preview: bool) -> str:
    processed = f"({_plural(len(entries), 'function')} processed{', cancelled' if cancelled else ''})."
    if preview:
        total = sum(entry.proposed for entry in entries)
        functions = sum(1 for entry in entries if entry.proposed)
        return f"{_plural(total, 'variable')} would be renamed in {_plural(functions, 'function')} {processed}"
    total = sum(entry.applied for entry in entries)
    functions = sum(1 for entry in entries if entry.applied)
    return f"{_plural(total, 'variable')} renamed in {_plural(functions, 'function')} {processed}"


def render_summary_markdown(
    entries: Sequence[FunctionSummary],
    *,
    title: str = "Quick Rename",
    cancelled: bool = False,
    preview: bool = False,
    links: bool = False,
    notes: Sequence[str] = (),
) -> str:
    """A Markdown report over several functions; with ``links`` addresses navigate to the function."""
    lines = [f"# {_plain(title)}", "", _headline(entries, cancelled, preview), ""]
    if cancelled and not preview:
        lines += [CANCELLED_NOTE, ""]
    changed = [entry for entry in entries if (entry.proposed if preview else entry.applied) or entry.note or entry.failed]
    if changed:
        column = "Proposed" if preview else "Renamed"
        lines += [f"| Function | Address | {column} | Note |", "|---|---|---|---|"]
        for entry in changed[:MAX_ROWS]:
            address = address_link(entry.address) if links else _address(entry.address)
            count = str(entry.proposed) if preview else f"{entry.applied} of {entry.proposed}"
            lines.append(f"| {_code(entry.function)} | {address} | {count} | {_plain(entry.note)} |")
        if len(changed) > MAX_ROWS:
            lines.append(f"| ... | | {len(changed) - MAX_ROWS} more | |")
        lines.append("")
    failures = [(entry, item) for entry in entries for item in entry.failed]
    if failures:
        lines += ["## Not applied", "", "| Function | Variable | New name | Reason |", "|---|---|---|---|"]
        for entry, (old, new, reason) in failures[:MAX_DETAIL_ROWS]:
            lines.append(f"| {_code(entry.function)} | {_code(old)} | {_code(new)} | {_plain(reason)} |")
        if len(failures) > MAX_DETAIL_ROWS:
            lines.append(f"| ... | {len(failures) - MAX_DETAIL_ROWS} more | | |")
        lines.append("")
    if notes:
        lines += ["## Notes", ""] + [f"- {_plain(note)}" for note in notes] + [""]
    return "\n".join(lines)


def render_summary_text(
    entries: Sequence[FunctionSummary],
    *,
    title: str = "Quick Rename",
    cancelled: bool = False,
    preview: bool = False,
    notes: Sequence[str] = (),
) -> str:
    lines = [_clean(title), _headline(entries, cancelled, preview)]
    if cancelled and not preview:
        lines.append(CANCELLED_NOTE)
    for entry in entries[:MAX_ROWS]:
        if (entry.proposed if preview else entry.applied) or entry.note or entry.failed:
            note = f" ({_clean(entry.note)})" if entry.note else ""
            count = str(entry.proposed) if preview else f"{entry.applied} of {entry.proposed}"
            lines.append(f"  {_clean(entry.function)} {_address(entry.address)}: {count}{note}")
    failures = [(entry, item) for entry in entries for item in entry.failed]
    for entry, (old, new, reason) in failures[:MAX_DETAIL_ROWS]:
        lines.append(f"  not applied: {_clean(entry.function)}: {_clean(old)} -> {_clean(new)}: {_clean(reason)}")
    lines += [f"  note: {_clean(note)}" for note in notes]
    return "\n".join(lines) + "\n"
