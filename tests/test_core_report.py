"""Markdown and text reports."""

from __future__ import annotations

import re

from quick_rename.core import report
from quick_rename.core.engine import Rename, RenameResult, Skip
from quick_rename.core.report import (
    FunctionSummary,
    render_markdown,
    render_summary_markdown,
    render_summary_text,
    render_text,
)


def sample(**overrides):
    values = dict(
        function="sub_401000",
        renames=(Rename("var_8", "hFile", ("callee_param",)), Rename("rax_1", "str_etc_fstab", ("string_const", "pointer_prefix"))),
        passes=2,
        converged=True,
        skipped=(Skip("fixed", "count", "x|y", "variable was named by a person"),),
        errors=("raising: RuntimeError: boom",),
    )
    values.update(overrides)
    return RenameResult(**values)


def test_markdown_preview():
    text = render_markdown(sample())
    assert text.startswith("# Quick Rename: sub\\_401000\n")
    assert "2 variables to rename, 2 passes." in text
    assert "| `var_8` | `hFile` | callee\\_param |" in text
    assert "| `rax_1` | `str_etc_fstab` | string\\_const, pointer\\_prefix |" in text
    assert "## Skipped proposals" in text and "`x\\|y`" in text
    assert "## Rule errors" in text and "- raising: RuntimeError: boom" in text


def test_markdown_after_applying():
    text = render_markdown(sample(skipped=(), errors=()), title="Custom", applied=1, not_applied=[("rax_1", "s", "the name is already in use")])
    assert text.startswith("# Custom\n") and "1 variable renamed, 2 passes." in text
    assert "## Not applied" in text and "| `rax_1` | `s` | the name is already in use |" in text
    assert "## Skipped" not in text and "## Rule errors" not in text


def test_markdown_edge_cases(monkeypatch):
    empty = render_markdown(sample(renames=(), skipped=(), errors=(), passes=1, converged=False))
    assert "No variable needs a new name." in empty and "stopped at the pass limit" in empty and "1 pass," in empty
    weird = render_markdown(sample(renames=(Rename("a`b", "x\ny", ("r",)),), skipped=(), errors=()))
    assert "`` a`b ``" in weird and "x\\x0ay" in weird
    monkeypatch.setattr(report, "MAX_ROWS", 1)
    monkeypatch.setattr(report, "MAX_DETAIL_ROWS", 0)
    capped = render_markdown(sample(skipped=(Skip("r", "v", "w", "x"),) * 3))
    assert "| ... | 1 more | |" in capped and "| ... | 3 more | | |" in capped


def test_code_spans_cannot_be_closed_early():
    value = report._code("a``[x](https://e)``b")
    assert value.startswith("``` ") and value.endswith(" ```") and "```" not in value[3:-3]
    assert report._code("plain") == "`plain`" and report._code("a`b") == "`` a`b ``"
    assert report._code("x```y") == "```` x```y ````" and report._code("a|b") == "`a\\|b`"


def test_markdown_notes_and_footer_are_escaped():
    text = render_markdown(sample(), notes=["[x](https://e) <img src=y>", "plain note"], footer="see [x](https://e) now")
    assert "## Notes" in text and "- plain note" in text
    assert "[x](" not in text and re.search(r"(?<!\\)<img", text) is None
    assert "- \\[x\\]\\(https://e\\) \\<img src=y\\>" in text and text.rstrip().endswith("see \\[x\\]\\(https://e\\) now")
    assert "## Notes" not in render_markdown(sample())
    long_note = "n" * 1500
    assert long_note in render_markdown(sample(), notes=[long_note])  # notes are not cut at the table cell limit


def test_text_report():
    text = render_text(sample(), applied=2, not_applied=[("a", "b", "why")])
    lines = text.splitlines()
    assert lines[0] == "Quick Rename: sub_401000" and lines[1] == "2 variables renamed, 2 passes."
    assert lines[2] == "  var_8  ->  hFile  (callee_param)"
    assert "  not applied: a -> b: why" in lines
    assert any(line.startswith("  skipped: fixed: count") for line in lines)
    assert lines[-1] == "  error: raising: RuntimeError: boom"
    assert render_text(sample(renames=()), title="T").startswith("T\n0 variables to rename")


def test_text_report_caps_rows(monkeypatch):
    monkeypatch.setattr(report, "MAX_ROWS", 1)
    assert "  ... 1 more" in render_text(sample())


def test_long_values_are_shortened():
    long = "x" * 500
    text = render_text(sample(renames=(Rename(long, "y", ("r",)),), skipped=(), errors=()))
    assert "x" * 197 + "..." in text and "x" * 201 not in text


def test_summaries():
    entries = [
        FunctionSummary("main", 0x401000, 3, 3),
        FunctionSummary("sub_401100", 0x401100, 0, 0),
        FunctionSummary("big", None, 5, 2, "3 not applied"),
    ]
    markdown = render_summary_markdown(entries, cancelled=True)
    assert "5 variables renamed in 2 functions (3 functions processed, cancelled)." in markdown
    assert "| `main` | 0x401000 | 3 of 3 |  |" in markdown and "| `big` |  | 2 of 5 | 3 not applied |" in markdown
    assert "sub\\_401100" not in markdown and "`sub_401100`" not in markdown
    text = render_summary_text(entries, title="All")
    assert text.splitlines()[0] == "All" and "  big : 2 of 5 (3 not applied)" in text
    assert "1 variable renamed in 1 function (1 function processed)." in render_summary_text([FunctionSummary("f", 1, 1, 1)])
    assert "| Function |" not in render_summary_markdown([FunctionSummary("f", 1, 0, 0)])


def test_summary_rows_are_capped(monkeypatch):
    monkeypatch.setattr(report, "MAX_ROWS", 2)
    entries = [FunctionSummary(f"f{index}", index, 1, 1) for index in range(5)]
    assert "| ... | | 3 more | |" in render_summary_markdown(entries)
    assert len(render_summary_text(entries).splitlines()) == 4


def test_truncated_skips_are_counted_as_at_least():
    skips = tuple(Skip("fixed", f"v{index}", "x", "unknown variable") for index in range(report.MAX_DETAIL_ROWS + 3))
    capped = sample(skipped=skips, skips_truncated=True)
    markdown = render_markdown(capped)
    assert "| ... | at least 3 more | | |" in markdown
    assert f"At least {len(skips)} proposals were skipped; only the first {len(skips)} were recorded." in markdown
    assert f"at least {len(skips)} proposals were skipped" in render_text(capped)
    complete = sample(skipped=skips)
    assert "| ... | 3 more | | |" in render_markdown(complete) and "at least" not in render_markdown(complete).lower()
    assert "at least" not in render_text(complete)
