"""Unit tests for the PDF renderer: the Markdown-to-markup step is where untrusted
text could do harm, so it is tested directly; the PDF itself is smoke-tested."""

from __future__ import annotations

import sys
from typing import Any

import pytest

from offensivex.core.errors import ServiceUnavailableError
from offensivex.reporting.builder import _escape_markdown, render_markdown
from offensivex.reporting.pdf import _blocks, _inline, _wrapped, _xml, render_pdf
from tests.unit.test_report_golden import full_report


def test_target_text_cannot_become_pdf_markup() -> None:
    hostile = "<b>bold</b> <font color=red>x</font> & <para>"
    markup = _inline(_escape_markdown(hostile))
    assert "<b>" not in markup and "<font color" not in markup and "<para" not in markup
    assert "&lt;b" in markup and "&amp;" in markup


def test_escapes_code_spans_and_bold_are_undone() -> None:
    assert _inline(r"X\-Frame\-Options") == "X-Frame-Options"
    assert (
        _inline(r"see `http://a\.test/`")
        == 'see <font face="Courier" size="8.5">http://a.test/</font>'
    )
    assert _inline(r"**Strict\-Transport\-Security**: x") == "<b>Strict-Transport-Security</b>: x"


def test_a_character_the_pdf_fonts_cannot_draw_becomes_a_question_mark() -> None:
    assert _xml("日本 ok") == "?? ok"
    assert _xml("a — b") == "a — b"  # inside the PDF fonts' character set


def test_markdown_blocks_follow_the_reports_structure() -> None:
    md = "# T\n\n## S\n### F\n- one\n  - two\n_note_\ntext\n\n    code line\n    more"
    assert _blocks(md) == [
        ("h1", "T"),
        ("h2", "S"),
        ("h3", "F"),
        ("bullet", "one"),
        ("sub", "two"),
        ("p", "_note_"),
        ("p", "text"),
        ("code", ["code line", "more"]),
    ]


def test_long_code_lines_are_cut_to_the_page_width() -> None:
    assert max(len(line) for line in _wrapped(["x" * 300]).split("\n")) <= 92


def _report() -> dict[str, Any]:
    return full_report()


def test_a_full_hostile_report_renders_to_a_pdf() -> None:
    data = _report()
    pdf = render_pdf(render_markdown(data), data)
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")


def test_a_report_without_json_renders_without_a_table() -> None:
    pdf = render_pdf("# T\n\n## Scope\n- item", None)
    assert pdf.startswith(b"%PDF-")


def test_without_reportlab_the_pdf_is_unavailable_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "reportlab.lib", None)
    with pytest.raises(ServiceUnavailableError, match="pdf"):
        render_pdf("# T", None)
