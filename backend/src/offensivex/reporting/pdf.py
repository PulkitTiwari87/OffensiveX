"""PDF rendering of a stored report.

The PDF is drawn from the report's own Markdown (the text `render_markdown`
produced and the report stored), so it can never disagree with it, plus a
colour-coded findings table taken from the report's JSON. Nothing is added that
the report does not already say, including its "not a clean result" wording.

reportlab is the optional `pdf` extra; without it `render_pdf` raises
`ServiceUnavailableError` and every other report format keeps working. The
built-in PDF fonts are used, so a character they cannot draw (for example text
captured from a target in another script) is shown as `?`.
"""

from __future__ import annotations

import io
import re
import textwrap
from typing import Any

from offensivex.core.errors import ServiceUnavailableError

_SEVERITY_COLOUR = {
    "critical": "#8b1a1a",
    "high": "#c2410c",
    "medium": "#b7791f",
    "low": "#2b6cb0",
    "info": "#4a5568",
}
_CODE_WRAP = 92
_MM = 2.835  # PDF points per millimetre

# One escaped character, a code span, bold, an HTML entity the report writes, or any character.
_TOKEN = re.compile(r"\\(.)|`([^`]*)`|\*\*(.+?)\*\*|(&(?:amp|lt);)|(.)", re.DOTALL)


def _pdf_text(text: str) -> str:
    """Only what the built-in PDF fonts can draw; anything else becomes `?`."""
    return text.encode("cp1252", "replace").decode("cp1252")


def _xml(text: str) -> str:
    return _pdf_text(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _unescape_code(text: str) -> str:
    """Undo the Markdown escaping the report applied inside a code span."""
    text = re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL)
    return text.replace("&lt;", "<").replace("&amp;", "&")


def _inline(text: str) -> str:
    """One line of the report's Markdown as reportlab markup. Every character of the
    text is escaped, so target-derived text can never become markup."""
    out: list[str] = []
    for match in _TOKEN.finditer(text):
        escaped, code, bold, entity, char = match.groups()
        if escaped is not None:
            out.append(_xml(escaped))
        elif code is not None:
            out.append(f'<font face="Courier" size="8.5">{_xml(_unescape_code(code))}</font>')
        elif bold is not None:
            out.append(f"<b>{_inline(bold)}</b>")
        elif entity is not None:
            out.append(entity)  # `&amp;` / `&lt;` are valid reportlab entities as they are
        else:
            out.append(_xml(char))
    return "".join(out)


def _blocks(markdown: str) -> list[tuple[str, Any]]:
    """The report's Markdown as (kind, content) blocks. It only uses headings, `- `
    bullets, `  - ` sub-bullets, `_italic_` notes and 4-space-indented code."""
    blocks: list[tuple[str, Any]] = []
    code: list[str] = []

    def flush() -> None:
        if code:
            blocks.append(("code", list(code)))
            code.clear()

    for line in markdown.splitlines():
        if line.startswith("    "):
            code.append(line[4:])
            continue
        flush()
        if not line.strip():
            continue
        if line.startswith("### "):
            blocks.append(("h3", line[4:]))
        elif line.startswith("## "):
            blocks.append(("h2", line[3:]))
        elif line.startswith("# "):
            blocks.append(("h1", line[2:]))
        elif line.startswith("  - "):
            blocks.append(("sub", line[4:]))
        elif line.startswith("- "):
            blocks.append(("bullet", line[2:]))
        else:
            blocks.append(("p", line.strip()))
    flush()
    return blocks


def _wrapped(lines: list[str]) -> str:
    """Code lines cut to the page width; a preformatted block does not wrap itself."""
    out: list[str] = []
    for line in lines:
        out += textwrap.wrap(line, _CODE_WRAP, drop_whitespace=False) or [""]
    return _pdf_text("\n".join(out))


def render_pdf(
    markdown: str, data: dict[str, Any] | None = None, *, compress: bool = True
) -> bytes:
    """`markdown` is the stored report text; `data` is its JSON (None when the report
    was generated without it, in which case there is no findings table)."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            HRFlowable,
            Paragraph,
            Preformatted,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise ServiceUnavailableError(
            "PDF export needs the optional 'pdf' extra (reportlab). Install it with: "
            'pip install -e ".[pdf]". The Markdown and JSON reports are unaffected.'
        ) from exc

    ink = colors.HexColor("#111827")
    muted = colors.HexColor("#6b7280")
    rule = colors.HexColor("#d1d5db")
    body = ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=ink)
    bold = "Helvetica-Bold"
    styles = {
        "p": body,
        "h1": ParagraphStyle("h1", parent=body, fontName=bold, fontSize=20, leading=25),
        "h2": ParagraphStyle(
            "h2",
            parent=body,
            fontName=bold,
            fontSize=13.5,
            leading=17,
            spaceBefore=14,
            spaceAfter=2,
            textColor=colors.HexColor("#1e3a8a"),
        ),
        "h3": ParagraphStyle(
            "h3", parent=body, fontName=bold, fontSize=10.5, leading=14, spaceBefore=9, spaceAfter=1
        ),
        "bullet": ParagraphStyle(
            "bullet", parent=body, leftIndent=16, bulletIndent=5, spaceAfter=2
        ),
        "sub": ParagraphStyle("sub", parent=body, leftIndent=32, bulletIndent=21, spaceAfter=2),
        "note": ParagraphStyle("note", parent=body, fontName="Helvetica-Oblique", textColor=muted),
    }
    code_style = ParagraphStyle(
        "code",
        fontName="Courier",
        fontSize=7.5,
        leading=9.5,
        leftIndent=10,
        backColor=colors.HexColor("#f3f4f6"),
        textColor=ink,
        spaceBefore=2,
        spaceAfter=4,
    )

    story: list[Any] = []
    for kind, content in _blocks(markdown):
        if kind == "code":
            story.append(Preformatted(_wrapped(content), code_style))
        elif kind in ("bullet", "sub"):
            marker = "\u2022" if kind == "bullet" else "-"
            story.append(Paragraph(_inline(content), styles[kind], bulletText=marker))
        elif kind == "h2":
            story.append(Paragraph(_inline(content), styles["h2"]))
            story.append(HRFlowable(width="100%", thickness=0.6, color=rule, spaceAfter=4))
        elif kind == "p" and re.fullmatch(r"_[^_].*_", content):
            story.append(Paragraph(_inline(content[1:-1]), styles["note"]))
        else:
            story.append(Paragraph(_inline(content), styles[kind]))
        if kind == "h1":
            story.append(Spacer(1, 4))
            findings = (data or {}).get("findings") or []
            if findings:
                story += _overview(findings, body, colors, Paragraph, Table, TableStyle, Spacer)

    def footer(canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(muted)
        canvas.drawString(18 * mm, 10 * mm, "OffensiveX security assessment report")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title="Security Assessment Report",
        author="OffensiveX",
        pageCompression=1 if compress else 0,
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


def _overview(
    findings: list[dict[str, Any]],
    body: Any,
    colors: Any,
    paragraph: Any,
    table_class: Any,
    table_style: Any,
    spacer: Any,
) -> list[Any]:
    """A findings-at-a-glance table, from the report's JSON. The reportlab classes
    are passed in so that the import stays lazy."""
    from reportlab.lib.styles import ParagraphStyle

    cell = ParagraphStyle("cell", parent=body, fontSize=8.5, leading=11)
    badge = ParagraphStyle("badge", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold")
    confirmed = sum(1 for f in findings if f.get("status") == "confirmed")
    scores = [f["risk_score"] for f in findings if isinstance(f.get("risk_score"), int | float)]
    highest = f"{max(scores):.1f}" if scores else "none scored"
    summary = paragraph(
        f"<b>{len(findings)}</b> finding(s), <b>{confirmed}</b> confirmed, highest risk "
        f"<b>{highest}</b> (out of 10).",
        body,
    )
    rows: list[list[Any]] = [
        [paragraph(h, head) for h in ("Severity", "Finding", "Status", "Risk")]
    ]
    grid: list[Any] = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for index, finding in enumerate(findings, start=1):
        severity = str(finding.get("severity", ""))
        risk = finding.get("risk_score")
        rows.append(
            [
                paragraph(_xml(severity.upper()), badge),
                paragraph(_xml(str(finding.get("title", ""))), cell),
                paragraph(_xml(str(finding.get("status", "")).upper()), cell),
                paragraph(f"{risk:.1f}" if isinstance(risk, int | float) else "-", cell),
            ]
        )
        colour = _SEVERITY_COLOUR.get(severity, "#4a5568")
        grid.append(("BACKGROUND", (0, index), (0, index), colors.HexColor(colour)))
    widths = [22 * _MM, 100 * _MM, 30 * _MM, 18 * _MM]  # fits the text column
    table = table_class(rows, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(table_style(grid))
    return [summary, spacer(1, 6), table, spacer(1, 6)]
