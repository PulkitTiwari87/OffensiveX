"""Shared reportlab layout for both OffensiveX documents."""
import re
import sys

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Frame, Image, KeepTogether, PageBreak,
                                PageTemplate, Paragraph, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

for name, file in [("TNR", "times.ttf"), ("TNR-B", "timesbd.ttf"), ("TNR-I", "timesi.ttf"),
                   ("TNR-BI", "timesbi.ttf"), ("Mono", "cour.ttf")]:
    pdfmetrics.registerFont(TTFont(name, "C:/Windows/Fonts/" + file))
pdfmetrics.registerFontFamily("TNR", normal="TNR", bold="TNR-B", italic="TNR-I", boldItalic="TNR-BI")
pdfmetrics.registerFontFamily("Mono", normal="Mono", bold="Mono", italic="Mono", boldItalic="Mono")

IMG = sys.argv[1] + "/img/"
OUT = sys.argv[2] + "/"
WIDTH = letter[0] - 144
HEAD_FILL = colors.Color(0.851, 0.886, 0.953)
GRID = colors.Color(0.749, 0.749, 0.749)


def S(name, **kw):
    base = dict(fontName="TNR", fontSize=12, leading=18.5, alignment=TA_JUSTIFY, spaceAfter=7)
    base.update(kw)
    return ParagraphStyle(name, **base)


BODY = S("body")
H1 = S("h1", fontName="TNR-B", fontSize=14, spaceAfter=10, spaceBefore=4, alignment=TA_LEFT, keepWithNext=1)
H2 = S("h2", fontName="TNR-B", leading=18, spaceAfter=6, spaceBefore=8, alignment=TA_LEFT, keepWithNext=1)
CAP = S("cap", fontName="TNR-I", fontSize=10.5, leading=14, alignment=TA_CENTER, spaceBefore=4, spaceAfter=6)
BUL = S("bul", leftIndent=36, bulletIndent=18, spaceAfter=3, bulletFontName="TNR")


def md(text):
    """`code` -> Courier; bare & -> entity."""
    text = re.sub(r"&(?!amp;|lt;|gt;)", "&amp;", text)
    return re.sub(r"`([^`]+)`", r'<font name="Mono">\1</font>', text)


def P(text, style=BODY):
    return Paragraph(md(text), style)


def bullets(items, numbered=False):
    return [Paragraph(md(t), BUL, bulletText=f"{i}." if numbered else "\u2022")
            for i, t in enumerate(items, 1)]


def table(rows, widths, size=10, caption=None, caption_below=False):
    cell = S("c", fontSize=size, leading=size * 1.22, alignment=TA_LEFT, spaceAfter=0)
    bold = S("cb", parent=cell, fontName="TNR-B")
    hd = S("ch", parent=bold, alignment=TA_CENTER)
    data = [[Paragraph(md(v), hd if r == 0 else (bold if c == 0 else cell)) for c, v in enumerate(row)]
            for r, row in enumerate(rows)]
    t = Table(data, colWidths=[w * WIDTH / sum(widths) for w in widths], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, GRID), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                           ("BACKGROUND", (0, 0), (-1, 0), HEAD_FILL)]))
    if not caption:
        return [t, Spacer(1, 10)]
    cap = P(caption, CAP)
    if caption_below:
        return [t, cap, Spacer(1, 6)]
    cap.keepWithNext = 1
    return [cap, t, Spacer(1, 10)]


def figure(file, caption, max_h=560, max_w=WIDTH):
    w, h = ImageReader(IMG + file).getSize()
    k = min(max_w / w, max_h / h)
    return KeepTogether([Image(IMG + file, w * k, h * k), P(caption, CAP)])


class Heading(Paragraph):
    def __init__(self, text, level, toc=True):
        super().__init__(md(text), H1 if level == 0 else H2)
        self.level, self.entry, self.toc = level, md(text), toc


class Doc(BaseDocTemplate):
    def __init__(self, path, footer, front_pages, **meta):
        super().__init__(path, pagesize=letter, leftMargin=72, rightMargin=72,
                         topMargin=70, bottomMargin=68, **meta)
        self.footer, self.front = footer, front_pages
        frame = Frame(72, 68, WIDTH, letter[1] - 138, 0, 0, 0, 0, id="f")
        self.addPageTemplates(PageTemplate("p", [frame], onPage=self.draw))

    def draw(self, canvas, doc):
        n = canvas.getPageNumber() - self.front
        if n >= 1:
            canvas.setFont("TNR", 9)
            canvas.drawCentredString(letter[0] / 2, 38, self.footer.format(n))

    def afterFlowable(self, f):
        if isinstance(f, Heading) and f.toc:
            self.notify("TOCEntry", (f.level, f.entry, self.page - self.front))


def toc(levels, toc_gap=8):
    t = TableOfContents()
    t.dotsMinLevel = 0
    t.levelStyles = [
        S("t0", leading=levels[0], spaceAfter=0, alignment=TA_LEFT, leftIndent=24, firstLineIndent=-24, spaceBefore=toc_gap),
        S("t1", leading=levels[1], spaceAfter=0, alignment=TA_LEFT, leftIndent=48),
    ]
    return t


def centre(size, bold=False, lead=None, after=0):
    return S(f"c{size}{bold}{lead}{after}", fontName="TNR-B" if bold else "TNR", fontSize=size,
             leading=lead or size * 1.5, alignment=TA_CENTER, spaceAfter=after)
