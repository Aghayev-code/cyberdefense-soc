"""A small, dependency-free PDF writer for SOC reports.

It supports what the reports need and nothing more: A4 pages, the standard Helvetica and Courier
fonts (WinAnsi encoding), headings, wrapped paragraphs, bullet lists, key/value blocks, simple
tables with wrapped cells, a running header and "Page X of Y" footers.

Text is encoded as Windows-1252. Characters outside it (for example the Azerbaijani ə, ş, ğ and ı)
are transliterated, because the standard fonts cannot display them; reports are written in English.
"""
from __future__ import annotations

import zlib
from dataclasses import dataclass, field

PAGE_W, PAGE_H = 595.28, 841.89  # A4 in points
MARGIN_X, MARGIN_TOP, MARGIN_BOTTOM = 56.0, 64.0, 60.0
CONTENT_W = PAGE_W - 2 * MARGIN_X

# Helvetica advance widths (1/1000 em) for ASCII 32..126, from the standard AFM metrics.
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556,
         556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
         667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
         556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_HELV_BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
              556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833,
              722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611,
              556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389,
              280, 389, 584]

FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier", "F4": "Helvetica-Oblique"}
_TRANSLIT = str.maketrans({"ə": "e", "Ə": "E", "ş": "s", "Ş": "S", "ğ": "g", "Ğ": "G", "ı": "i", "İ": "I", "→": "->", "←": "<-",
                           "≥": ">=", "≤": "<=", "✓": "v", "−": "-", "\u00a0": " ", "\t": "    "})

INK = (0.12, 0.14, 0.18)
MUTED = (0.40, 0.43, 0.48)
ACCENT = (0.09, 0.27, 0.48)
RULE = (0.80, 0.82, 0.86)


def clean(text: str) -> str:
    text = (text or "").translate(_TRANSLIT)
    return text.encode("cp1252", errors="replace").decode("cp1252")


def text_width(text: str, font: str, size: float) -> float:
    if font == "F3":
        return len(text) * 600 * size / 1000
    table = _HELV_BOLD if font == "F2" else _HELV
    total = 0
    for ch in text:
        o = ord(ch)
        total += table[o - 32] if 32 <= o <= 126 else 556
    return total * size / 1000


def wrap(text: str, font: str, size: float, width: float) -> list[str]:
    lines: list[str] = []
    for para in clean(text).split("\n"):
        words = para.split(" ")
        cur = ""
        for w in words:
            cand = w if not cur else cur + " " + w
            if text_width(cand, font, size) <= width:
                cur = cand
                continue
            if cur:
                lines.append(cur)
            while text_width(w, font, size) > width:  # hard-break very long tokens (hashes, URLs)
                cut = max(1, int(len(w) * width / max(text_width(w, font, size), 1)))
                while cut > 1 and text_width(w[:cut], font, size) > width:
                    cut -= 1
                lines.append(w[:cut])
                w = w[cut:]
            cur = w
        lines.append(cur)
    return lines


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").replace("\r", "")


@dataclass
class _Page:
    ops: list[str] = field(default_factory=list)


class PdfDocument:
    def __init__(self, title: str, header: str, footer: str):
        self.title, self.header, self.footer = clean(title), clean(header), clean(footer)
        self.pages: list[_Page] = []
        self.y = 0.0
        self._new_page()

    # ------------------------------------------------------------ primitives
    def _new_page(self) -> None:
        self.pages.append(_Page())
        self.y = PAGE_H - MARGIN_TOP

    @property
    def _ops(self) -> list[str]:
        return self.pages[-1].ops

    def _text(self, x: float, y: float, s: str, font: str = "F1", size: float = 10, color=INK) -> None:
        self._ops.append(f"BT {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg /{font} {size:.1f} Tf {x:.2f} {y:.2f} Td ({_esc(s)}) Tj ET")

    def _line(self, x1: float, y1: float, x2: float, y2: float, color=RULE, width: float = 0.6) -> None:
        self._ops.append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def _rect(self, x: float, y: float, w: float, h: float, color) -> None:
        self._ops.append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def ensure(self, height: float) -> None:
        if self.y - height < MARGIN_BOTTOM:
            self._new_page()

    def space(self, h: float) -> None:
        self.y -= h

    # ------------------------------------------------------------ blocks
    def title_block(self, title: str, subtitle: str, meta: list[tuple[str, str]]) -> None:
        self._rect(MARGIN_X, self.y - 4, 4, 28, ACCENT)
        for i, line in enumerate(wrap(title, "F2", 18, CONTENT_W - 14)):
            self._text(MARGIN_X + 14, self.y + 6 - i * 22, line, "F2", 18)
        self.y -= 22 * len(wrap(title, "F2", 18, CONTENT_W - 14)) + 4
        self._text(MARGIN_X + 14, self.y + 6, clean(subtitle), "F1", 10, MUTED)
        self.y -= 22
        self.key_values(meta)
        self.space(6)

    def heading(self, number: int, text: str) -> None:
        self.ensure(46)
        self.space(10)
        self._text(MARGIN_X, self.y, f"{number:02d}", "F2", 11, ACCENT)
        self._text(MARGIN_X + 24, self.y, clean(text), "F2", 13)
        self.y -= 7
        self._line(MARGIN_X, self.y, PAGE_W - MARGIN_X, self.y)
        self.y -= 14

    def subheading(self, text: str) -> None:
        self.ensure(30)
        self._text(MARGIN_X, self.y, clean(text), "F2", 10)
        self.y -= 14

    def paragraph(self, text: str, *, size: float = 10, font: str = "F1", color=INK, indent: float = 0, leading: float | None = None) -> None:
        leading = leading or size * 1.42
        for line in wrap(text, font, size, CONTENT_W - indent):
            self.ensure(leading)
            self._text(MARGIN_X + indent, self.y, line, font, size, color)
            self.y -= leading
        self.y -= 4

    def bullets(self, items: list[str], size: float = 10) -> None:
        for item in items:
            lines = wrap(item, "F1", size, CONTENT_W - 14)
            for i, line in enumerate(lines):
                self.ensure(size * 1.42)
                if i == 0:
                    self._text(MARGIN_X + 2, self.y, "-", "F1", size, ACCENT)
                self._text(MARGIN_X + 14, self.y, line, "F1", size)
                self.y -= size * 1.42
        self.y -= 4

    def key_values(self, rows: list[tuple[str, str]], key_width: float = 130) -> None:
        for k, v in rows:
            lines = wrap(v or "-", "F1", 9.5, CONTENT_W - key_width)
            self.ensure(13.5 * len(lines[:3]))
            self._text(MARGIN_X, self.y, clean(k), "F2", 9, MUTED)
            for line in lines:
                self.ensure(13.5)
                self._text(MARGIN_X + key_width, self.y, line, "F1", 9.5)
                self.y -= 13.5
        self.y -= 4

    def table(self, headers: list[str], rows: list[list[str]], widths: list[float], size: float = 8.5, mono_cols: tuple[int, ...] = ()) -> None:
        total = sum(widths)
        widths = [w * CONTENT_W / total for w in widths]
        lead = size * 1.35

        head = [wrap(clean(h).upper(), "F2", size - 0.5, w - 6) for h, w in zip(headers, widths)]
        head_h = max(len(h) for h in head) * lead

        def draw_header() -> None:
            self.ensure(head_h + 8)
            self._rect(MARGIN_X, self.y - head_h + lead - 4, CONTENT_W, head_h + 4, (0.93, 0.94, 0.96))
            x = MARGIN_X
            for lines, w in zip(head, widths):
                for j, line in enumerate(lines):
                    self._text(x + 3, self.y - j * lead, line, "F2", size - 0.5, MUTED)
                x += w
            self.y -= head_h + 4

        draw_header()
        if not rows:
            self.paragraph("No records.", size=size, color=MUTED)
            return
        for row in rows:
            cells = [wrap(str(c or ""), "F3" if i in mono_cols else "F1", size - (1 if i in mono_cols else 0), w - 6)
                     for i, (c, w) in enumerate(zip(row, widths))]
            height = max(len(c) for c in cells) * lead + 3
            if self.y - height < MARGIN_BOTTOM:
                self._new_page()
                draw_header()
            x = MARGIN_X
            for i, (c, w) in enumerate(zip(cells, widths)):
                for j, line in enumerate(c):
                    self._text(x + 3, self.y - j * lead, line, "F3" if i in mono_cols else "F1", size - (1 if i in mono_cols else 0))
                x += w
            self.y -= height
            self._line(MARGIN_X, self.y + lead - 3, PAGE_W - MARGIN_X, self.y + lead - 3, width=0.3)
        self.y -= 6

    # ------------------------------------------------------------ output
    def render(self) -> bytes:
        n = len(self.pages)
        for i, page in enumerate(self.pages, start=1):
            top = PAGE_H - 34
            page.ops.insert(0, f"BT {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg /F2 8 Tf {MARGIN_X:.2f} {top:.2f} Td ({_esc(self.header)}) Tj ET")
            page.ops.insert(1, f"{RULE[0]:.3f} {RULE[1]:.3f} {RULE[2]:.3f} RG 0.5 w {MARGIN_X:.2f} {top - 6:.2f} m {PAGE_W - MARGIN_X:.2f} {top - 6:.2f} l S")
            label = f"Page {i} of {n}"
            page.ops.append(f"BT {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg /F1 7.5 Tf {MARGIN_X:.2f} 30 Td ({_esc(self.footer)}) Tj ET")
            page.ops.append(f"BT {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg /F1 7.5 Tf {PAGE_W - MARGIN_X - text_width(label, 'F1', 7.5):.2f} 30 Td ({label}) Tj ET")

        objects: list[bytes] = []

        def add(obj: bytes) -> int:
            objects.append(obj)
            return len(objects)

        catalog = add(b"")  # placeholders filled below
        pages_obj = add(b"")
        font_ids = {k: add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{v} /Encoding /WinAnsiEncoding >>".encode()) for k, v in FONTS.items()}
        fonts = " ".join(f"/{k} {v} 0 R" for k, v in font_ids.items())
        page_ids = []
        for page in self.pages:
            stream = zlib.compress("\n".join(page.ops).encode("cp1252", errors="replace"))
            content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream")
            page_ids.append(add((f"<< /Type /Page /Parent {pages_obj} 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                                 f"/Resources << /Font << {fonts} >> >> /Contents {content} 0 R >>").encode()))
        info = add(f"<< /Title ({_esc(self.title)}) /Producer (CyberDefense SOC Simulation Platform) >>".encode("cp1252", errors="replace"))
        objects[catalog - 1] = f"<< /Type /Catalog /Pages {pages_obj} 0 R >>".encode()
        objects[pages_obj - 1] = f"<< /Type /Pages /Kids [{' '.join(f'{p} 0 R' for p in page_ids)}] /Count {len(page_ids)} >>".encode()

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
        out += f"trailer\n<< /Size {len(objects) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)
