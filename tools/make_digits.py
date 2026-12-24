"""Writes src/wapt/digits.py: the digits of Archivo SemiBold as outlines, for the eye in saved reports.

Needs two extra packages: python -m pip install fonttools brotli
Only run it again if the font file changes.
"""

from pathlib import Path

from fontTools.pens.basePen import BasePen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).parent.parent


class ShortPen(BasePen):
    """Draws with whole numbers, which is precise enough here."""

    def __init__(self, glyphs):
        super().__init__(glyphs)
        self.parts = []

    def _add(self, letter, *points):
        self.parts.append(letter + " ".join(f"{round(x)} {round(y)}" for x, y in points))

    def _moveTo(self, point):
        self._add("M", point)

    def _lineTo(self, point):
        self._add("L", point)

    def _curveToOne(self, *points):
        self._add("C", *points)

    def _qCurveToOne(self, *points):
        self._add("Q", *points)

    def _closePath(self):
        self.parts.append("Z")


font = instantiateVariableFont(TTFont(ROOT / "dashboard" / "src" / "fonts" / "archivo.woff2"), {"wght": 600})
glyphs, names, scale = font.getGlyphSet(), font.getBestCmap(), 1000 / font["head"].unitsPerEm
assert scale == 1, "The outlines are written for a font with 1000 units to the em."
lines = ['"""Outlines of the digits in Archivo SemiBold (SIL Open Font License). Written by tools/make_digits.py."""', "", "DIGITS = {"]
for digit in "0123456789":
    pen = ShortPen(glyphs)
    glyphs[names[ord(digit)]].draw(pen)
    lines.append(f'    "{digit}": ({round(glyphs[names[ord(digit)]].width)}, "{"".join(pen.parts)}"),')
(ROOT / "src" / "wapt" / "digits.py").write_text("\n".join([*lines, "}", ""]), "utf-8", newline="\n")
