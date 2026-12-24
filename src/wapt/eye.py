"""The eye as a still image, for saved reports. The dashboard's moving one is in dashboard/src/eye.ts.

The drawing is shaded, then reduced to fine dots like an old engraving. Reports block scripts, so the dots are
an SVG path. The colors come from theme.css through the classes, because the report's policy blocks inline styles.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from functools import cache

from wapt.digits import DIGITS
from wapt.rulebook import SEVERITIES

WIDTH, HEIGHT, CENTER_X, CENTER_Y = 264, 200, 132, 101
PUPIL, IRIS, RING = 36, 60, 65
ACROSS = 440  # dots from one side to the other
CELL = WIDTH / ACROSS
DOWN = int(HEIGHT / CELL)
_PATTERN = [
    (v + 0.5) / 64
    for v in (
        0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54, 22,
        3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29, 53, 21,
    )
]  # fmt: skip


def _arch(u: float) -> float:
    return max(0.0, 1 - (u / 122) ** 2) ** 0.72


def _upper(arch: float) -> float:
    return -75 * arch


def _lower(arch: float) -> float:
    return 71 * arch


def _clamp(value: float) -> float:
    return min(1.0, max(0.0, value))


def _dots(shade: Callable[[float, float], float], columns: range, rows: range) -> str:
    """Turn shading into an SVG path of short lines, one for each run of dots."""
    path = []
    for y in rows:
        v, start, end = y * CELL - CENTER_Y, None, None
        for x in columns:
            if shade(x * CELL - CENTER_X, v) <= _PATTERN[(y & 7) * 8 + (x & 7)]:
                continue
            if end == x:
                path[-1] = f"h{x + 1 - start}"
            else:
                path += [f"M{x} {y}" if end is None else f"m{x - end} 0", "h1"]
                start = x
            end = x + 1
    return "".join(path)


def _rays(u: float, v: float) -> float:
    arch = _arch(u)
    if arch > 0:
        above, below = _upper(arch) - v, v - _lower(arch)
        if above < 0 and below < 0 or 0 <= above <= 17 or (above < 0 and below <= 8):
            return 0
    far = _clamp((1.02 - math.hypot(u / 131, v / 99)) / 0.62)
    angle = math.atan2(v, u)
    if abs(math.sin(angle * 60)) <= 0.5 + 0.35 * (1 - far):
        return 0
    return far * (0.6 + 0.4 * math.sin(angle * 15) ** 2) * 1.05


def _white(u: float, v: float, on_dark: bool) -> float:
    arch = _arch(u)
    upper = _upper(arch)
    if arch <= 0 or not upper < v < _lower(arch) or math.hypot(u, v) < RING:
        return 0
    depth, wave = min(1.0, (v - upper) / 30), 0.6 + 0.4 * math.sin(v * 2.1)
    if on_dark:
        return 0.10 + 0.34 * depth * wave
    corner = _clamp((arch - 0.12) / 0.6)
    return (0.44 * (1 - depth) ** 1.6 + 0.34 * (1 - corner) ** 1.5 + 0.05) * (0.7 + 0.3 * wave)


@cache
def _still_parts() -> str:
    """Everything but the iris. It's the same in every report, so it's worked out once."""
    whole = range(ACROSS), range(DOWN)
    edge = [(u, _arch(u)) for u in range(-122, 123, 4)]

    def line(name: str, height: Callable[[float], float]) -> str:
        points = " ".join(f"{(u + CENTER_X) / CELL:.0f},{(height(a) + CENTER_Y) / CELL:.1f}" for u, a in edge)
        return f'<polyline class="{name}" points="{points}"/>'

    return (
        f'<path class="dots" d="{_dots(_rays, *whole)}"/>'
        f'<path class="dots on-dark" d="{_dots(lambda u, v: _white(u, v, True), *whole)}"/>'
        f'<path class="dots on-light" d="{_dots(lambda u, v: _white(u, v, False), *whole)}"/>'
        f'<circle class="disc" cx="{CENTER_X / CELL:.1f}" cy="{CENTER_Y / CELL:.1f}" r="{RING / CELL:.1f}"/>'
        + line("lid", _upper)
        + line("lower lid", _lower)
        + line("crease", lambda arch: _upper(arch) - 9 * arch**0.8)
    )


def _iris(counts: list[int]) -> str:
    """The severity ring, as fibers. One part per severity, or plain gray if nothing was found."""
    total = sum(counts)
    parts, before = [], 0.0
    shares = [(name, number / total) for name, number in zip(SEVERITIES, counts) if number] if total else [("plain", 1.0)]
    first_x, last_x = int((CENTER_X - IRIS) / CELL), int((CENTER_X + IRIS) / CELL) + 1
    first_y, last_y = int((CENTER_Y - IRIS) / CELL), int((CENTER_Y + IRIS) / CELL) + 1
    for name, share in shares:
        start, end = before, before + share
        before = end

        def shade(u: float, v: float) -> float:
            r = math.hypot(u, v)
            if not PUPIL < r < IRIS:
                return 0
            turn = (math.atan2(u, -v) / (2 * math.pi) + 1) % 1
            if not start <= turn < end or (share < 0.999 and min(turn - start, end - turn) * 2 * math.pi * r <= 1.1):
                return 0
            angle = turn * 2 * math.pi
            fiber = 0.5 + 0.3 * math.sin(angle * 74 + math.sin(r * 0.35) * 0.8) + 0.2 * math.sin(angle * 131 + r * 0.12)
            e = (r - PUPIL) / (IRIS - PUPIL)
            return (0.34 + 0.62 * fiber) * (0.35 + 0.65 * min(1, e * 3.2, (1 - e) * 4 + 0.25)) + 0.06

        dots = _dots(shade, range(first_x, last_x), range(first_y, last_y))
        parts.append(f'<path class="iris {name}" d="{dots}"/>')
    return "".join(parts)


def _number(number: int) -> str:
    """The number in the pupil, drawn from outlines because a report can't load a font."""
    size, spacing = 35 / CELL, -40
    text = str(number)
    width = sum(DIGITS[c][0] + spacing for c in text) - spacing
    if width * size / 1000 > 2 * (PUPIL - 6) / CELL:
        size = 2 * (PUPIL - 6) / CELL * 1000 / width
    scale, x, drawn = size / 1000, 0, []
    for character in text:
        advance, outline = DIGITS[character]
        drawn.append(f'<path transform="translate({x} 0)" d="{outline}"/>')
        x += advance + spacing
    left, base = CENTER_X / CELL - width * scale / 2, CENTER_Y / CELL + 343 * scale
    return f'<g class="number" transform="translate({left:.1f} {base:.1f}) scale({scale:.4f} {-scale:.4f})">{"".join(drawn)}</g>'


def draw_eye(by_severity: dict[str, int], label: str) -> str:
    """The open eye, with the severity ring as its iris and the number of findings in the pupil.

    `label` is what a screen reader says. It has to be plain text without anything from the scanned site.
    """
    counts = [by_severity[name] for name in SEVERITIES]
    return (
        f'<svg class="eye" viewBox="0 0 {ACROSS} {DOWN}" role="img" aria-label="{label}">'
        f"{_still_parts()}{_iris(counts)}{_number(sum(counts))}</svg>"
    )
