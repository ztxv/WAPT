"""theme.css is the only place for colors, fonts, spacing and speeds, and its colors can be read by everyone."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
THEME = (ROOT / "src" / "wapt" / "theme.css").read_text("utf-8")
STYLES = [ROOT / "dashboard" / "src" / "styles.css", ROOT / "src" / "wapt" / "report.css"]
CODE = [
    *(p for p in (ROOT / "dashboard" / "src").rglob("*") if p.suffix in (".ts", ".tsx")),
    ROOT / "src" / "wapt" / "eye.py",
    ROOT / "src" / "wapt" / "pages.py",
    ROOT / "src" / "wapt" / "report.py",
]
SPACING = r"(?:padding|margin)(?:-[a-z-]+)?|(?:row-|column-)?gap|font-size|font-weight"


def without_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


@pytest.mark.parametrize("path", STYLES, ids=lambda path: path.name)
def test_styles_have_no_loose_values(path):
    text = re.sub(r"@font-face\s*{[^}]*}", "", without_comments(path.read_text("utf-8")))
    assert re.findall(r"#[0-9a-f]{3,8}\b(?=[^{}]*[;}])|\b(?:rgba?|hsla?|oklch|lab)\(", text, re.IGNORECASE) == []
    assert [family for family in re.findall(r"font-family:\s*([^;}]+)", text) if not family.startswith("var(--")] == []
    assert [time for time in re.findall(r"(?<![\w.-])([\d.]+)m?s\b", text) if float(time)] == []
    for name, value in re.findall(rf"[;{{\s]({SPACING})\s*:\s*([^;}}]+)", text):
        assert not re.search(r"\d(?:px|rem|em|ch|vw)\b", value), f"{name}: {value}"


@pytest.mark.parametrize("path", CODE, ids=lambda path: path.name)
def test_code_has_no_loose_colors(path):
    assert re.findall(r"[\"'`:]#(?:[0-9a-f]{3}|[0-9a-f]{6})\b|\brgba?\(\d", path.read_text("utf-8"), re.IGNORECASE) == []


def colors(page):
    """Every color in the theme, on a light or a dark page."""
    found = {}
    for name, value in re.findall(r"--([\w-]+):\s*([^;]+);", THEME.split("[data-theme", 1)[0]):
        both = re.fullmatch(r"light-dark\((#\w{6}), (#\w{6})\)", value)
        if both:
            found[name] = both.group(1 if page == "light" else 2)
        elif re.fullmatch(r"#\w{6}", value):
            found[name] = value
    return found


def contrast(one, other):
    def light(color):
        parts = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        red, green, blue = (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in parts)
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    dark, bright = sorted((light(one), light(other)))
    return (bright + 0.05) / (dark + 0.05)


@pytest.mark.parametrize("page", ["light", "dark"])
def test_text_is_easy_to_read(page):
    """4.5 to 1 is what the accessibility guidelines (WCAG AA) ask of text, and 3 to 1 of shapes that carry meaning."""
    color = colors(page)
    severities = ("critical", "high", "medium", "low", "info")
    for back in ("bg", "raise", "on"):
        assert contrast(color["fg"], color[back]) >= 7
        assert contrast(color["soft"], color[back]) >= 4.5, back
    for severity in severities:
        assert contrast(color[f"{severity}-word"], color["bg"]) >= 4.5, severity
        assert contrast(color[f"{severity}-word"], color["raise"]) >= 4.5, severity
        assert contrast(color[severity], color["eye-dark"]) >= 3, severity
    assert contrast(color["eye-number"], color["eye-dark"]) >= 7
    assert contrast(color["edge"], color["bg"]) >= 3


def test_the_tab_icon_uses_the_page_colors():
    """An icon can't read theme.css, so its two colors are copies. This keeps them the same."""
    icon = (ROOT / "dashboard" / "src" / "icon.svg").read_text("utf-8")
    assert set(re.findall(r"#\w{6}", icon)) == {colors("light")["fg"], colors("dark")["fg"]}
