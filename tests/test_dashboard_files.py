"""Checks on the dashboard that don't need Node or a browser."""

import hashlib
import re
from pathlib import Path

from wapt.models import FORMAT_VERSION

DASHBOARD = Path(__file__).parent.parent / "dashboard"
WEB = Path(__file__).parent.parent / "src" / "wapt" / "web"


def source_files():
    files = [p for folder in ("src", "public") for p in (DASHBOARD / folder).rglob("*")]
    return [*(p for p in files if p.suffix in (".ts", ".tsx", ".css", ".js", ".svg")), DASHBOARD / "index.html"]


def test_the_built_dashboard_matches_its_source():
    """The built files are committed so nobody needs Node. This fails if they fall behind."""
    digest = hashlib.sha256()
    theme = "../src/wapt/theme.css"  # shared with the saved reports
    for name in sorted([theme, *(p.relative_to(DASHBOARD).as_posix() for p in source_files())]):
        text = (DASHBOARD / name).read_text("utf-8")  # reading as text turns \r\n into \n
        digest.update(f"{name}\n{text}\n".encode())
    built = (WEB / "source-hash.txt").read_text("utf-8").strip()
    assert built == digest.hexdigest(), "Run: npm run build (in the dashboard folder)"


def test_the_dashboard_never_turns_text_into_html():
    """React escapes text by itself, unless one of these is used."""
    for path in source_files():
        text = path.read_text("utf-8")
        for risky in ("dangerouslySetInnerHTML", "innerHTML", "insertAdjacentHTML", "document.write", "eval("):
            assert risky not in text, f"{path.name} uses {risky}"


def test_the_dashboard_loads_nothing_from_other_sites():
    html = (WEB / "index.html").read_text("utf-8")
    assert re.findall(r'(?:src|href)="([^"]+)"', html)
    for address in re.findall(r'(?:src|href)="([^"]+)"', html):
        assert address.startswith("/") and not address.startswith("//")
    for path in (WEB / "assets").glob("*.css"):
        assert "http" not in path.read_text("utf-8")


def test_the_fonts_come_with_their_licenses():
    assets = WEB / "assets"
    for font in ("archivo", "sometype-mono"):
        assert len(list(assets.glob(f"{font}-*.woff2"))) == 1
        text = (assets / f"{font.title()}-OFL.txt").read_text("utf-8")
        assert "SIL OPEN FONT LICENSE Version 1.1" in text and "Copyright" in text


def test_the_dashboard_opens_the_format_that_scans_are_saved_in():
    """Also format 1, which the API brings up to date before it sends it."""
    known = re.search(r"KNOWN_FORMATS = \[([^\]]*)\]", (DASHBOARD / "src" / "api.ts").read_text("utf-8"))
    assert known and set(re.findall(r'"(\d+)"', known.group(1))) == {"1", FORMAT_VERSION.split(".")[0]}
