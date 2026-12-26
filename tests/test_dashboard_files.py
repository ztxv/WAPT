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


def test_the_browser_asks_again_for_everything_that_can_change(tmp_path):
    from fastapi.testclient import TestClient
    from helpers import settings_for

    from wapt import storage
    from wapt.api.app import create_app
    from wapt.source import run_source_scan

    settings = settings_for(tmp_path)
    (tmp_path / "code").mkdir()
    scan_id = run_source_scan(tmp_path / "code", settings).result["scan"]["id"]
    storage.update_index(settings.scans_dir)
    api = TestClient(create_app(settings), base_url="http://127.0.0.1:8787")

    def rule(path, **headers):
        answer = api.get(path, headers=headers, follow_redirects=False)
        return answer.status_code, answer.headers.get("cache-control")

    for path in ("/", "/plain", f"/reports/{scan_id}/report.html", "/assets/theme.js"):
        assert rule(path) == (200, "no-cache"), path
    assert rule("/assets/not-there.js") == (404, "no-cache")
    for path in ("/reports/index.html", f"/reports/{scan_id}"):
        assert rule(path) == (307, "no-cache"), path
    etag = api.get("/assets/theme.js").headers["etag"]
    assert rule("/assets/theme.js", **{"If-None-Match": etag}) == (304, "no-cache")
    assert rule("/api/session") == (200, "no-store")

    # Only a file that gets a new name when it changes can be kept. Those are the ones Vite named.
    ours = {path.name for path in (DASHBOARD / "public" / "assets").iterdir()}
    for path in (WEB / "assets").iterdir():
        assert rule(f"/assets/{path.name}") == (200, "no-cache" if path.name in ours else "public, max-age=31536000, immutable"), path.name
