"""The report as a file: its name, its time, its font, and that it stands on its own."""

import json
import os
import re
import subprocess
import sys
import unicodedata
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

import pytest
from helpers import HTML, scan, serve, settings_for
from test_report import result_with

from wapt import storage
from wapt.models import Outcome
from wapt.report import CSP, file_name, render_report, when

NIGHT = "2026-12-25T04:57:00+00:00"  # still the 24th in New York


def elsewhere(zone, code):
    """Run code on a computer in another time zone. Windows only reads TZ when Python starts."""
    path = os.pathsep.join([str(Path(__file__).parent.parent / "src"), str(Path(__file__).parent)])
    done = subprocess.run([sys.executable, "-c", code], env={**os.environ, "TZ": zone, "PYTHONPATH": path}, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


@pytest.mark.parametrize(
    "zone, shown, offset, day",
    [
        ("EST5", "Dec 24, 2026, 11:57 PM", "UTC-5", "2026-12-24"),
        ("UTC0", "Dec 25, 2026, 4:57 AM", "UTC", "2026-12-25"),
        ("IST-5:30", "Dec 25, 2026, 10:27 AM", "UTC+5:30", "2026-12-25"),
        ("NST3:30", "Dec 25, 2026, 1:27 AM", "UTC-3:30", "2026-12-25"),
        ("XXX-8", "Dec 25, 2026, 12:57 PM", "UTC+8", "2026-12-25"),
    ],
)
def test_times_are_the_ones_on_this_computers_clock(zone, shown, offset, day):
    code = f"""
from wapt.report import when, file_name, render_report
from test_report import result_with
from wapt.models import Outcome
result = result_with(Outcome(), target="http://localhost:8787/")
result["scan"]["started_at"] = {NIGHT!r}
print(when({NIGHT!r}))
print(when({NIGHT!r}, zone=True))
print(file_name(result["scan"]))
print(when({NIGHT!r}, zone=True) in render_report(result))
"""
    assert elsewhere(zone, code) == [shown, f"{shown} ({offset})", f"WAPT report - localhost 8787 - {day}.html", "True"]


def test_times_in_the_middle_of_the_day_and_night():
    assert elsewhere("UTC0", "from wapt.report import when\nfor h in (0, 12, 23): print(when(f'2026-05-01T{h:02}:05:00+00:00'))") == [
        "May 1, 2026, 12:05 AM", "May 1, 2026, 12:05 PM", "May 1, 2026, 11:05 PM",
    ]  # fmt: skip


def test_the_command_line_shows_local_time_and_the_data_keeps_utc(tmp_path, capsys):
    from wapt.cli import main

    with serve({"/": (200, HTML, "<html>")}) as site:
        settings = settings_for(tmp_path)
        ids = []
        for number in range(2):
            result = scan(tmp_path, site.url)
            folder = settings.scans_dir / result["scan"]["id"]
            assert datetime.fromisoformat(result["scan"]["started_at"]).utcoffset().total_seconds() == 0
            # Give them clearly different times, as if the second scan came an hour later.
            data = json.loads((folder / "result.json").read_text("utf-8"))
            data["scan"]["started_at"] = f"2026-12-25T0{4 + number}:57:00+00:00"
            (folder / "result.json").write_text(json.dumps(data), "utf-8")
            ids.append(data["scan"]["id"])
    options = ["--scope", str(settings.scope_file), "--scans", str(settings.scans_dir)]
    assert main([*options, "history"]) == 0
    listed = capsys.readouterr().out
    assert main([*options, "compare", *ids]) == 0
    compared = capsys.readouterr().out
    for number, scan_id in enumerate(ids):
        time = when(f"2026-12-25T0{4 + number}:57:00+00:00")
        assert re.search(rf"^{scan_id}  {re.escape(time)} ", listed, re.MULTILINE)
        assert re.search(rf": {scan_id}, {re.escape(time)}$", compared, re.MULTILINE)


@pytest.mark.parametrize(
    "mode, target, site",
    [
        ("web", "http://localhost:8787/", "localhost 8787"),
        ("web", "https://shop.example.com/", "shop.example.com"),
        ("web", "http://[::1]:3000/", "1 3000"),
        ("source", "my-app", "my-app"),
        ("source", 'a<b>c:d"e/f\\g|h?i*j\n', "a b c d e f g h i j"),
        ("source", "../..", "scan"),
        ("source", "caf\u00e9 \u65e5\u672c", "caf\u00e9 \u65e5\u672c"),
        ("source", unicodedata.normalize("NFD", "caf\u00e9"), "caf\u00e9"),
        ("source", "x" * 400, "x" * 80),
        ("source", "app\u202egnp.exe", "app gnp.exe"),
    ],
)
def test_the_file_name_is_safe_on_windows_and_mac(mode, target, site):
    name = file_name({"mode": mode, "target": target, "started_at": "2026-12-25T12:00:00+00:00"})
    assert re.fullmatch(rf"WAPT report - {re.escape(site)} - 2026-12-2[456]\.html", name)


def relative_links(html):
    return [link for link in re.findall(r'href="([^"]+)"', html) if not link.startswith(("https://", "#"))]


def test_only_the_copy_in_the_folder_links_to_the_list():
    result = result_with(Outcome())
    assert relative_links(render_report(result)) == ["../index.html"]
    assert relative_links(render_report(result, alone=True)) == []


def test_the_policy_allows_the_font_inside_the_file_and_nothing_else_new():
    rules = [rule.strip() for rule in CSP.split(";")]
    assert re.fullmatch(r"style-src 'sha256-[\w+/=]+'", rules.pop(1))
    assert rules == ["default-src 'none'", "font-src data:", "base-uri 'none'", "form-action 'none'"]
    from wapt.api.guard import PAGE_POLICY, SECURITY_HEADERS

    assert PAGE_POLICY == "default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    assert "data:" not in SECURITY_HEADERS["content-security-policy"]


def test_the_font_makes_a_report_less_than_150_kb_bigger():
    html = render_report(result_with(Outcome()))
    fonts = re.findall(r"url\(data:font/woff2;base64,([\w+/=]+)\)", html)
    assert len(fonts) == 1 and len(fonts[0]) < 150_000
    assert "SIL Open Font License" in html


# -- from the dashboard ----------------------------------------------------------------------


@pytest.fixture
def api(tmp_path):
    from fastapi.testclient import TestClient

    from wapt.api.app import create_app

    settings = settings_for(tmp_path)
    with serve({"/": (200, HTML, "<html>")}) as site:
        scan_id = scan(tmp_path, site.url)["scan"]["id"]
    client = TestClient(create_app(settings), base_url="http://127.0.0.1:8787")
    client.scan_id, client.scans = scan_id, settings.scans_dir
    return client


def test_downloading_a_report(api):
    answer = api.get(f"/api/scans/{api.scan_id}/report")
    result = storage.load_scan(api.scans, api.scan_id)
    kind, name = answer.headers["content-disposition"].split("; filename*=UTF-8''")
    assert kind == "attachment" and unquote(name) == file_name(result["scan"])
    assert answer.text == render_report(result, alone=True)
    assert api.get("/api/scans/20200101-000000-abcdef/report").status_code == 404
    assert api.get("/api/scans/..%2f..%2fscope.toml/report").status_code == 404


def test_the_second_list_is_gone(api):
    answer = api.get("/reports/index.html", follow_redirects=False)
    assert answer.status_code == 307 and answer.headers["location"] == "/plain"


def test_a_report_that_can_not_be_written_again_still_opens(api):
    """An older report, next to a result that this version can't read."""
    folder = api.scans / api.scan_id
    (folder / "report.html").write_text('<html><a href="../index.html">All reports</a>', "utf-8")
    (folder / "result.json").write_text("{}", "utf-8")
    storage.update_index(api.scans)
    assert "All reports" in api.get(f"/reports/{api.scan_id}/report.html").text
