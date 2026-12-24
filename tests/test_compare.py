"""Comparing two scans: fixed, still there, new, and not checked this time."""

import copy
import json
from pathlib import Path

import jsonschema
import pytest
from helpers import HTML, scan, serve, settings_for

from wapt.cli import main
from wapt.compare import compare, compare_saved
from wapt.errors import WaptError
from wapt.source import run_source_scan
from wapt.storage import load_scan

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "comparison.schema.json").read_text("utf-8"))
SAFE = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def finding(rule="HEADERS-001", check="headers", about="", places=("/",), **more):
    return {
        "id": f"{rule}-{abs(hash((rule, about))) % 10**8:08d}", "rule_id": rule, "check": check, "title": rule, "severity": "low", "confidence": "high",
        "location": "http://localhost:3000/", "about": about, "places": list(places), "evidence": [{"label": "a", "value": "b"}], "what": "a", "why": "a", "fix": "a", "references": [{"id": "CWE-1", "title": "a", "url": "https://cwe.mitre.org/"}], **more,
    }  # fmt: skip


def result(number, findings=(), checks=None, status="complete", target="http://localhost:3000/", mode="web", rules="2"):
    found = {f["check"] for f in findings}
    checks = checks if checks is not None else {name: {} for name in found | {"headers"}}
    return {
        "format": "wapt-result", "format_version": "2.1", "tool": {"name": "WAPT", "version": "0", "rules_version": rules},
        "scan": {
            "id": f"20260101-00000{number}-abcdef", "mode": mode, "kind": "standard" if mode == "web" else None, "target": target, "status": status, "error": None,
            "started_at": f"2026-01-01T00:00:0{number}+00:00", "finished_at": f"2026-01-01T00:00:0{number}+00:00",
        },
        "checks": [
            {"id": name, "title": name.title(), "status": "findings" if name in found else "passed", "problems": [], "gaps": [], "notes": [], "looked_at": ["/"], "undecided": [], **more}
            for name, more in checks.items()
        ],
        "findings": list(findings),
    }  # fmt: skip


def words(comparison):
    jsonschema.validate(comparison, SCHEMA)
    return {name: [f"{f['rule_id']} {f['about']}".strip() for f in comparison[name]] for name in ("fixed", "still_there", "new", "not_checked")}


def test_fixed_still_there_and_new():
    old = result(1, [finding("HEADERS-001"), finding("HEADERS-002")])
    new = result(2, [finding("HEADERS-002"), finding("HEADERS-003")])
    comparison = compare(old, new)
    assert words(comparison) == {"fixed": ["HEADERS-001"], "still_there": ["HEADERS-002"], "new": ["HEADERS-003"], "not_checked": []}
    assert comparison["summary"] == {"fixed": 1, "still_there": 1, "new": 1, "not_checked": 0}


def test_the_order_you_give_them_in_does_not_matter():
    old, new = result(1, [finding()]), result(2)
    assert compare(new, old) == compare(old, new) and words(compare(new, old))["fixed"] == ["HEADERS-001"]


@pytest.mark.parametrize(
    "check, reason",
    [
        (None, "wasn't part of the newer scan"),
        ({"status": "could_not_check", "looked_at": [], "problems": ["It timed out."]}, "It timed out."),
        ({"status": "nothing_to_check", "looked_at": []}, "nothing to look at"),
        ({"status": "not_applicable", "looked_at": []}, "doesn't apply"),
        ({"status": "partly_checked", "looked_at": ["/other"], "gaps": ["It stopped early."]}, "didn't look at / "),
        ({"looked_at": ["/other"]}, "didn't look at / "),
        ({"status": "partly_checked", "undecided": ["/"], "gaps": ["It can't tell."]}, "couldn't decide"),
    ],
)
def test_what_was_not_checked_is_never_fixed(check, reason):
    checks = {"cors": {}} if check is None else {"headers": check}
    comparison = compare(result(1, [finding()]), result(2, checks=checks))
    assert words(comparison) == {"fixed": [], "still_there": [], "new": [], "not_checked": ["HEADERS-001"]}
    assert reason in comparison["not_checked"][0]["reason"] + " "


def test_a_newer_scan_that_failed_fixes_nothing():
    newer = result(2, checks={"headers": {"status": "could_not_check", "looked_at": []}}, status="failed")
    assert words(compare(result(1, [finding()]), newer))["not_checked"] == ["HEADERS-001"]


def test_every_page_with_the_problem_has_to_be_looked_at_again():
    old = result(1, [finding(places=("/", "/about"))])
    assert words(compare(old, result(2)))["not_checked"] == ["HEADERS-001"]
    assert words(compare(old, result(2, checks={"headers": {"looked_at": ["/", "/about"]}})))["fixed"] == ["HEADERS-001"]


def test_a_cookie_that_did_not_show_up_again_is_not_fixed():
    old = result(1, [finding("COOKIES-002", "cookies", "sid", ["sid"])])
    assert words(compare(old, result(2, checks={"cookies": {"looked_at": ["theme"]}})))["not_checked"] == ["COOKIES-002 sid"]
    assert words(compare(old, result(2, checks={"cookies": {"looked_at": ["sid"]}})))["fixed"] == ["COOKIES-002 sid"]


def test_a_removed_route_or_key_is_fixed_if_the_whole_check_ran():
    old = result(1, [finding("SOURCE-001", "source-auth", "GET /a in a.js", ["GET /a in a.js"])], mode="source", target="app (source code)")
    whole = {"source-auth": {"looked_at": ["GET /b in a.js"]}}
    assert words(compare(old, result(2, checks=whole, mode="source", target="app (source code)")))["fixed"]
    whole["source-auth"]["problems"] = ["a.js is too large to read."]
    assert words(compare(old, result(2, checks=whole, mode="source", target="app (source code)")))["not_checked"]
    old = result(1, [finding("SECRETS-001", "secrets", "OpenAI key sk-****", ["/assets/index-Ab12Cd34.js"])])
    assert words(compare(old, result(2, checks={"secrets": {"looked_at": ["/", "/assets/index-Zz98Yy76.js"]}})))["fixed"]


def test_a_new_build_does_not_make_an_old_problem_new():
    def built(number, name):
        return result(number, [finding("FILES-004", "files", f"/assets/index-{name}.js.map", [f"/assets/index-{name}.js.map"])])

    assert words(compare(built(1, "Ab12Cd34"), built(2, "Zz98Yy76")))["still_there"] == ["FILES-004 /assets/index-Zz98Yy76.js.map"]


def test_new_findings_say_if_the_older_scan_could_not_have_seen_them():
    comparison = compare(result(1, checks={"headers": {"status": "could_not_check", "looked_at": []}}), result(2, [finding()]))
    assert "may not be new" in comparison["new"][0]["reason"]
    assert compare(result(1), result(2, [finding()]))["new"][0]["reason"] is None
    assert "may have been there all along" in compare(result(1, rules="1"), result(2))["notes"][0]


def test_a_file_only_the_deep_scan_looks_for_is_not_called_fixed():
    leak = finding("FILES-005", about="/database.sql", check="files")
    new = result(2, checks={"files": {"looked_at": ["/.env"]}})
    comparison = compare(result(1, [leak]), new)
    assert words(comparison)["not_checked"] == ["FILES-005 /database.sql"] and "/database.sql" in comparison["not_checked"][0]["reason"]
    new["checks"][0]["looked_at"].append("/database.sql")
    assert words(compare(result(1, [leak]), new))["fixed"] == ["FILES-005 /database.sql"]


@pytest.mark.parametrize(
    "older, newer, message",
    [
        (result(1), result(2, target="http://localhost:4000/"), "same site"),
        (result(1), result(2, target="http://example.com/"), "same site"),
        (result(1), result(2, mode="source"), "same site"),
        (result(1), result(1), "same scan"),
        (result(1, status="failed"), result(2), "couldn't read the site"),
        (result(1, [finding(about=None)]), result(2), "older version of WAPT"),
    ],
)
def test_scans_that_cannot_be_compared(older, newer, message):
    with pytest.raises(WaptError, match=message):
        compare(copy.deepcopy(older), copy.deepcopy(newer))


def test_moving_to_https_is_still_the_same_site():
    assert compare(result(1, target="http://shop.example/"), result(2, target="https://shop.example/"))


def test_comparing_a_real_site_before_and_after_a_fix(tmp_path):
    routes = {"/": (200, HTML, "<h1>Hi</h1>")}
    with serve(routes) as web:
        address = f"http://localhost:{web.port}/"
        first = scan(tmp_path, address)["scan"]["id"]
        routes["/"] = (200, [*HTML, *SAFE.items()], "<h1>Hi</h1>")
        second = scan(tmp_path, address)["scan"]["id"]
    folder = tmp_path / "scans"
    comparison = compare_saved(folder, first, second)
    found = {f["rule_id"] for f in load_scan(folder, first)["findings"]}
    assert found and {f["rule_id"] for f in comparison["fixed"]} == found and not comparison["not_checked"]
    without_ids = compare_saved(folder)
    assert {without_ids["older"]["id"], without_ids["newer"]["id"]} == {first, second}


def test_source_code_before_and_after(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    settings = settings_for(tmp_path)
    route = 'app.get("/api/%s", (req, res) => res.json(all()));\n'
    (app / "server.js").write_text(route % "people" + route % "orders", "utf-8")
    old = run_source_scan(app, settings).result
    (app / "server.js").write_text("// moved down\n\n" + route % "people" + route % "bills", "utf-8")
    new = run_source_scan(app, settings).result
    new["scan"]["started_at"] = "2999-01-01T00:00:00+00:00"
    assert words(compare(old, new)) == {
        "fixed": ["SOURCE-001 GET /api/orders in server.js"],
        "still_there": ["SOURCE-001 GET /api/people in server.js"],
        "new": ["SOURCE-001 GET /api/bills in server.js"],
        "not_checked": [],
    }


def test_a_route_that_middleware_might_protect_is_not_called_fixed(tmp_path):
    app = tmp_path / "app"
    (app / "app/api/a").mkdir(parents=True)
    (app / "app/api/a/route.ts").write_text("export async function GET() { return Response.json(all()); }", "utf-8")
    settings = settings_for(tmp_path)
    old = run_source_scan(app, settings).result
    (app / "middleware.ts").write_text("export default withAuth({ pages: { signIn: '/login' } });\nexport const config = { matcher: ['/dashboard'] };", "utf-8")
    new = run_source_scan(app, settings).result
    new["scan"]["started_at"] = "2999-01-01T00:00:00+00:00"
    assert words(compare(old, new))["not_checked"] == ["SOURCE-001 GET /api/a in app/api/a/route.ts"]


# -- the command line -------------------------------------------------------------------------


def save(folder, data):
    path = folder / data["scan"]["id"]
    path.mkdir(parents=True)
    data["summary"] = {"total": len(data["findings"]), "by_severity": {}, "top_fixes": [], "clear": False}
    (path / "result.json").write_text(json.dumps(data), "utf-8")
    return data["scan"]["id"]


def test_the_command_compares_the_last_two_scans_of_the_same_site(tmp_path, capsys):
    save(tmp_path, result(1, [finding("HEADERS-001"), finding("COOKIES-002", "cookies", "sid", ["sid"])]))
    save(tmp_path, result(2, status="failed"))
    save(tmp_path, result(3, target="http://localhost:9999/"))
    save(tmp_path, result(4, [finding("HEADERS-003")]))
    assert main(["--scans", str(tmp_path), "compare"]) == 0
    text = capsys.readouterr().out
    assert "1 fixed, 0 still there, 1 new, 1 not checked this time" in text
    assert text.index("Fixed") < text.index("HEADERS-001") < text.index("Not checked this time") < text.index("COOKIES-002")


def test_the_command_with_two_ids_and_json(tmp_path, capsys):
    ids = [save(tmp_path, result(1, [finding()])), save(tmp_path, result(2))]
    assert main(["--scans", str(tmp_path), "compare", *ids, "--json"]) == 0
    assert words(json.loads(capsys.readouterr().out))["fixed"] == ["HEADERS-001"]


@pytest.mark.parametrize("ids, message", [([], "at least two"), (["20260101-000001-abcdef"], "no earlier scan"), (["../../etc", "x"], "valid scan id")])
def test_the_command_explains_what_is_missing(tmp_path, capsys, ids, message):
    save(tmp_path, result(1))
    assert main(["--scans", str(tmp_path), "compare", *ids]) == 2
    assert message in capsys.readouterr().err
