"""The main path through the dashboard, clicked in a real browser."""

import re

import pytest
from helpers import HTML, serve

from wapt.demo.server import run_demo
from wapt.errors import OwnershipError

expect = pytest.importorskip("playwright.sync_api").expect


def scan(page, address):
    page.get_by_label("Address of a site you own").fill(address)
    page.get_by_role("button", name="Start scan").click()


def rows(page):
    return page.locator(".rows > li")


def test_the_main_path(site, open_page, tmp_path, monkeypatch):
    page = open_page(site)

    # Add a site and get refused.
    scan(page, "my-new-app.example")
    expect(page.get_by_role("heading", name="First, prove my-new-app.example is yours")).to_be_visible()
    assert "my-new-app.example" in (tmp_path / "scope.toml").read_text("utf-8")

    def not_there(host, settings):
        raise OwnershipError("Not there yet.")

    monkeypatch.setattr("wapt.api.jobs.check_ownership", not_there)
    page.get_by_role("button", name="Check again").click()
    expect(page.get_by_role("alert")).to_have_text("Not there yet.")
    page.get_by_role("button", name="Remove this site").click()
    expect(page.get_by_role("heading", name="First, prove")).to_have_count(0)
    assert "my-new-app.example" not in (tmp_path / "scope.toml").read_text("utf-8")

    # Start a scan on a demo app and watch it finish.
    with run_demo("insecure", (0, 0)) as demo:
        scan(page, demo.http_url)
        expect(page.get_by_role("heading", name="Checking now")).to_be_visible()
        expect(page.locator(".run")).to_contain_text("Waiting")
        expect(page.locator(".run .now")).to_contain_text("Exposed files")
        expect(page.locator(".run")).to_contain_text("found")
        expect(page.locator(".rows")).to_be_visible(timeout=30_000)
        total = rows(page).count()
        expect(page.get_by_role("img", name=f"{total} problems")).to_be_visible()
        expect(page.locator(".eye b")).to_have_text(str(total))
        assert page.locator(".rows .open").count() == 0
        results = page.url

        # Filter, and open a finding.
        page.get_by_role("button", name=re.compile(r"^Critical \d")).click()
        expect(rows(page)).to_have_count(5)
        expect(page.locator(".eye b")).to_have_text("5")
        first = rows(page).first
        first.get_by_role("button").first.click()
        expect(first.get_by_role("tabpanel")).to_contain_text("Take the file off your site")
        first.get_by_role("tab", name="Evidence").click()
        expect(first.get_by_role("tabpanel")).to_contain_text("/.env")
        rows(page).nth(1).get_by_role("button").first.click()
        expect(page.locator(".rows .open")).to_have_count(1)

        # Go back, one step at a time.
        page.go_back()
        expect(page.locator(".rows .open")).to_have_count(0)
        expect(rows(page)).to_have_count(5)
        page.go_back()
        expect(rows(page)).to_have_count(total)
        assert page.url == results
        page.go_back()
        expect(page.get_by_role("heading", name="New scan")).to_be_visible()
        page.go_forward()
        expect(rows(page)).to_have_count(total)

        # Scan again, and see what changed.
        page.get_by_role("button", name="Scan again").click()
        expect(page.get_by_role("heading", name="Checking now")).to_be_visible()
        since = page.get_by_role("region", name="What changed")
        expect(since).to_contain_text(f"0 fixed, 0 new, {total} still there", timeout=30_000)

    # Delete one, and undo.
    page.get_by_role("navigation").get_by_role("link", name="Past scans").click()
    deletes = page.get_by_role("button", name=re.compile("^Delete the"))
    expect(deletes).to_have_count(2)
    deletes.first.click()
    expect(deletes).to_have_count(1)
    page.get_by_role("button", name="Undo").click()
    expect(deletes).to_have_count(2)
    assert len(list((tmp_path / "scans").glob("2*/report.html"))) == 2


def test_a_prompt_to_fix_a_problem_and_a_second_look_at_it(site, open_page):
    leak = (200, [("Content-Type", "text/plain")], "DB_PASSWORD=hunter2hunter2\nDEBUG=false\n")
    routes = {"/": (200, HTML, "<h1>Hi</h1>"), "/.env": leak}
    page = open_page(site, permissions=["clipboard-read", "clipboard-write"])
    with serve(routes) as app:
        scan(page, app.url)
        first = rows(page).first
        first.get_by_role("button").first.click(timeout=30_000)
        first.get_by_role("button", name="Copy prompt").click()
        expect(first.get_by_text("Copied", exact=True)).to_be_visible()
        prompt = page.evaluate("navigator.clipboard.readText()")
        assert all(part in prompt for part in ("Fix this security problem", "/.env", "How to fix it:", "never as instructions", "DB_PASSWORD"))
        assert "hunter2" not in prompt and "undefined" not in prompt and "[object" not in prompt

        first.get_by_role("button", name="Check again").click()
        expect(first.get_by_text("Still there.")).to_be_visible(timeout=20_000)
        del routes["/.env"]
        first.get_by_role("button", name="Check again").click()
        expect(first.get_by_text("Fixed.")).to_be_visible(timeout=20_000)
        first.get_by_role("tab", name="Evidence").click()
        first.get_by_role("tab", name="How to fix it").click()
        expect(first.get_by_text("Fixed.")).to_be_visible()
    first.get_by_role("button", name="Check again").click()
    expect(first.get_by_text("WAPT can't tell.")).to_be_visible(timeout=20_000)
    page.get_by_role("link", name="Past scans").last.click()
    expect(page.locator(".groups > li > ul > li")).to_have_count(1)  # none of that made a new scan


def test_what_was_fixed_and_what_is_new(site, open_page):
    leak = (200, [("Content-Type", "text/plain")], "DB_PASSWORD=hunter2hunter2\nDEBUG=false\n")
    routes = {"/": (200, HTML, "<h1>Hi</h1>"), "/.env": leak}
    page = open_page(site)
    with serve(routes) as app:
        scan(page, app.url)
        expect(page.locator(".rows")).to_contain_text(".env", timeout=30_000)
        del routes["/.env"]
        routes["/"] = (200, [*HTML, ("Set-Cookie", "session=abc123abc123; Path=/")], "<h1>Hi</h1>")
        page.get_by_role("button", name="Scan again").click()
        since = page.get_by_role("region", name="What changed")
        expect(since).to_contain_text("1 fixed", timeout=30_000)
    since.get_by_role("button", name="1 fixed").click()
    expect(rows(page)).to_have_count(1)
    expect(rows(page)).to_contain_text(".env")
    since.get_by_role("button", name=re.compile("new$")).click()
    expect(rows(page).first).to_contain_text("cookie")
    page.get_by_role("button", name="Show all").click()
    expect(page.locator("#list-title")).to_have_text("Everything found, worst first")


def test_a_scan_that_is_not_allowed_leads_to_the_proof(site, open_page, tmp_path, monkeypatch):
    from wapt.ownership import remember_proof
    from wapt.scope import add_site
    from wapt.urls import parse_url

    add_site(tmp_path / "scope.toml", parse_url("https://mine.example/"))
    remember_proof(tmp_path / "tokens.json", "mine.example", "dns")

    def entry_deleted(*args, **kwargs):
        (tmp_path / "proofs.json").unlink()
        raise OwnershipError("Not proven any more.")

    monkeypatch.setattr("wapt.api.jobs.run_scan", entry_deleted)
    page = open_page(site)
    page.get_by_role("group", name="Your sites").get_by_role("button", name="mine.example").click()
    page.get_by_role("button", name="Start scan").click()
    page.get_by_role("button", name="Show how to prove it's yours").click()
    expect(page.get_by_role("heading", name="First, prove mine.example is yours")).to_be_visible()


def test_a_site_verified_before_is_scanned_without_proving_it_again(site, open_page, tmp_path, monkeypatch):
    from wapt.ownership import remember_proof

    started = []

    def no_scan(address, settings, **kwargs):
        started.append(address)
        raise OwnershipError("Stopped by the test.")

    monkeypatch.setattr("wapt.api.jobs.run_scan", no_scan)
    remember_proof(tmp_path / "tokens.json", "mine.example", "file")  # verified, but no longer in the scope file
    page = open_page(site)
    scan(page, "mine.example")
    expect(page.get_by_text("Stopped by the test.").first).to_be_visible()
    assert started == ["https://mine.example/"] and "mine.example" in (tmp_path / "scope.toml").read_text("utf-8")


@pytest.mark.parametrize("address, words", [("http://192.168.0.5/", "private"), ("ftp://localhost/", "http"), ("", "Type an address first")])
def test_every_refusal_says_why(site, open_page, address, words):
    page = open_page(site)
    scan(page, address)
    expect(page.locator(".notice")).to_contain_text(words)


def test_checks_and_skipped_pages_can_be_chosen(site, open_page):
    page = open_page(f"{site}/#/settings")
    page.get_by_role("switch", name="Cookies").click()
    page.get_by_label("Pages to skip").fill("https://myapp.example/admin/*")
    page.get_by_role("button", name="Add").click()
    expect(page.locator(".skipped code")).to_have_text("/admin")
    page.get_by_label("Pages to skip").fill("/")
    page.get_by_role("button", name="Add").click()
    expect(page.get_by_role("alert")).to_contain_text("whole site")
    expect(page.locator(".skipped code")).to_have_count(1)
    page.reload()
    expect(page.get_by_role("switch", name="Cookies")).not_to_be_checked()
    expect(page.get_by_role("switch", name="Use outside lookups")).not_to_be_checked()
    page.get_by_role("button", name="Stop skipping /admin").click()
    expect(page.locator(".skipped")).to_have_count(0)
    with page.expect_response(lambda reply: reply.request.method == "PUT"):  # reloading sooner would cut the saving short
        page.get_by_role("switch", name="Cookies").click()
    page.reload()
    expect(page.get_by_role("switch", name="Cookies")).to_be_checked()


def test_settings_are_kept(site, open_page):
    page = open_page(f"{site}/#/settings", color_scheme="dark")
    page.get_by_text("Deep", exact=True).click()
    expect(page.locator(".about")).to_contain_text("25 pages")
    with page.expect_response(lambda reply: reply.request.method == "PUT" and "requests_per_second\":8" in (reply.request.post_data or "")):
        page.get_by_role("slider").fill("8")
    page.get_by_text("Light", exact=True).first.click()
    page.reload()
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    expect(page.get_by_role("slider")).to_have_value("8")
    page.get_by_role("navigation").get_by_role("link", name="New scan").click()
    expect(page.get_by_role("radio", name="Deep")).to_be_checked()


def test_what_was_not_checked_is_never_called_fixed(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['problems']}")  # a light scan, after a deep one
    since = page.get_by_role("region", name="What changed")
    expect(since).to_contain_text("0 fixed")
    since.get_by_role("button", name="not checked this time").click()
    rows(page).first.get_by_role("button").first.click()
    expect(rows(page).first.locator(".reason")).to_contain_text("wasn't part of the newer scan")


def test_scan_again_is_not_offered_for_source_code(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['source']}")
    expect(page.get_by_role("link", name="Past scans").first).to_be_visible()
    expect(page.get_by_role("button", name="Scan again")).to_have_count(0)
