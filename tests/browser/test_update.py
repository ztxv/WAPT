"""After an update, the browser has to show the new dashboard without a hard refresh."""

import os
import re
import shutil
import time

import pytest

expect = pytest.importorskip("playwright.sync_api").expect

from wapt.api.app import WEB_DIR  # noqa: E402

MONTH = 30 * 24 * 60 * 60
OLD_PAGE = """<!doctype html><html lang="en"><head><title>WAPT</title><script src="/assets/theme.js"></script></head>
<body><h1>The old dashboard</h1><script src="/assets/index-0ldBu1ld.js"></script></body></html>"""


def install(build, folder):
    """Put a build where WAPT serves it from. Its files are a month old, as they are when an update comes a while later.

    Browsers guess how long a page stays good from how old it is, so with new files they would ask again soon.
    """
    if folder.exists():
        shutil.rmtree(folder)
    build(folder)
    for path in folder.rglob("*"):
        os.utime(path, (time.time() - MONTH, time.time() - MONTH))


def old_build(folder):
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text(OLD_PAGE, "utf-8")
    (folder / "assets/index-0ldBu1ld.js").write_text("document.documentElement.dataset.build = 'old';", "utf-8")
    (folder / "assets/theme.js").write_text("document.documentElement.dataset.theme = 'old';", "utf-8")


def test_a_new_build_shows_up_when_opened_normally(browser, start_dashboard, tmp_path):
    # Not open_page: watching every request, as that does, turns the browser's saved copies off.
    context = browser.new_context()
    web = tmp_path / "web"

    def open_normally(address):
        page = context.new_page()
        page.goto(address)
        return page

    try:
        install(old_build, web)
        with start_dashboard(tmp_path, web_dir=web) as address:
            page = open_normally(address)
            expect(page.get_by_role("heading", name="The old dashboard")).to_be_visible()
            assert page.evaluate("[document.documentElement.dataset.build, document.documentElement.dataset.theme]") == ["old", "old"]
            page.close()

        install(lambda folder: shutil.copytree(WEB_DIR, folder), web)
        port = int(address.rpartition(":")[2])
        with start_dashboard(tmp_path, port, web_dir=web) as again:
            assert again == address
            page = open_normally(address)
            expect(page.get_by_role("heading", name="New scan")).to_be_visible(timeout=5_000)
            assert page.evaluate("document.documentElement.dataset.theme") is None
    finally:
        context.close()


def test_files_that_never_change_are_not_asked_for_again(site, browser):
    context = browser.new_context()
    try:
        page = context.new_page()
        page.goto(site)
        page.locator("h1").wait_for()
        page.close()
        page = context.new_page()
        page.goto(site)
        page.locator("h1").wait_for()
        sizes = page.evaluate("performance.getEntriesByType('resource').map(entry => [entry.name, entry.transferSize])")
        scripts = {name: size for name, size in sizes if re.search(r"/index-[\w-]{8}\.(js|css)$", name)}
        assert len(scripts) == 2 and set(scripts.values()) == {0}
    finally:
        context.close()
