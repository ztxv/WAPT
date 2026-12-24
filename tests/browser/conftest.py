"""Runs the real dashboard in a real browser. Skipped if Playwright isn't installed: the README says how to install it.

Everything stays on this computer. The browser refuses every other address, and a test fails if it's asked for one.
"""

import os
import re
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from helpers import settings_for

try:
    import playwright.sync_api as playwright_api
except ImportError:  # not part of the normal install. The test files skip themselves too.
    playwright_api = None

BROWSERS = [os.environ.get("WAPT_TEST_BROWSER"), "/opt/pw-browsers/chromium"]


@pytest.fixture(scope="session")
def browser():
    path = next((path for path in BROWSERS if path and Path(path).exists()), None)
    with playwright_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(executable_path=path)
        except playwright_api.Error as error:
            pytest.skip(f"No browser to test with: {str(error).splitlines()[0]}")
        yield browser
        browser.close()


@contextmanager
def dashboard(folder, port=0, **options):
    from wapt.api.app import make_server

    settings = settings_for(folder, extra="[limits]\nrequests_per_second = 10\n")
    server, listener = make_server(settings, port, **options)
    port = listener.getsockname()[1]
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(5)
        listener.close()


@pytest.fixture
def start_dashboard():
    return dashboard


@pytest.fixture
def site(tmp_path):
    with dashboard(tmp_path) as address:
        yield address


@pytest.fixture(scope="session")
def full_site(tmp_path_factory, demos):
    """A dashboard with one scan of every sort in it: problems, scanned twice, clean, failed and source code."""
    from helpers import FAST

    from wapt.engine import run_scan
    from wapt.source import run_source_scan

    folder = tmp_path_factory.mktemp("full")
    settings = settings_for(folder)
    ids = {}
    for name, kind in (("first", "deep"), ("problems", "light")):
        demo = demos["insecure"]
        ids[name] = run_scan(demo.http_url, settings, kind=kind, client_options=FAST).result["scan"]["id"]
        time.sleep(1.1)  # so the second one clearly started later
    fixed = demos["fixed"]
    clean = run_scan(fixed.https_url, settings, http_port=fixed.http_port, local_ca_file=fixed.ca_file, client_options=FAST)
    ids["clean"] = clean.result["scan"]["id"]
    ids["failed"] = run_scan("http://localhost:8901/", settings, client_options=FAST).result["scan"]["id"]
    code = folder / "my-code"
    code.mkdir()
    (code / "package.json").write_text('{"dependencies": {"express": "5"}}', "utf-8")
    (code / "server.js").write_text("app.get('/api/users/:id', (req, res) => res.json(db.find(req.params.id)))\n", "utf-8")
    ids["source"] = run_source_scan(code, settings).result["scan"]["id"]
    with dashboard(folder) as address:
        yield address, ids, folder / "scans"


@pytest.fixture
def open_page(browser):
    """Open pages, and fail if one of them logs an error or asks another website for anything."""
    contexts, trouble = [], []

    def open_page(address, width=1440, height=900, **options):
        context = browser.new_context(viewport={"width": width, "height": height}, **options)
        contexts.append(context)

        def only_here(route):
            url = route.request.url
            if url.startswith(("http://127.0.0.1:", "file://")):
                return route.continue_()
            trouble.append(f"asked for {url}")
            route.abort()

        context.route("**/*", only_here)
        page = context.new_page()
        page.set_default_timeout(15_000)
        page.on("pageerror", lambda error: trouble.append(str(error)))

        def on_console(message):
            # Being told no is part of what's tested, and browsers log every one of those answers.
            if message.type in ("error", "warning") and not re.search("status of 4|ERR_FAILED", message.text):
                trouble.append(message.text)

        page.on("console", on_console)
        page.goto(address)
        return page

    yield open_page
    for context in contexts:
        context.close()
    assert trouble == []
