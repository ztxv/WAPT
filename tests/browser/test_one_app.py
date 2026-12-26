"""The dashboard never sends you out of it, and the pages outside it (reports, lists, /plain) match each other and it."""

import re
import shutil

import pytest

expect = pytest.importorskip("playwright.sync_api").expect

SCAN = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")
# What the header holds and exactly where it is.
HEADER = """[...document.querySelectorAll('header, header *')].filter(e => e.matches('header, a, button, b')).map(e => {
    const {x, y, width, height} = e.getBoundingClientRect();
    return [e.tagName, e.matches('a, b') ? e.textContent.trim() : '', e.getAttribute('href') ?? '', x, y, width, height].join(' ') })"""


def ready(page):
    page.locator("h1").first.wait_for()
    for _ in range(300):
        if page.evaluate("document.fonts.status === 'loaded' && !document.documentElement.dataset.changing && !document.getAnimations().some(a => a.playState === 'running')"):
            return
        page.wait_for_timeout(10)
    raise AssertionError("the page never came to rest")


def go(page, address):
    page.goto("about:blank")
    page.goto(address)
    ready(page)


TITLES = {"#/": "New scan", "#/past": "Past scans", "#/settings": "Settings", "#/nowhere": "New scan", "#/scan/20200101-000000-abcdef": "This didn't load"}


def arrive(page, screen):
    """Wait until this screen of the dashboard is the one on show, not only the one in the address."""
    title = page.get_by_role("heading", name=TITLES[screen], level=1) if screen in TITLES else page.locator("h1.site")
    expect(title).to_be_visible()
    ready(page)


def plain_spaces(text):
    return re.sub(r"\s+", " ", text).strip()


def links_inside(page, address):
    """Every link to WAPT itself that can be seen, wherever it is on the page."""
    return [
        (number, link.get_attribute("href"))
        for number, link in enumerate(page.locator("a[href]").all())
        if link.is_visible() and link.evaluate("a => a.origin") == address
    ]


def screens(ids):
    return ["#/", "#/past", "#/settings", *(f"#/scan/{scan_id}" for scan_id in ids.values()), "#/scan/20200101-000000-abcdef", "#/nowhere"]


@pytest.mark.parametrize("size", [(1366, 768), (360, 740)], ids=["laptop", "phone"])
def test_no_link_leads_out_of_the_dashboard(full_site, open_page, size):
    """Start on every screen and click every link to WAPT that's on it."""
    address, ids, _ = full_site
    page = open_page(f"{address}/", *size, reduced_motion="reduce")
    ready(page)
    header, followed = page.evaluate(HEADER), set()
    assert [name for name in ("New scan", "Past scans", "Settings") if not any(name in item for item in header)] == []
    for screen in screens(ids):
        go(page, f"{address}/{screen}")
        assert page.evaluate(HEADER) == header, f"the header is different on {screen}"
        for button in page.locator(".row").all():  # a finding can have links in it too
            button.click()
        links = links_inside(page, address)
        # From a scan the way back is right above its name. The other screens are in the header themselves.
        if screen.startswith("#/scan/"):
            assert [href for _, href in links].count("#/past") >= 2, f"{screen} has no way back"
        for number, href in links:
            go(page, f"{address}/{screen}")
            page.locator("a[href]").nth(number).click()
            arrive(page, href)
            where = f"{href}, clicked on {screen},"
            assert page.evaluate("location.pathname") == "/", f"{where} leaves the dashboard"
            assert page.evaluate(HEADER) == header, f"{where} changes the header"
            assert len(page.context.pages) == 1, f"{where} opens another tab"
            followed.add(SCAN.sub("ID", href))
            if page.url != f"{address}/{screen}":
                page.go_back()
                arrive(page, screen)
                assert page.url == f"{address}/{screen}", f"the back button doesn't undo {where}"
    assert followed == {"#/", "#/past", "#/settings", "#/scan/ID"}


def test_the_plain_view_is_one_list_with_one_header(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/plain")
    ready(page)
    header = page.evaluate(HEADER)
    links = [href for _, href in links_inside(page, address)]
    assert sorted(link for link in links if "/reports/" in link) == sorted(f"/reports/{scan_id}/report.html" for scan_id in ids.values())
    assert set(links) - {link for link in links if "/reports/" in link} == {"/#/"}  # to the dashboard, which works
    for link in links:
        go(page, address + link)
        if link == "/#/":
            continue
        assert page.evaluate(HEADER) == header
        page.get_by_role("link", name="Past scans").click()
        assert page.url == f"{address}/plain"
    # Where the second list used to be, and where older reports still link to.
    page.goto(f"{address}/reports/index.html")
    assert page.url == f"{address}/plain"


def test_the_plain_view_works_without_javascript(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(address, java_script_enabled=False)
    page.get_by_role("link", name="plain view").click()
    page.locator(f'a[href*="{ids["problems"]}"]').click()
    expect(page.get_by_role("heading", level=1)).to_contain_text("localhost")
    page.locator("details > summary").first.click()
    expect(page.get_by_text("How to fix it").first).to_be_visible()
    page.get_by_role("link", name="Past scans").click()
    assert page.url == f"{address}/plain"


def test_a_downloaded_report_stands_on_its_own(full_site, open_page, tmp_path):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['problems']}")
    ready(page)
    before = page.url, page.evaluate("history.length")
    with page.expect_download() as download:
        page.get_by_role("button", name="Download report").click()
    assert (page.url, page.evaluate("history.length")) == before and len(page.context.pages) == 1
    name = download.value.suggested_filename
    assert re.fullmatch(r"WAPT report - localhost \d+ - \d{4}-\d\d-\d\d\.html", name)
    time = plain_spaces(page.locator(".head p").inner_text())
    elsewhere = tmp_path / "Somewhere else"
    download.value.save_as(elsewhere / name)

    page = open_page((elsewhere / name).as_uri())
    asked = []
    page.on("request", lambda request: asked.append(request.url))
    page.reload()
    ready(page)
    assert [url for url in asked if not url.startswith("data:")] == [(elsewhere / name).as_uri()]
    links = page.evaluate("[...document.querySelectorAll('a')].map(a => a.getAttribute('href'))")
    assert links and all(link.startswith(("https://", "#")) for link in links)
    assert page.evaluate("[...document.querySelectorAll('a[href^=\"#\"]')].every(a => document.getElementById(a.hash.slice(1)))")
    assert page.get_by_text("Past scans").count() == 0
    # The same time as in the dashboard, and which time zone that is.
    shown = plain_spaces(page.locator("h1 + p").inner_text())
    assert re.fullmatch(r"(.+ [AP]M) \(UTC([+-]\d+(:\d\d)?)?\)", shown) and time.startswith(shown.split(" (UTC")[0] + ". ")


def test_a_download_that_fails_says_so_and_stays(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['problems']}")
    ready(page)
    page.route("**/api/scans/*/report", lambda route: route.fulfill(status=404, json={"detail": "There is no saved scan with that id."}))
    page.get_by_role("button", name="Download report").click()
    expect(page.locator(".toast")).to_have_text("There is no saved scan with that id.")
    page.route("**/api/**", lambda route: route.abort())
    page.get_by_role("button", name="Download report").click()
    expect(page.locator(".toast")).to_have_text("WAPT isn't answering.")
    assert page.url == f"{address}/#/scan/{ids['problems']}"


def test_the_folder_works_wherever_it_is(full_site, open_page, tmp_path):
    """A copy of the scans folder, opened with a double-click. Nothing in it needs WAPT."""
    _, ids, scans = full_site
    copy = shutil.copytree(scans, tmp_path / "my scans")
    page = open_page((copy / "index.html").as_uri())
    page.route("http://**", lambda route: route.abort())
    ready(page)
    header = page.evaluate(HEADER)
    expect(page.get_by_role("heading", level=1)).to_have_text("Past scans")
    assert page.locator(".scans a").count() == len(ids)
    for number in range(len(ids)):
        page.locator(".scans a").nth(number).click()
        ready(page)
        assert page.url.endswith("/report.html") and page.evaluate(HEADER) == header
        back = page.get_by_role("link", name="Past scans")
        assert back.bounding_box()["y"] < 200
        back.click()
        assert page.url == (copy / "index.html").as_uri()


@pytest.mark.parametrize("size", [(1366, 768), (820, 1180), (360, 740), (5120, 1440)], ids=["laptop", "tablet", "phone", "very wide"])
def test_a_report_starts_like_the_dashboard(full_site, open_page, size):
    """The logo, the way back and the name are in the same places, in the same font."""
    address, ids, scans = full_site
    page = open_page(f"{address}/#/scan/{ids['problems']}", *size, reduced_motion="reduce")
    places = """[...document.querySelectorAll('.logo, header b, .back, h1')].map(e => {
        const text = document.createRange(); text.selectNodeContents(e);
        const {x, y, width, height} = text.getBoundingClientRect(); return [x, y, width, height] })"""
    ready(page)
    dashboard = page.evaluate(places)
    go(page, (scans / ids["problems"] / "report.html").as_uri())
    report = page.evaluate(places)
    assert len(dashboard) == len(report) == 3
    menu = page.viewport_size["width"] < 704  # on a phone the dashboard's menu has a line of its own
    lower = dashboard[1][1] - report[1][1] if menu else 0
    for here, there in zip(dashboard, report, strict=True):
        there = [there[0], there[1] + (lower if there is not report[0] else 0), *there[2:]]
        assert here == pytest.approx(there, abs=1), (dashboard, report)


def test_every_page_shows_the_same_times_and_words(full_site, open_page):
    address, ids, scans = full_site
    page = open_page(f"{address}/#/past")
    ready(page)
    row = "a[href*='{}']"
    times = {scan_id: plain_spaces(page.locator(row.format(scan_id)).locator("strong").inner_text()) for scan_id in ids.values()}
    results = {scan_id: plain_spaces(page.locator(row.format(scan_id)).locator("span").nth(1).inner_text()) for scan_id in ids.values()}
    for list_page in (f"{address}/plain", (scans / "index.html").as_uri()):
        go(page, list_page)
        expect(page).to_have_title("Past scans | WAPT")
        for scan_id in ids.values():
            link = page.locator(row.format(scan_id))
            assert plain_spaces(link.inner_text()) == times[scan_id]
            shown = plain_spaces(link.locator("xpath=following-sibling::div").inner_text()).replace(",", "")
            assert shown.startswith(results[scan_id].replace(",", "")), (list_page, shown)
    for scan_id, time in times.items():
        go(page, f"{address}/reports/{scan_id}/report.html")
        assert f", {time} (UTC" in plain_spaces(page.locator("h1 + p").inner_text())


def test_every_page_uses_the_same_font(full_site, open_page):
    address, ids, scans = full_site
    page = open_page(f"{address}/")
    for path in (f"{address}/#/past", f"{address}/plain", f"{address}/reports/{ids['first']}/report.html", (scans / "index.html").as_uri()):
        go(page, path)
        loaded = page.evaluate("[...document.fonts].filter(font => font.status === 'loaded').map(font => font.family.replaceAll('\"', ''))")
        assert "Archivo" in loaded, path


def test_a_screen_opens_at_its_top_even_if_you_were_still_scrolling(full_site, open_page):
    """The last bit of scrolling is only announced after the click. It used to count for the next screen, and hid its header."""
    address, ids, _ = full_site
    page = open_page(f"{address}/#/past", 1366, 500, reduced_motion="reduce")
    ready(page)
    page.evaluate("scrollTo(0, 250); document.querySelectorAll('.to')[4].click()")
    page.locator(".back").wait_for()
    assert page.evaluate("scrollY") == 0
    page.go_back()
    expect(page.get_by_role("heading", name="Past scans", level=1)).to_be_visible()
    assert page.evaluate("scrollY") == 250  # and going back still finds the place you left
