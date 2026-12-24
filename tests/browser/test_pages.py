"""Every page: a way back, readable text, room on every screen, calm when nothing happens."""

import re

import pytest

expect = pytest.importorskip("playwright.sync_api").expect

SIZES = {"phone": (360, 740), "tablet": (820, 1180), "laptop": (1366, 768), "very wide": (5120, 1440)}


def screens(ids):
    return ["/#/", "/#/past", "/#/settings", *(f"/#/scan/{ids[name]}" for name in ids), "/plain", "/reports/index.html", f"/reports/{ids['problems']}/report.html"]


def wait_until(page, expression):
    """Like Playwright's own, which the dashboard's security policy blocks."""
    for _ in range(300):
        if page.evaluate(expression):
            return
        page.wait_for_timeout(10)
    raise AssertionError(f"still waiting for {expression}")


def ready(page):
    page.locator("h1").first.wait_for()
    wait_until(page, "!document.documentElement.dataset.changing && !document.getAnimations().some(a => a.playState === 'running')")


def ways_on(page):
    """Links that lead to another page of WAPT and can be seen without scrolling to the bottom."""
    return page.evaluate(
        """() => [...document.querySelectorAll('a[href]')].filter(a => a.checkVisibility() && !a.closest('footer')
             && !/^https?:/.test(a.getAttribute('href')) && a.href.split('?')[0] !== location.href.split('?')[0]
             && !(a.getAttribute('href').startsWith('#') && !a.getAttribute('href').startsWith('#/')))
             .map(a => a.href)"""
    )


def test_no_page_is_a_dead_end(full_site, open_page):
    """Follow every link from the home screen. Every page has to lead back to a list, in one click, near the top."""
    address, ids, _ = full_site
    page = open_page(f"{address}/")
    waiting, seen = [f"{address}/#/"], set()
    while waiting:
        url = waiting.pop()
        if url in seen:
            continue
        seen.add(url)
        page.goto("about:blank")
        page.goto(url)
        ready(page)
        links = ways_on(page)
        back = [link for link in links if re.search(r"#/(past)?$|/reports/index\.html$", link)]
        assert back, f"{url} has no way back"
        top = page.locator("header a, .back").first.bounding_box()
        assert top and top["y"] < 200, f"the way back on {url} is too far down"
        waiting += links
    kinds = {re.sub(r"\d{8}-\d{6}-[0-9a-f]{6}", "ID", url.removeprefix(address)) for url in seen}
    assert kinds == {"/#/", "/#/past", "/#/settings", "/#/scan/ID", "/reports/index.html", "/reports/ID/report.html"}
    page.goto(f"{address}/plain")
    assert any(link.endswith("#/past") for link in ways_on(page))


def test_the_folder_works_with_nothing_running(full_site, open_page):
    _, ids, scans = full_site
    page = open_page((scans / "index.html").as_uri())
    for link in ways_on(page):
        page.goto(link)
        page.get_by_role("link", name="All reports").click()
        assert page.url == (scans / "index.html").as_uri()
    assert page.locator(".scans a").count() == len(ids)


# Works out what is really behind each piece of text, and how well it stands out.
CONTRAST = """() => {
  const pen = new OffscreenCanvas(1, 1).getContext('2d', {willReadFrequently: true});
  const rgb = color => { pen.clearRect(0, 0, 1, 1); pen.fillStyle = color; pen.fillRect(0, 0, 1, 1); return [...pen.getImageData(0, 0, 1, 1).data] };
  const light = ([r, g, b]) => [r, g, b].map(v => v / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4)
    .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
  const behind = el => { for (; el; el = el.parentElement) { const c = rgb(getComputedStyle(el).backgroundColor); if (c[3] > 250) return c } return rgb('white') };
  const found = [];
  const words = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (words.nextNode()) {
    const el = words.currentNode.parentElement, text = words.currentNode.textContent.trim();
    if (!text || !el.checkVisibility({visibilityProperty: true, opacityProperty: true}) || el.closest('.eye, .sr, noscript, style')) continue;
    const label = el.closest('.choice label:has(:checked)');
    const back = label ? rgb(getComputedStyle(label.parentElement, '::before').backgroundColor) : behind(el);
    const [a, b] = [light(rgb(getComputedStyle(el).color)), light(back)].sort((x, y) => y - x);
    found.push([Math.round((a + .05) / (b + .05) * 100) / 100, text.slice(0, 40)]);
  }
  return found.sort((x, y) => x[0] - y[0]);
}"""


@pytest.mark.parametrize("scheme", ["dark", "light"])
def test_text_stands_out_everywhere(full_site, open_page, scheme):
    address, ids, _ = full_site
    page = open_page(address, color_scheme=scheme, reduced_motion="reduce")
    for path in screens(ids):
        page.goto("about:blank")
        page.goto(address + path)
        ready(page)
        for button in page.locator(".rows .row").all()[:1]:
            button.click()
        ratios = page.evaluate(CONTRAST)
        assert ratios and ratios[0][0] >= 4.5, f"{path} in {scheme}: {ratios[:4]}"


@pytest.mark.parametrize("size", SIZES)
def test_everything_fits(full_site, open_page, size):
    address, ids, _ = full_site
    width, height = SIZES[size]
    page = open_page(address, width, height, reduced_motion="reduce")
    for path in screens(ids):
        page.goto("about:blank")
        page.goto(address + path)
        ready(page)
        for button in page.locator(".rows .row").all()[:1]:
            button.click()
        assert page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth") <= 0, f"{path} is too wide for a {size}"
        # No word is broken in two, which is what happens when a button or label gets squeezed.
        squeezed = """() => [...document.querySelectorAll('.go, .level, .tabs, nav a, .quiet, .to small')].filter(e => {
            const words = document.createRange(); words.selectNodeContents(e);
            return e.checkVisibility() && words.getBoundingClientRect().height > 2.2 * parseFloat(getComputedStyle(e).lineHeight)
        }).map(e => e.textContent)"""
        assert page.evaluate(squeezed) == [], f"{path} on a {size}"
    page.goto(f"{address}/#/scan/{ids['first']}")
    expect(page.locator(".rows .level").first).to_have_text(re.compile("Critical"))
    expect(page.locator(".rows .level").first).to_be_visible()  # the word, on a phone as well


def test_nothing_is_drawn_when_nothing_changes(full_site, open_page):
    address, ids, _ = full_site
    page = open_page("about:blank")
    page.add_init_script("""window.frames_asked = 0; const real = requestAnimationFrame;
        window.requestAnimationFrame = draw => { frames_asked++; return real(draw) }""")
    page.goto(f"{address}/#/scan/{ids['problems']}")
    page.locator(".rows").wait_for()
    page.wait_for_timeout(1700)
    before = page.evaluate("[frames_asked, document.getAnimations().length]")
    page.wait_for_timeout(1000)
    assert before[0] > 5 and page.evaluate("[frames_asked, document.getAnimations().length]") == [before[0], 0]


def test_reduced_motion_is_respected(full_site, open_page):
    address, ids, _ = full_site
    page = open_page("about:blank", reduced_motion="reduce")
    page.add_init_script("""window.moved = 0; const real = Element.prototype.animate;
        Element.prototype.animate = function (...a) { moved++; return real.apply(this, a) };
        Document.prototype.startViewTransition = () => { moved++ };""")
    page.goto(f"{address}/#/scan/{ids['problems']}")
    page.locator(".row").first.click()
    page.get_by_role("tab", name="Evidence").click()
    assert page.evaluate("[moved, document.getAnimations().length]") == [0, 0]
    expect(page.locator(".eye b")).to_have_text(re.compile(r"^\d+$"))
    page.get_by_role("navigation").get_by_role("link", name="Past scans").click()
    expect(page.get_by_role("heading", name="Past scans")).to_be_visible()
    page.get_by_role("button", name=re.compile("^Switch to")).click()
    assert page.evaluate("[moved, document.getAnimations().length]") == [0, 0]


def test_changing_colors_moves_nothing_and_is_remembered(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['problems']}", color_scheme="dark")
    page.locator(".rows").wait_for()
    places = "[...document.querySelectorAll('main *')].map(e => { const b = e.getBoundingClientRect(); return [b.x, b.y, b.width, b.height].map(Math.round).join() })"
    before = page.evaluate(places)
    color = "getComputedStyle(document.body).backgroundColor"
    dark = page.evaluate(color)
    page.get_by_role("button", name="Switch to light colors").click()
    wait_until(page, f"{color} !== '{dark}'")
    assert page.evaluate(places) == before
    page.reload()
    page.locator(".rows").wait_for()
    assert page.evaluate(color) != dark


def test_clicks_never_wait_for_a_change_to_finish(full_site, open_page):
    address, _, _ = full_site
    page = open_page(f"{address}/#/")
    nav = page.get_by_role("navigation")
    spots = {name: nav.get_by_role("link", name=name).bounding_box() for name in ("Past scans", "Settings", "New scan")}
    for name in ("Past scans", "Settings", "New scan", "Settings", "Past scans"):
        box = spots[name]
        page.mouse.click(box["x"] + 20, box["y"] + 10)  # a real click, without waiting for the page to be still
        page.wait_for_timeout(60)
    expect(page.get_by_role("heading", name="Past scans")).to_be_visible()


SCREENS = ("Past scans", "Settings", "New scan")


def middle_of(page, name):
    box = page.get_by_role("navigation").get_by_role("link", name=name).bounding_box()
    return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2


@pytest.mark.parametrize("wait", [0, 30, 60, 120, 200, 300, 450])
def test_every_click_counts_however_quick(full_site, open_page, wait):
    address, _, _ = full_site
    page = open_page(f"{address}/#/")
    ready(page)
    spots = {name: middle_of(page, name) for name in SCREENS}
    for name in ("Past scans", "Settings", "New scan", "Past scans", "New scan", "Settings"):
        page.mouse.click(*spots[name])
        page.wait_for_timeout(wait)
        assert page.evaluate("location.hash") == {"Past scans": "#/past", "Settings": "#/settings", "New scan": "#/"}[name]
    expect(page.get_by_role("heading", name="Settings", level=1)).to_be_visible()


def test_a_press_that_starts_before_a_change_and_ends_in_it_counts(full_site, open_page):
    address, _, _ = full_site
    page = open_page(f"{address}/#/")
    ready(page)
    page.mouse.move(*middle_of(page, "Settings"))
    page.mouse.down()
    page.evaluate("location.hash = '#/past'")
    wait_until(page, "document.documentElement.dataset.changing === 'page'")
    page.mouse.up()
    expect(page.get_by_role("heading", name="Settings", level=1)).to_be_visible()


def test_letting_go_over_a_link_is_not_a_click_on_it(full_site, open_page):
    address, _, _ = full_site
    page = open_page(f"{address}/#/settings", 1440, 3000)
    ready(page)
    page.mouse.move(700, 2990)
    page.mouse.down()
    page.mouse.move(*middle_of(page, "Past scans"))
    page.mouse.up()
    page.wait_for_timeout(100)
    assert page.evaluate("location.hash") == "#/settings"


@pytest.mark.parametrize("changing", [False, True], ids=["still", "changing"])
@pytest.mark.parametrize("how", ["ctrl", "middle"])
def test_a_link_can_be_opened_in_a_new_tab(full_site, open_page, how, changing):
    address, _, _ = full_site
    page = open_page(f"{address}/#/")
    ready(page)
    past, settings = middle_of(page, "Past scans"), middle_of(page, "Settings")
    if changing:
        page.mouse.click(*past)
        wait_until(page, "document.documentElement.dataset.changing === 'page'")
        page.wait_for_timeout(50)
        assert page.evaluate("document.documentElement.dataset.changing") == "page"
    with page.context.expect_page() as opened:
        if how == "ctrl":
            page.keyboard.down("ControlOrMeta")
            page.mouse.click(*settings)
            page.keyboard.up("ControlOrMeta")
        else:
            page.mouse.click(*settings, button="middle")
    expect(opened.value.get_by_role("heading", name="Settings", level=1)).to_be_visible()
    page.wait_for_timeout(100)
    assert page.evaluate("location.hash") == ("#/past" if changing else "#/")  # this tab stays where it was
    assert len(page.context.pages) == 2


def test_a_box_can_be_typed_in_during_a_change(full_site, open_page):
    address, _, _ = full_site
    page = open_page(f"{address}/#/")
    ready(page)
    box = page.get_by_label("Address of a site you own").bounding_box()
    page.mouse.click(*middle_of(page, "Settings"))
    expect(page.get_by_role("heading", name="Settings", level=1)).to_be_visible()
    ready(page)
    page.mouse.click(*middle_of(page, "New scan"))
    wait_until(page, "document.documentElement.dataset.changing === 'page' && !!document.getElementById('address')")
    page.mouse.click(box["x"] + 30, box["y"] + box["height"] / 2)
    page.keyboard.type("localhost:3000")
    expect(page.get_by_label("Address of a site you own")).to_have_value("localhost:3000")


def test_a_color_choice_survives_an_immediate_refresh(full_site, open_page):
    address, _, _ = full_site
    page = open_page(f"{address}/#/settings", color_scheme="dark")
    ready(page)
    page.get_by_text("Light", exact=True).first.click()
    assert page.evaluate("localStorage.getItem('wapt-look')") == "light"
    page.reload()
    assert page.evaluate("document.documentElement.dataset.theme") == "light"


def test_the_last_color_choice_wins(full_site, open_page):
    """Two choices in one go. The first change is still waiting to start when the second one is made."""
    address, _, _ = full_site
    page = open_page(f"{address}/#/settings", color_scheme="dark")
    ready(page)
    page.evaluate("for (const name of ['light', 'dark']) document.querySelector(`input[value=${name}]`).click()")
    ready(page)
    page.wait_for_timeout(100)
    now = "[localStorage.getItem('wapt-look'), document.documentElement.dataset.theme, document.querySelector('input[value=dark]').checked]"
    assert page.evaluate(now) == ["dark", "dark", True]


def test_it_works_with_a_keyboard(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['first']}")
    page.get_by_role("button", name=re.compile(r"^Critical \d")).focus()
    page.keyboard.press("Enter")
    expect(page.locator("#list-title")).to_have_text("Critical: 5")
    page.keyboard.press("Space")
    expect(page.locator("#list-title")).to_have_text("Everything found, worst first")
    page.locator(".row").first.focus()
    page.keyboard.press("Enter")
    page.keyboard.press("Tab")
    page.keyboard.press("ArrowRight")
    expect(page.get_by_role("tab", name="Evidence")).to_be_focused()
    expect(page.get_by_role("tabpanel")).to_contain_text("Where")


def test_picking_a_filter_on_a_phone_shows_the_list(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['first']}", *SIZES["phone"], reduced_motion="reduce")
    page.get_by_role("button", name=re.compile(r"^Medium \d")).click()
    expect(page.locator("#list-title")).to_be_in_viewport()
    expect(page.locator(".row").first).to_be_in_viewport()


def test_clicking_the_iris_filters_too(full_site, open_page):
    address, ids, _ = full_site
    page = open_page(f"{address}/#/scan/{ids['first']}", reduced_motion="reduce")
    expect(page.locator(".eye b")).to_have_text(re.compile(r"^[1-9]"))
    box = page.locator(".eye canvas").bounding_box()
    # Just right of the top of the ring, where the critical part starts.
    spot = {"x": box["width"] * (132 + 6) / 264, "y": box["height"] * (101 - 48) / 200}
    page.locator(".eye canvas").click(position=spot)
    expect(page.locator("#list-title")).to_have_text("Critical: 5")
    page.locator(".eye canvas").click(position=spot)
    expect(page.locator("#list-title")).to_have_text("Everything found, worst first")


def test_the_page_says_so_when_wapt_stops(site, open_page):
    page = open_page(site)
    page.locator("h1").wait_for()
    page.route("**/api/**", lambda route: route.abort())
    page.get_by_role("link", name="Settings").click()
    expect(page.get_by_role("alert")).to_contain_text("wapt serve")
