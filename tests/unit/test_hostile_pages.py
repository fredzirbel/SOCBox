"""Pages that try to stop a scan: endless scripts and addresses that Python can't read."""

from __future__ import annotations

import os
import time
from http.server import BaseHTTPRequestHandler

import pytest

import socbox.visit as visit_module
from socbox.browser import BrowserProcess
from socbox.config import load_config
from socbox.visit import Request, Visit, open_link, password_receivers
from tests.unit.conftest import launch

LOOP = "while (true) {}"
TEXT = "<title>Here</title><h1>Hello</h1>"
PAGES = {
    "/at-once": f"{TEXT}<script>setTimeout(() => {{{LOOP}}}, 300)</script>",
    "/button": f"{TEXT}<button onclick='{LOOP}'>Continue</button>",
    "/observer": f"""{TEXT}<script>new MutationObserver(() => {{{LOOP}}})
        .observe(document.body, {{childList: true}})</script>""",
    "/create": f"{TEXT}<script>document.createElement = () => {{{LOOP}}}</script>",
    "/frame": f"{TEXT}<iframe src='http://localhost:PORT/at-once' width=900 height=500></iframe>",
    "/strange": f"""{TEXT}<iframe src='data://[' width=300 height=99></iframe>
        <button onclick="location = 'search-ms:x'">Continue</button>""",
    "/gate": """<title>One moment</title><p>Confirm that you are human.</p>
        <iframe src="/recaptcha/api2/anchor" width="300" height="78"></iframe>""",
}


class _Site(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        page = PAGES.get(self.path, "content")
        self.wfile.write(page.replace("PORT", str(self.server.server_port)).encode())

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def scan(monkeypatch, tmp_path, chrome, serve):
    """Return a function that visits a path with a browser of its own and little time."""
    site = serve(_Site)
    config = load_config()
    config["ssrf"]["allowlist"] = ["127.0.0.1", "localhost"]
    visit_module.egress.configure(config)
    monkeypatch.setattr(visit_module, "_BUDGET", 4)
    monkeypatch.setattr(visit_module, "_MARGIN", 1)
    browser = launch(chrome.browser_type)

    process = BrowserProcess(browser)
    folders = [process.profile, os.path.dirname(os.readlink(process.profile + "/SingletonSocket"))]
    assert all(map(os.path.isdir, folders))

    def run(path: str, **options):
        started = time.monotonic()
        visit = open_link(site + path, config, browser, screenshot_dir=str(tmp_path), **options)
        visit.clean_up()
        assert time.monotonic() - started < 12
        if not browser.is_connected():
            assert not any(map(os.path.exists, folders))
        return visit, browser

    yield run
    browser.close()


@pytest.mark.parametrize("path", ["/at-once", "/button", "/observer", "/create"])
def test_an_endless_script_ends_the_browser_and_not_the_scan(scan, path, chrome) -> None:
    visit, browser = scan(path)
    assert "stopped answering" in visit.problem
    # What came before the endless script stays.
    assert [s.title for s in visit.screens] == ([] if path == "/at-once" else ["Here"])
    if path != "/at-once":
        assert not browser.is_connected()
    assert chrome.is_connected()  # only the browser of this visit


def test_an_endless_script_in_a_frame_leaves_the_page_readable(scan, monkeypatch) -> None:
    monkeypatch.setattr(visit_module, "_BUDGET", 6)
    visit, _ = scan("/frame")
    assert "Hello" in visit.screens[0].html
    assert "stopped answering" in visit.problem


def test_a_page_that_hangs_in_the_captcha_viewer(scan, monkeypatch, chrome) -> None:
    viewers = []

    def viewer(*args, **options):
        viewers.append(launch(chrome.browser_type))
        return viewers[-1]

    monkeypatch.setattr(visit_module, "launch_browser", viewer)
    monkeypatch.setattr(
        visit_module, "wait_in_takeover", lambda page, timeout: page.evaluate(f"() => {{{LOOP}}}"),
    )
    # The time for loading the page in the viewer counts too.
    allow = visit_module._Watchdog.allow
    monkeypatch.setattr(
        visit_module._Watchdog, "allow", lambda self, seconds: allow(self, min(seconds, 5)),
    )
    visit, browser = scan("/gate", human_present=True)
    assert not viewers[0].is_connected()
    assert browser.is_connected()
    assert not visit_module._viewer.locked()
    assert visit.captcha == "closed"
    assert [s.title for s in visit.screens] == ["One moment"]


def test_strange_addresses_do_not_wipe_the_recording(scan, monkeypatch) -> None:
    monkeypatch.setattr(visit_module, "_BUDGET", 9)
    visit, _ = scan("/strange")
    assert visit.screens[0].title == "Here"
    assert not visit.problem
    assert visit.external_apps == ["search-ms:x"]


def test_everybody_can_read_the_recorded_addresses() -> None:
    visit = Visit("https://a.test/", requests=[
        Request("GET", "data://['>", "document"), Request("POST", "ws://[x", "fetch", "secret"),
    ])
    assert password_receivers(visit, {"interaction": {"password": "secret"}}) == ["%5Bx"]
