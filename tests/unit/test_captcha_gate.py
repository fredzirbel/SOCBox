"""A CAPTCHA page from start to end: a real browser, a local site, a simulated analyst."""

from __future__ import annotations

import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from playwright.sync_api import sync_playwright

import socbox.browser as browser
from socbox import egress
from socbox.config import load_config

GATE = """<title>One moment</title><p>Confirm that you are human.</p>
<iframe src="/recaptcha/api2/anchor" width="300" height="78"></iframe>
<form method="post"><textarea name="g-recaptcha-response" style="display:none"></textarea>
<button>Continue</button></form>"""
# Turnstile puts its frame where the page's scripts can't find it.
SHADOW = GATE.replace(
    '<iframe src="/recaptcha/api2/anchor" width="300" height="78"></iframe>',
    """<div id="w"></div><script>
    const frame = document.createElement("iframe");
    frame.src = "/challenges.cloudflare.com/anchor"; frame.width = 300; frame.height = 78;
    document.getElementById("w").attachShadow({mode: "closed"}).append(frame);
    </script>""",
)
# Cloudflare shows a page without a CAPTCHA while it decides.
WAITING = """<title>Just a moment...</title><p>Verifying you are human.</p>
<script>setTimeout(() => { if (%s) location.replace("/once?in=1"); }, 4000);</script>"""
BEHIND = "<title>PayPal</title><h1>PayPal</h1><form><input type='password'></form>"
FORM = "<title>Contact</title><form><input type='text'></form>" + GATE


class _Site(BaseHTTPRequestHandler):
    """/cookie remembers a solved gate, /once and /shadow don't, /form only guards its button,
    /slow and /refused have a waiting room after the CAPTCHA."""

    def _send(self, html: str, cookie: bool = False) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "passed=1")
        self.end_headers()
        self.wfile.write(html.encode())

    def do_GET(self) -> None:
        if "anchor" in self.path:
            self._send("I'm not a robot")
        elif self.path == "/once?in=1":
            self._send(BEHIND)
        elif self.path == "/form":
            self._send(FORM)
        else:
            self._send(BEHIND if "passed=1" in self.headers.get("Cookie", "") else
                       SHADOW if self.path == "/shadow" else GATE)

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path in ("/slow", "/refused"):
            self._send(WAITING % ("true" if self.path == "/slow" else "false"))
        else:
            self._send(BEHIND, cookie=self.path == "/cookie")

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def scan(monkeypatch):
    """Return a function that opens a path twice, as a scan with an analyst does."""
    site = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    config = load_config()
    config["ssrf"]["allowlist"] = ["127.0.0.1"]
    egress.configure(config)
    proxy = {"server": egress.proxy_url(), "bypass": "<-loopback>"}
    # Chrome, or another browser that SOCBOX_TEST_BROWSER names
    path = os.environ.get("SOCBOX_TEST_BROWSER")
    which = {"executable_path": path} if path else {"channel": "chrome"}
    monkeypatch.setattr(
        browser, "launch_browser", lambda pw, **_: pw.chromium.launch(proxy=proxy, **which),
    )
    wait = browser._wait_in_takeover
    asked: list[str] = []
    analyst = {"solves": True}

    def solve(page, timeout_ms):
        asked.append(page.url)
        if not analyst["solves"]:
            return False
        page.evaluate("""() => { setTimeout(() => {
            document.querySelector('textarea').value = 'x'.repeat(40);
            document.querySelector('button').click();
        }, 1500); }""")
        return wait(page, timeout_ms)

    monkeypatch.setattr(browser, "_wait_in_takeover", solve)
    monkeypatch.setattr(browser, "_AFTER_SOLVE_MS", 8000)
    monkeypatch.setattr(browser, "_simulate_human_behavior", lambda page: None)
    events: list[str] = []

    def run(path: str, solves: bool = True) -> tuple[list[str], list[str], list[str]]:
        analyst["solves"] = solves
        titles = []
        browser.reset_solved_state()
        browser.set_human_present(True)
        browser.set_solve_timeout_ms(20_000)
        browser.set_action_notifier(lambda info: events.append(info["kind"]))
        with sync_playwright() as pw:
            try:
                shown = browser.launch_browser(pw)
            except Exception as exc:
                pytest.skip(f"no browser here: {exc}")
            for _ in range(2):
                page = browser.create_context(shown).new_page()
                assert browser.navigate_with_bypass(
                    page, f"http://127.0.0.1:{site.server_port}{path}",
                ) == 200
                titles.append(page.title())
            shown.close()
        return titles, asked, events

    yield run
    browser.set_human_present(False)
    browser.set_action_notifier(None)
    browser.reset_solved_state()
    egress.configure(load_config())
    site.shutdown()


@pytest.mark.parametrize("path", ["/cookie", "/once", "/shadow", "/slow"])
def test_one_solve_opens_the_page_for_the_whole_scan(scan, path) -> None:
    titles, asked, events = scan(path)
    assert titles == ["PayPal", "PayPal"]
    assert len(asked) == 1
    assert events == ["captcha", "captcha_done"]


def test_a_site_that_refuses_the_browser_is_not_a_solved_page(scan) -> None:
    titles, asked, _ = scan("/refused")
    assert titles == ["One moment", "One moment"]
    assert len(asked) == 1
    assert not browser.captcha_was_solved()


def test_nobody_is_asked_again_after_a_wait_without_a_solution(scan) -> None:
    titles, asked, events = scan("/once", solves=False)
    assert titles == ["One moment", "One moment"]
    assert len(asked) == 1
    assert events == ["captcha", "captcha_done"]


def test_a_captcha_inside_a_form_needs_nobody(scan) -> None:
    titles, asked, events = scan("/form")
    assert titles == ["Contact", "Contact"]
    assert not asked and not events


def test_scans_name_the_browser_version_that_runs() -> None:
    class _Browser:
        version = "159.0.8154.112"

    assert "Chrome/159.0.0.0" in browser.user_agent(_Browser())
    script = browser.init_script(_Browser())
    assert "'159'" in script and "__VERSION__" not in script and "124" not in script
