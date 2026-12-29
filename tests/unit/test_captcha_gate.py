"""A CAPTCHA page from start to end: a real browser, a local site, a simulated analyst."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler

import pytest

import socbox.browser as browser
import socbox.visit as visit
from socbox.config import load_config
from tests.unit.conftest import launch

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
<script>setTimeout(() => { if (%s) location.replace("/once?in=1"); }, 1500);</script>"""
BEHIND = "<title>PayPal</title><h1>PayPal</h1><form><input type='password'></form>"
FILES = "<title>Files</title><p>A file for you</p><a href='/second'>View document</a>"
FORM = "<title>Contact</title><form><input type='text'></form>" + GATE


class _Site(BaseHTTPRequestHandler):
    """/cookie remembers a solved gate, /once and /shadow don't, /form only guards its button,
    /slow and /refused have a waiting room after the CAPTCHA, /twice has two gates."""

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
            self._send(
                FILES if self.path == "/twice" else BEHIND, cookie=self.path == "/cookie",
            )

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def scan(monkeypatch, chrome, serve):
    """Return a function that visits a path while a simulated analyst watches."""
    site = serve(_Site)
    monkeypatch.setattr(visit, "launch_browser", launch)
    wait = visit.wait_in_takeover
    asked: list[str] = []
    analyst = {"solves": True}

    def solve(page, timeout_ms):
        asked.append(page.url)
        if not analyst["solves"]:
            return False
        page.evaluate("""() => { setTimeout(() => {
            document.querySelector('textarea').value = 'x'.repeat(40);
            document.querySelector('button').click();
        }, 400); }""")
        return wait(page, timeout_ms)

    monkeypatch.setattr(visit, "wait_in_takeover", solve)
    monkeypatch.setattr(browser, "_AFTER_SOLVE_MS", 3000)
    monkeypatch.setattr(browser, "_SETTLE_MS", 300)
    monkeypatch.setattr(browser, "_CAPTCHA_POLL_MS", 200)
    monkeypatch.setattr(visit, "simulate_human_behavior", lambda page: None)
    config = load_config()
    config["interactive"]["session_timeout_ms"] = 20_000

    def run(path: str, *, solves: bool = True, watched: bool = True, walk: bool = False):
        analyst["solves"] = solves
        config["interaction"]["enabled"] = walk
        events: list[str] = []

        def note(name: str, data: dict) -> None:
            if name == "action_required":
                events.append(data["kind"])

        seen = visit.open_link(
            site + path, config, chrome, on_event=note, human_present=watched,
        )
        seen.clean_up()
        assert not visit._viewer.locked()
        return seen, asked, events

    return run


@pytest.mark.parametrize("path", ["/cookie", "/once", "/shadow", "/slow"])
def test_the_visit_goes_on_behind_a_solved_gate(scan, path) -> None:
    seen, asked, events = scan(path)
    assert [s.title for s in seen.screens] == ["PayPal"]
    assert seen.captcha == "solved"
    assert len(asked) == 1
    assert events == ["captcha", "captcha_done"]


def test_a_second_gate_asks_nobody_again(scan) -> None:
    seen, asked, events = scan("/twice", walk=True)
    assert [s.title for s in seen.screens] == ["Files", "One moment"]
    assert len(asked) == 1
    assert events == ["captcha", "captcha_done"]


def test_a_site_that_refuses_the_browser_is_not_a_solved_page(scan) -> None:
    seen, asked, _ = scan("/refused")
    assert [s.title for s in seen.screens] == ["One moment"]
    assert len(asked) == 1
    assert seen.captcha == "closed"


def test_a_wait_without_a_solution(scan) -> None:
    seen, asked, events = scan("/once", solves=False)
    assert [s.title for s in seen.screens] == ["One moment"]
    assert len(asked) == 1
    assert events == ["captcha", "captcha_done"]
    assert seen.captcha == "closed"


def test_a_scan_that_nobody_watches_asks_nobody(scan) -> None:
    seen, asked, events = scan("/once", watched=False)
    assert [s.title for s in seen.screens] == ["One moment"]
    assert not asked
    assert events == ["captcha"]


def test_a_captcha_inside_a_form_needs_nobody(scan) -> None:
    seen, asked, events = scan("/form")
    assert [s.title for s in seen.screens] == ["Contact"]
    assert not asked and not events


def test_scans_name_the_browser_version_that_runs() -> None:
    class _Browser:
        version = "159.0.8154.112"

    assert "Chrome/159.0.0.0" in browser.user_agent(_Browser())
    script = browser.init_script(_Browser())
    assert "'159'" in script and "__VERSION__" not in script and "124" not in script
