"""Tests for human-in-the-loop interactive CAPTCHA solving.

Covers detection, the manual-solve wait loop and the on-screen vs off-screen
launch behaviour. test_captcha_gate.py plays the whole thing in a real browser.
"""

from __future__ import annotations

import pytest

import socbox.browser as browser


class _FakePage:
    def __init__(self) -> None:
        self.url = "https://example.test"
        self.waited = 0

    def wait_for_timeout(self, ms):
        self.waited += ms


# ---------------------------------------------------------------------------
# detect_interactive_captcha
# ---------------------------------------------------------------------------

def test_detect_returns_provider_from_page() -> None:
    class _P:
        def evaluate(self, _js):
            return "hCaptcha"

    assert browser.detect_interactive_captcha(_P()) == "hCaptcha"


def test_detect_returns_empty_when_no_captcha() -> None:
    class _P:
        def evaluate(self, _js):
            return ""

    assert browser.detect_interactive_captcha(_P()) == ""


def test_detect_swallows_evaluate_errors() -> None:
    class _P:
        def evaluate(self, _js):
            raise RuntimeError("frame detached")

    assert browser.detect_interactive_captcha(_P()) == ""


# ---------------------------------------------------------------------------
# wait_for_manual_captcha_solve
# ---------------------------------------------------------------------------

def test_wait_resumes_on_enter_with_terminal(monkeypatch) -> None:
    """With an interactive terminal, pressing Enter resumes the scan."""
    monkeypatch.setattr(browser.sys, "stdin", type("S", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda *_a: "")
    assert browser.wait_for_manual_captcha_solve(_FakePage(), "reCAPTCHA") is True


def test_wait_token_fallback_returns_true_when_solved(monkeypatch) -> None:
    """With no terminal, resume once a solved response token appears."""
    monkeypatch.setattr(browser.sys, "stdin", type("S", (), {"isatty": lambda self: False})())
    calls = {"n": 0}

    def _fake_token(_page):
        calls["n"] += 1
        return calls["n"] >= 3

    monkeypatch.setattr(browser, "_captcha_token_present", _fake_token)
    assert browser.wait_for_manual_captcha_solve(_FakePage(), "reCAPTCHA") is True


def test_wait_token_fallback_times_out(monkeypatch) -> None:
    monkeypatch.setattr(browser.sys, "stdin", type("S", (), {"isatty": lambda self: False})())
    monkeypatch.setattr(browser, "_captcha_token_present", lambda _p: False)
    monkeypatch.setattr(browser, "_CAPTCHA_SOLVE_TIMEOUT_MS", 2000)
    monkeypatch.setattr(browser, "_CAPTCHA_POLL_MS", 1000)
    assert browser.wait_for_manual_captcha_solve(_FakePage(), "reCAPTCHA") is False


# ---------------------------------------------------------------------------
# launch_browser on-screen vs off-screen
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def normal_user(monkeypatch):
    monkeypatch.setattr(browser.egress, "proxy_url", lambda: "http://127.0.0.1:1")
    monkeypatch.setattr(browser.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.delenv("SOCBOX_CHROME_SANDBOX", raising=False)


class _FakeChromium:
    def __init__(self, fail_channel: bool = False, error: str = "no system chrome") -> None:
        self.calls: list[dict] = []
        self.fail_channel = fail_channel
        self.error = error

    def launch(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail_channel and kwargs.get("channel") == "chrome":
            raise RuntimeError(self.error)
        return object()


def _has_offscreen(args) -> bool:
    return any("--window-position=-9999" in a for a in args)


def test_default_launch_is_offscreen() -> None:
    chromium = _FakeChromium()
    browser.launch_browser(chromium)
    assert _has_offscreen(chromium.calls[0]["args"])


def test_interactive_launch_is_onscreen() -> None:
    chromium = _FakeChromium()
    browser.launch_browser(chromium, interactive=True)
    assert not _has_offscreen(chromium.calls[0]["args"])


def test_interactive_fallback_is_headed() -> None:
    """When system Chrome is unavailable, the bundled fallback must be headed
    in interactive mode so the operator can see the challenge."""
    chromium = _FakeChromium(fail_channel=True)
    browser.launch_browser(chromium, interactive=True)
    assert chromium.calls[-1]["headless"] is False


def test_default_fallback_is_headless() -> None:
    chromium = _FakeChromium(fail_channel=True)
    browser.launch_browser(chromium)
    assert chromium.calls[-1]["headless"] is True


# ---------------------------------------------------------------------------
# Chrome's sandbox
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("interactive", [False, True])
def test_every_browser_starts_in_the_sandbox(interactive) -> None:
    chromium = _FakeChromium(fail_channel=True)
    browser.launch_browser(chromium, interactive=interactive)
    assert [call["chromium_sandbox"] for call in chromium.calls] == [True, True]


def test_root_gets_no_browser(monkeypatch) -> None:
    monkeypatch.setattr(browser.os, "geteuid", lambda: 0, raising=False)
    chromium = _FakeChromium()
    with pytest.raises(browser.SandboxError, match="as a normal user"):
        browser.launch_browser(chromium)
    assert chromium.calls == []


def test_only_0_turns_the_sandbox_off_and_it_is_logged(monkeypatch, caplog) -> None:
    chromium = _FakeChromium()
    monkeypatch.setenv("SOCBOX_CHROME_SANDBOX", "")
    browser.launch_browser(chromium)
    assert not caplog.records
    monkeypatch.setenv("SOCBOX_CHROME_SANDBOX", "0")
    browser.launch_browser(chromium)
    assert [call["chromium_sandbox"] for call in chromium.calls] == [True, False]
    assert "without its sandbox" in caplog.text


def test_a_broken_sandbox_is_named_and_no_other_browser_tried() -> None:
    chromium = _FakeChromium(fail_channel=True, error="[err] FATAL: No usable sandbox! ...")
    with pytest.raises(browser.SandboxError, match="SOCBOX_CHROME_SANDBOX=0"):
        browser.launch_browser(chromium)
    assert len(chromium.calls) == 1
