"""Tests for the per-thread browser that scans reuse."""

from __future__ import annotations

import socbox.scanner as scanner


class _FakeBrowser:
    """Minimal stand-in for a Playwright Browser."""

    def __init__(self) -> None:
        self.closed = False

    @property
    def contexts(self):  # accessed by _get_browser's health check
        if self.closed:
            raise RuntimeError("browser is closed")
        return []

    def close(self) -> None:
        self.closed = True


class _FakePlaywright:
    chromium = None

    def stop(self) -> None:
        pass


def _reset_thread_state() -> None:
    """Clear any thread-local browser state left by other tests."""
    scanner._tls.pw = None
    scanner._tls.browser = None
    with scanner._all_browsers_lock:
        scanner._all_browsers.clear()


def _patch(monkeypatch, launches: list) -> None:
    """Replace Playwright, and append every launched browser to *launches*."""
    class _FakeSyncPlaywright:
        def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    monkeypatch.setattr(scanner, "sync_playwright", lambda: _FakeSyncPlaywright())

    def _fake_launch(chromium, *, interactive=False):
        browser = _FakeBrowser()
        launches.append(browser)
        return browser

    monkeypatch.setattr(scanner, "launch_browser", _fake_launch)


def test_scans_reuse_the_browser_until_it_dies(monkeypatch) -> None:
    _reset_thread_state()
    launches: list = []
    _patch(monkeypatch, launches)

    _, b1 = scanner._get_browser()
    _, b2 = scanner._get_browser()
    assert b1 is b2

    b2.close()
    _, b3 = scanner._get_browser()
    assert b3 is not b1
    assert len(launches) == 2

    _reset_thread_state()


def test_interactive_flag_change_relaunches_browser(monkeypatch) -> None:
    """Switching interactive mode must relaunch (off-screen vs on-screen is
    baked in at launch and cannot change on a live browser)."""
    _reset_thread_state()
    launches: list = []
    _patch(monkeypatch, launches)

    scanner._get_browser(interactive=False)
    _, b2 = scanner._get_browser(interactive=True)
    # Same interactive value reuses the browser.
    _, b3 = scanner._get_browser(interactive=True)

    assert len(launches) == 2, "relaunch on interactive change, reuse when unchanged"
    assert b2 is b3

    _reset_thread_state()
