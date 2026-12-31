"""Tests for the app side of the CAPTCHA takeover: the address of the viewer.

test_captcha_gate.py plays the takeover itself.
"""

from __future__ import annotations

import pytest

import socbox.web.app as app


@pytest.mark.parametrize(("base", "password", "url"), [
    ("http://host:6080/vnc.html", "s3cret pw",
     "http://host:6080/vnc.html?autoconnect=true&resize=scale&reconnect=true&password=s3cret%20pw"),
    ("", "", "http://localhost:6080/vnc.html?autoconnect=true&resize=scale&reconnect=true"),
])
def test_the_address_of_the_viewer(monkeypatch, base, password, url) -> None:
    monkeypatch.setitem(
        app._config, "interactive", {"novnc_public_url": base, "vnc_password": password},
    )
    assert app._view_url() == url


def test_scan_concurrency_is_clamped() -> None:
    """Bulk concurrency must stay within the hard cap to avoid OOM."""
    assert 1 <= app._MAX_CONCURRENT_SCANS <= 8
