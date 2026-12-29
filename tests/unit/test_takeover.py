"""Tests for the app side of the CAPTCHA takeover: the token and the address of the viewer.

test_captcha_gate.py plays the takeover itself.
"""

from __future__ import annotations

import socbox.web.app as app


def test_token_issue_and_validate() -> None:
    token = app._issue_takeover_token(60)
    assert app._validate_takeover_token(token) is True
    assert app._validate_takeover_token("not-a-real-token") is False
    assert app._validate_takeover_token("") is False


def test_token_expires() -> None:
    token = app._issue_takeover_token(-1)  # already expired
    assert app._validate_takeover_token(token) is False


def test_build_view_url_includes_token_and_password(monkeypatch) -> None:
    monkeypatch.setitem(
        app._config, "interactive",
        {
            "novnc_public_url": "http://host:6080/vnc.html",
            "vnc_password": "s3cret pw",
        },
    )
    url = app._build_view_url("TOK123")
    assert url.startswith("http://host:6080/vnc.html?")
    assert "token=TOK123" in url
    assert "autoconnect=true" in url
    # Password is URL-encoded (space -> %20).
    assert "password=s3cret%20pw" in url


def test_build_view_url_omits_password_when_unset(monkeypatch) -> None:
    monkeypatch.setitem(
        app._config, "interactive",
        {"novnc_public_url": "http://host:6080/vnc.html", "vnc_password": ""},
    )
    url = app._build_view_url("TOK")
    assert "password=" not in url
    assert "token=TOK" in url


def test_scan_concurrency_is_clamped() -> None:
    """Bulk concurrency must stay within the hard cap to avoid OOM."""
    assert 1 <= app._MAX_CONCURRENT_SCANS <= 8


def teardown_function(_func) -> None:
    """Forget the tokens of these tests."""
    with app._takeover_tokens_lock:
        app._takeover_tokens.clear()
