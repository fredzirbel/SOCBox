"""Other websites must not be able to use SOC Box through an analyst's browser."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

import socbox.web.app as webapp
import socbox.web.auth as auth
from socbox.config import load_config
from socbox.web.escalation import _kql_str

client = TestClient(webapp.app, base_url="http://socbox.test")
BULK = {"bulk_id": "0123456789ab", "urls": ["https://a.test"], "results": [None]}


@pytest.fixture(autouse=True)
def _open(monkeypatch):
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "dev"})
    monkeypatch.setitem(auth._cfg, "allowed_hosts", ["socbox.test", "soc.corp.test", "backend"])


@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.test"},
    {"Origin": "null"},
    {"Origin": "http://socbox.test:9000"},  # another program on the same computer
    {"Origin": "http://socbox.test.evil.test"},
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site", "Origin": "http://other.socbox.test"},
])
@pytest.mark.parametrize("path", ["/api/bulk", "/scan"])
def test_requests_from_other_sites_are_refused(headers, path) -> None:
    assert client.post(path, json=BULK, headers=headers).status_code == 403


@pytest.mark.parametrize("headers", [
    {},  # curl, a SOAR
    {"Authorization": "Bearer x"},
    {"Origin": "http://socbox.test"},
    {"Origin": "http://socbox.test", "Sec-Fetch-Site": "same-origin"},
    # Behind reverse proxies
    {"Origin": "https://soc.corp.test", "X-Forwarded-Host": "soc.corp.test"},
    {"Origin": "https://soc.corp.test", "Host": "soc.corp.test:443"},
    {"Origin": "https://soc.corp.test", "Host": "backend:8000", "Sec-Fetch-Site": "same-origin"},
])
def test_own_pages_and_programs_get_through(headers) -> None:
    assert client.post("/api/bulk", json=BULK, headers=headers).status_code == 200


def test_the_public_address_of_the_sign_in_counts_as_own(monkeypatch) -> None:
    monkeypatch.setitem(auth._cfg, "auth", {
        "mode": "dev", "oidc": {"redirect_url": "https://soc.corp.test/auth/callback"},
    })
    headers = {"Origin": "https://soc.corp.test", "Host": "backend:8000"}
    assert client.post("/api/bulk", json=BULK, headers=headers).status_code == 200


@pytest.mark.parametrize(("host", "status"), [
    ("localhost:8080", 200), ("LOCALHOST.", 200), ("127.0.0.1:8000", 200), ("192.168.1.20", 200),
    ("[::1]:8000", 200), ("[fe80::1]", 200), ("SOCBox.Test:8102", 200), ("backend.", 200),
    ("evil.test", 421), ("127.0.0.1.evil.test", 421), ("localhost.evil.test", 421),
    ("socbox.test.evil.test", 421), ("[::1].evil.test", 421), ("user@localhost", 421),
    ("", 421), (":8000", 421), (".", 421),
])
@pytest.mark.parametrize("path", ["/", "/health", "/api/bulk/x", "/static/style.css"])
def test_only_its_own_address_gets_an_answer(host, status, path) -> None:
    answer = client.get(path, headers={"Host": host})
    if status == 421:
        assert answer.status_code == 421
        assert "SOCBOX_ALLOWED_HOSTS" in answer.text or "Host header" in answer.text
    else:
        assert answer.status_code == (404 if path == "/api/bulk/x" else 200)


def test_a_request_without_a_host_is_refused() -> None:
    sent = []

    async def send(message) -> None:
        sent.append(message)

    scope = {"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b""}
    asyncio.run(auth.HostMiddleware(None)(scope, None, send))
    assert sent[0]["status"] == 421


def test_more_names_come_from_the_settings(monkeypatch) -> None:
    monkeypatch.setenv("SOCBOX_ALLOWED_HOSTS", " Box.lan:8080, https://soc.example.com/ ,")
    monkeypatch.setitem(auth._cfg, "allowed_hosts", load_config()["allowed_hosts"])
    monkeypatch.setitem(auth._cfg, "auth", {
        "mode": "dev", "oidc": {"redirect_url": "https://sso.example.com:8443/auth/callback"},
    })
    for host, status in (("box.lan", 200), ("box.lan:9", 200), ("soc.example.com", 200),
                         ("sso.example.com", 200), ("socbox.test", 421)):
        assert client.get("/bulk", headers={"Host": host}).status_code == status


def test_reading_pages_from_a_link_still_works() -> None:
    assert client.get("/bulk", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 200


def test_the_api_takes_only_json() -> None:
    answer = client.post("/api/bulk", content="{}", headers={"Content-Type": "text/plain"})
    assert answer.status_code == 415
    # An action on an existing scan has no body, and so no type.
    assert client.post("/api/v1/url/text?scan_id=0123456789ab").status_code == 400


@pytest.mark.parametrize("change", [
    {"bulk_id": '"><script>alert(1)</script>'},
    {"results": [{"scan_id": '" onmouseover="alert(1)'}]},
    {"urls": ["https://a.test"] * 51},
])
def test_bulk_sessions_with_strange_ids_are_refused(change) -> None:
    assert client.post("/api/bulk", json={**BULK, **change}).status_code == 400
    assert webapp.store.is_empty("bulk_sessions")


def test_a_bulk_session_keeps_only_what_the_page_needs() -> None:
    client.post("/api/bulk", json={**BULK, "more": "x", "created": "<b>", "results": [
        {"scan_id": "abcdefabcdef", "risk_category": "Malicious", "confidence": 95, "x": "<b>"},
        {"scan_id": None, "risk_category": "<b>", "confidence": "<b>", "error": True},
    ]})
    session = client.get("/api/bulk/0123456789ab").json()
    assert session["results"] == [
        {"scan_id": "abcdefabcdef", "risk_category": "Malicious", "confidence": 95, "error": False},
        {"scan_id": None, "risk_category": None, "confidence": None, "error": True},
    ]
    assert "more" not in session and "<b>" not in session["created"]


def test_result_pages_ignore_strange_ids() -> None:
    page = client.get("/results/0123456789ab?stream=1&bulk=evil'%22")
    assert page.status_code == 200 and "evil" not in page.text
    assert client.get("/results/evil?stream=1").status_code == 404


@pytest.mark.parametrize("line_break", ["\n", "\r", "\u2028", "\u2029", "\x85", "\x0b", "\x00"])
def test_nothing_starts_a_new_line_in_a_query(line_break) -> None:
    assert _kql_str(f'a{line_break}| "b\\') == 'a | \\"b\\\\'
