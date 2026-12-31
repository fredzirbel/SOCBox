"""Strange JSON gets a clear 400, never a crash."""

from __future__ import annotations

import json

import pytest
import requests
from fastapi.testclient import TestClient

import socbox.web.app as webapp
import socbox.web.auth as auth

ENDPOINTS = {
    "/api/hash-lookup": "sha256", "/api/scan": "url", "/api/scan/sync": "url",
    "/api/v1/url/scan": "url", "/api/v1/url/text": "url", "/api/v1/url/screenshot": "url",
    "/api/v1/url/threat-intel": "url", "/api/v1/scan/async": "url", "/api/alert": "text",
    "/api/bulk": "bulk_id", "/api/v1/scan/demo/disposition": "disposition",
}
HASH = "a" * 64


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled"})
    monkeypatch.setitem(webapp._config["ratelimit"], "scan_per_minute", 1000)
    webapp.limiter.reset()
    return TestClient(webapp.app)


@pytest.mark.parametrize("path", ENDPOINTS)
def test_strange_bodies(client, path) -> None:
    bodies = ['[1]', '"text"', 'null', '7', 'NaN', "{", "", "[" * 100_000, b"\xff"]
    bodies += [f'{{"{ENDPOINTS[path]}": {value}}}'
               for value in ("7", "[1]", '{"a": 1}', "true", '"\\ud800"', "NaN", "1e999")]
    for body in bodies:
        reply = client.post(path, content=body, headers={"Content-Type": "application/json"})
        # A bulk session without an id gets one.
        assert reply.status_code == 400 or path == "/api/bulk", body[:40]
        assert reply.status_code == 200 or reply.json()["error"]


def test_strange_values_in_other_fields(client) -> None:
    for more in ({"urls": 7}, {"results": "x"}, {"results": [7, None]}, {"created": 7},
                 {"urls": [7, None, "\ud83d"]},
                 {"results": [{"risk_category": [1], "scan_id": 0}]}):
        saved = client.post("/api/bulk", content=json.dumps(more),
                            headers={"Content-Type": "application/json"})
        assert saved.status_code == 200
        assert client.get(f"/bulk?id={saved.json()['bulk_id']}").status_code == 200


def test_errors_of_virustotal_stay_on_the_server(client, monkeypatch) -> None:
    monkeypatch.setitem(webapp._config["api_keys"], "virustotal", "k")

    def answers(status: int, text: str):
        reply = requests.Response()
        reply.status_code, reply._content = status, text.encode()
        return lambda *args, **kwargs: reply

    def fail(*args, **kwargs):
        raise requests.ConnectionError("HTTPSConnectionPool(host='proxy.internal')")

    for get, status in (
        (fail, 502), (answers(200, "<html>"), 502), (answers(200, "[]"), 502),
        (answers(200, '{"data": null}'), 502), (answers(429, ""), 502), (answers(404, ""), 200),
        (answers(200, '{"data": {"attributes": {"last_analysis_stats": {"malicious": 3}}}}'), 200),
    ):
        monkeypatch.setattr(webapp.http_requests, "get", get)
        reply = client.post("/api/hash-lookup", json={"sha256": HASH.upper()})
        assert reply.status_code == status
        assert "Pool" not in reply.text
    assert reply.json()["detections"] == 3
