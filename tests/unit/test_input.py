"""Every way into a scan reads the input the same way."""

from __future__ import annotations

import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from socbox.models import RiskCategory, ScanReport
from socbox.web import app as webapp
from socbox.web.defang import defang
from socbox.web.kql import classify_indicators

LINK = "https://evil-shop.com/a"
WRAPPED = "https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-shop.com%2Fa&data=1"
ALERT = f"User: jane@contoso.com\nSender: bad@evil.com\nSubject: <b>Pay</b>\nURL: {WRAPPED}"


@pytest.fixture
def client(monkeypatch):
    """The web app with a scanner that opens nothing."""
    scanned = []

    def scan_url(url, *args, **kwargs):
        scanned.append(url)
        return ScanReport(url, 0.0, RiskCategory.NOTHING_FOUND, 50.0, [], [], [], "", final_url=url,
                          timestamp="2999-01-01T00:00:00+00:00")

    monkeypatch.setitem(webapp._config["auth"], "mode", "disabled")
    monkeypatch.setitem(webapp._config.setdefault("ratelimit", {}), "scan_per_minute", 1000)
    monkeypatch.setattr(webapp, "scan_url", scan_url)
    monkeypatch.setattr(webapp, "_resolve_ip", lambda url: "")
    monkeypatch.setattr(webapp, "_save_cache", lambda: None)
    monkeypatch.setattr(webapp, "_scans", {})
    monkeypatch.setattr("socbox.netguard.resolve_host", lambda host: "93.184.216.34")
    webapp.limiter.reset()
    test_client = TestClient(webapp.app)
    test_client.scanned = scanned
    return test_client


ENDPOINTS = ["/api/scan", "/api/scan/sync", "/api/v1/url/scan", "/api/v1/url/text",
             "/api/v1/url/screenshot", "/api/v1/url/threat-intel", "/api/v1/scan/async"]


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_every_endpoint_reads_input_the_same_way(client, endpoint: str) -> None:
    for text in ("evil-shop.com/a", "hxxps://evil-shop[.]com/a", WRAPPED, ALERT, LINK):
        assert client.post(endpoint, json={"url": text}).status_code == 200
    for text, says in ((None, "Paste a link"), ("not a url", "no web link"), (7, "Paste a link"),
                       ("javascript:alert(1)", "javascript"), ("http://10.0.0.5/", "Blocked"),
                       ("a.com b.com", "2 links")):
        answer = client.post(endpoint, json={"url": text})
        assert answer.status_code == 400
        assert says in answer.json()["error"]
        assert answer.json()["detail"] == answer.json()["error"]
    assert client.post(endpoint, content=b"no json").status_code == 400
    webapp._scan_executor.submit(int).result()
    assert set(client.scanned) <= {LINK}


def test_the_alert_stays_with_the_scan(client) -> None:
    data = client.post("/api/scan/sync", json={"url": ALERT}).json()
    assert data["alert"] == {
        "user": "jane@contoso.com", "sender": "bad@evil.com", "sender_ip": "",
        "subject": "<b>Pay</b>", "unpacked": "Microsoft Safe Links", "pasted": WRAPPED,
    }
    assert data["route"] == "home address"
    entry = webapp._scans[data["scan_id"]]
    [saved] = webapp._deserialize_scans(webapp._serialize_scans()).values()
    assert (saved["alert"], saved["route"]) == (entry["alert"], entry["route"])
    page = client.get(f"/results/{data['scan_id']}").text
    assert "Unpacked from" in page and "jane@contoso.com" in page
    assert "<b>Pay</b>" not in page


def test_several_links_are_offered(client) -> None:
    text = f"User: jane@contoso.com\n{WRAPPED}\nhttps://other.com/\nhttps://aka.ms/help"
    answer = client.post("/api/scan", json={"url": text}).json()
    assert [link["url"] for link in answer["links"]] == [LINK, "https://other.com/"]
    assert answer["left_out"] == ["hxxps://aka[.]ms/help"]
    assert client.scanned == []
    # The page sends the chosen link together with the alert's fields.
    chosen = client.post("/api/scan/sync", json={
        "url": answer["links"][0]["pasted"], "alert": answer["alert"]}).json()
    assert client.scanned == [LINK]
    assert (chosen["alert"]["user"], chosen["alert"]["unpacked"]) == (
        "jane@contoso.com", "Microsoft Safe Links")
    assert client.post("/api/alert", json={"text": text}).json()["links"] == answer["links"]


def test_the_form_without_scripts(client) -> None:
    assert client.post("/scan", data={"url": ALERT}, follow_redirects=False).status_code == 303
    refused = client.post("/scan", data={"url": "not a url"})
    assert refused.status_code == 400
    assert "no web link" in refused.text


def test_the_pages_name_the_way_out(client, monkeypatch) -> None:
    assert "home address" in client.get("/").text
    monkeypatch.setitem(
        webapp._config, "egress", {"upstream_proxy": "socks5h://127.0.0.1:9"})
    assert "VPN" in client.get("/").text
    assert "VPN" in client.get("/bulk").text
    monkeypatch.setitem(webapp._config, "egress", {})
    client.get("/")


def test_defang_works_once() -> None:
    once = defang("https://a.evil.com/x.php?u=b.c")
    assert once == "hxxps://a[.]evil[.]com/x.php?u=b.c"
    assert defang(once) == once


def test_kql_reads_defanged_indicators() -> None:
    found = classify_indicators("hXXps[://]evil[dot]com/a, bad[at]evil.com 1(.)2(.)3(.)4")
    assert (found["urls"], found["emails"], found["ips"]) == (
        ["https://evil.com/a"], ["bad@evil.com"], ["1.2.3.4"])


def test_the_command_line() -> None:
    def run(text: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", "socbox.cli", "--no-active", "-"],
                              input=text, capture_output=True, text=True, timeout=60)

    ran = run(ALERT)
    assert ran.returncode == 0
    assert "Unpacked from Microsoft Safe Links" in ran.stdout
    assert "Task was destroyed" not in ran.stderr
    assert (run("not a url").returncode, run("a.com b.com").returncode) == (2, 2)


def test_the_proxy_ends_quietly() -> None:
    code = """
import socket
from urllib.parse import urlsplit
from socbox import egress
s = socket.create_connection(("127.0.0.1", urlsplit(egress.proxy_url()).port))
s.sendall(b"CONNECT ")
import time; time.sleep(0.3)
"""
    ran = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert (ran.returncode, ran.stderr) == (0, "")
