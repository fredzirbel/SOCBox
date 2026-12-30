"""What a hostile page calls its buttons is only text in the report."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import socbox.web.app as app_module
import socbox.web.auth as auth
from socbox.models import RiskCategory, ScanReport

HOSTILE = "<img src=x onerror=\"document.title='owned'\">"
SCREENS = [
    {"filename": "a.png", "url": "https://a.test/", "action": ""},
    {"filename": "b.png", "url": "https://a.test/" + HOSTILE, "action": f'Clicked "{HOSTILE}"'},
]


@pytest.mark.parametrize("live", [True, False])
def test_the_screens_of_a_visit(chrome, monkeypatch, live) -> None:
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled", "service_tokens": [], "oidc": {}})
    report = ScanReport("https://a.test/", 0.0, RiskCategory.UNCERTAIN, 50.0, [], [], [], HOSTILE,
                        "", screens=SCREENS, reasons=[HOSTILE])
    monkeypatch.setitem(app_module._scans, "demo", {
        "scan_id": "demo", "report": report, "domain": "a.test", "ip": "",
    })
    client = TestClient(app_module.app)
    html = client.get("/results/demo" + ("?stream=1" if live else "")).text

    def answer(route) -> None:
        if "/stream/" in route.request.url:
            data = json.dumps({"screens": SCREENS})
            route.fulfill(content_type="text/event-stream",
                          body=f"event: multi_screenshots\ndata: {data}\n\n")
        elif "/results/" in route.request.url:
            route.fulfill(content_type="text/html", body=html)
        elif "/static/" in route.request.url:
            file = client.get(route.request.url.replace("http://socbox.test", ""))
            route.fulfill(content_type=file.headers["content-type"], body=file.content)
        else:
            route.abort()

    page = chrome.new_page()
    page.route("**/*", answer)
    page.goto("http://socbox.test/results/demo")
    page.wait_for_selector(".shot-label >> nth=1")
    labels = page.locator(".shot-label").all_text_contents()
    assert labels == ["Opened the link", f'Clicked "{HOSTILE}"']
    page.wait_for_timeout(200)
    assert page.title() != "owned"
    assert page.locator("img[src=x]").count() == 0
    page.close()


def test_the_escalation_follows_the_answers_and_keeps_edits(chrome, monkeypatch) -> None:
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled", "service_tokens": [], "oidc": {}})
    monkeypatch.setattr(app_module.store, "save_entries", lambda entries: None)
    report = ScanReport("https://a.test/", 97.0, RiskCategory.MALICIOUS, 97.0, [], [], [], "", "",
                        attack_type="phishing")
    monkeypatch.setitem(app_module._scans, "demo", {
        "scan_id": "demo", "report": report, "domain": "a.test", "ip": "",
    })
    client = TestClient(app_module.app)

    def answer(route) -> None:
        request = route.request
        reply = client.request(
            request.method, request.url.replace("http://socbox.test", ""),
            content=request.post_data_buffer, headers={"content-type": "application/json"},
        )
        route.fulfill(status=reply.status_code, body=reply.content,
                      headers={"content-type": reply.headers["content-type"]})

    page = chrome.new_page()
    page.route("**/*", answer)
    page.goto("http://socbox.test/results/demo")
    text = page.locator("#escalation-text")
    page.check("[name=signins][value=succeeded]")
    page.wait_for_function("document.getElementById('priority').textContent === 'High Priority'")
    assert text.input_value().startswith("#### High Priority")

    text.fill("My own words")
    page.check("[name=signins][value=failed]")
    page.wait_for_selector("#write-again")
    assert text.input_value() == "My own words"
    page.click("#write-again")
    assert text.input_value().startswith("#### Medium Priority")
    page.close()
