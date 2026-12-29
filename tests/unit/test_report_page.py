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
    html = TestClient(app_module.app).get("/results/demo" + ("?stream=1" if live else "")).text

    def answer(route) -> None:
        if "/stream/" in route.request.url:
            data = json.dumps({"screens": SCREENS})
            route.fulfill(content_type="text/event-stream",
                          body=f"event: multi_screenshots\ndata: {data}\n\n")
        elif "/results/" in route.request.url:
            route.fulfill(content_type="text/html", body=html)
        else:
            route.abort()

    page = chrome.new_page()
    page.route("**/*", answer)
    page.goto("http://socbox.test/results/demo")
    page.wait_for_selector(".multi-screenshot-label >> nth=1")
    labels = page.locator(".multi-screenshot-label").all_text_contents()
    assert labels == ["Opened the link", f'Clicked "{HOSTILE}"']
    page.wait_for_timeout(200)
    assert page.title() != "owned"
    assert page.locator("img[src=x]").count() == 0
    page.close()
