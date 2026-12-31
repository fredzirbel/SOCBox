"""A real browser and a small local website, for tests of what happens in a page."""

from __future__ import annotations

import os
import threading
from http.server import ThreadingHTTPServer

import pytest
from playwright.sync_api import sync_playwright

from socbox import egress, store
from socbox.config import load_config
from socbox.web import app as webapp

webapp._config["allowed_hosts"] = ["testserver", "socbox.test"]


@pytest.fixture(autouse=True)
def _own_database(monkeypatch, tmp_path):
    """Keep the scans of the tests away from the real ones."""
    monkeypatch.setattr(store, "_db_path", None)
    store.init(tmp_path / "socbox.db")


def launch(chromium, **_):
    """Start Chrome, or another browser that SOCBOX_TEST_BROWSER names."""
    path = os.environ.get("SOCBOX_TEST_BROWSER")
    return chromium.launch(
        # Chrome would connect to 127.0.0.1 directly otherwise.
        proxy={"server": egress.proxy_url(), "bypass": "<-loopback>"},
        **({"executable_path": path} if path else {"channel": "chrome"}),
    )


@pytest.fixture(scope="module")
def chrome():
    with sync_playwright() as pw:
        try:
            browser = launch(pw.chromium)
        except Exception as exc:
            pytest.skip(f"no browser here: {exc}")
        yield browser
        browser.close()


@pytest.fixture
def serve():
    """Return a function that starts a site and returns its address."""
    servers = []

    def start(handler) -> str:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_port}"

    config = load_config()
    config["ssrf"]["allowlist"] = ["127.0.0.1"]
    egress.configure(config)
    yield start
    egress.configure(load_config())
    for server in servers:
        server.shutdown()
        server.server_close()
