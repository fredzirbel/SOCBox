"""Test how the result of an async scan is sent to the caller or the admin."""

from __future__ import annotations

import json
import socket

import pytest
import responses

from socbox import egress
from socbox.config import load_config
from socbox.web import app as webapp


@pytest.fixture
def admin_hook(monkeypatch):
    monkeypatch.setitem(webapp._config, "notifications", {"webhook_url": "http://cb.test/hook"})


@responses.activate
def test_the_admins_webhook_gets_the_result_directly(admin_hook) -> None:
    responses.add(responses.POST, "http://cb.test/hook", json={"ok": True}, status=200)
    webapp._post_result("", {"job_id": "x", "verdict": "Safe"})
    assert len(responses.calls) == 1
    assert egress.proxy_url() not in responses.calls[0].request.req_kwargs["proxies"].values()
    body = json.loads(responses.calls[0].request.body)
    assert body["job_id"] == "x"
    assert body["verdict"] == "Safe"


@responses.activate
def test_errors_and_a_missing_address_are_no_problem(admin_hook, monkeypatch) -> None:
    webapp._post_result("", {"job_id": "y"})  # nobody answers there
    monkeypatch.setitem(webapp._config, "notifications", {})
    webapp._post_result("", {"job_id": "y"})
    assert len(responses.calls) == 1


@pytest.mark.parametrize("allowed", [False, True])
def test_a_callback_is_checked_when_it_is_sent(monkeypatch, allowed) -> None:
    """DNS rebinding: the name was public when the request was checked."""
    config = load_config()
    config["ssrf"]["allowlist"] = ["rebind.test"] if allowed else []
    egress.configure(config)
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(0.5)
        port = server.getsockname()[1]
        monkeypatch.setattr(egress, "_lookup", lambda host: ["127.0.0.1"])
        monkeypatch.setitem(webapp._config, "notifications", {"webhook_timeout": 0.3})
        webapp._post_result(f"http://rebind.test:{port}/hook", {"job_id": "z"})
        if allowed:
            assert server.accept()[0].recv(4) == b"POST"
        else:
            with pytest.raises(TimeoutError):
                server.accept()
    egress.configure(load_config())
