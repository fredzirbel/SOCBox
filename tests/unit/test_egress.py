"""Tests for the egress proxy: real sockets on this computer, no internet."""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from socbox import egress


class _Site(BaseHTTPRequestHandler):
    """Answers with the request it got. /away redirects to another name."""

    def do_GET(self) -> None:
        self.server.seen.append((self.headers["Host"].split(":")[0], self.path))
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", f"http://internal.test:{self.server.server_port}/admin")
            self.end_headers()
            return
        body = f"{self.path} {self.headers.get('Proxy-Connection')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def site(monkeypatch):
    """A site at public.test and internal.test. Only public.test is allowed."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()

    real = socket.getaddrinfo

    def lookup(host, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        if isinstance(name, str) and name.endswith(".test"):
            host = "127.0.0.1"
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    egress.configure({"ssrf": {"allowlist": ["public.test"]}})
    yield server
    egress.configure({})
    server.shutdown()
    server.server_close()


def _url(site, path: str, host: str = "public.test") -> str:
    return f"http://{host}:{site.server_port}{path}"


def test_an_allowed_site_answers_and_never_sees_the_proxy(site) -> None:
    response = egress.request("GET", _url(site, "/hello?a=1"), timeout=10)
    assert response.text == "/hello?a=1 None"
    assert egress.request("GET", _url(site, "?q"), timeout=10).text.startswith("/?q")


def test_a_private_address_is_refused(site) -> None:
    with pytest.raises(requests.exceptions.ConnectionError):
        egress.request("GET", _url(site, "/", "internal.test"), timeout=10)
    assert site.seen == []


def test_a_redirect_to_a_private_address_is_refused(site) -> None:
    with pytest.raises(requests.exceptions.ConnectionError) as error:
        egress.request("GET", _url(site, "/away"), timeout=10)
    assert "internal.test" in error.value.request.url
    assert site.seen == [("public.test", "/away")]


def test_a_tunnel_to_a_private_address_is_refused(site) -> None:
    with pytest.raises(requests.exceptions.ProxyError, match="403"):
        egress.request("GET", "https://169.254.169.254/latest/meta-data/", timeout=10)


def test_the_guard_can_be_switched_off(site) -> None:
    egress.configure({"ssrf": {"block_private": False}})
    assert egress.request("GET", _url(site, "/", "internal.test"), timeout=10).ok


@pytest.mark.parametrize("address", [
    "10.0.0.5", "127.0.0.1", "169.254.169.254", "100.64.1.2", "::1", "fd00::1",
    "::ffff:192.168.1.1", "0.0.0.0",
])
def test_private_addresses(address: str) -> None:
    egress.configure({})
    assert egress.is_private(address)
    assert egress.allowed_address(address) == ""


def test_one_private_address_is_enough_to_refuse_a_name(monkeypatch) -> None:
    monkeypatch.setattr(egress, "_lookup", lambda host: ["93.184.216.34", "10.0.0.5"])
    assert egress.allowed_address("mixed.test") == ""


def test_ipv4_is_preferred(monkeypatch) -> None:
    monkeypatch.setattr(egress, "_lookup", lambda host: ["2606:4700::1111", "1.1.1.1"])
    assert egress.allowed_address("both.test") == "1.1.1.1"


def test_a_name_that_the_network_blocks_is_looked_up_over_https(monkeypatch) -> None:
    def fails(*args, **kwargs):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fails)
    monkeypatch.setattr(egress, "resolve_via_doh", lambda host: "203.0.114.9")
    assert egress.allowed_address("phish.test") == "203.0.114.9"


def test_a_site_cannot_hold_a_connection_that_the_client_left(monkeypatch) -> None:
    monkeypatch.setattr(egress, "_LAST_ANSWER_TIMEOUT", 0.2)
    egress.configure({"ssrf": {"allowlist": ["127.0.0.1"]}})
    others = set(egress._connections)  # the browser of an earlier test may still have some
    with socket.create_server(("127.0.0.1", 0)) as silent:
        client = egress.TunnelSocket()
        client.connect(silent.getsockname())
        site, _ = silent.accept()
        client.close()
        site.settimeout(5)
        with site:
            assert site.recv(1) == b""  # the client's end
            deadline = time.monotonic() + 5
            while egress._connections - others and time.monotonic() < deadline:
                time.sleep(0.05)
    egress.configure({})
    assert not egress._connections - others
