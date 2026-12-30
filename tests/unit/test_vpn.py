"""Scans through a VPN's proxy: everything takes it, and nothing goes out when it is down."""

from __future__ import annotations

import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from socbox import dns_util, egress, scanner
from socbox.analyzers.whois_dns import WhoisDNSAnalyzer
from socbox.config import load_config
from socbox.models import RiskCategory
from socbox.netguard import target_block_reason
from socbox.visit import Visit

ADDRESS = "93.184.216.34"


class _Site(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"hello {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


class _Proxy(socketserver.StreamRequestHandler):
    """A SOCKS5 or HTTP CONNECT proxy that leads every address to the test site."""

    def handle(self) -> None:
        target = self._http() if self.server.kind == "http" else self._socks()
        if not target:
            return
        self.server.seen.append(target)
        with socket.create_connection(self.server.site) as site:
            back = threading.Thread(target=self._copy, args=(site, self.connection))
            back.start()
            self._copy(self.connection, site)
            back.join()

    @staticmethod
    def _copy(source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _socks(self) -> tuple[str, int] | None:
        methods = self.rfile.read(self.rfile.read(2)[1])
        if self.server.login:
            self.wfile.write(b"\x05\x02" if 2 in methods else b"\x05\xff")
            if 2 not in methods:
                return None
            name = self.rfile.read(self.rfile.read(2)[1]).decode()
            word = self.rfile.read(self.rfile.read(1)[0]).decode()
            self.wfile.write(b"\x01" + (b"\0" if f"{name}:{word}" == self.server.login else b"\1"))
            if f"{name}:{word}" != self.server.login:
                return None
        else:
            self.wfile.write(b"\x05\x00")
        request = self.rfile.read(4)
        if not request:  # only a test whether the proxy is there
            return None
        kind = request[3]
        assert kind in (1, 4), "names must not reach the proxy unchecked"
        family = socket.AF_INET if kind == 1 else socket.AF_INET6
        host = socket.inet_ntop(family, self.rfile.read(4 if kind == 1 else 16))
        port = int.from_bytes(self.rfile.read(2), "big")
        self.wfile.write(b"\x05\x00\x00\x01" + b"\0" * 6)
        return host, port

    def _http(self) -> tuple[str, int]:
        method, target, _ = self.rfile.readline().decode().split()
        while self.rfile.readline().strip():
            pass
        assert method == "CONNECT"
        self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
        host, _, port = target.rpartition(":")
        return host.strip("[]"), int(port)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


@pytest.fixture
def vpn(monkeypatch):
    """Return a function that starts a proxy of a kind and points SOC Box at it."""
    site = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    servers = [site]
    threading.Thread(target=site.serve_forever, daemon=True).start()

    def no_lookup(host, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        assert name in (None, "127.0.0.1", "localhost"), f"{name} was looked up from home"
        return real(host, *args, **kwargs)

    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", no_lookup)
    monkeypatch.setattr(socket, "gethostbyname", no_lookup)
    answers = {"evil.com": [ADDRESS], "inside.evil.com": ["10.0.0.5"], "six.com": ["2606:4700::1"]}

    def doh(name, kind):
        found = answers.get(name, [])
        return [a for a in found if (":" in a) == (kind == "AAAA")] if kind != "MX" else []

    monkeypatch.setattr(dns_util, "doh_answers", doh)

    def start(kind: str = "socks5h", login: str = "", used: str | None = None) -> _Server:
        proxy = _Server(("127.0.0.1", 0), _Proxy)
        proxy.kind, proxy.login, proxy.site, proxy.seen = kind, login, site.server_address, []
        servers.append(proxy)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        used = login if used is None else used
        at = f"{used}@" if used else ""
        egress.configure({"egress": {
            "upstream_proxy": f"{kind}://{at}127.0.0.1:{proxy.server_address[1]}"}})
        return proxy

    yield start
    egress.configure({})
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("kind", ["socks5h", "socks5", "http"])
def test_a_scan_leaves_through_the_vpn(vpn, kind: str) -> None:
    proxy = vpn(kind)
    assert egress.route() == "VPN"
    assert egress.vpn_problem() == ""
    assert egress.request("GET", "http://evil.com/a?b", timeout=10).text == "hello /a?b"
    assert egress.request("GET", "http://six.com/", timeout=10).ok
    assert (ADDRESS, 80) in proxy.seen
    assert ("2606:4700::1", 80) in proxy.seen


def test_raw_connections_take_the_vpn_too(vpn) -> None:
    proxy = vpn()
    with egress.TunnelSocket() as sock:
        sock.settimeout(10)
        sock.connect(("evil.com", 43))
        sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        assert sock.recv(100).startswith(b"HTTP/1.0 200")
    assert proxy.seen == [(ADDRESS, 43)]


def test_private_addresses_stay_blocked(vpn) -> None:
    proxy = vpn()
    for host in ("inside.evil.com", "10.0.0.5", "127.0.0.1", "169.254.169.254", "2130706433"):
        with pytest.raises(requests.exceptions.ConnectionError):
            egress.request("GET", f"http://{host}/", timeout=10)
        with pytest.raises(OSError), egress.TunnelSocket() as sock:
            sock.connect((host, 443))
    assert proxy.seen == []
    assert "non-public" in target_block_reason("http://10.0.0.5/")


def test_sign_in_to_the_proxy(vpn) -> None:
    vpn(login="me:p@ss", used="me:p%40ss")
    assert egress.vpn_problem() == ""
    assert egress.request("GET", "http://evil.com/", timeout=10).ok
    for wrong in ("me:wrong", ""):
        vpn(login="me:p@ss", used=wrong)
        assert "doesn't answer" in egress.vpn_problem()


def test_nothing_goes_out_when_the_vpn_is_down(vpn, monkeypatch) -> None:
    config = load_config()
    config["egress"] = {"upstream_proxy": "socks5h://127.0.0.1:9"}
    config["api_keys"] = {"virustotal": "key"}
    egress.configure(config)
    with pytest.raises(requests.exceptions.ConnectionError):
        egress.request("GET", "http://evil.com/", timeout=10)

    def never(*args, **kwargs):
        raise AssertionError("the link was opened")

    monkeypatch.setattr(scanner, "open_link", never)
    monkeypatch.setattr(scanner, "_get_browser", never)
    report = scanner.scan_url("https://evil.com/", config)
    assert report.risk_category is RiskCategory.COULD_NOT_CHECK
    assert "VPN proxy" in report.recommendation


def test_dns_records_come_through_the_vpn(vpn, monkeypatch) -> None:
    def never(*args, **kwargs):
        raise AssertionError("asked the home resolver")

    monkeypatch.setattr("dns.resolver.resolve", never)
    vpn()
    monkeypatch.setattr("socbox.analyzers.whois_dns.doh_answers", dns_util.doh_answers)
    found = [f.description for f in WhoisDNSAnalyzer()._check_dns("evil.com", "evil.com")]
    assert found == ["Domain has no MX records (no email infrastructure)"]


@pytest.mark.parametrize("address", [
    "127.0.0.1:1080", "socks4://a:1", "https://a:1", "socks5h://a", "nonsense", "http://a:99999",
])
def test_a_broken_setting_is_an_error(address: str, monkeypatch) -> None:
    monkeypatch.setenv("SOCBOX_UPSTREAM_PROXY", address)
    with pytest.raises(ValueError):
        load_config()


def test_without_a_browser_the_report_says_so(monkeypatch) -> None:
    from socbox import visit

    monkeypatch.setattr(egress, "request", lambda *a, **k: (_ for _ in ()).throw(OSError("no")))
    monkeypatch.setattr(egress, "is_private", lambda host: False)
    seen: Visit = visit.open_link("https://a.com/", load_config(), None)
    seen.clean_up()
    assert "could not start its browser" in seen.problem
