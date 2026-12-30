"""A small web server that plays every practice site, reachable only inside this process."""

from __future__ import annotations

import base64
import collections
import datetime as dt
import http.server
import socketserver
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests.practice.pages import EXTRA, LOGIN_PAGE, PAGES

BY_HOST: dict[str, list[dict]] = collections.defaultdict(list)
for _page in PAGES.values():
    BY_HOST[_page["host"]].append(_page)
HOSTS = sorted(set(BY_HOST) | set(EXTRA))

# host -> what was requested there, such as "GET / browser". A step from another page
# (a click, a sent form, a redirect) ends with "led": nobody opened that address itself.
hits: dict[str, list[str]] = collections.defaultdict(list)
_redirected: collections.Counter[str] = collections.Counter()
_caught_script: set[str] = set()

_PIXEL = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)
_ELSEWHERE = {"Location": "https://www.wikilab-reference.org/"}


class _Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, body=b"", kind="text/html; charset=utf-8", code=200, headers=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            for one in value if isinstance(value, list) else [value]:
                self.send_header(name, one)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()

    def do_GET(self):  # noqa: N802
        host = (self.headers.get("Host") or "").split(":")[0]
        path = self.path.split("?")[0]
        # Phishing kits tell scripts from browsers by the headers that only browsers send.
        browser = any(h in self.headers for h in ("Sec-Fetch-Mode", "Upgrade-Insecure-Requests"))
        if path.endswith((".png", ".ico")):
            return self._send(_PIXEL, "image/png")
        led = "Referer" in self.headers
        if not led and _redirected[f"https://{host}{path}"] > 0:
            _redirected[f"https://{host}{path}"] -= 1
            led = True
        hits[host].append(f"{self.command} {self.path} {'browser' if browser else 'script'}"
                          + (" led" if led else ""))

        for page in BY_HOST.get(host, []):
            if path in page.get("sub", {}):
                return self._send(page["sub"][path])
            if path in page.get("files", {}):
                name = {"Content-Disposition": f"attachment; filename={path[1:]}"}
                return self._send(*page["files"][path], headers=name)
            if path == page["path"].split("?")[0].split("#")[0]:
                return self._answer(page, host, path, browser)
        if path.endswith((".exe", ".msi", ".hta", ".ps1")):
            return self._send(b"MZ practice", "application/octet-stream")
        if host in EXTRA:
            return self._send(EXTRA[host])
        return self._send("<h1>Not found</h1>", code=404)

    def _answer(self, page, host, path, browser):
        if page.get("redirect"):
            _redirected[page["redirect"]] += 1
            return self._send(code=302, headers={"Location": page["redirect"]})
        if page.get("raw"):
            return self._send(*page["raw"])
        body = page["page"]
        if body == "ONCE":
            if sum(f" {self.path} " in hit for hit in hits[host]) > 1:
                return self._send(code=302, headers=_ELSEWHERE)
            body = LOGIN_PAGE
        elif body == "CLOAK":
            if not browser:
                _caught_script.add(host)
            if host in _caught_script:
                return self._send(code=302, headers=_ELSEWHERE)
            body = LOGIN_PAGE
        return self._send(body, headers=page.get("hdr"))


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def handle_error(self, *args):
        pass  # the scanner hangs up in the middle of answers all the time


def start(folder: Path) -> tuple[dict[int, int], Path]:
    """Start the server. Return {public port: real port} and the CA certificate's path."""
    ca_file, chain = _certificates(folder)
    plain, secure = _Server(("127.0.0.1", 0), _Site), _Server(("127.0.0.1", 0), _Site)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain)
    secure.socket = context.wrap_socket(
        secure.socket, server_side=True, do_handshake_on_connect=False,
    )
    for server in (plain, secure):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return {80: plain.server_port, 443: secure.server_port}, ca_file


def _certificates(folder: Path) -> tuple[Path, Path]:
    """Make a CA and one certificate for all hosts."""
    now = dt.datetime.now(dt.timezone.utc)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SOC Box practice CA")])

    def build(subject, public_key):
        return (
            x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(public_key).serial_number(x509.random_serial_number())
            # 60 days old, so that "new certificate" is no hint on any page
            .not_valid_before(now - dt.timedelta(days=60))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
        )

    usage = dict.fromkeys(
        ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
         "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"), False)
    ca = (
        build(ca_name, ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.KeyUsage(**{**usage, "key_cert_sign": True, "crl_sign": True}), True)
        .sign(ca_key, hashes.SHA256())
    )
    site = (
        build(x509.Name([]), key.public_key())
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), True)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    ca_file, chain = folder / "ca.pem", folder / "site.pem"
    ca_file.write_bytes(ca.public_bytes(pem))
    chain.write_bytes(site.public_bytes(pem) + key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca_file, chain


