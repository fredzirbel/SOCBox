"""The one way out: every request to a scanned site goes through this proxy.

A scanned page decides where it sends the scanner next, through redirects,
images, scripts and forms. Checking only the first URL would let it point the
scanner at a router or a cloud metadata service. So the browser and the
``requests`` calls both use this small proxy on 127.0.0.1. For every
connection it looks up the name, refuses private addresses, and connects to
exactly the address that it checked. Because the check and the connection use
the same address, a name that changes in between (DNS rebinding) gets nowhere.

The proxy never looks inside HTTPS. It passes the bytes on, so the site still
sees the browser's own TLS handshake.

Lookups that fail on the system resolver are repeated over DNS-over-HTTPS,
because many networks refuse to resolve known phishing domains.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import threading
from typing import Any
from urllib.parse import urlsplit

import requests

from socbox.dns_util import is_public_ip, resolve_via_doh

logger = logging.getLogger(__name__)

_CONNECT_TIMEOUT = 15
_HEADER_TIMEOUT = 30
_MAX_HEADER_BYTES = 64 * 1024

_lock = threading.Lock()
_proxy_url = ""
# The ``ssrf`` section of the config. Private addresses are blocked by default.
_block_private = True
_allowlist: frozenset[str] = frozenset()


def configure(config: dict[str, Any]) -> None:
    """Apply the ``ssrf`` settings of *config* to all connections from now on."""
    global _block_private, _allowlist
    ssrf = config.get("ssrf", {}) or {}
    _block_private = bool(ssrf.get("block_private", True))
    _allowlist = frozenset(
        str(h).strip().lower() for h in (ssrf.get("allowlist") or [])
    )


def proxy_url() -> str:
    """Return the proxy's address, starting it on first use."""
    global _proxy_url
    with _lock:
        if not _proxy_url:
            started = threading.Event()
            address: list[int] = []
            threading.Thread(
                target=_serve, args=(address, started), name="socbox-egress", daemon=True,
            ).start()
            if not started.wait(10) or not address:
                raise RuntimeError("The egress proxy did not start")
            _proxy_url = f"http://127.0.0.1:{address[0]}"
    return _proxy_url


def request(
    method: str, url: str, *, session: requests.Session | None = None, **kwargs: Any,
) -> requests.Response:
    """``requests.request`` for a scanned URL. Redirects take the proxy as well."""
    proxy = proxy_url()
    requester = session.request if session is not None else requests.request
    return requester(method, url, proxies={"http": proxy, "https": proxy}, **kwargs)


def allowed_address(host: str) -> str:
    """Return the address to connect to for *host*, or "" if there is none."""
    addresses = _lookup(host)
    if not addresses:
        return ""
    if _refused(host, addresses):
        logger.warning("Refused a connection to %s (%s): not public", host, addresses[0])
        return ""
    # Prefer IPv4: containers often have no working IPv6 route.
    return min(addresses, key=lambda a: ipaddress.ip_address(a).version)


def is_private(host: str) -> bool:
    """Return True if *host* exists but connections to it are refused."""
    addresses = _lookup(host) if host else []
    return bool(addresses) and _refused(host, addresses)


def _lookup(host: str) -> list[str]:
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return [str(entry[4][0]).split("%")[0] for entry in found]
    except (OSError, UnicodeError):
        fallback = resolve_via_doh(host)
        return [fallback] if fallback else []


def _refused(host: str, addresses: list[str]) -> bool:
    """A name is refused as soon as one of its addresses is private."""
    if not _block_private or host.lower() in _allowlist:
        return False
    return not all(is_public_ip(address) for address in addresses)


def _serve(address: list[int], started: threading.Event) -> None:
    async def main() -> None:
        server = await asyncio.start_server(
            _handle, "127.0.0.1", 0, limit=_MAX_HEADER_BYTES,
        )
        address.append(server.sockets[0].getsockname()[1])
        started.set()
        async with server:
            await server.serve_forever()

    asyncio.run(main())


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Serve one client connection: check the target, then pass bytes both ways."""
    upstream: asyncio.StreamWriter | None = None
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _HEADER_TIMEOUT)
        request_line, _, headers = head.partition(b"\r\n")
        method, target, version = request_line.decode("latin-1").split(" ", 2)
        tunnel = method == "CONNECT"
        parts = urlsplit(f"//{target}" if tunnel else target)
        host = parts.hostname or ""
        port = parts.port or (443 if tunnel else 80)

        address = await asyncio.to_thread(allowed_address, host)
        if not address:
            # A tunnel gets a clear refusal. A plain request gets no answer at
            # all, so that nobody mistakes the proxy's answer for the site's.
            if tunnel:
                writer.write(b"HTTP/1.1 403 Blocked by SOC Box\r\n\r\n")
                await writer.drain()
            return

        site, upstream = await asyncio.wait_for(
            asyncio.open_connection(address, port), _CONNECT_TIMEOUT,
        )
        if tunnel:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
        else:
            path = target.split("://", 1)[1]
            path = path[len(path.split("/", 1)[0].split("?", 1)[0]):] or "/"
            if path.startswith("?"):
                path = "/" + path
            # One request per connection, so the next one is checked again.
            kept = [
                line for line in headers.split(b"\r\n")
                if line and not line.lower().startswith((b"proxy-", b"connection:"))
            ]
            upstream.write(
                f"{method} {path} {version}\r\n".encode("latin-1")
                + b"\r\n".join(kept) + b"\r\nConnection: close\r\n\r\n"
            )
            await upstream.drain()
        await asyncio.gather(_pipe(reader, upstream), _pipe(site, writer, close=True))
    # RuntimeError: the program is closing down
    except (OSError, ValueError, RuntimeError, asyncio.IncompleteReadError,
            asyncio.LimitOverrunError, asyncio.TimeoutError) as exc:
        logger.debug("Egress connection ended: %s", exc)
    finally:
        for end in (upstream, writer):
            if end is not None:
                end.close()


async def _pipe(
    source: asyncio.StreamReader, sink: asyncio.StreamWriter, *, close: bool = False,
) -> None:
    """Copy bytes until *source* ends. With *close*, also hang up on the client."""
    try:
        while data := await source.read(65536):
            sink.write(data)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()
    except OSError:
        pass
    finally:
        if close:
            sink.close()
