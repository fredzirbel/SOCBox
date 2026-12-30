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

With ``egress.upstream_proxy`` set, the connections go on through a second proxy, the
one of a VPN. The names are looked up over HTTPS through it too, so the check above
still sees the real address. There is no way around it: if the VPN is down, a
connection fails.

Lookups that fail on the system resolver are repeated over DNS-over-HTTPS,
because many networks refuse to resolve known phishing domains.
"""

from __future__ import annotations

import asyncio
import atexit
import base64
import ipaddress
import logging
import socket
import threading
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

import requests

from socbox.dns_util import is_address, is_public_ip, resolve_via_doh, use_proxy

logger = logging.getLogger(__name__)

_CONNECT_TIMEOUT = 15
_HEADER_TIMEOUT = 30
_LAST_ANSWER_TIMEOUT = 60
_MAX_HEADER_BYTES = 64 * 1024

_lock = threading.Lock()
_proxy_url = ""
# The ``ssrf`` section of the config. Private addresses are blocked by default.
_block_private = True
_allowlist: frozenset[str] = frozenset()
# The proxy of the VPN, or None for the home address
_upstream: SplitResult | None = None
_loop: asyncio.AbstractEventLoop | None = None

# asyncio itself forgets a task that nobody holds, in the middle of its work.
_connections: set[Any] = set()

_Streams = tuple[asyncio.StreamReader, asyncio.StreamWriter]


def parse_upstream(address: str) -> SplitResult | None:
    """Check the ``egress.upstream_proxy`` setting. Returns None if it is empty.

    A setting that can't work raises ValueError. Ignoring it would send the scans
    out from the home address.
    """
    address = str(address or "").strip()
    if not address:
        return None
    parts = urlsplit(address)
    if parts.scheme not in ("socks5", "socks5h", "http") or not parts.hostname or not parts.port:
        raise ValueError(
            "egress.upstream_proxy must look like socks5h://127.0.0.1:1080 or http://host:8080"
        )
    return parts


def configure(config: dict[str, Any]) -> None:
    """Apply the ``ssrf`` and ``egress`` settings of *config* from now on."""
    global _block_private, _allowlist, _upstream
    _upstream = parse_upstream((config.get("egress") or {}).get("upstream_proxy", ""))
    use_proxy(proxy_url() if _upstream else "")
    ssrf = config.get("ssrf", {}) or {}
    _block_private = bool(ssrf.get("block_private", True))
    _allowlist = frozenset(
        str(h).strip().lower() for h in (ssrf.get("allowlist") or [])
    )


def through_vpn() -> bool:
    return _upstream is not None


def route() -> str:
    """Say in words where scans leave from."""
    return "VPN" if _upstream else "home address"


def vpn_problem() -> str:
    """Return why the VPN can't be used right now, or "" if it can (or isn't set)."""
    if _upstream is None:
        return ""
    proxy_url()  # starts the loop
    try:
        asyncio.run_coroutine_threadsafe(
            _try_upstream(), _loop,  # type: ignore[arg-type]
        ).result(_CONNECT_TIMEOUT + 5)
    except Exception as exc:
        logger.warning("The VPN proxy can't be used: %s", exc)
        return (
            "The VPN proxy (egress.upstream_proxy) doesn't answer, so SOC Box opened nothing. "
            "Start the VPN and scan again."
        )
    return ""


class TunnelSocket(socket.socket):
    """A socket whose ``connect`` takes the proxy, for checks that need a raw connection."""

    def connect(self, address: Any) -> None:
        host, port = address[:2]
        super().connect(("127.0.0.1", urlsplit(proxy_url()).port or 0))
        name = f"[{host}]" if ":" in host else host.encode("idna").decode()
        self.sendall(f"CONNECT {name}:{port} HTTP/1.1\r\n\r\n".encode())
        answer = b""
        # Byte by byte: what follows belongs to the site.
        while not answer.endswith(b"\r\n\r\n") and len(answer) < 200:
            byte = self.recv(1)
            if not byte:
                break
            answer += byte
        if b" 200 " not in answer:
            raise ConnectionRefusedError(f"No connection to {host}")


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
    if is_address(host):
        return [host]
    if _upstream:
        found = resolve_via_doh(host)
        return [found] if found else []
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
        global _loop
        _loop = asyncio.get_running_loop()
        atexit.register(_stop, _loop, asyncio.current_task(), threading.current_thread())
        server = await asyncio.start_server(
            _handle, "127.0.0.1", 0, limit=_MAX_HEADER_BYTES,
        )
        address.append(server.sockets[0].getsockname()[1])
        started.set()
        try:
            await server.serve_forever()
        finally:
            server.close()

    try:
        asyncio.run(main())
    except asyncio.CancelledError:
        pass


def _stop(loop: asyncio.AbstractEventLoop, task: Any, thread: threading.Thread) -> None:
    """End open connections in order when the program ends."""
    try:
        loop.call_soon_threadsafe(task.cancel)
        thread.join(3)
    except RuntimeError:  # it is over already
        pass


async def _dial(address: str, port: int) -> _Streams:
    """Connect to a checked address: directly, or only through the VPN's proxy."""
    if _upstream is None:
        return await asyncio.open_connection(address, port)
    reader, writer = await _greet(_upstream)
    try:
        if _upstream.scheme == "http":
            await _http_connect(reader, writer, _upstream, address, port)
        else:
            await _socks_connect(reader, writer, address, port)
    except BaseException:
        writer.close()
        raise
    return reader, writer


async def _try_upstream() -> None:
    if _upstream is not None:
        _, writer = await asyncio.wait_for(_greet(_upstream), _CONNECT_TIMEOUT)
        writer.close()


async def _greet(proxy: SplitResult) -> _Streams:
    """Open a connection to the VPN's proxy and, for SOCKS5, sign in (RFC 1928 and 1929)."""
    reader, writer = await asyncio.open_connection(proxy.hostname, proxy.port)
    if proxy.scheme == "http":
        return reader, writer
    try:
        writer.write(b"\x05\x02\x00\x02" if proxy.username else b"\x05\x01\x00")
        version, method = await reader.readexactly(2)
        if version != 5 or method not in (0, 2):
            raise ConnectionError("the proxy refused the sign-in method")
        if method == 2:
            name, password = _credentials(proxy)
            writer.write(b"\x01" + bytes([len(name)]) + name + bytes([len(password)]) + password)
            if (await reader.readexactly(2))[1] != 0:
                raise ConnectionError("the proxy refused the user name or password")
    except BaseException:
        writer.close()
        raise
    return reader, writer


def _credentials(proxy: SplitResult) -> tuple[bytes, bytes]:
    return unquote(proxy.username or "").encode(), unquote(proxy.password or "").encode()


async def _socks_connect(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, address: str, port: int,
) -> None:
    ip = ipaddress.ip_address(address)
    writer.write(
        b"\x05\x01\x00" + (b"\x01" if ip.version == 4 else b"\x04")
        + ip.packed + port.to_bytes(2, "big")
    )
    _, code, _, kind = await reader.readexactly(4)
    if code != 0:
        raise ConnectionError(f"the VPN's proxy could not connect (code {code})")
    # The proxy's own address, which nobody needs
    size = {1: 4, 4: 16}.get(kind) or (await reader.readexactly(1))[0]
    await reader.readexactly(size + 2)


async def _http_connect(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, proxy: SplitResult,
    address: str, port: int,
) -> None:
    target = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if proxy.username:
        login = base64.b64encode(b":".join(_credentials(proxy))).decode()
        lines.append(f"Proxy-Authorization: Basic {login}")
    writer.write("\r\n".join([*lines, "", ""]).encode())
    answer = await reader.readuntil(b"\r\n\r\n")
    if answer.split(b" ", 2)[1:2] != [b"200"]:
        raise ConnectionError("the VPN's proxy could not connect")


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Serve one client connection: check the target, then pass bytes both ways."""
    upstream: asyncio.StreamWriter | None = None
    task = asyncio.current_task()
    _connections.add(task)
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _HEADER_TIMEOUT)
        request_line, _, headers = head.partition(b"\r\n")
        method, target, version = request_line.decode("latin-1").split(" ", 2)
        tunnel = method == "CONNECT"
        parts = urlsplit(f"//{target}" if tunnel else target)
        host = parts.hostname or ""
        port = parts.port or (443 if tunnel else 80)

        # An address needs no lookup, so no thread. The lookups of the VPN mode come
        # through here themselves and must not wait for a free one.
        address = allowed_address(host) if is_address(host) else (
            await asyncio.to_thread(allowed_address, host)
        )
        if not address:
            # A tunnel gets a clear refusal. A plain request gets no answer at
            # all, so that nobody mistakes the proxy's answer for the site's.
            if tunnel:
                writer.write(b"HTTP/1.1 403 Blocked by SOC Box\r\n\r\n")
                await writer.drain()
            return

        site, upstream = await asyncio.wait_for(
            _dial(address, port), _CONNECT_TIMEOUT,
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
        await _relay(
            asyncio.create_task(_pipe(reader, upstream)),
            asyncio.create_task(_pipe(site, writer, close=True)),
        )
    # RuntimeError: the program is closing down
    except (OSError, ValueError, RuntimeError, asyncio.IncompleteReadError,
            asyncio.LimitOverrunError, asyncio.TimeoutError) as exc:
        logger.debug("Egress connection ended: %s", exc)
    finally:
        _connections.discard(task)
        for end in (upstream, writer):
            if end is not None:
                end.close()


async def _relay(up: asyncio.Task, down: asyncio.Task) -> None:
    """Wait for the end of a connection. A site can't hold it open after the client left."""
    try:
        await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
        if not down.done():
            await asyncio.wait({down}, timeout=_LAST_ANSWER_TIMEOUT)
    finally:
        up.cancel()
        down.cancel()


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
