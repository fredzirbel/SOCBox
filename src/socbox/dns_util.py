"""DNS resolution utilities for SOC Box.

Provides fallback DNS resolution via public DNS-over-HTTPS (DoH) when the
system resolver blocks known-phishing domains.  Many ISP / router-level DNS
resolvers silently drop queries for domains on blocklists, causing
``ERR_NAME_NOT_RESOLVED`` in headless Chromium even though the domain is
still live.

``socbox.egress`` uses the fallback for every connection to a scanned site, so
the browser and the ``requests`` calls reach the same address.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import time
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

# Set while scans go through a VPN: the proxy that every lookup has to take.
# See use_proxy().
_proxy = ""
_known: dict[str, tuple[float, str]] = {}  # host -> (until when, address)
_KEEP = 60  # seconds


def use_proxy(proxy: str) -> None:
    """Look names up over HTTPS through *proxy* only. "" = the normal way."""
    global _proxy
    if proxy != _proxy:
        _proxy = proxy
        _known.clear()


def is_public_ip(ip: str) -> bool:
    """Return True if *ip* is a routable public address.

    Used to keep the DoH fallback from ever handing back a private, loopback,
    link-local (incl. cloud metadata 169.254.169.254), multicast, reserved, or
    unspecified address - an SSRF bypass, since a public domain could carry an
    internal A record that the system resolver refuses but public DoH returns.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    # is_global also leaves out 100.64.0.0/10, which Tailscale and carriers use.
    return addr.is_global and not addr.is_multicast and not addr.is_reserved


def is_address(host: str) -> bool:
    """Is this an IP address, not a name?"""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def doh_answers(hostname: str, kind: str) -> list[str] | None:
    """Ask public DNS-over-HTTPS for the *kind* records ("A", "MX", ...) of a name.

    Returns None if no server answered.
    """
    # Through the VPN the servers are named by address: looking up their names
    # would need the DNS that this replaces. Their certificates cover both.
    cloudflare, google = ("1.1.1.1", "8.8.8.8") if _proxy else ("cloudflare-dns.com", "dns.google")
    number = {"A": 1, "MX": 15, "AAAA": 28}[kind]
    for server in (f"https://{cloudflare}/dns-query", f"https://{google}/resolve"):
        try:
            resp = requests.get(
                server,
                params={"name": hostname, "type": kind},
                headers={"Accept": "application/dns-json"},
                timeout=5,
                **({"proxies": {"https": _proxy}} if _proxy else {}),
            )
            if resp.status_code != 200:
                continue
            data = resp.json()
            # 0 = found, 3 = there is no such name
            if data.get("Status", 0) in (0, 3):
                return [str(a["data"]) for a in data.get("Answer", []) if a.get("type") == number]
        except Exception as exc:
            logger.debug("DoH %s failed for %s: %s", server, hostname, exc)
    return None


def resolve_via_doh(hostname: str) -> str:
    """Resolve *hostname* over HTTPS, past a local resolver that refuses to.

    Returns:
        A public address, or "" if there is none. A name with a private address
        is refused altogether.
    """
    if not hostname:
        return ""
    until, address = _known.get(hostname, (0.0, ""))
    if time.monotonic() < until:
        return address
    addresses = doh_answers(hostname, "A") or doh_answers(hostname, "AAAA") or []
    if not addresses:
        logger.warning("All DNS resolution methods failed for %s", hostname)
        return ""
    if not all(is_public_ip(a) for a in addresses):
        logger.warning("DoH returned a non-public address for %s - refusing", hostname)
        return ""
    if _proxy:  # a page needs many connections to the same few hosts
        if len(_known) > 1000:
            _known.clear()
        _known[hostname] = (time.monotonic() + _KEEP, addresses[0])
    return addresses[0]


def resolve_host(hostname: str) -> str:
    """Resolve a bare *hostname* to an IPv4 address.

    Tries the system resolver first, then falls back to public DoH. While scans
    go through a VPN, it only asks DoH, through the VPN.

    Args:
        hostname: A bare hostname (e.g. ``example.com``).

    Returns:
        The resolved IPv4 address, or an empty string on failure.
    """
    if not hostname:
        return ""
    if _proxy:
        return hostname if is_address(hostname) else resolve_via_doh(hostname)

    try:
        ip = socket.gethostbyname(hostname)
        logger.debug("System DNS resolved %s -> %s", hostname, ip)
        return ip
    except (socket.gaierror, OSError):
        logger.debug("System DNS failed for %s, trying DoH fallback", hostname)

    return resolve_via_doh(hostname)


def resolve_hostname(url: str) -> str:
    """Resolve the hostname in *url* to an IPv4 address.

    Tries the system resolver first, then falls back to Cloudflare and
    Google public DoH endpoints.

    Args:
        url: A full URL (e.g. ``https://example.com/path``).

    Returns:
        The resolved IPv4 address, or an empty string on failure.
    """
    return resolve_host(urlparse(url).hostname or "")
