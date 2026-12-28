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
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)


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


def resolve_via_doh(hostname: str) -> str:
    """Resolve *hostname* to an IPv4 address using public DoH endpoints.

    Queries Cloudflare then Google DNS-over-HTTPS, bypassing the system
    resolver entirely.  This is the fallback path for hosts the local
    resolver cannot (or refuses to) resolve.

    Args:
        hostname: A bare hostname (e.g. ``example.com``).

    Returns:
        The first A record found, or an empty string on failure.
    """
    if not hostname:
        return ""

    doh_servers = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
    ]

    for server in doh_servers:
        try:
            resp = requests.get(
                server,
                params={"name": hostname, "type": "A"},
                headers={"Accept": "application/dns-json"},
                timeout=5,
            )
            if resp.status_code != 200:
                continue

            data = resp.json()
            for answer in data.get("Answer", []):
                if answer.get("type") == 1:  # A record
                    ip = answer.get("data", "")
                    if not ip:
                        continue
                    # SSRF guard: never return an internal address from DoH.
                    if not is_public_ip(ip):
                        logger.warning(
                            "DoH (%s) returned non-public IP %s for %s - refusing",
                            server, ip, hostname,
                        )
                        return ""
                    logger.info("DoH (%s) resolved %s -> %s", server, hostname, ip)
                    return ip
        except Exception as exc:
            logger.debug("DoH %s failed for %s: %s", server, hostname, exc)

    logger.warning("All DNS resolution methods failed for %s", hostname)
    return ""


def resolve_host(hostname: str) -> str:
    """Resolve a bare *hostname* to an IPv4 address.

    Tries the system resolver first, then falls back to public DoH.

    Args:
        hostname: A bare hostname (e.g. ``example.com``).

    Returns:
        The resolved IPv4 address, or an empty string on failure.
    """
    if not hostname:
        return ""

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
