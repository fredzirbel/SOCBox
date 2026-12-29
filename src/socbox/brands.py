"""Which brands SOC Box knows, how they write their names, and which hosts are theirs."""

from __future__ import annotations

import unicodedata
from typing import Any

import tldextract


def plain(text: str) -> str:
    """Lowercase, and without accents: "K\u00daC\u00d4IN" reads as "kucoin"."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def unmask(name: str) -> str:
    """Map characters that look alike to one form, so that "robiox" equals "roblox"."""
    name = plain(name).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return name.translate(str.maketrans("i1|05", "lllos"))


def brand_names(brand_fqdn: str, config: dict[str, Any]) -> tuple[str, list[str]]:
    """Return the brand's domain name and how it is written, main name first."""
    key = tldextract.extract(brand_fqdn).domain.lower()
    names = (config.get("brand_names", {}) or {}).get(key, key.capitalize())
    return key, [names] if isinstance(names, str) else list(names)


def owned_by_brand(hostname: str, config: dict[str, Any]) -> bool:
    """Does a known brand own this host? The name alone is no proof (paypal.com.pt)."""
    site = tldextract.extract(hostname)
    domain = site.registered_domain.lower()
    if not domain or on_free_host(hostname, config):
        return False
    for brand_fqdn in config.get("brands", []):
        key = tldextract.extract(brand_fqdn).domain.lower()
        if domain == brand_fqdn.lower() or domain in (
            (config.get("brand_domains", {}) or {}).get(key, [])
        ):
            return True
        if site.domain.lower() == key and key in (config.get("brands_worldwide", []) or []):
            return True
    return False


def on_free_host(hostname: str, config: dict[str, Any]) -> bool:
    """Can anybody publish under this name within minutes?"""
    return any(hostname.endswith("." + host) for host in config.get("free_hosts", []) or [])
