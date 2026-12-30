"""OSINT link generator for SOC Box scan reports."""

from __future__ import annotations

from urllib.parse import quote, urlsplit

import tldextract

from socbox.feeds.virustotal import vt_url_id


def site_domain(url: str) -> str:
    """Return the registered domain of *url*, or the host itself for an IP address."""
    return tldextract.extract(url).registered_domain or urlsplit(url).hostname or ""


def lookup_link(kind: str, value: str) -> str:
    """Return the VirusTotal page of an indicator, or "" if there is none."""
    page = {"domain": "domain", "host": "domain", "ip": "ip-address",
            "resolved ip": "ip-address", "sha256": "file"}.get(kind)
    return f"https://www.virustotal.com/gui/{page}/{quote(value, safe='')}" if page else ""


def vt_url_link(url: str) -> str:
    """Return the VirusTotal page of an address."""
    return f"https://www.virustotal.com/gui/url/{vt_url_id(url)}"


def generate_osint_links(
    url: str,
    domain: str,
    ip: str = "",
    redirect_chain: list[str] | None = None,
) -> list[dict[str, str]]:
    """Build clickable OSINT links for external threat-intel tools.

    Args:
        url: The full URL that was scanned.
        domain: The extracted domain (e.g. "example.com").
        ip: The resolved IP address, if available.
        redirect_chain: Optional list of redirect hop URLs.

    Returns:
        A list of dicts with keys: name, url, icon_class, description.
    """
    encoded_url = quote(url, safe="")

    links: list[dict[str, str]] = [
        {
            "name": "VirusTotal (URL)",
            "url": vt_url_link(url),
            "icon_class": "vt",
            "description": "Multi-engine URL scan results",
        },
        {
            "name": "VirusTotal (Domain)",
            "url": lookup_link("domain", domain),
            "icon_class": "vt",
            "description": "Domain reputation and history",
        },
        {
            "name": "Google Transparency",
            "url": f"https://transparencyreport.google.com/safe-browsing/search?url={encoded_url}",
            "icon_class": "google",
            "description": "Google Safe Browsing transparency report",
        },
        {
            "name": "who.is",
            "url": f"https://who.is/whois/{domain}",
            "icon_class": "whois",
            "description": "WHOIS registration lookup",
        },
        {
            "name": "URLScan.io",
            "url": f"https://urlscan.io/search/#{encoded_url}",
            "icon_class": "urlscan",
            "description": "Live site scan and analysis",
        },
    ]

    # IP-specific links - only included when an IP is available
    if ip:
        links.insert(
            2,
            {
                "name": "AbuseIPDB",
                "url": f"https://www.abuseipdb.com/check/{ip}",
                "icon_class": "abuseipdb",
                "description": "IP abuse confidence score",
            },
        )

    # Redirect chain OSINT - add VirusTotal links for each redirect hop
    # that differs from the primary scanned URL.
    if redirect_chain:
        seen_urls: set[str] = {url.rstrip("/")}
        seen_domains: set[str] = {domain.lower()}

        for hop in redirect_chain:
            hop_normalised = hop.rstrip("/")
            hop_domain = site_domain(hop)

            # Add VT URL link for each unique redirect hop
            if hop_normalised not in seen_urls:
                seen_urls.add(hop_normalised)
                links.append({
                    "name": "VirusTotal (Redirect URL)",
                    "url": vt_url_link(hop),
                    "icon_class": "vt",
                    "description": f"Redirect: {hop_domain}",
                })

            # Add VT domain link for each unique redirect domain
            if hop_domain.lower() not in seen_domains and hop_domain:
                seen_domains.add(hop_domain.lower())
                links.append({
                    "name": "VirusTotal (Redirect Domain)",
                    "url": lookup_link("domain", hop_domain),
                    "icon_class": "vt",
                    "description": f"Redirect domain: {hop_domain}",
                })

    return links
