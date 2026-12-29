"""Standalone KQL (Microsoft Advanced Hunting) generator for SOC Box.

Turns a set of indicators (IP / domain / URL / file hash / email) into
ready-to-paste Microsoft Defender XDR + Sentinel Advanced Hunting queries via
deterministic templates - not tied to a scan, so analysts can pivot on any IOC.

The queries of a scan live in ``socbox.web.escalation``. This tool uses the same
builders, which escape every value.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import tldextract

from socbox.web.escalation import (
    LOOKBACK,
    connections,
    email_delivery,
    email_from,
    file_execution,
    file_on_disk,
    kql,
    kql_list,
    url_clicks,
)

_HEX_RE = re.compile(r"^[A-Fa-f0-9]+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# The indicator buckets we classify into, in stable display order.
_TYPES = ("ips", "domains", "urls", "sha256", "sha1", "md5", "emails")


def _clean_token(tok: str) -> str:
    """Refang a token and strip wrapping punctuation."""
    t = (tok or "").strip().strip("<>()[]{}\"',;")
    t = (
        t.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
        .replace("[at]", "@").replace("(at)", "@")
        .replace("hxxps://", "https://").replace("hxxp://", "http://")
    )
    return t


def classify_indicators(text: str) -> dict[str, list[str]]:
    """Split a blob into typed, deduplicated indicator buckets.

    Args:
        text: Free-form text containing indicators (comma / whitespace / newline
            separated; defanged IOCs are refanged).

    Returns:
        Dict keyed by ``_TYPES`` with each list first-seen-ordered and unique.
    """
    buckets: dict[str, list[str]] = {t: [] for t in _TYPES}
    seen: dict[str, set[str]] = {t: set() for t in _TYPES}

    def add(kind: str, value: str) -> None:
        if value and value not in seen[kind]:
            seen[kind].add(value)
            buckets[kind].append(value)

    for raw in re.split(r"[\s,;]+", text or ""):
        tok = _clean_token(raw)
        if not tok:
            continue

        low = tok.lower()
        # Hashes first (unambiguous by length + hex).
        if _HEX_RE.match(tok):
            if len(tok) == 64:
                add("sha256", low)
                continue
            if len(tok) == 40:
                add("sha1", low)
                continue
            if len(tok) == 32:
                add("md5", low)
                continue

        # IP literal.
        try:
            ipaddress.ip_address(tok)
            add("ips", tok)
            continue
        except ValueError:
            pass

        # URL → keep the URL and also its registered domain.
        if "://" in tok or low.startswith(("http:", "https:")):
            add("urls", tok)
            ext = tldextract.extract(tok)
            if ext.suffix:
                add("domains", f"{ext.domain}.{ext.suffix}".lower())
            continue

        # Email / UPN.
        if _EMAIL_RE.match(tok):
            add("emails", low)
            continue

        # Bare domain (has a valid public suffix).
        ext = tldextract.extract(tok)
        if ext.domain and ext.suffix:
            add("domains", f"{ext.domain}.{ext.suffix}".lower())

    return buckets


def generate(indicators: dict[str, list[str]]) -> list[dict[str, str]]:
    """Build Advanced Hunting queries for whichever indicator types are present."""
    ind = {t: list(indicators.get(t, [])) for t in _TYPES}
    out: list[dict[str, str]] = []

    if ind["ips"]:
        out.append(kql(
            "Sign-ins from IP(s)",
            "Entra ID sign-ins originating from the indicator IP(s).",
            "SigninLogs\n"
            f"| where TimeGenerated > ago({LOOKBACK})\n"
            f"| where IPAddress in ({kql_list(ind['ips'])})\n"
            "| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, "
            "Location, ResultType, ResultDescription\n"
            "| sort by TimeGenerated desc",
            platform="Sentinel",
        ))
    # Domains + URL hosts share the web/email/network pivots.
    web = list(dict.fromkeys(ind["domains"] + ind["urls"]))
    if web:
        out += [url_clicks(web), email_delivery(web)]
    if web or ind["ips"]:
        out.append(connections(web, ind["ips"]))

    # File hashes (any of the three) drive endpoint file/process hunts.
    tests = [f"{name.upper()} in~ ({kql_list(ind[name])})"
             for name in ("sha256", "sha1", "md5") if ind[name]]
    if tests:
        out += [file_on_disk(" or ".join(tests)), file_execution(" or ".join(tests))]

    if ind["emails"]:
        out.append(email_from(ind["emails"], []))
        out.append(kql(
            "Risky sign-ins for user(s)",
            "Failed/risky sign-ins, treating the address(es) as the affected UPN(s).",
            "SigninLogs\n"
            f"| where TimeGenerated > ago({LOOKBACK})\n"
            f"| where UserPrincipalName in~ ({kql_list(ind['emails'])})\n"
            '| where ResultType != "0" or RiskLevelDuringSignIn in ("high", "medium")\n'
            "| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, "
            "Location, ResultType, RiskLevelDuringSignIn\n"
            "| sort by TimeGenerated desc",
            platform="Sentinel",
        ))

    return out


def generate_from_text(text: str) -> dict[str, Any]:
    """Convenience wrapper: classify a blob, then build queries."""
    indicators = classify_indicators(text)
    return {
        "indicators": indicators,
        "queries": generate(indicators),
    }
