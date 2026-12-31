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
from urllib.parse import urlsplit

import tldextract

from socbox.alert import (
    _DEFANGED_WORD,
    _LINK,
    _MAX_TEXT,
    _WRAPPING,
    _WWW,
    _is_bare,
    _tidy,
    refang,
    unpack,
)
from socbox.dns_util import is_address
from socbox.indicators import block_target, host_of
from socbox.web.escalation import (
    LOOKBACK,
    SIGN_INS,
    _without_scheme,
    connections,
    email_delivery,
    email_from,
    file_execution,
    file_on_disk,
    kql,
    kql_list,
    url_clicks,
)

# The indicator buckets we classify into, in stable display order.
_TYPES = ("ips", "domains", "urls", "sha256", "sha1", "md5", "emails")
_MAX_EACH = 500

_HASH = re.compile(
    r"(?<![\w/.-])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?!\w|[.-]\w)", re.IGNORECASE)
_HASH_KINDS = {64: "sha256", 40: "sha1", 32: "md5"}
_EMAIL = re.compile(
    r"(?<![\w.+%#-])[\w.+%#-]{1,64}@(?:[\w-]{1,63}\.){1,8}[\w-]{2,24}(?![\w-])")
# Not the end of a product and its version: Chrome/120.0.0.0, setup-1.2.3.4
_IPV4 = re.compile(
    r"(?<![\w.])(?<![A-Za-z][/-])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\w)")
# In a link such as abuseipdb.com/check/8.8.8.8 it is an address again
_IPV4_AT_END = re.compile(r"/(\d{1,3}(?:\.\d{1,3}){3})/?$")
_VERSION = re.compile(r"(?:version|\bver|build|release)\W{0,5}$", re.IGNORECASE)
_IPV6_LIKE = re.compile(r"[0-9A-Fa-f:.]+")
_LONGEST_IPV6 = 45
# Endings of domains that are far more often endings of files
_FILE_ENDINGS = {"cab", "md", "mov", "py", "sh", "zip"}


def _ipv6(run: str, after_word: bool) -> str:
    """Return the IPv6 address in a run of its characters, or ""."""
    if after_word:  # "source:2001:db8::1" starts with the "ce" of the word
        run = run[run.find(":"):]
        if run.startswith("::") and not run.startswith(":::"):
            return ""  # code: Foo::Add
    if run.startswith(":") and not run.startswith("::"):
        run = run[1:]
    if run.count(":") < 2 or len(run) > _LONGEST_IPV6 + 5:
        return ""
    for text in (run, run.rstrip("."), run.rstrip(".:")):
        try:
            address = ipaddress.IPv6Address(text)
        except ValueError:
            continue
        if "::" not in text and all(len(part) == 2 for part in text.split(":")):
            return ""  # a long hardware address
        if address.is_unspecified:
            return ""
        return text.lower() if address.ipv4_mapped else str(address)
    return ""


def _find_ips(text: str) -> list[str]:
    """Return the IP addresses of a refanged text. Times, MACs and versions are none."""
    found: list[tuple[int, str]] = []
    rest = []
    end = 0
    for run in _IPV6_LIKE.finditer(text):
        start, stop = run.span()
        if stop - start < 3 or ":" not in run[0]:
            continue
        # A letter behind it: this is a word or code such as std::deque
        if stop < len(text) and (text[stop].isalnum() or text[stop] == "_"):
            continue
        address = _ipv6(run[0], start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"))
        if address:
            found.append((start, address))
            rest += [text[end:start], " " * (stop - start)]
            end = stop
    text = "".join([*rest, text[end:]])
    for match in _IPV4.finditer(text):
        before = text[max(0, match.start() - 20):match.start()]
        if is_address(match[0]) and not _VERSION.search(before):
            found.append((match.start(), match[0]))
    return [address for _, address in sorted(found)]


def classify_indicators(
    text: str, config: dict[str, Any] | None = None,
) -> dict[str, list[str]]:
    """Find the indicators in a pasted text. Both tool pages read with it.

    Args:
        text: Any text: a list, a sentence or a whole alert, also defanged.
        config: The loaded configuration, for the hosts that many people share.

    Returns:
        Dict keyed by ``_TYPES`` with each list first-seen-ordered and unique. Links that
        a mail filter wrapped are unpacked. The domain of a link is in ``domains`` too,
        unless many people share it.
    """
    buckets: dict[str, dict[str, None]] = {t: {} for t in _TYPES}

    def add(kind: str, value: str) -> None:
        if len(buckets[kind]) < _MAX_EACH:
            buckets[kind][value] = None

    def add_link(link: str) -> None:
        if link in buckets["urls"] or len(buckets["urls"]) == _MAX_EACH:
            return
        add("urls", link)
        domain = _own_host(link, config or {})
        if domain and not is_address(domain):
            add("domains", domain)

    text = str(text or "")[:_MAX_TEXT]
    # Nobody defangs a harmless file name, so evil[.]zip is a domain.
    defanged = {re.split(r"[/?#:]", refang(m[0]), maxsplit=1)[0].lower().strip(_WRAPPING)
                for m in _DEFANGED_WORD.finditer(text)}
    text = _WWW.sub("https://www.", refang(text))

    def take_link(match: re.Match[str]) -> str:
        link = _tidy(match[0])
        if not link:
            return " "
        link = unpack(link)[0]
        add_link(link)
        at_end = _IPV4_AT_END.search(link)
        return f" {_without_scheme(link)} {at_end[1] if at_end else ''} "

    with_links = _LINK.sub(take_link, text)
    text = _LINK.sub(" ", text)
    for address in _find_ips(with_links):
        add("ips", address)
    for match in _HASH.finditer(text):
        add(_HASH_KINDS[len(match[0])], match[0].lower())
    for match in _EMAIL.finditer(text):
        add("emails", match[0].lower())

    for word in re.split(r"[\s,;|<>\"'`]+", text):
        word = re.sub(r"^\w{1,40}[=:](?!\d)", "", word.strip(_WRAPPING + ".:!?"))
        if "." not in word or "@" in word or len(word) > 8192:
            continue
        host = re.split(r"[/?#:]", word, maxsplit=1)[0].lower().rstrip(".")
        if is_address(host) or not (_is_bare(word) or host in defanged):
            continue
        link = _tidy(f"https://{word}")
        if not link:
            continue
        parts = urlsplit(link)
        if parts.path.strip("/") or parts.query:
            add_link(link)
        elif host in defanged or tldextract.extract(host).suffix not in _FILE_ENDINGS:
            add("domains", host.removeprefix("www."))
    return {kind: list(values) for kind, values in buckets.items()}


def _own_host(link: str, config: dict[str, Any]) -> str:
    """Return the domain, host or IP address to hunt for a link, or "".

    It is "" where many people share the host, such as docs.google.com: there only the
    link itself says something. The scan decides the same way (``socbox.indicators``).
    """
    kind, value = block_target(link, config) or ("", "")
    parts = urlsplit(link)
    if not kind and not parts.path.strip("/") and not parts.query:
        return host_of(link)  # nothing but the host was pasted
    if kind == "domain" and ("." not in value or value in (config.get("shared_hosts") or [])):
        return ""
    return value if kind in ("domain", "host", "ip") else ""


def generate(
    indicators: dict[str, list[str]], config: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Build Advanced Hunting queries for whichever indicator types are present."""
    ind = {t: list(indicators.get(t, [])) for t in _TYPES}
    out: list[dict[str, str]] = []

    if ind["ips"]:
        out.append(kql(
            "Sign-ins From IP(s)",
            "Entra ID sign-ins from the IP addresses, by people and by apps that renew a "
            "sign-in in the background.",
            f"{SIGN_INS}\n"
            f"| where TimeGenerated > ago({LOOKBACK})\n"
            f"| where IPAddress in ({kql_list(ind['ips'])})\n"
            "| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, "
            "Location, ResultType, ResultDescription, Type\n"
            "| sort by TimeGenerated desc",
            platform="Sentinel",
        ))
    # Clicks and emails hold whole links, a connection often only the host.
    targets, hosts = list(ind["domains"]), list(ind["domains"])
    for link in ind["urls"]:
        own = _own_host(link, config or {})
        targets.append(own or _without_scheme(link).split("#")[0])
        if not is_address(host := own or host_of(link)):
            hosts.append(host)
    targets, hosts = list(dict.fromkeys(targets)), list(dict.fromkeys(hosts))
    if targets:
        out += [url_clicks(targets), email_delivery(targets)]
    if hosts or ind["ips"]:
        out.append(connections(hosts, ind["ips"]))

    # File hashes (any of the three) drive endpoint file/process hunts.
    tests = [f"{name.upper()} in~ ({kql_list(ind[name])})"
             for name in ("sha256", "sha1", "md5") if ind[name]]
    if tests:
        out += [file_on_disk(" or ".join(tests)), file_execution(" or ".join(tests))]

    if ind["emails"]:
        out.append(email_from(ind["emails"], []))
        out.append(kql(
            "Risky Sign-ins for User(s)",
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


def generate_from_text(text: str, config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Convenience wrapper: classify a blob, then build queries."""
    indicators = classify_indicators(text, config)
    return {
        "indicators": indicators,
        "queries": generate(indicators, config),
    }
