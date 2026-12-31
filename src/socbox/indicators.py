"""Indicators: what an analyst can block or search for after a scan.

They come from the recording of the visit. Addresses that belong to a known brand are
left out, so that nobody blocks microsoft.com. Where many people share one domain, the
note says what to block instead.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from itertools import islice
from typing import Any
from urllib.parse import parse_qs, urlsplit

import tldextract

from socbox.brands import owned_by_brand
from socbox.models import FileDownloadInfo
from socbox.visit import Visit, password_receivers

_MAX_VALUE = 500
_MAX_INDICATORS = 60

# Services that carry content of many people under one name. Here only the exact address
# says something. Some belong to a known brand, but the content on them doesn't.
_SERVICES = (
    # Files, forms and pages of anybody
    "docs.google.com", "drive.google.com", "sites.google.com", "script.google.com", "forms.gle",
    "googleapis.com", "googleusercontent.com", "sharepoint.com", "onedrive.live.com", "1drv.ms",
    "forms.office.com", "sway.office.com", "dropbox.com", "dropboxusercontent.com", "github.com",
    "githubusercontent.com", "gitlab.com", "bitbucket.org", "discord.com", "cdn.discordapp.com",
    "notion.so", "canva.com", "jotform.com", "typeform.com", "formspree.io", "web3forms.com",
    "mediafire.com", "mega.nz", "wetransfer.com", "sourceforge.net", "pastebin.com",
    "archive.org", "ipfs.io", "jsdelivr.net", "telegra.ph", "t.me",
    # Click trackers and link checkers of mail services
    "sendgrid.net", "list-manage.com", "mandrillapp.com", "hubspotlinks.com", "rs6.net",
    "doubleclick.net", "safelinks.protection.outlook.com", "urldefense.com",
    "urldefense.proofpoint.com", "mimecastprotect.com",
)

_LINK = re.compile(r"https?://[^\s'\"<>|)`]{4,500}", re.IGNORECASE)
_BOT_TOKEN = re.compile(r"(?<!\d)\d{8,12}:[\w-]{30,50}")
_BOT_CHAT = re.compile(r"chat_id\W{1,5}?(-?\d{5,15}|@\w{5,32})")
_WEBHOOK = re.compile(r"\bdiscord(?:app)?\.com/api/webhooks/\d{10,25}/[\w-]{20,100}")
_ETHER_WALLET = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_BECH32_WALLET = re.compile(r"\bbc1[02-9ac-hj-np-z]{25,59}\b")
_BASE58_WALLET = re.compile(r"\b[13T][1-9A-HJ-NP-Za-km-z]{25,34}\b")
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_HARMLESS_APPS = ("mailto:", "tel:", "sms:")


def host_of(url: str) -> str:
    """Return the host name of a hostile *url*, or "" if there is none."""
    try:
        return (urlsplit(url.removeprefix("blob:")).hostname or "").rstrip(".")
    except ValueError:
        return ""


def collect(
    visit: Visit, file: FileDownloadInfo | None, config: dict[str, Any],
) -> list[dict[str, str]]:
    """Return ``kind``, ``value`` and ``note`` of everything worth blocking or searching for.

    Kinds: domain, host (one name on a shared domain), url, ip, file, sha256, command,
    app link, app id, telegram, webhook, wallet.
    """
    found = _Found(config)
    found.address(visit.url, "the link")
    ends = {host_of(visit.url), host_of(visit.landing_url)}
    for hop in visit.hops:
        if host_of(hop.url) not in ends:
            found.address(hop.url, "on the way to the page")
    if visit.screens:
        found.address(visit.landing_url, "the page that the link opens")
    for screen in visit.screens[visit.landing + 1:]:
        found.address(screen.url, f"reached by: {screen.action}" if screen.action else "next page")
    for address in (visit.url, visit.landing_url, *(s.url for s in visit.screens)):
        found.app_consent(address)

    receivers = set(password_receivers(visit, config))
    for request in visit.requests:
        host = host_of(request.url)
        if host in receivers:
            receivers.remove(host)
            found.address(request.url.split("?")[0], "got the made-up password")

    for download in visit.downloads:
        found.address(download.url, "delivers the file")
    if file is not None:
        if file.filename:
            found.add("file", file.filename, "name of the delivered file")
        if file.sha256:
            found.add("sha256", file.sha256, "of the delivered file")

    apps = [a for a in visit.external_apps if not a.lower().startswith(_HARMLESS_APPS)]
    for text in visit.clipboard:
        found.add("command", text, "the page puts this on the clipboard")
    for link in apps:
        found.add("app link", link, "the page tries to open another program with it")
    for text in (*visit.clipboard, *apps):
        for link in islice(_LINK.finditer(text), 5):
            found.address(link.group(), "named in what the page copies or opens")
    for screen in visit.screens:
        _hidden_endpoints(screen.html, found)
    return found.rows()


def block_target(url: str, config: dict[str, Any]) -> tuple[str, str] | None:
    """Return kind and value of what to block for one link, as in ``collect``.

    None if the link has no part of its own, such as a page of a known brand.
    """
    found = _Found(config)
    found.address(url, "")
    return next(iter(found.notes), None)


class _Found:
    """Collects indicators, with all notes about the same value on one row."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.notes: dict[tuple[str, str], list[str]] = {}
        self.names: dict[tuple[str, str], list[str]] = {}  # full host names below a domain
        self.advice: dict[tuple[str, str], str] = {}

    def add(self, kind: str, value: str, note: str, advice: str = "", name: str = "") -> None:
        key = kind, " ".join(value.split())[:_MAX_VALUE]
        if key not in self.notes and len(self.notes) >= _MAX_INDICATORS:
            return
        notes = self.notes.setdefault(key, [])
        if note not in notes and len(notes) < 4:
            notes.append(note)
        names = self.names.setdefault(key, [])
        if name not in ("", key[1], f"www.{key[1]}", *names) and len(names) < 4:
            names.append(name)
        self.advice[key] = advice

    def address(self, url: str, role: str) -> None:
        """Add the part of *url* that can be blocked without hitting anybody else."""
        host = host_of(url)
        if not host:
            return
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            self.add("ip", host, role)
            return

        lists = [self.config.get(name) or [] for name in ("url_shorteners",
                                                          "abused_hosting_domains")]
        if _below(host, _SERVICES) or host.removeprefix("www.") in {h for one in lists
                                                                    for h in one}:
            self._exact(url, role)
            return
        if owned_by_brand(host, self.config):
            return
        site = tldextract.extract(host, include_psl_private_domains=True)
        shared = site.suffix if site.is_private else next(
            (h for h in self.config.get("free_hosts") or [] if _below(host, (h,))), "")
        if shared:
            # The one label before the shared name belongs to the publisher of the page.
            label = host.removesuffix(shared).rstrip(".").rpartition(".")[2]
            if label in ("", "www"):
                self._exact(url, role)
                return
            self.add("host", f"{label}.{shared}", role,
                     f"Anybody can publish on {shared}: block the full host name, not the domain",
                     host)
            return
        self.add("domain", site.registered_domain or host, role, name=host)

    def _exact(self, url: str, role: str) -> None:
        parts = urlsplit(url.removeprefix("blob:"))
        if parts.path.strip("/") or parts.query:
            self.add("url", url.split("#")[0], role,
                     "Many people use this service: block this address, not the domain")

    def app_consent(self, url: str) -> None:
        """A real sign-in page that asks for access for an app: name the app."""
        host = host_of(url)
        if "client_id=" not in url or not owned_by_brand(host, self.config):
            return
        query = parse_qs(urlsplit(url).query)
        target = query.get("redirect_uri", [""])[0]
        if not host_of(target) or owned_by_brand(host_of(target), self.config):
            return
        self.add("app id", query.get("client_id", [""])[0], f"app that signs in at {host}")
        self.address(target, "gets the answer of the sign-in")

    def rows(self) -> list[dict[str, str]]:
        rows = []
        for (kind, value), notes in self.notes.items():
            names, advice = self.names[kind, value], self.advice[kind, value]
            note = ", ".join(notes)
            note = note[:1].upper() + note[1:] + "."
            note += (f" Seen as {', '.join(names)}." if names else "")
            note += (f" {advice}." if advice else "")
            rows.append({"kind": kind, "value": value, "note": note[:_MAX_VALUE]})
        return rows


def _below(host: str, names: Any) -> bool:
    return any(host == name or host.endswith("." + name) for name in names)


def _hidden_endpoints(html: str, found: _Found) -> None:
    """Look for where stolen data or money goes, in the source of a page."""
    if "api.telegram.org" in html:
        chat = _BOT_CHAT.search(html)
        for token in islice(_BOT_TOKEN.finditer(html), 3):
            found.add("telegram", token.group(), "bot that the page can send data to"
                      + (f", chat {chat.group(1)}" if chat else ""))
    for hook in islice(_WEBHOOK.finditer(html), 3):
        found.add("webhook", hook.group(), "Discord channel that the page can send data to")
    wallets = [m.group() for pattern in (_ETHER_WALLET, _BECH32_WALLET)
               for m in islice(pattern.finditer(html), 5)]
    wallets += [m.group() for m in islice(_BASE58_WALLET.finditer(html), 200)
                if _is_base58_wallet(m.group())]
    for wallet in list(dict.fromkeys(wallets))[:5]:
        found.add("wallet", wallet, "wallet or contract address in the page")


def _is_base58_wallet(text: str) -> bool:
    """Check the checksum. Random letters in a script look like a Bitcoin address too."""
    number = 0
    for char in text:
        number = number * 58 + _BASE58.index(char)
    try:
        data = number.to_bytes(25, "big")
    except OverflowError:
        return False
    digest = hashlib.sha256(hashlib.sha256(data[:-4]).digest()).digest()
    return digest[:4] == data[-4:]
