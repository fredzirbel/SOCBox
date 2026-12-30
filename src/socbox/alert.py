"""Read what an analyst pastes: a link, a list of links or a whole alert.

Everything here works on the text alone, nothing is opened or looked up. The text
can come from an attacker (subjects, sender names, mail bodies), so every value is
checked and cut to a sane length before it leaves this module.
"""

from __future__ import annotations

import base64
import binascii
import json
import quopri
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import tldextract

from socbox.dns_util import is_address

_MAX_TEXT = 200_000
_MAX_LINK = 8192
_MAX_LINKS = 500
_MAX_SUBJECT = 300
_MAX_DEPTH = 12


@dataclass
class Alert:
    """What an alert says. Fields that it doesn't have are empty."""

    links: list[str] = field(default_factory=list)
    user: str = ""
    sender: str = ""
    sender_ip: str = ""
    subject: str = ""
    # link -> (names of the services that had wrapped it, the address as it was pasted)
    unpacked: dict[str, tuple[list[str], str]] = field(default_factory=dict)
    # Links to the alert's own portal or its help pages. Not suspicious, so left out.
    left_out: list[str] = field(default_factory=list)

    def context(self) -> dict[str, str]:
        """Return the fields to keep with a scan."""
        return {name: getattr(self, name) for name in _CONTEXT}


_CONTEXT = ("user", "sender", "sender_ip", "subject")

# ---------------------------------------------------------------------------
# Refang
# ---------------------------------------------------------------------------

_INVISIBLE = re.compile("[\u200b-\u200d\u2060\ufeff\u00ad]")
_SCHEME = re.compile(
    r"\bh(?:tt|xx|\*\*)p(s?)"
    r"(?:[\[({]://[\])}]|(?:[\[({]:[\])}]|:)(?:[\[({]//[\])}]|(?:\\?/|[\[({]/[\])}]){2}))",
    re.IGNORECASE,
)
_DOT = re.compile(r" ?[\[({] ?(?:\.|dot) ?[\])}] ?", re.IGNORECASE)
_AT = re.compile(r" ?[\[({] ?(?:@|at) ?[\])}] ?", re.IGNORECASE)


def refang(text: str) -> str:
    """Undo what people do to make links harmless: hxxps[:]//evil[.]com and the like."""
    text = _SCHEME.sub(lambda m: f"http{m[1].lower()}://", _INVISIBLE.sub("", text))
    text = _AT.sub("@", _DOT.sub(".", text))
    return text.replace("[:]", ":").replace("[/]", "/")


# ---------------------------------------------------------------------------
# Find links in a text
# ---------------------------------------------------------------------------

# A link ends at a space or a quote, and where the next link of a list or a
# Markdown "[text](link)" starts.
_LINK = re.compile(
    r"https?://(?:(?!\]\(|[,;|\[(]https?://|\|(?:\s|$))[^\s<>\"\\^`])+", re.IGNORECASE,
)
_WWW = re.compile(r"(?<![\w./@%=-])www\.(?=[\w-]+\.\w)", re.IGNORECASE)
_ONLY_LINK = re.compile(r"https?://[^\s<>\"]+", re.IGNORECASE)
_IN_BRACKETS = re.compile(r"<\s{0,5}(https?://[^<>]{1,8000})>", re.IGNORECASE)
_SENTENCE_ENDS = ".,;:!?'\"*>`\u2026\u201d\u2019"
_PAIRS = {")": "(", "]": "[", "}": "{"}
# example.com, 1.2.3.4:8080 or example.com/path, without a scheme
_BARE = re.compile(
    r"(?:[^\W_][\w-]{0,62}\.){1,20}[^\W_][\w-]{0,62}\.?(?::\d{1,5})?(?:[/?#][^\s<>\"]*)?"
)
_DEFANGED_WORD = re.compile(
    r"(?<![^\s<>\"'|,;=])[^\s<>\"'|,;=]{0,300}"
    r"(?:[\[({] ?(?:\.|dot) ?[\])}])[^\s<>\"'|,;]*", re.IGNORECASE,
)
_WRAPPING = " \t\r\n<>\"'`*,;()[]{}"

# Where a mail program broke a long link: the rest stands alone on the next line.
_FULL_LINE = 60
_REST = re.compile(r"[\w%=&?/.~+#!$*;:,@-]+>?")
_NOT_A_REST = re.compile(
    r"https?:|[0-9a-f]{32,64}$|[0-9a-f]{8}-[0-9a-f]{4}-|\d{4}-\d\d-\d\d|[\d.:]+$|[^/?&=%]*[@:]",
    re.IGNORECASE,
)


def _join_broken_links(text: str) -> str:
    text = _SCHEME.sub(lambda m: f"http{m[1].lower()}://", text)
    if "=3D" in text and re.search(r"=\r?\n", text):  # the source of a mail
        text = quopri.decodestring(text.encode()).decode("utf-8", "replace")

    def in_one_piece(match: re.Match[str]) -> str:
        several = re.search(r"\n[^\S\n]*https?:", match[1], re.IGNORECASE)
        return match[0] if several else "<" + re.sub(r"\s+", "", match[1]) + ">"

    text = _IN_BRACKETS.sub(in_one_piece, text)
    lines: list[str] = []
    open_link = False  # does the last line end in a link that may go on?
    for line in text.splitlines():
        rest = line.strip()
        if (
            open_link and _REST.fullmatch(rest) and not _NOT_A_REST.match(rest)
            and re.search(r"[\d%=&?/_-]", rest) and not _is_bare(rest)
        ):
            lines[-1] = lines[-1].rstrip() + rest
        else:
            lines.append(line)
        last_word = lines[-1].rstrip().rsplit(None, 1)[-1:] or [""]
        open_link = len(line.rstrip()) >= _FULL_LINE and bool(
            re.search(r"https?://[^>]*$", last_word[0], re.IGNORECASE))
    return "\n".join(lines)


def _tidy(link: str) -> str:
    """Cut off what belongs to the sentence, and return "" if it isn't a web address."""
    # How many brackets were closed without being opened
    extra = {end: link.count(end) - link.count(start) for end, start in _PAIRS.items()}
    size = len(link)
    while size and (link[size - 1] in _SENTENCE_ENDS or extra.get(link[size - 1], 0) > 0):
        size -= 1
        if link[size] in extra:
            extra[link[size]] -= 1
    link = link[:size]
    if len(link) > _MAX_LINK:
        return ""
    # Browsers read a backslash as a slash.
    scheme, _, rest = link.replace("\\", "/").partition("://")
    try:
        parts = urlsplit(f"{scheme.lower()}://{rest}")
        if not parts.hostname or not parts.hostname.strip(".-") or parts.port == 0:
            return ""
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https"):
        return ""
    host_end = len(parts.netloc)
    user, at, host = rest[:host_end].rpartition("@")
    return f"{parts.scheme}://{user}{at}{host.lower()}{rest[host_end:]}"


def _is_bare(word: str) -> bool:
    """Is this a web address without http(s)://?"""
    if not _BARE.fullmatch(word):
        return False
    host = re.split(r"[/?#:]", word, maxsplit=1)[0]
    return is_address(host) or bool(tldextract.extract(host).registered_domain)


def _web_links(text: str) -> list[str]:
    text = _WWW.sub("https://www.", refang(text))
    return [link for m in _LINK.finditer(text) if (link := _tidy(m[0]))]


def _bare_links(text: str) -> list[str]:
    """Return the addresses without a scheme, for text that is known to hold addresses."""
    words = (word.strip(_WRAPPING) for word in re.split(r"[\s,;|]+", refang(text)))
    return [link for w in words if _is_bare(w) and (link := _tidy(f"https://{w}"))]


def _defanged_links(text: str) -> list[str]:
    """Return evil[.]com from a sentence: nobody defangs a harmless file name."""
    found = []
    for match in _DEFANGED_WORD.finditer(_AT.sub("@", text)):
        word = refang(match[0])
        host = re.split(r"[/?#:]", word, maxsplit=1)[0]
        # A defanged IP address alone is a sender or a server, not a link.
        if "://" not in word and "@" not in word and not (is_address(host) and word == host):
            found += _bare_links(word)
    return found


# ---------------------------------------------------------------------------
# Unpack links that a mail filter wrapped
# ---------------------------------------------------------------------------

_SAFE_LINKS = re.compile(
    r"(?:[\w-]+\.)*safelinks\.protection\."
    r"(?:outlook\.com|office365\.us|partner\.outlook\.cn)"
)
# Proofpoint v3 replaces runs of special characters by "**" and a letter for the length.
_RUN_LENGTH = {
    letter: length for length, letter in enumerate(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", start=2,
    )
}


def unpack(link: str) -> tuple[str, list[str]]:
    """Return the link inside *link* and the names of the services around it.

    Hosts are compared exactly, so a lookalike of such a service stays as it is.
    """
    names: list[str] = []
    while len(names) < 10:
        inner, name = _unpack_once(link)
        inner = _tidy(inner.strip())
        if not inner:
            break
        link = inner
        names.append(name)
    return link, names


def _unpack_once(link: str) -> tuple[str, str]:
    parts = urlsplit(link)
    host, path = (parts.hostname or "").rstrip("."), parts.path
    query = {key.lower(): values[0] for key, values in parse_qs(parts.query).items()}
    if _SAFE_LINKS.fullmatch(host) or (
        host == "statics.teams.cdn.office.net" and "/safelinks/" in path
    ):
        return query.get("url", ""), "Microsoft Safe Links"
    if host in ("urldefense.proofpoint.com", "urldefense.com", "urldefense.us"):
        return _proofpoint(link, path, query), "Proofpoint URL Defense"
    if host == "linkprotect.cudasvc.com":
        return query.get("a", ""), "Barracuda Link Protection"
    if host == "secure-web.cisco.com":
        return unquote(path.rsplit("/", 1)[-1]), "Cisco Secure Email"
    if host in ("google.com", "www.google.com") and path == "/url":
        return query.get("q") or query.get("url", ""), "Google redirect"
    return "", ""


def _proofpoint(link: str, path: str, query: dict[str, str]) -> str:
    if path.startswith("/v1/"):
        return query.get("u", "").replace("&amp;", "&")
    if path.startswith("/v2/"):
        coded = query.get("u", "").translate(str.maketrans("-_", "%/"))
        return unquote(coded).replace("&amp;", "&")
    if not path.startswith("/v3/__"):
        return ""
    # v3/__<link with * for special characters>__;<those characters in base64>!!...
    coded, end, tail = link.split("/v3/__", 1)[1].rpartition("__;")
    if not end:
        return ""
    packed = tail.partition("!")[0]
    try:
        special = base64.urlsafe_b64decode(packed + "=" * (-len(packed) % 4)).decode()
    except (binascii.Error, UnicodeDecodeError):
        return ""
    place = 0

    def restore(match: re.Match[str]) -> str:
        nonlocal place
        start, place = place, place + (_RUN_LENGTH.get(match[1], 0) if match[1] else 1)
        return special[start:place]

    link = re.sub(r"\*(?:\*(.))?", restore, coded)
    return re.sub(r"^(https?):/(?=[^/])", r"\1://", link, flags=re.IGNORECASE)


# ---------------------------------------------------------------------------
# Labelled fields
# ---------------------------------------------------------------------------

# Field -> labels, the most telling group first. Written "sender ip" they also match
# "Sender IP", "SenderIP", "sender_ip" and "sender-ip".
_LABELS: dict[str, tuple[tuple[str, ...], ...]] = {
    "user": (
        ("user", "users", "affected users", "user name", "user principal name", "user upn", "upn",
         "account upn",
         "affected user", "impacted user", "impacted entity", "target user", "clicked by",
         "target user principal name", "target upn", "initiating process account upn"),
        ("recipient", "recipients", "recipient email address", "recipient address",
         "recipient email", "to address", "delivered to", "mailbox"),
        ("to",),
    ),
    "sender": (
        ("sender", "from", "sender from address", "sender address", "sender email",
         "sender email address", "p2 sender", "from address", "from email"),
        ("p1 sender", "sender mail from address", "mail from", "mail from address",
         "envelope from", "envelope sender", "return path"),
    ),
    "sender_ip": (
        ("sender ip", "sender ip address", "sender ipv4", "sender ipv6", "sending ip",
         "source mail ip", "originating ip", "x originating ip", "x sender ip"),
    ),
    "subject": (("subject", "email subject", "mail subject", "message subject"),),
    "url": (
        ("url", "urls", "link", "links", "clicked url", "clicked link", "malicious url",
         "suspicious url", "remote url", "phishing url", "url clicked", "initial url",
         "destination url", "request url", "final url"),
    ),
    # Never a link to scan
    "domain": (("sender domain", "sender from domain", "sender mail from domain",
                "recipient domain", "file name", "device name", "host name", "tenant"),),
    # Links to the tool that raised the alert
    "portal": (
        ("alert link", "alert url", "alert web url", "incident link", "incident url",
         "incident web url", "portal link", "investigation link", "ticket url", "web url",
         "report url", "results link", "alert details"),
    ),
}
_KNOWN = {
    label.replace(" ", ""): (name, rank)
    for name, groups in _LABELS.items() for rank, group in enumerate(groups) for label in group
}
_LABEL_WORDS = "|".join(
    label.replace(" ", "[ _-]?") for label in sorted(
        (label for groups in _LABELS.values() for group in groups for label in group),
        key=len, reverse=True,
    )
)
_LABEL = re.compile(
    rf"(?:(?<=[\s,;|({{\[\"'*>])|^)({_LABEL_WORDS})(?:\(s\))?"
    # "User: x", "User" = x, **User:** x, a table cell, or "user jane@contoso.com"
    r"(?:[\"'*]{0,3} {0,20}(?::(?!//)|=|\t|\|)[ \t]*|[\"'*]{0,3} {1,3}(?=[^\s@]{1,64}@\w))",
    re.IGNORECASE,
)
_LABEL_ALONE = re.compile(rf"[\s*\"']*({_LABEL_WORDS})[\s*\"':]*", re.IGNORECASE)
# These two are ordinary words, so "to jane@contoso.com" in a sentence says nothing.
_NEEDS_COLON = {"to", "from"}

_EMAIL = re.compile(r"[\w.+'=&-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")
_PORTALS = re.compile(
    r"(?:.+\.)?(?:security\.microsoft\.(?:com|us)|securitycenter\.(?:windows|microsoft)\.com"
    r"|protection\.office\.com|compliance\.microsoft\.com|purview\.microsoft\.com"
    r"|portal\.azure\.(?:com|us)|entra\.microsoft\.com|admin\.microsoft\.com"
    r"|portal\.office\.com|graph\.microsoft\.(?:com|us)|management\.azure\.com"
    r"|(?:learn|docs|support|go|schemas)\.microsoft\.com|schemas\.openxmlformats\.org"
    r"|www\.w3\.org|attack\.mitre\.org)|aka\.ms"
)


@dataclass
class _Part:
    """One piece of the text: the field that it belongs to ("" if unknown) and its value."""

    name: str
    rank: int
    value: str


def _known(label: str) -> tuple[str, int]:
    return _KNOWN.get(re.sub(r"[^a-z0-9]", "", label.lower()), ("", 0))


def _text_parts(text: str) -> Iterator[_Part]:
    waiting = ("", 0)  # a label that stood alone on the line before
    for line in _join_broken_links(text).splitlines():
        if not line.strip():
            continue
        alone = _LABEL_ALONE.fullmatch(line)
        if alone:
            waiting = _known(alone[1])
            continue
        found = [
            m for m in _LABEL.finditer(line)
            if m[1].lower() not in _NEEDS_COLON or re.search(r"[:=\t|]", m[0])
        ]
        # A subject can hold anything, also words that look like the next label.
        if found and _known(found[0][1])[0] == "subject" and found[0].start() < 5:
            found = found[:1]
        start = found[0].start() if found else len(line)
        if line[:start].strip():
            yield _Part(*waiting, line[:start])
        waiting = ("", 0)
        for match, following in zip(found, [*found[1:], None]):
            end = following.start() if following else None
            yield _Part(*_known(match[1]), line[match.end():end])


def _json_parts(data: Any, label: str = "", depth: int = 0) -> Iterator[_Part]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(data, dict):
        lower = {str(key).lower(): value for key, value in data.items()}
        name, suffix = lower.get("name"), lower.get("upnsuffix")
        if isinstance(name, str) and isinstance(suffix, str) and name and suffix:
            yield _Part("user", 0, f"{name}@{suffix}")  # a Sentinel account entity
        for key, value in data.items():
            key = str(key)
            if key.startswith(("@", "$")):
                continue
            # {"p2Sender": {"emailAddress": "..."}}: the outer name says more.
            inner = key.lower() in ("emailaddress", "address", "value") and _known(label)[0]
            yield from _json_parts(value, label if inner else key, depth + 1)
    elif isinstance(data, list):
        for value in data:
            yield from _json_parts(value, label, depth + 1)
    elif isinstance(data, str) and data.strip():
        nested = _as_json(data)
        if nested is not None:  # Sentinel keeps its entities as JSON in a string
            yield from _json_parts(nested, label, depth + 1)
        elif _known(label)[0]:
            yield _Part(*_known(label), data)
        else:
            yield from _text_parts(data)


def _as_json(text: str) -> Any:
    if not text.lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


# ---------------------------------------------------------------------------
# Put it together
# ---------------------------------------------------------------------------


def read_alert(text: str) -> Alert:
    """Find the links, the affected user, the sender and the subject in *text*."""
    text = text[:_MAX_TEXT].strip()
    alert = Alert()
    only = _tidy(refang(text.replace("\\/", "/")).lstrip(_WRAPPING))
    if _ONLY_LINK.fullmatch(only) and len(_web_links(text)) == 1:
        # One link and nothing else: take it as it is.
        _add_links(alert, [only.replace("&amp;", "&")], keep_portals=True)
        return alert

    data = _as_json(text)
    if data is None:
        # Pieces of JSON and HTML that were copied out of their file
        text = text.replace("\\/", "/").replace("\\u0026", "&").replace("&amp;", "&")
        if _is_list_of_links(text):
            _add_links(alert, [
                link for word in re.split(r"[\s,;]+", refang(text))
                for link in _web_links(word) or _bare_links(word)
            ], keep_portals=True)
            return alert
        parts = list(_text_parts(text))
    else:
        parts = list(_json_parts(data))

    for name in _CONTEXT:
        setattr(alert, name, _field(name, parts))
    _find_links(alert, parts)
    return alert


def _is_list_of_links(text: str) -> bool:
    words = [w for word in re.split(r"[\s,;]+", refang(text)) if (w := word.strip(_WRAPPING))]
    return bool(words) and all(_ONLY_LINK.fullmatch(w) or _is_bare(w) for w in words)


def _find_links(alert: Alert, parts: list[_Part]) -> None:
    is_alert = any(p.name not in ("", "url") for p in parts)
    links, bare, in_subject, portal = [], [], [], []
    for part in parts:
        found = _web_links(part.value)
        if part.name == "subject":
            in_subject += found
        elif part.name == "portal":
            portal += found
        else:
            links += found
        if part.name == "url":
            bare += _bare_links(part.value) if not found else []
        elif part.name in ("", "user"):  # "user: jane@contoso.com clicked evil[.]com"
            links += _defanged_links(part.value)
            if not is_alert and not found and _is_bare(refang(part.value).strip(_WRAPPING)):
                links += _bare_links(part.value)  # a line of a list with other lines around it
    # "RemoteUrl: evil.com" says nothing new next to https://evil.com/login.
    hosts = {urlsplit(unpack(link)[0]).hostname for link in links}
    links += [link for link in bare if urlsplit(link).hostname not in hosts]
    _add_links(alert, links)
    if not alert.links:
        _add_links(alert, in_subject)
    if alert.links or alert.left_out:
        alert.left_out += [link for link in portal if link not in alert.left_out]
    else:
        _add_links(alert, portal)


def _add_links(alert: Alert, links: list[str], *, keep_portals: bool = False) -> None:
    for pasted in links:
        link, names = unpack(_tidy(pasted))
        if not link or link in alert.links or len(alert.links) >= _MAX_LINKS:
            continue
        if not keep_portals and _PORTALS.fullmatch(urlsplit(link).hostname or ""):
            if link not in alert.left_out:
                alert.left_out.append(link)
            continue
        alert.links.append(link)
        if names:
            alert.unpacked[link] = (names, pasted)


def _field(name: str, parts: list[_Part]) -> str:
    """Return the value of a field, or "" if the text names several different ones.

    A mail that was forwarded has two senders. A wrong name in a ticket is worse
    than a missing one.
    """
    values: dict[int, dict[str, str]] = {}
    for part in parts:
        if part.name == name and (value := _clean(name, part.value)):
            values.setdefault(part.rank, {}).setdefault(value.lower(), value)
    if not values:
        return ""
    best = values[min(values)]
    return next(iter(best.values())) if len(best) == 1 else ""


def _clean(name: str, value: str) -> str:
    """Return the one address, IP or line that belongs into the field, or ""."""
    if name == "subject":
        value = "".join(c if c.isprintable() else " " for c in value)
        return " ".join(value.split()).strip(" \"',|*")[:_MAX_SUBJECT]
    value = refang(value[:2000])
    if name == "sender_ip":
        words = re.split(r"[\s,;|\"'()\[\]]+", value)
        return next((w for w in words if is_address(w)), "")
    # "support@bank.com" <bad@evil.com>: the name is made up, the address counts.
    in_brackets = re.search(rf"<\s?({_EMAIL.pattern})\s?>", value)
    found = in_brackets[1] if in_brackets else (_EMAIL.search(value) or [""])[0]
    return found.strip("'=&")


def clean_context(data: Any) -> dict[str, str]:
    """Check the alert fields that a client sends along with a link it chose."""
    data = data if isinstance(data, dict) else {}
    return {name: _clean(name, str(data.get(name) or "")) for name in _CONTEXT}


def why_no_link(text: str, alert: Alert) -> str:
    """Tell an analyst in plain words why there is nothing to scan in *text*."""
    text = text.strip()
    if not text:
        return "Paste a link or an alert first."
    if alert.left_out:
        return (
            "This alert only holds links to the portal or its help pages, "
            "not the suspicious link itself. Paste that link."
        )
    scheme = re.match(r"([a-z][a-z0-9+.-]{1,20}):(?!\d)\S", text, re.IGNORECASE)
    if scheme and " " not in text and scheme[1].lower() not in ("http", "https", "hxxp", "hxxps"):
        return f"SOC Box only opens web links (http and https), not {scheme[1].lower()}: links."
    return (
        "There is no web link in this text. Paste an address such as "
        "https://example.com/page, or an alert that holds one."
    )
