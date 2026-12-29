"""Recognize text that runs something when a visitor pastes it, and how it hides that."""

from __future__ import annotations

import base64
import re
from urllib.parse import urlparse

_MAX_COMMAND = 10_000

# Programs that run or fetch code, in the form in which a command uses them. The names
# alone are no sign: people copy the title "How PowerShell works" too.
_RUNS = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?[\"']?\s+(?:[-/]\w|[\"'&{($]|iex\b|irm\b|iwr\b|start-)"
    r"|(?:\bcmd(?:\.exe)?|%comspec%)[\"']?\s+(?:/\w\s*){1,5}"
    r"|\bmshta(?:\.exe)?[\"']?\s+[\"']?(?:https?:|vbscript:|javascript:|\\\\|\S{1,300}\.hta)"
    r"|\bmsiexec(?:\.exe)?\b.{0,300}(?:https?:|\\\\\w)"
    r"|\b(?:rundll32|regsvr32|wscript|cscript|installutil)(?:\.exe)?[\"']?\s+\S"
    r"|\bcertutil(?:\.exe)?\b.{0,200}(?:urlcache|decode)|\bbitsadmin\b.{0,200}/transfer"
    r"|\bfinger(?:\.exe)?\s+\S{0,100}@\S|\bnslookup\b.{0,300}\|"
    r"|\b(?:iex|invoke-expression)\b"
    r"|\bosascript\s+(?:-|<|https?:)"
    r"|\b(?:curl|wget)(?:\.exe)?\b.{0,500}(?:\|\s*(?:sudo\s+)?(?:/\w+){0,3}/?(?:ba|z|da)?sh\b"
    r"|(?:&&|;|&)\s*(?:start|open|chmod|sh|bash|cmd|msiexec|\./|\.\\))"
    r"|\b(?:ba|z|da)?sh\s+(?:-c\s+)?[\"']?(?:\$\(|<\(|`)\s*(?:curl|wget|echo)"
    r"|\bbase64\s+(?:-d|--decode)\b.{0,300}\|\s*(?:sudo\s+)?(?:/\w+){0,3}/?"
    r"(?:(?:ba|z|da)?sh|python3?|osascript)\b"
    # A program on a file share that is reached over the internet (WebDAV)
    r"|^\W{0,3}\\\\[\w.-]+(?:@ssl|@\d+)+\\|\\davwwwroot\\",
    re.IGNORECASE | re.DOTALL,
)

_HIDES = re.compile(
    r"\s-(?:e|ec|en|enc|enco\w{0,12})\s+[\"']?[A-Za-z0-9+/=]{8}"
    r"|\s-w(?:in\w{0,9})?\s+(?:h(?:id\w{0,4})?|1)\b"
    r"|frombase64string|\bbase64\s+(?:-d|--decode)\b|\[char\]"
    # What the visitor sees in the small Run box: a file path or a "check", after a gap
    r"|(?<=\S)[^\S\n]{12,}\S"
    r"|(?:#|\brem\b|::|<!--|\s/\*).{0,200}?(?:not a robot|captcha|cloudflare|human|ray id"
    r"|verification (?:id|code|hash)|\.(?:docx?|pdf|xlsx?|pptx?)\b)",
    re.IGNORECASE | re.DOTALL,
)

_ADDRESS = re.compile(r"https?://[^\s\"'<>|;)(]{3,500}", re.IGNORECASE)
_SHARE = re.compile(r"\\\\([\w.-]{3,200})")


def _plain(text: str) -> str:
    """Undo the simplest tricks: p^ow^ershell, po`wer`shell, 'power'+'shell'."""
    text = re.sub(r"[\"']\s{0,5}\+\s{0,5}[\"']", "", text[:_MAX_COMMAND])
    return re.sub(r"(?<=\w)[\^`](?=\w)", "", text)


def runs_command(text: str) -> bool:
    """Would this text start a program or a script if somebody pastes it?"""
    return bool(_RUNS.search(_plain(text)))


def hides(text: str) -> bool:
    """Does a command hide what it does from the person who pastes it?"""
    plain = _plain(text)
    # A ` or ^ in the middle of the program's name has no other use.
    masked = _RUNS.search(plain) and not _RUNS.search(text[:_MAX_COMMAND])
    return bool(masked or _HIDES.search(plain))


def command_hosts(text: str) -> list[str]:
    """Return the hosts that a command names."""
    plain = _plain(text)
    hosts = []
    for address in _ADDRESS.findall(plain):
        try:
            hosts.append((urlparse(address).hostname or "").lower())
        except ValueError:
            continue
    hosts += [host.lower() for host in _SHARE.findall(plain)]
    return [host for host in dict.fromkeys(hosts) if host]


def decode(text: str) -> str:
    """Return the text behind base64, or ""."""
    try:
        data = base64.b64decode(text[:4 * _MAX_COMMAND], validate=True)
        return data.decode("utf-8")
    except ValueError:
        return ""
