"""Attacks through a brand's real sign-in: device codes, app consent and redirects."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import tldextract

from socbox.analyzers.page_content import is_user_code
from socbox.brands import owned_by_brand
from socbox.detectors import Evidence
from socbox.models import PageFacts
from socbox.visit import Visit

# An article about such an attack is longer than a page that does it.
_LURE_TEXT_LENGTH = 2000

_DEVICE_PAGE = re.compile(
    r"^https?://(?:(?:www\.)?microsoft\.com/(?:devicelogin|link)\b|aka\.ms/devicelogin"
    r"|(?:login\.microsoftonline\.(?:com|us)|login\.microsoft\.com|login\.windows\.net)"
    r"/[^?#]{0,80}/deviceauth"
    r"|login\.live\.com/oauth20_remoteconnect|(?:www\.)?google\.com/device\b"
    r"|github\.com/login/device)", re.IGNORECASE,
)
# Something to open: a TV app or a command line tool also shows codes, but no document.
_LURE = re.compile(
    r"\b(?:your|shared|secured?|encrypted|protected|view|review|open|access|read|new|pending)\W+"
    r"(?:\w+\W+){0,2}(?:document|file|pdf|voice ?mail|message|invoice|fax|payslip|payroll|salary"
    r"|proposal|contract|agreement|remittance|statement|meeting|signature)\b",
    re.IGNORECASE,
)
_COPY_CODE = re.compile(r"\b(?:copy|enter|paste|use)\b[^.!?]{0,30}\bcode\b", re.IGNORECASE)

_CONSENT_PAGE = re.compile(
    r"^https?://(?:(?:login\.microsoftonline\.(?:com|us)|login\.microsoft\.com|login\.live\.com"
    r"|(?:login|sts)\.windows\.net)"
    r"/[^?#]{0,100}(?:authorize(?:\.srf)?|adminconsent)"
    r"|accounts\.google\.com/(?:signin/)?o/oauth2/[^?#]{0,60})(?:[?#]|$)", re.IGNORECASE,
)
# Permissions to read or change mail, files or the whole organisation
_BROAD_SCOPE = re.compile(
    r"^(?:https://[\w.-]{1,100}/)?(?:"
    r"(?:mail|mailboxsettings|files|sites|notes|contacts|chat|channelmessage|directory|group"
    r"|rolemanagement|application)\.(?:read|send|manage|fullcontrol|selected|access)[\w.]*"
    r"|(?:ews|imap|smtp|pop)\.[\w.]+|full_access_as_\w+"
    r"|auth/gmail\.(?:readonly|modify|compose|send|insert|settings[\w.]*)"
    r"|auth/drive(?:\.readonly)?|auth/contacts|auth/admin\.[\w.]+)$"
    r"|^https://mail\.google\.com/$", re.IGNORECASE,
)
_NARROW_SCOPE = re.compile(r"\.selected$|\.appfolder$", re.IGNORECASE)
_PASTE_ADDRESS = re.compile(
    r"\b(?:copy|paste|drag|drop)\b[^.!?]{0,60}\b(?:url|link|address|localhost)\b", re.IGNORECASE,
)


def detect(visit: Visit, facts: list[PageFacts], config: dict[str, Any]) -> list[Evidence]:
    """Return the evidence for all three kinds."""
    pages = [page for page in facts if not owned_by_brand(page.host, config)]
    return [
        *_device_code(visit, pages), *_consent(visit, pages, config),
        *_redirect(visit, config),
    ]


def _host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:  # a page may contain any nonsense
        return ""


def _site(url: str) -> str:
    host = _host(url)
    return tldextract.extract(host).registered_domain or host


def _device_code(visit: Visit, pages: list[PageFacts]) -> list[Evidence]:
    """Look for pages that hand out a code and send the visitor to type it in elsewhere.

    The promise, the code and the link may be on different screens.
    """
    pages = [page for page in pages if len(page.text) <= _LURE_TEXT_LENGTH]
    opened = any(_DEVICE_PAGE.match(r.url) for r in visit.requests if r.kind == "document")
    if not pages or not (opened or any(
        _DEVICE_PAGE.match(link) for page in pages for link in page.identity_links
    )):
        return []
    copied = [text.strip() for text in visit.clipboard if is_user_code(text.strip())]
    code = next((code for code in [*(page.user_code for page in pages), *copied] if code), "")
    lure = any(_LURE.search(page.text) for page in pages)
    if code and lure:
        reason = (
            "Device code phishing: the page promises a document or message, and has the "
            f"visitor type its code {code} on a real sign-in page. That signs in the attacker."
        )
    elif code:
        reason = (
            f"The page shows the code {code} for a real sign-in page. Who types it in there "
            f"signs in whoever made the code. TV apps and tools do that, and attackers too."
        )
    elif lure and any(_COPY_CODE.search(page.text) for page in pages):
        reason = (
            "The page promises a document or message, and sends the visitor to a "
            "real sign-in page with a code, as in device code phishing."
        )
    else:
        return []
    return [Evidence("device_code", bool(code and lure), reason, "T1528")]


def _consent(visit: Visit, pages: list[PageFacts], config: dict[str, Any]) -> list[Evidence]:
    """Look for a link that asks for access to mail or files for somebody else's app."""
    # Which page led there. The pasted link itself comes from nowhere.
    links = [("", visit.url)]
    links += [(before.url, hop.url) for before, hop in zip(visit.hops, visit.hops[1:])]
    links += [(f"https://{page.host}/", link) for page in pages for link in page.identity_links
              if len(page.text) <= _LURE_TEXT_LENGTH]
    new_sites = {_site(f"https://{page.host}/") for page in pages if page.new_domain}
    for source, link in links:
        if not _CONSENT_PAGE.match(link):
            continue
        query = _query(link)
        target = query.get("redirect_uri", "")
        site = _site(target)
        if site in ("localhost", "127.0.0.1"):
            if source and any(_PASTE_ADDRESS.search(page.text) for page in pages):
                return [Evidence(
                    "consent", False,
                    "The page sends the visitor to a real sign-in and wants the address of the "
                    "empty page that follows. That address holds the key to the account.",
                    "T1528",
                )]
            continue
        broad = [
            scope.rsplit("/", 1)[-1] or "full mailbox" for scope in query.get("scope", "").split()
            if _BROAD_SCOPE.match(scope) and not _NARROW_SCOPE.search(scope)
        ]
        if not broad or not site or owned_by_brand(_host(target), config):
            continue
        # An app that asks on its own site is normal: that is how mail programs connect.
        if source and _site(source) == site and site not in new_sites:
            continue
        return [Evidence(
            "consent", False,
            f"The link asks for access to the visitor's account ({', '.join(broad[:4])[:120]}) "
            f"for an app on {site}. It needs no password, and a new password doesn't stop it.",
            "T1528",
        )]
    return []


def _redirect(visit: Visit, config: dict[str, Any]) -> list[Evidence]:
    """Look for a real sign-in link that is made to fail, so that it leads somewhere else."""
    pasted = next((hop.url for hop in visit.hops), visit.url)
    if not _CONSENT_PAGE.match(pasted):
        return []
    target = _host(_query(pasted).get("redirect_uri", ""))
    if not target or owned_by_brand(target, config):
        return []
    for hop in visit.hops[1:]:
        if _host(hop.url) == target and "error" in _query(hop.url):
            if any(not file.trigger for file in visit.downloads):
                return [Evidence(
                    "malware", True,
                    f"A real sign-in link that always fails and so leads to {target}, "
                    f"which delivers a file at once.", "T1566.002",
                )]
            return [Evidence(
                "phishing", False,
                f"A real sign-in link that fails without asking anything and so leads to "
                f"{target}. Attackers use this to hide where a link goes.", "T1566.002",
            )]
    return []


def _query(url: str) -> dict[str, str]:
    """Return the first value of each parameter, from the query and the fragment."""
    parts = urlparse(url)
    found = parse_qs(f"{parts.query}&{parts.fragment}"[:8000])
    return {name.lower(): values[0] for name, values in found.items()}
