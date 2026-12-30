"""Fake sign-in pages and copies of known brands."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import replace
from typing import Any
from urllib.parse import unquote, urlparse

import tldextract

from socbox.brands import names_a_service, owned_by_brand, uses_name
from socbox.detectors import Evidence
from socbox.models import PageFacts
from socbox.visit import Request, Visit, password_receivers

# Many honest sites let one of these companies check the password for them.
_SIGN_IN_SERVICES = frozenset({
    "auth0.com", "okta.com", "oktapreview.com", "onelogin.com", "amazonaws.com",
    "amazoncognito.com", "googleapis.com", "supabase.co", "microsoftonline.com", "b2clogin.com",
    "ciamlogin.com", "clerk.dev", "stytch.com", "descope.com", "pingidentity.com", "pingone.com",
    "workos.com", "frontegg.com", "fusionauth.io", "salesforce.com", "force.com",
})
# Services that pass on whatever a form or a script sends to them. No sign-in works like that.
_COLLECTORS = re.compile(
    r"(?:^|\.)(?:api\.telegram\.org|discord(?:app)?\.com|hooks\.slack\.com|script\.google\.com"
    r"|formspree\.io|formsubmit\.co|getform\.io|formcarry\.com|submit-form\.com|web3forms\.com"
    r"|usebasin\.com|emailjs\.com|webhook\.site|pipedream\.net|requestcatcher\.com"
    r"|formbold\.com|staticforms\.xyz|sheetdb\.io)$",
)

_MAILBOX = r"(?:mail ?box|web ?mail|inbox|e-?mail(?: account| storage)?)"
_MAIL_PRESSURE = re.compile(
    rf"\b{_MAILBOX}\b[^.!?]{{0,40}}\b(?:is|are|has|have|almost|nearly)\b[^.!?]{{0,30}}"
    r"\b(?:full|exceeded|over quota|limit|out of (?:space|storage))\b"
    rf"|\b{_MAILBOX}\b[^.!?]{{0,60}}\bwill be"
    r" (?:de-?activated|suspended|deleted|closed|terminated|blocked|disabled)\b"
    r"|\b(?:messages|e-?mails)\b[^.!?]{0,30}"
    r"\b(?:are|were|been|is) (?:on hold|held|pending|quarantined|undelivered|blocked"
    r"|not delivered)\b",
    re.IGNORECASE,
)
_FILE_LURE = re.compile(
    r"\b(?:voice ?mail|voice message|shared (?:a |the )?(?:\w+ )?(?:file|document|folder)"
    r"|(?:secure|protected|encrypted) (?:pdf |shared )?(?:document|file|message|pdf)"
    r"|(?:view|open|read|access|download) (?:the |your |this )?"
    r"(?:document|file|pdf|invoice|fax))\b",
    re.IGNORECASE,
)
# "Sign in with your email provider": the one login that no other site can check
_MAIL_LOGIN = re.compile(
    r"\b(?:sign|log)[ -]?in (?:with|using) your e-?mail provider\b"
    r"|\b(?:select|choose|pick) your e-?mail provider\b|\be-?mail(?: account)?(?:'s)? password\b"
    r"|\bpassword (?:of|for|to) your (?:e-?mail|mailbox)\b",
    re.IGNORECASE,
)
# Paths under which only the real services show their sign-in page
MICROSOFT_PATH = re.compile(
    r"^/(?:common|organizations|consumers)/(?:oauth2|login|reprocess|saml2|wsfed"
    r"|getcredentialtype|federation)", re.IGNORECASE,
)
_ACCOUNT_WORDS = re.compile(
    r"\b(?:log|sign)[ -]?in\b|\b(?:password|wallet|appeal)\b|\bverify your\b", re.IGNORECASE,
)
# A text of this length still belongs to a sign-in, not to a website that names a brand.
_STEP_TEXT_LENGTH = 1500
_ADDRESS = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}")


def detect(visit: Visit, facts: list[PageFacts], config: dict[str, Any]) -> list[Evidence]:
    """Return the strongest evidence of each screen."""
    found = []
    pages = join_steps(facts)
    receivers = _receivers(visit, pages, config)
    victim, hidden = address_in_link(visit)
    for page in pages:
        if owned_by_brand(page.host, config):
            continue
        if page.brand == page.sign_in_code == "Okta":
            page = replace(page, brand="")  # companies have it at their own address, see aitm.py
        receiver = receivers.get(_site(page.host), "")
        elsewhere = receiver or page.form_target
        if page.sign_in_code == "Microsoft" and not (elsewhere or page.free_host):
            answers = [r for r in visit.requests + visit.hops if _host(r.url) == page.host]
            if on_microsofts_front(answers):
                if page.new_domain or page.address_sign or not any(
                    "x-ms-ests-server" in answer.headers for answer in answers
                ):
                    found.append(Evidence("phishing", False, (
                        f"{page.host} shows Microsoft's sign-in code. Companies can have that at "
                        f"their own address (Entra External ID), but copies look the same."
                    ), "T1566.002"))
                page = replace(page, sign_in_code="")
        shown = victim and (
            page.prefilled.lower() == victim or victim in page.text.lower()
        )
        proof = _proof(page, receiver, config)
        reason = proof or _hint(page, receiver, victim if shown and hidden else "", config)
        if reason:
            found.append(Evidence("phishing", bool(proof), reason, "T1566.002"))
    return found


def join_steps(facts: list[PageFacts]) -> list[PageFacts]:
    """Carry the brand from the page that asks for the account to the one with the password.

    Sign-in pages ask in two steps, and the second one often shows no name any more.
    """
    joined: list[PageFacts] = []
    first: PageFacts | None = None
    for page in facts:
        if first and page.asks_password and _site(first.host) == _site(page.host):
            if not page.brand:
                page = replace(
                    page, brand=first.brand, brand_address=first.brand_address,
                    brand_leads_title=first.brand_leads_title, own_sign_in=first.own_sign_in,
                )
            if not page.sign_in_code:
                page = replace(
                    page, sign_in_code=first.sign_in_code, code_rewritten=first.code_rewritten,
                )
        elif page.asks_account and (
            page.sign_in_code or page.brand and len(page.text) < _STEP_TEXT_LENGTH
        ):
            first = page
        joined.append(page)
    return joined


def on_microsofts_front(answers: list[Request]) -> bool:
    """Can these answers come from a company's own address for Entra External ID?

    Microsoft serves those through Azure Front Door, and never under /common/.
    """
    return any("x-azure-ref" in answer.headers for answer in answers) and not any(
        MICROSOFT_PATH.match(urlparse(answer.url).path) for answer in answers
    )


def _host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:  # a page may ask for any nonsense
        return ""


def _site(host: str) -> str:
    return tldextract.extract(host).registered_domain or host


def _receivers(
    visit: Visit, pages: list[PageFacts], config: dict[str, Any],
) -> dict[str, str]:
    """Return which foreign host got the password, for each site that asked for one."""
    asking = {_site(page.host) for page in pages if page.asks_password}
    hosts = [
        host for host in password_receivers(visit, config)
        if _site(host) not in asking and _site(host) not in _SIGN_IN_SERVICES
    ]
    # The one that explains the most comes first.
    hosts.sort(key=lambda host: not _COLLECTORS.search(host))
    return {site: hosts[0] for site in asking} if hosts else {}


def address_in_link(visit: Visit) -> tuple[str, bool]:
    """Return the email address that the link carries, and if it was encoded there."""
    for url in [visit.url, *(hop.url for hop in visit.hops)][:20]:
        rest = url[:4000].partition("://")[2].partition("/")[2]
        for part in re.split(r"[/?#&=,;$!*]", rest)[:60]:
            part = unquote(part)
            if match := _ADDRESS.fullmatch(part):
                return match.group().lower(), False
            if match := _ADDRESS.fullmatch(_decode(part)):
                return match.group().lower(), True
    return "", False


def _decode(text: str) -> str:
    """Read *text* as hexadecimal or base64. Return "" if it is neither."""
    if not 8 <= len(text) <= 400:
        return ""
    try:
        if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", text):
            return bytes.fromhex(text).decode("ascii")
        plain = text.rstrip("=").replace("-", "+").replace("_", "/")
        return base64.b64decode(plain + "=" * (-len(plain) % 4), validate=True).decode("ascii")
    except (binascii.Error, ValueError):
        return ""


def _proof(page: PageFacts, receiver: str, config: dict[str, Any]) -> str:
    """Return the sentence for evidence that decides on its own, or ""."""
    if page.asks_password and _COLLECTORS.search(receiver):
        return (
            f"The page sends the password to {receiver}, a service that only passes it on "
            f"to somebody. No real sign-in works like that."
        )
    if page.asks_password and page.chat_bot and not page.several_forms:
        return (
            f"The page asks for a password, and its script sends messages to a chat "
            f"({page.chat_bot}). No real sign-in works like that."
        )
    if page.sign_in_code in ("Microsoft", "Google") and (page.asks_password or page.asks_account):
        return (
            f"Copy of {page.sign_in_code}'s sign-in page: it has the same program code, "
            f"but {page.host} isn't {page.sign_in_code}'s address."
        )

    if page.brand and page.asks_password:
        brand = page.brand
        target = receiver if page.own_sign_in else ""
        if page.form_target not in _SIGN_IN_SERVICES:
            target = page.form_target or target
        if target:
            return f"Fake {brand} sign-in page: it asks for a password and sends it to {target}."
        if page.own_sign_in:
            return (
                f"Fake {brand} sign-in page: it shows {brand}'s logo and asks for a password, "
                f"but {page.host} has nothing to do with {brand}."
            )
        sign = page.address_sign
        if not sign and _poses_as_brand(page, config):
            sign = f"the address {page.host} uses the brand's name"
        if sign:
            return f"Fake {brand} sign-in page: it asks for a password, and {sign}."

    if page.brand and page.brand_address:
        brand = page.brand
        everyday = brand in (config.get("everyday_names") or [])
        if page.brand_address == "copy" and not (everyday and not page.new_domain):
            return (
                f"Copy of {brand}: the page names {brand}, "
                f"but {page.host} isn't {brand}'s address."
            )
        # A company's own server (github.company.com) gets a new certificate every few weeks.
        sign = page.address_sign or (
            page.new_certificate if uses_name(_site(page.host), brand, config) else ""
        )
        if sign:
            return f"Fake {brand} page: the address {page.host} uses the brand's name, and {sign}."

    if page.asks_password and _MAIL_PRESSURE.search(page.text):
        if receiver:
            return (
                f"Fake webmail page: it warns about the mailbox, asks for the password "
                f"and sends it to {receiver}."
            )
        if page.prefilled and _site(page.prefilled.split("@")[1]) != _site(page.host):
            return (
                f"Fake webmail page: it warns about the mailbox of {page.prefilled} and asks "
                f"for the password, but {page.host} doesn't belong to that address."
            )

    if page.asks_password and _MAIL_LOGIN.search(page.text) and _FILE_LURE.search(page.text):
        return (
            "The page asks for the password of the visitor's mailbox to open a document. "
            "No document service does that."
        )

    if page.brand and page.brand_leads_title and page.asks_card:
        sign = page.address_sign or page.new_domain or (
            f"anybody can publish a page on {page.host}" if page.free_host else ""
        )
        if sign:
            return f"Fake {page.brand} page: it asks for a payment card, and {sign}."

    if page.disguised_password:
        label = page.disguised_password
        if "password" not in label:
            return f"The page asks for a password in a field that it labels \"{label}\"."
        if page.free_host:
            return (
                f"The page collects passwords in a normal text field on {page.host}, "
                f"where anybody can publish a page."
            )
    return ""


def _poses_as_brand(page: PageFacts, config: dict[str, Any]) -> bool:
    """Does the address use the brand's name, and in a way that only a fake one does?

    Companies name their own servers after a product: microsoft365.company.com.
    """
    site = page.host if page.free_host else _site(page.host)
    if not uses_name(site, page.brand, config):
        return False
    everyday = page.brand in (config.get("everyday_names") or [])
    return bool(
        page.new_domain or page.new_certificate or page.free_host
        or names_a_service(site) or (page.brand_leads_title and not everyday)
    )


def _hint(
    page: PageFacts, receiver: str, victim: str, config: dict[str, Any],
) -> str:
    """Return the sentence for evidence that needs a person to look, or "".

    *victim* is the address that was hidden in the link and that the page shows.
    """
    if page.brand and page.asks_password and not _writes_about_brand(page, receiver):
        return (
            f"The page names {page.brand} and asks for a password, "
            f"but {page.host} isn't a known {page.brand} address."
        )
    if page.brand and page.own_sign_in:
        return (
            f"The page looks like {page.brand}'s sign-in page, "
            f"but {page.host} isn't a known {page.brand} address."
        )
    if page.brand and page.brand_address:
        return (
            f"The page names {page.brand} and uses the name in its address, "
            f"but {page.host} isn't a known {page.brand} address."
        )
    if page.brand and page.brand_leads_title and page.asks_card:
        return (
            f"The page presents itself as {page.brand} and asks for a payment card, "
            f"but {page.host} isn't a known {page.brand} address."
        )
    # Fans and developers write about Gemini, Discord or Steam on free hosts too.
    everyday = page.brand in (config.get("everyday_names") or [])
    if page.brand and page.brand_leads_title and page.free_host and (
        not everyday or _ACCOUNT_WORDS.search(page.text)
    ):
        return (
            f"The page presents itself as {page.brand} on {page.host}, "
            f"where anybody can publish a page."
        )
    if page.brand and page.new_domain:
        return f"The page names {page.brand}, and its address is new: {page.new_domain}."
    if page.disguised_password:
        return "The page asks for a password in a normal text field."
    if _MAIL_LOGIN.search(page.text) and _FILE_LURE.search(page.text):
        return "The page wants a sign-in with the visitor's mailbox to open a document."
    if page.chat_bot:
        return (
            f"The page collects what the visitor types, and its script sends messages to a chat "
            f"({page.chat_bot}). Fake bank and prize pages work like that."
        )
    if page.asks_national_id and (page.new_domain or page.free_host):
        return "The page asks for a national ID number, and " + (
            page.new_domain or f"anybody can publish a page on {page.host}"
        ) + "."
    return _hint_without_brand(page, receiver, victim) if page.asks_password else ""


def _writes_about_brand(page: PageFacts, receiver: str) -> bool:
    """Is this a website of its own, such as a news site, with an article about the brand?"""
    return page.names_itself and len(page.text) > _STEP_TEXT_LENGTH and not (
        page.own_sign_in or page.brand_address or page.address_sign or page.new_domain
        or page.free_host or receiver or page.form_target
    )


def _hint_without_brand(page: PageFacts, receiver: str, victim: str) -> str:
    """Judge a page that asks for a password and names no known brand."""
    target = page.form_target if page.form_target not in _SIGN_IN_SERVICES else ""
    target = target or receiver
    # shop.com and shop-api.net belong together.
    if target and not _same_name(target, page.host):
        return f"The page asks for a password and sends it to {target}."
    if _MAIL_PRESSURE.search(page.text):
        return "The page warns about a mailbox and asks for its password, as fake webmail pages do."
    if victim:
        return (
            f"The page asks for the password of {victim}. The address was hidden in the link, "
            f"as phishing kits do it."
        )
    if page.only_picture:
        return (
            "The page asks for a password, but everything around the fields is a picture. "
            "Fake sign-in pages do that to hide their text from scanners."
        )
    weak_address = page.new_domain or (
        f"anybody can publish a page on {page.host}" if page.free_host else ""
    )
    if weak_address and page.organization:
        return (
            f"The page asks for a password in the name of \"{page.organization}\", "
            f"but the address doesn't contain that name, and {weak_address}."
        )
    if weak_address and _FILE_LURE.search(page.text):
        return f"The page asks for a password to open a file or message, and {weak_address}."
    return ""


def _same_name(one: str, other: str) -> bool:
    """Do two domains look like one company's, such as shop.com and shop-api.net?"""
    names = [tldextract.extract(host).domain for host in (one, other)]
    first = [name.split("-")[0] for name in names]
    short, long = sorted((name.replace("-", "") for name in names), key=len)
    return (len(short) >= 4 and short in long) or (first[0] == first[1] and len(first[0]) >= 5)
