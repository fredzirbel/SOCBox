"""Adversary in the middle: a site that passes on a brand's real sign-in page.

The visitor signs in at the real service, MFA included, and the site in between keeps
the session cookie. What gives it away is that the brand's own server software answers
under a foreign name.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import tldextract

from socbox.brands import owned_by_brand
from socbox.detectors import Evidence
from socbox.detectors.phishing import join_steps
from socbox.models import PageFacts
from socbox.visit import Request, Visit

# Paths under which only the real services show their sign-in page
_MICROSOFT_PATH = re.compile(
    r"^/(?:common|organizations|consumers)/(?:oauth2|login|reprocess|saml2|wsfed"
    r"|getcredentialtype|federation)", re.IGNORECASE,
)
_GOOGLE_PATH = re.compile(
    r"^/(?:v3/signin/|servicelogin|o/oauth2/|interactivelogin|_/signin/)", re.IGNORECASE,
)


def detect(visit: Visit, facts: list[PageFacts], config: dict[str, Any]) -> list[Evidence]:
    """Return the evidence for a sign-in page that is passed on, or for a kit that relays it."""
    foreign: dict[str, list[Request]] = {}
    for request in visit.requests + visit.hops:
        host = urlparse(request.url).hostname or ""
        if request.status and host and not owned_by_brand(host, config):
            foreign.setdefault(host, []).append(request)

    found = [
        _passed_on("Microsoft", host) for host, answers in foreign.items()
        if _is_microsoft_server(answers)
    ]
    found += [
        _passed_on("Google", host) for host, answers in foreign.items()
        if any("__Host-GAPS" in answer.cookies for answer in answers)
    ]
    for page in join_steps(facts):
        if owned_by_brand(page.host, config):
            continue
        answers = foreign.get(page.host, [])
        paths = [urlparse(answer.url).path for answer in answers]
        if page.sign_in_code == "Microsoft" and (
            page.code_rewritten and not _is_microsofts_front(answers)
            or any(_MICROSOFT_PATH.match(path) for path in paths)
        ):
            found.append(_passed_on("Microsoft", page.host))
        elif page.sign_in_code == "Google" and (
            page.host.startswith("accounts.") or any(_GOOGLE_PATH.match(path) for path in paths)
        ):
            found.append(_passed_on("Google", page.host))
        elif page.sign_in_code == "Okta" or _is_okta_server(answers):
            found += _judge_okta(page, _is_okta_server(answers))
        elif page.asks_password or page.asks_account:
            found += _judge_kit(page, visit, config)
    return found


def _passed_on(brand: str, host: str) -> Evidence:
    return Evidence(
        "aitm", True,
        f"{host} passes on {brand}'s real sign-in page. Who signs in there loses the "
        f"password and the session, even with MFA (AiTM).",
        "T1557",
    )


def _is_microsoft_server(answers: list[Request]) -> bool:
    """Did Microsoft's sign-in server give these answers?"""
    real = any(
        "x-ms-ests-server" in answer.headers
        or any(name.startswith("ESTSAUTH") for name in answer.cookies)
        or ("buid" in answer.cookies and any(n.startswith("esctx") for n in answer.cookies))
        for answer in answers
    )
    return real and (not _is_microsofts_front(answers) or any(
        _MICROSOFT_PATH.match(urlparse(answer.url).path) for answer in answers
    ))


def _is_microsofts_front(answers: list[Request]) -> bool:
    """Can this be a company's own address for Entra External ID?

    Microsoft serves those through Azure Front Door, and never under /common/.
    """
    return any("x-azure-ref" in answer.headers for answer in answers)


def _is_okta_server(answers: list[Request]) -> bool:
    return any("x-okta-request-id" in answer.headers for answer in answers)


def _judge_okta(page: PageFacts, live: bool) -> list[Evidence]:
    """Tell a company's own address for Okta (login.company.com) from a fake one.

    Both run Okta's real software, so only the address can tell.
    """
    if not (page.asks_password or page.asks_account):
        return []
    site = tldextract.extract(page.host)
    takes_name = "okta" in site.domain.split("-") or (page.new_domain and "okta" in site.domain)
    kind, technique = ("aitm", "T1557") if live else ("phishing", "T1566.002")
    if takes_name:
        return [Evidence(
            kind, True,
            f"Fake Okta sign-in page: {site.registered_domain} uses Okta's name, "
            f"but it doesn't belong to Okta.", technique,
        )]
    if page.new_domain and page.organization:
        return [Evidence(
            kind, True,
            f"Fake Okta sign-in page for \"{page.organization}\": the address "
            f"doesn't contain that name, and {page.new_domain}.", technique,
        )]
    sign = page.new_domain or (
        f"the address doesn't contain the name \"{page.organization}\"" if page.organization
        else f"anybody can publish a page on {page.host}" if page.free_host else ""
    )
    if sign:
        return [Evidence(
            kind, False,
            f"An Okta sign-in page on {page.host}. Companies may use their own address, "
            f"but {sign}.", technique,
        )]
    return []


def _judge_kit(page: PageFacts, visit: Visit, config: dict[str, Any]) -> list[Evidence]:
    """Look for signs that a rebuilt sign-in page talks to the real service while it is used."""
    copied = page.sign_in_code or (page.brand if page.own_sign_in else "")
    hosts = [(r.kind, urlparse(r.url).hostname or "") for r in visit.requests]
    if copied and any(k == "websocket" and not owned_by_brand(h, config) for k, h in hosts):
        return [Evidence(
            "aitm", True,
            f"Fake {copied} sign-in page on {page.host} with a live connection to its operator, "
            f"who signs in at the real one at the same time (AiTM).", "T1557",
        )]
    # Microsoft keeps the logos and backgrounds of its customers' sign-in pages there.
    if any(re.search(r"(?:^|\.)msauthimages\.(?:net|cn)$", h) for _, h in hosts):
        return [Evidence(
            "aitm", bool(copied),
            f"{page.host} shows an organisation's own logo or background from Microsoft's real "
            f"sign-in page, as AiTM kits do for each victim.", "T1557",
        )]
    return []
