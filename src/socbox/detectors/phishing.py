"""Fake sign-in pages and copies of known brands."""

from __future__ import annotations

from typing import Any

from socbox.detectors import Evidence
from socbox.models import PageFacts
from socbox.visit import Visit


def detect(visit: Visit, facts: list[PageFacts], config: dict[str, Any]) -> list[Evidence]:
    """Return the strongest evidence of each screen."""
    found = []
    for page in facts:
        proof = _proof(page)
        reason = proof or _hint(page)
        if reason:
            found.append(Evidence("phishing", bool(proof), reason, "T1566.002"))
    return found


def _proof(page: PageFacts) -> str:
    """Return the sentence for evidence that decides on its own, or ""."""
    if page.brand and page.asks_password:
        brand = page.brand
        if page.form_target:
            return (
                f"Fake {brand} sign-in page: it asks for a password and sends it "
                f"to {page.form_target}."
            )
        sign = page.address_sign
        if brand.lower().replace(" ", "") in page.host.lower():
            sign = f"the address {page.host} uses the brand's name"
        if sign:
            return f"Fake {brand} sign-in page: it asks for a password, and {sign}."

    if page.brand and page.brand_address:
        brand = page.brand
        if page.brand_address == "copy":
            return (
                f"Copy of {brand}: the page names {brand}, "
                f"but {page.host} isn't {brand}'s address."
            )
        sign = page.address_sign or page.new_certificate
        if sign:
            return f"Fake {brand} page: the address {page.host} uses the brand's name, and {sign}."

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


def _hint(page: PageFacts) -> str:
    """Return the sentence for evidence that needs a person to look, or ""."""
    if page.brand and page.asks_password:
        return (
            f"The page names {page.brand} and asks for a password, "
            f"but {page.host} isn't a known {page.brand} address."
        )
    if page.brand and page.brand_address:
        return (
            f"The page names {page.brand} and uses the name in its address, "
            f"but {page.host} isn't a known {page.brand} address."
        )
    if page.brand and page.brand_leads_title and page.free_host:
        return (
            f"The page presents itself as {page.brand} on {page.host}, "
            f"where anybody can publish a page."
        )
    if page.brand and page.new_domain:
        return f"The page names {page.brand}, and its address is new: {page.new_domain}."
    if page.disguised_password:
        return "The page asks for a password in a normal text field."
    if page.asks_password and page.form_target:
        return f"The page asks for a password and sends it to {page.form_target}."
    return ""
