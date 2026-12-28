"""The verdict: what SOC Box tells the analyst about a URL, and why.

The score (``socbox.scoring``) is an average over many small hints. An average is
a poor judge of a page that is plainly an attack: seven quiet checks outvote the
one that saw a fake sign-in page. So the verdict is made in three steps:

1. **Proof decides.** A few combinations have no harmless explanation, for
   example a page that names PayPal, asks for a password and sends it to
   another domain. One of them is enough for Malicious.
2. **Strong hints stop the all-clear.** A password page with a brand on a
   foreign domain is at least Uncertain.
3. **Otherwise the score decides.** A low score is only "Nothing Found", never
   "Safe". If SOC Box didn't get to see the page, it says "Could Not Check".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any

from socbox.models import (
    AnalyzerResult,
    FeedResult,
    FileDownloadInfo,
    PageFacts,
    RiskCategory,
    ThreatClassification,
)
from socbox.scoring import calculate_score

# Analyzers that judge the address itself, and how many points make one of their
# findings a second sign (raw IP address, lookalike name, new domain, ...).
_ADDRESS_ANALYZERS = ("URL Lexical Analysis", "WHOIS/DNS Inspection")
_ADDRESS_SIGN_POINTS = 15.0

# Instructions fill a lure page. In an article about lures they are one part of many.
_LURE_TEXT_LENGTH = 1200

_COPY_CALL = r"(?:clipboard\.write|execcommand\(['\"]copy|clipboarddata\.setdata)"
_COMMAND = (
    r"(?:powershell|pwsh|mshta|cmd(?:\.exe)?\s+/c|-enc\b|\biex\b"
    r"|curl\s[^\n]{0,200}\|\s*(?:ba|z)?sh)"
)
_COPIES_COMMAND = re.compile(
    rf"{_COPY_CALL}.{{0,400}}{_COMMAND}|{_COMMAND}.{{0,400}}{_COPY_CALL}",
    re.IGNORECASE | re.DOTALL,
)
_HUMAN_CHECK = re.compile(
    r"(?:verify|confirm|prove)\W+(?:that\W+)?you(?:'re|\W+are)\W+(?:a\W+)?(?:human|not a robot)"
    r"|not a robot|complete the verification",
    re.IGNORECASE,
)

# "Claim your 100,000 coins, enter your username, verification required"
_REWARD = re.compile(
    r"\b(?:claim|get|receive|redeem|win)\b.{0,40}"
    r"(?:free|reward|bonus|gift|prize|airdrop|\d[\d,.]{3,})",
    re.IGNORECASE | re.DOTALL,
)
_REWARD_ASKS = re.compile(
    r"\b(?:enter|connect|type)\b.{0,20}(?:user ?name|wallet|player id|gamertag|e-?mail)",
    re.IGNORECASE,
)
_REWARD_CHECK = re.compile(r"verif(?:y|ication)|not a robot", re.IGNORECASE)

_PROOF_SCORE = 90.0
_PROOF_CONFIDENCE = 95.0
_HINT_SCORE = 45.0


@dataclass
class Verdict:
    """The final answer for one scan."""

    score: float
    category: RiskCategory
    confidence: float
    reason: str


def decide(
    results: list[AnalyzerResult],
    feeds: list[FeedResult],
    page: PageFacts,
    techniques: list[ThreatClassification],
    download: FileDownloadInfo | None,
    config: dict[str, Any],
) -> Verdict:
    """Return the verdict for a finished scan. See the module text for the rules."""
    score, category, confidence = calculate_score(results, feeds, config)
    malicious_from = float(config.get("scoring", {}).get("thresholds", {}).get("malicious", 60))
    # A provider's warning in place of the page is not a file.
    downloaded = download is not None and download.detected and not page.blocked_as

    proof = _proof(results, page, {t.id for t in techniques}, download)
    if download is not None and downloaded and (proof or category is RiskCategory.MALICIOUS):
        return Verdict(
            max(score, malicious_from), RiskCategory.MALICIOUS_DOWNLOAD,
            max(confidence, _PROOF_CONFIDENCE) if proof else confidence,
            proof or "The address delivers a file, and the evidence against it is strong.",
        )
    if proof:
        return Verdict(max(score, _PROOF_SCORE), RiskCategory.MALICIOUS, _PROOF_CONFIDENCE, proof)
    if category is RiskCategory.MALICIOUS:
        return Verdict(score, category, confidence, _strongest(results, feeds))
    if download is not None and downloaded:
        return Verdict(
            max(score, _HINT_SCORE), RiskCategory.SUSPICIOUS_DOWNLOAD, confidence,
            _download_reason(download),
        )

    hint = _hint(results, page, techniques)
    if hint:
        return Verdict(max(score, _HINT_SCORE), RiskCategory.UNCERTAIN, 50.0, hint)
    if category is RiskCategory.UNCERTAIN:
        return Verdict(score, category, confidence, _strongest(results, feeds))
    if page.problem:
        return Verdict(score, RiskCategory.COULD_NOT_CHECK, 0.0, page.problem)
    return Verdict(
        score, category, confidence,
        "No signs of an attack. That is not proof that the page is safe.",
    )


def decide_without_feeds(
    results: list[AnalyzerResult],
    page: PageFacts,
    techniques: list[ThreatClassification],
    download: FileDownloadInfo | None,
    config: dict[str, Any],
) -> Verdict:
    """The verdict from SOC Box's own checks, as if nobody else knew the page yet.

    The live test uses it: a page that VirusTotal lists says little about how
    well SOC Box recognizes new ones.
    """
    if page.blocked_as:
        page = replace(page, blocked_as="", problem="A provider's warning hides the page.")
        download = None
    if download is not None:
        download = replace(download, vt_detections=0)
    own = [r for r in results if r.analyzer_name != "Threat Feed Integration"]
    return decide(own, [], page, techniques, download, config)


def _proof(
    results: list[AnalyzerResult],
    page: PageFacts,
    techniques: set[str],
    download: FileDownloadInfo | None,
) -> str:
    """Return the sentence for evidence that decides on its own, or ""."""
    if download is not None and download.vt_detections > 0:
        return (
            f"VirusTotal knows the file as malicious "
            f"({download.vt_detections} of {download.vt_total_engines} engines)."
        )
    if page.blocked_as:
        return f"{page.blocked_as}."

    lure = len(page.text) < _LURE_TEXT_LENGTH
    if "clickfix" in techniques:
        if _COPIES_COMMAND.search("\n".join(page.scripts)):
            return (
                "ClickFix: the page puts a command on the clipboard and tells the "
                "visitor to run it."
            )
        if lure and _HUMAN_CHECK.search(page.text):
            return "ClickFix: a fake human check tells the visitor to paste and run a command."

    if page.brand and page.asks_password:
        brand = page.brand
        if page.form_target:
            return (
                f"Fake {brand} sign-in page: it asks for a password and sends it "
                f"to {page.form_target}."
            )
        sign = _address_sign(results)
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
        sign = _address_sign(results) or _new_certificate(results)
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

    delivered = page.program_link or (download.filename if download and download.detected else "")
    if "fake_update" in techniques and lure and delivered:
        return f"Fake update: the page says that software is out of date and offers {delivered}."
    return ""


def _hint(
    results: list[AnalyzerResult], page: PageFacts, techniques: list[ThreatClassification],
) -> str:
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
    if page.brand and (new := _new_domain(results)):
        return f"The page names {page.brand}, and its address is new: {new}."
    if page.disguised_password:
        return "The page asks for a password in a normal text field."
    if (
        len(page.text) < _LURE_TEXT_LENGTH and _REWARD.search(page.text)
        and _REWARD_ASKS.search(page.text) and _REWARD_CHECK.search(page.text)
    ):
        return "The page promises a reward and asks for an account name and a verification."
    if page.asks_password and page.form_target:
        return f"The page asks for a password and sends it to {page.form_target}."
    for technique in techniques:
        if technique.id == "clickfix":
            return "The page describes how to paste and run a command (ClickFix)."
        if technique.id == "tech_support_scam" and len(technique.evidence) >= 2:
            return "The page warns about a virus and shows a phone number to call."
    return ""


def _download_reason(download: FileDownloadInfo) -> str:
    known = (
        f"None of {download.vt_total_engines} VirusTotal engines reports it"
        if download.vt_total_engines else "VirusTotal has no result for it"
    )
    name = download.filename or "a file"
    return f"The address delivers {name}. {known}. New malware looks the same."


def _address_sign(results: list[AnalyzerResult]) -> str:
    """Return what makes the address itself suspicious, or ""."""
    for result in results:
        if result.analyzer_name in _ADDRESS_ANALYZERS:
            for finding in result.findings:
                # Of the WHOIS findings, only a new domain counts. A missing DNS
                # record can't be a sign against a page that was just shown.
                if result.analyzer_name.startswith("WHOIS") and "registered" not in (
                    finding.description
                ):
                    continue
                if finding.score_contribution >= _ADDRESS_SIGN_POINTS:
                    text = finding.description
                    return text[0].lower() + text[1:]
    return ""


def _new_domain(results: list[AnalyzerResult]) -> str:
    """Return the finding about a domain that is only days old, or ""."""
    for result in results:
        for finding in result.findings:
            if finding.description.startswith("Domain registered very recently"):
                return finding.description[0].lower() + finding.description[1:]
    return ""


def _new_certificate(results: list[AnalyzerResult]) -> str:
    """Return the finding about a certificate that is only days old, or ""."""
    for result in results:
        for finding in result.findings:
            if finding.description.startswith("Certificate issued very recently"):
                return finding.description[0].lower() + finding.description[1:]
    return ""


def _strongest(results: list[AnalyzerResult], feeds: list[FeedResult]) -> str:
    """Name what the score is mostly made of."""
    listed = [feed.feed_name for feed in feeds if feed.matched]
    if listed:
        return f"Listed by {' and '.join(listed)}."
    findings = sorted(
        (f for r in results for f in r.findings if f.score_contribution > 0),
        key=lambda f: f.score_contribution, reverse=True,
    )
    return "; ".join(f.description for f in findings[:3]) + "." if findings else ""
