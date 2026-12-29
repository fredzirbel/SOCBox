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

from dataclasses import dataclass, field
from typing import Any

from socbox.detectors import Evidence
from socbox.models import (
    AnalyzerResult,
    FeedResult,
    FileDownloadInfo,
    PageFacts,
    RiskCategory,
)
from socbox.scoring import calculate_score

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
    attack_type: str = ""  # of the strongest evidence
    reasons: list[str] = field(default_factory=list)  # all evidence, strongest first


def outside_evidence(
    facts: list[PageFacts], download: FileDownloadInfo | None,
) -> list[Evidence]:
    """Return what others know already: VirusTotal about the file, a provider about the page."""
    found = []
    if download is not None and download.vt_detections > 0:
        found.append(Evidence(
            # One or two engines are often wrong about a new or rare program.
            "malware", download.vt_detections >= 3,
            f"VirusTotal knows the file as malicious "
            f"({download.vt_detections} of {download.vt_total_engines} engines).",
            "T1204.002",
        ))
    if download is not None and download.urlhaus_name:
        found.append(Evidence(
            "malware", True, f"URLhaus knows the file as malware ({download.urlhaus_name}).",
            "T1204.002",
        ))
    found += [
        Evidence("phishing", True, f"{page.blocked_as}.", "T1566.002")
        for page in facts if page.blocked_as
    ]
    return found


def decide(
    results: list[AnalyzerResult],
    feeds: list[FeedResult],
    evidence: list[Evidence],
    download: FileDownloadInfo | None,
    problem: str,
    config: dict[str, Any],
) -> Verdict:
    """Return the verdict for a finished scan. See the module text for the rules.

    *problem* says why the page could not be judged, "" if it could.
    """
    ranked = sorted(evidence, key=lambda e: not e.proof)
    verdict = _decide(results, feeds, ranked, download, problem, config)
    verdict.attack_type = ranked[0].type if ranked else ""
    verdict.reasons = list(dict.fromkeys(e.reason for e in ranked))
    return verdict


def _decide(
    results: list[AnalyzerResult],
    feeds: list[FeedResult],
    ranked: list[Evidence],
    download: FileDownloadInfo | None,
    problem: str,
    config: dict[str, Any],
) -> Verdict:
    score, category, confidence = calculate_score(results, feeds, config)
    malicious_from = float(config.get("scoring", {}).get("thresholds", {}).get("malicious", 60))
    proof = ranked[0].reason if ranked and ranked[0].proof else ""

    # A file that SOC Box could read and that holds nothing risky is like a harmless page.
    if download is not None and download.harmless:
        download = None

    if download is not None and (proof or category is RiskCategory.MALICIOUS):
        return Verdict(
            max(score, malicious_from), RiskCategory.MALICIOUS_DOWNLOAD,
            max(confidence, _PROOF_CONFIDENCE) if proof else confidence,
            proof or "The address delivers a file, and the evidence against it is strong.",
        )
    if proof:
        return Verdict(max(score, _PROOF_SCORE), RiskCategory.MALICIOUS, _PROOF_CONFIDENCE, proof)
    if category is RiskCategory.MALICIOUS:
        return Verdict(score, category, confidence, _strongest(results, feeds))
    if download is not None:
        return Verdict(
            max(score, _HINT_SCORE), RiskCategory.SUSPICIOUS_DOWNLOAD, confidence,
            ranked[0].reason if ranked else _download_reason(download),
        )
    if ranked:
        return Verdict(max(score, _HINT_SCORE), RiskCategory.UNCERTAIN, 50.0, ranked[0].reason)
    if category is RiskCategory.UNCERTAIN:
        return Verdict(score, category, confidence, _strongest(results, feeds))
    if problem:
        return Verdict(score, RiskCategory.COULD_NOT_CHECK, 0.0, problem)
    return Verdict(
        score, category, confidence,
        "No signs of an attack. That is not proof that the page is safe.",
    )


def _download_reason(download: FileDownloadInfo) -> str:
    known = (
        f"None of {download.vt_total_engines} VirusTotal engines reports it"
        if download.vt_total_engines else "VirusTotal has no result for it"
    )
    name = download.filename or "a file"
    how = f"{download.trigger}, and the page delivers" if download.trigger else (
        "The address delivers"
    )
    return f"{how} {name}. {known}. New malware looks the same."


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
