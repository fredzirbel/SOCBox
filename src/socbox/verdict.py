"""The verdict: what SOC Box tells the analyst about a URL, and why.

The score (``socbox.scoring``) adds up all clues to one number, and its band is the verdict:
Nothing Found, Uncertain or Malicious. A few guards stand around it:

1. **Proof decides.** A few combinations have no harmless explanation, for
   example a page that names PayPal, asks for a password and sends it to
   another domain. One of them is enough for Malicious.
2. **Strong hints stop the all-clear.** A password page with a brand on a
   foreign domain is at least Uncertain.
3. **Without proof, one kind of clue isn't enough** for Malicious, unless it is a
   threat feed or a file.
4. A low score is only "Nothing Found", never "Safe". If SOC Box didn't get to see
   the page, it says "Could Not Check".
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
from socbox.scoring import UNKNOWN_FILE, Check, Clue, add_up, collect_clues


@dataclass
class Verdict:
    """The final answer for one scan."""

    score: float
    category: RiskCategory
    confidence: float
    reason: str
    attack_type: str = ""  # of the strongest evidence
    reasons: list[str] = field(default_factory=list)  # all evidence, strongest first
    breakdown: dict[str, Any] = field(default_factory=dict)  # see socbox.scoring.add_up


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
            "T1204.002", "file",
        ))
    if download is not None and download.urlhaus_name:
        found.append(Evidence(
            "malware", True, f"URLhaus knows the file as malware ({download.urlhaus_name}).",
            "T1204.002", "file",
        ))
    found += [
        Evidence("phishing", True, f"{page.blocked_as}.", "T1566.002", "feeds")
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
    checks: list[Check] | None = None,
) -> Verdict:
    """Return the verdict for a finished scan. See the module text for the rules.

    *problem* says why the page could not be judged, "" if it could. *checks* say what
    SOC Box could find out, for the confidence of Nothing Found.
    """
    ranked = sorted(evidence, key=lambda e: not e.proof)
    # A file that SOC Box could read and that holds nothing risky is like a harmless page.
    if download is not None and download.harmless:
        download = None

    clues = collect_clues(results, feeds, ranked)
    if download is not None:
        clues.append(Clue("file", UNKNOWN_FILE, _download_reason(download)))
    breakdown = add_up(clues)
    breakdown["coverage"] = [{"text": c.text, "ok": c.ok} for c in checks or []]
    score = breakdown["score"]
    category = _category(breakdown, ranked, download is not None, problem, config)

    if category in (RiskCategory.MALICIOUS, RiskCategory.MALICIOUS_DOWNLOAD):
        confidence = min(score, 99.0)
    elif category is RiskCategory.NOTHING_FOUND:
        # It never reaches certainty: a check can only miss what it doesn't know.
        confidence = 85.0 - sum(c.loss for c in checks or [] if not c.ok)
    else:
        confidence = 0.0

    if category is RiskCategory.NOTHING_FOUND:
        reason = "No signs of an attack. That is not proof that the page is safe."
    elif category is RiskCategory.COULD_NOT_CHECK:
        reason = problem
    else:
        reason = _reason(breakdown, ranked, feeds)
    return Verdict(
        score, category, round(confidence, 1), reason,
        attack_type=ranked[0].type if ranked else "",
        reasons=list(dict.fromkeys(e.reason for e in ranked)),
        breakdown=breakdown,
    )


def _category(
    breakdown: dict[str, Any], ranked: list[Evidence], has_file: bool, problem: str,
    config: dict[str, Any],
) -> RiskCategory:
    bands = config["scoring"]["thresholds"]
    score, kinds = breakdown["score"], [clue["kind"] for clue in breakdown["clues"]]
    proof = bool(ranked) and ranked[0].proof
    if proof or (
        score >= bands["malicious"] and (len(kinds) > 1 or kinds[0] in ("feeds", "file"))
    ):
        return RiskCategory.MALICIOUS_DOWNLOAD if has_file else RiskCategory.MALICIOUS
    if has_file:
        return RiskCategory.SUSPICIOUS_DOWNLOAD
    if ranked or score > bands["safe"]:
        return RiskCategory.UNCERTAIN
    return RiskCategory.COULD_NOT_CHECK if problem else RiskCategory.NOTHING_FOUND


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


def _reason(breakdown: dict[str, Any], ranked: list[Evidence], feeds: list[FeedResult]) -> str:
    """Name what the verdict is mostly made of."""
    if ranked and ranked[0].proof:
        return ranked[0].reason
    listed = [feed.feed_name for feed in feeds if feed.matched]
    if listed and breakdown["clues"][0]["kind"] == "feeds":
        return f"Listed by {' and '.join(listed)}."
    if ranked:
        return ranked[0].reason
    return "; ".join(clue["text"].rstrip(".") for clue in breakdown["clues"][:3]) + "."
