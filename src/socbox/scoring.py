"""The score: how much doubt the clues of a scan leave that a link is an attack.

Each clue has a kind and a weight from 0 to 1: the share of the remaining doubt that it
takes away. score = 100 * (1 - (1 - w1) * (1 - w2) * ...). So a quiet check never lowers
the score, and the order of the clues makes no difference.

Only the strongest clue of each kind counts. Clues of one kind often tell the same thing
twice: VirusTotal's engines include Google Safe Browsing and URLhaus, and a new domain has
a new certificate. Different kinds are closer to independent.

The weights are estimates from the practice pages and two live tests, not probabilities
that somebody measured. ``socbox-livetest`` shows how well they hold.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from socbox.detectors import Evidence
from socbox.models import AnalyzerResult, FeedResult

KINDS = {
    "page": "Page", "feeds": "Threat feeds", "file": "File", "address": "Web address",
    "domain": "Domain", "path": "Way to the page",
}

# What the detectors say (socbox.detectors). Proof alone is Malicious, a hint alone Uncertain.
PROOF, HINT = 0.95, 0.5
# A security provider's warning page: like a strong feed, we didn't see the attack ourselves.
PROVIDER = 0.9
# A file that SOC Box couldn't clear. Most downloads are harmless, but this one is unknown.
UNKNOWN_FILE = 0.35

# VirusTotal by number of engines. One or two are often wrong. From ten on, more add little.
_ENGINES = (0.0, 0.05, 0.12, 0.35, 0.45, 0.55, 0.65, 0.75, 0.82, 0.87, 0.92)
# Google lists a page, and URLhaus an exact address, only after a check of its own.
_LISTED = 0.92
# URLhaus knows other addresses of the host. Often a hacked site with one bad corner.
_HOST_LISTED = 0.45
# AbuseIPDB is about the server's address, not about the page.
_BAD_IP = 0.15

# Findings of the analyzers, by their sign: (kind, weight). All of these together stay far
# below Malicious: how an address looks never proves what the page does.
WEIGHTS: dict[str, tuple[str, float]] = {
    # One letter away from a brand. Short honest names are that too, so it needs company.
    "typosquat": ("address", 0.25),
    "at_sign": ("address", 0.2),  # hides the real host. Nobody else writes links like that
    "raw_ip": ("address", 0.2),  # rare for a public site, normal for a device
    "brand_in_name": ("address", 0.15),  # with a free certificate. Resellers do it too
    "foreign_letters": ("address", 0.1),  # lookalike letters, or just an umlaut
    "tld": ("address", 0.1),  # cheap endings, which small honest sites like as well
    "hyphens": ("address", 0.1),
    "deep_subdomain": ("address", 0.1),
    "encoded": ("address", 0.05),  # trackers and search links are full of them
    # Most phishing domains are days old. But every honest site was new once.
    "new_domain": ("domain", 0.2),
    "young_domain": ("domain", 0.1),
    "wrong_certificate": ("domain", 0.2),  # browsers warn, so honest sites fix it
    "expired_certificate": ("domain", 0.1),
    "new_certificate": ("domain", 0.05),  # renewals come every few weeks
    "shortener": ("path", 0.1),  # hides the target, but newsletters use them too
    "downgrade": ("path", 0.1),
    "many_redirects": ("path", 0.1),
    "leads_to_sign_in": ("path", 0.1),  # on another site. Many firms rent their login
    "leads_to_brand": ("path", 0.1),
    # Normal on honest sites, so only noted. In the live tests most of these were more common
    # on good sites than on phishing pages. The others only look telling, because the good
    # sites were big companies: small ones have no mail server and no TLS either. With a
    # foreign brand they matter, and the detectors look at that.
    **dict.fromkeys((
        "login_form", "hidden_fields", "password_alone", "form_elsewhere", "script_apis",
        "brand_named", "path_words", "long_url", "no_tls", "no_certificate", "no_mail", "no_dns",
        "private_owner", "no_frame_rules", "server_software", "other_site", "next_sign_in",
        "file_type",
    ), ("", 0.0)),
}


@dataclass
class Clue:
    """One thing that speaks for an attack."""

    kind: str  # a key of KINDS, or "" if it weighs nothing
    weight: float  # 0 to 1
    text: str


@dataclass
class Check:
    """Something that SOC Box tried to find out, and whether that worked."""

    text: str
    ok: bool
    loss: float = 0.0  # points that a failure takes from the confidence of Nothing Found


def feed_weight(feed: FeedResult) -> float:
    """Weigh the answer of one feed. It doesn't matter which others were asked."""
    answer = feed.raw_response or {}
    if feed.feed_name == "VirusTotal":
        engines = int(answer.get("malicious") or 0) + int(answer.get("suspicious") or 0)
        return _ENGINES[min(engines, len(_ENGINES) - 1)]
    if not feed.matched:
        return 0.0
    if feed.feed_name == "Google Safe Browsing":
        return _LISTED
    if feed.feed_name == "URLhaus":
        return _LISTED if answer.get("match") == "url" else _HOST_LISTED
    if feed.feed_name == "AbuseIPDB":
        return 0.0 if answer.get("shared") else _BAD_IP
    return 0.0


def evidence_weight(evidence: Evidence) -> float:
    if evidence.kind == "feeds":
        return PROVIDER
    return PROOF if evidence.proof else HINT


def collect_clues(
    results: list[AnalyzerResult], feeds: list[FeedResult], evidence: list[Evidence],
) -> list[Clue]:
    """Turn everything that a scan found into clues."""
    clues = [Clue(e.kind, evidence_weight(e), e.reason) for e in evidence]
    clues += [
        Clue("feeds", feed_weight(feed), f"{feed.feed_name}: {feed.details}".strip(": "))
        for feed in feeds if feed.matched or feed_weight(feed)
    ]
    clues += [
        Clue(*WEIGHTS[finding.sign], finding.description)
        for result in results for finding in result.findings if finding.sign in WEIGHTS
    ]
    return clues


def add_up(clues: list[Clue]) -> dict[str, Any]:
    """Return the score and how it came about, as the report shows it."""
    strongest: dict[str, Clue] = {}
    for clue in clues:
        if clue.weight > 0 and (
            clue.kind not in strongest or clue.weight > strongest[clue.kind].weight
        ):
            strongest[clue.kind] = clue
    counted = sorted(strongest.values(), key=lambda clue: (-clue.weight, clue.kind))
    # Multiplied in one fixed order, so that rounding can't make a difference either.
    rows = [
        {
            "kind": clue.kind, "label": KINDS[clue.kind], "text": clue.text,
            "weight": round(100 * clue.weight),
            "doubt_left": round(100 * math.prod(1 - c.weight for c in counted[:number]), 1),
        }
        for number, clue in enumerate(counted, 1)
    ]
    used = {clue.text for clue in counted}
    return {
        "version": 2,
        "score": round(100 - rows[-1]["doubt_left"], 1) if rows else 0.0,
        "clues": rows,
        "noted": list(dict.fromkeys(c.text for c in clues if c.text not in used)),
        "coverage": [],
    }
