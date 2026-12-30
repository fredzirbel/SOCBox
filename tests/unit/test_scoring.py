"""Tests for the score: how clues add up, and what each of them weighs."""

from __future__ import annotations

import itertools

import pytest
import requests

from socbox.config import load_config
from socbox.detectors import Evidence
from socbox.feeds import abuseipdb, virustotal
from socbox.feeds.abuseipdb import AbuseIPDBFeed
from socbox.feeds.virustotal import VirusTotalFeed
from socbox.models import AnalyzerResult, AnalyzerStatus, FeedResult, Finding, RiskCategory
from socbox.scoring import KINDS, WEIGHTS, Clue, add_up, feed_weight
from socbox.verdict import Verdict, decide

CLUES = [
    Clue("page", 0.5, "a"), Clue("domain", 0.2, "b"), Clue("feeds", 0.35, "c"),
    Clue("domain", 0.05, "d"), Clue("", 0.0, "e"),
]


def _vt(engines: int) -> FeedResult:
    return FeedResult("VirusTotal", engines >= 3, f"{engines} of 90", {"malicious": engines})


def _found(*signs: str) -> list[AnalyzerResult]:
    findings = [Finding(f"Found {sign}", "low", sign) for sign in signs]
    return [AnalyzerResult("Checks", AnalyzerStatus.COMPLETED, findings)]


def _judge(
    signs: tuple[str, ...] = (), feeds: tuple[FeedResult, ...] = (),
    evidence: tuple[Evidence, ...] = (), config: dict | None = None,
) -> Verdict:
    return decide(
        _found(*signs), list(feeds), list(evidence), None, "", config or load_config(),
    )


# --- The math -------------------------------------------------------------------

def test_the_order_makes_no_difference() -> None:
    assert len({str(add_up(list(order))["clues"]) for order in itertools.permutations(CLUES)}) == 1


def test_a_clue_never_lowers_the_score() -> None:
    clues = [Clue(kind, w / 10, f"{kind}{w}") for kind in KINDS for w in range(10)]
    for size in range(len(CLUES) + 1):
        before = add_up(CLUES[:size])["score"]
        assert all(add_up([*CLUES[:size], clue])["score"] >= before for clue in clues)


def test_quiet_checks_change_nothing() -> None:
    loud = _judge(evidence=(Evidence("phishing", False, "A hint."),))
    quiet = _judge(tuple(s for s, (_, w) in WEIGHTS.items() if not w),
                   (_vt(0), FeedResult("URLhaus", False)),
                   (Evidence("phishing", False, "A hint."),))
    assert quiet.score == loud.score


def test_the_breakdown_keeps_its_shape() -> None:
    result = add_up(CLUES)
    assert set(result) == {"version", "score", "clues", "noted", "coverage"}
    assert result["version"] == 2
    assert [(c["kind"], c["label"], c["weight"], c["doubt_left"]) for c in result["clues"]] == [
        ("page", "Page", 50, 50.0), ("feeds", "Threat feeds", 35, 32.5),
        ("domain", "Domain", 20, 26.0),
    ]
    assert result["score"] == 74.0
    assert result["noted"] == ["d", "e"]
    assert add_up([]) == {"version": 2, "score": 0.0, "clues": [], "noted": [], "coverage": []}


# --- What things weigh ------------------------------------------------------------

def test_how_the_address_looks_never_decides() -> None:
    everything = _judge(tuple(WEIGHTS))
    assert everything.category is RiskCategory.UNCERTAIN


@pytest.mark.parametrize("signs", [
    ("login_form", "hidden_fields", "path_words", "form_elsewhere", "other_site", "script_apis"),
    ("no_mail", "no_tls", "no_frame_rules", "login_form"),
    ("new_domain", "new_certificate", "no_mail", "tld"),
    ("typosquat",), ("foreign_letters", "new_certificate"), ("raw_ip", "no_tls"),
])
def test_what_honest_sites_have(signs: tuple[str, ...]) -> None:
    assert _judge(signs).category is RiskCategory.NOTHING_FOUND


def test_a_new_lookalike_domain_needs_a_person() -> None:
    verdict = _judge(("typosquat", "new_domain"))
    assert verdict.category is RiskCategory.UNCERTAIN
    assert verdict.reason == "Found typosquat; Found new_domain."


@pytest.mark.parametrize("engines, category", [
    (1, RiskCategory.NOTHING_FOUND), (2, RiskCategory.NOTHING_FOUND), (3, RiskCategory.UNCERTAIN),
    (6, RiskCategory.UNCERTAIN), (7, RiskCategory.MALICIOUS), (60, RiskCategory.MALICIOUS),
])
def test_virustotal_counts_by_engines(engines: int, category: RiskCategory) -> None:
    alone = _judge(feeds=(_vt(engines),))
    assert alone.category is category
    # The other feeds, asked or not, change nothing.
    others = (FeedResult("Google Safe Browsing", False), FeedResult("AbuseIPDB", False))
    assert _judge(feeds=(*others, _vt(engines))).score == alone.score


def test_more_engines_never_weigh_less() -> None:
    weights = [feed_weight(_vt(n)) for n in range(95)]
    assert weights == sorted(weights) and weights[1] > 0


def test_abuseipdb_alone_is_no_verdict() -> None:
    assert _judge(feeds=(FeedResult("AbuseIPDB", True),)).category is RiskCategory.NOTHING_FOUND


# --- The guards -------------------------------------------------------------------

def test_the_score_itself_says_proof_and_hint() -> None:
    proof = _judge(evidence=(Evidence("phishing", True, "Proof."),))
    assert proof.category is RiskCategory.MALICIOUS and proof.score >= 90
    hint = _judge(evidence=(Evidence("phishing", False, "Hint."),))
    bands = load_config()["scoring"]["thresholds"]
    assert bands["safe"] < hint.score < bands["malicious"]


def test_a_hint_and_a_second_kind_of_clue() -> None:
    hint = Evidence("phishing", False, "Hint.")
    assert _judge(evidence=(hint,), feeds=(_vt(5),)).category is RiskCategory.MALICIOUS
    assert _judge(("new_domain",), evidence=(hint,)).category is RiskCategory.UNCERTAIN
    # Two hints about the page are still one kind.
    assert _judge(evidence=(hint, Evidence("scam", False, "Other."))).score == 50


def test_own_thresholds_cant_make_one_hint_malicious() -> None:
    config = load_config()
    config["scoring"]["thresholds"] = {"safe": 60, "malicious": 61}
    hint = Evidence("phishing", False, "Hint.")
    assert _judge(evidence=(hint,), config=config).category is RiskCategory.UNCERTAIN
    config["scoring"]["thresholds"] = {"safe": 10, "malicious": 40}
    assert _judge(evidence=(hint,), config=config).category is RiskCategory.UNCERTAIN


def test_confidence() -> None:
    proof = Evidence("phishing", True, "Proof.")
    sure = _judge(("new_domain", "typosquat"), (_vt(20),), (proof,))
    assert (sure.score, sure.confidence) == (99.8, 99.0)
    assert _judge(feeds=(_vt(8),)).confidence == 82
    assert _judge(feeds=(_vt(4),)).confidence == 0


# --- What the feeds pass on -----------------------------------------------------------

def _answer(monkeypatch, module, data: dict, status: int = 200) -> None:
    response = requests.Response()
    response.status_code = status
    response.json = lambda: {"data": data}
    monkeypatch.setattr(module.requests, "get", lambda *args, **kwargs: response)


def test_virustotal_keeps_a_count_below_the_limit(monkeypatch) -> None:
    stats = {"malicious": 1, "suspicious": 1, "harmless": 60}
    _answer(monkeypatch, virustotal, {"attributes": {"last_analysis_stats": stats}})
    result = VirusTotalFeed("key").check("https://a.test/", "a.test", None)
    assert not result.matched and result.answered
    assert 0 < feed_weight(result) < 0.2


def test_a_used_up_quota_is_no_answer(monkeypatch) -> None:
    _answer(monkeypatch, virustotal, {}, status=429)
    assert not VirusTotalFeed("key").check("https://a.test/", "a.test", None).answered


@pytest.mark.parametrize("about, counts", [
    ({"usageType": "Fixed Line ISP"}, True), ({}, True),
    ({"usageType": "Data Center/Web Hosting/Transit"}, False),
    ({"usageType": "Content Delivery Network"}, False),
    ({"usageType": "Fixed Line ISP", "isWhitelisted": True}, False),
])
def test_abuseipdb_doesnt_count_for_shared_addresses(monkeypatch, about, counts) -> None:
    _answer(monkeypatch, abuseipdb, {"abuseConfidenceScore": 100, **about})
    result = AbuseIPDBFeed("key").check("https://a.test/", "a.test", "192.0.2.1")
    assert result.matched is counts
    assert bool(feed_weight(result)) is counts
