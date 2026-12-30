"""How a scan puts the answers together: two domains, one report."""

from __future__ import annotations

import socbox.scanner as scanner
from socbox.analyzers.base import BaseAnalyzer
from socbox.config import load_config
from socbox.models import AnalyzerResult, AnalyzerStatus, FeedResult, Finding, RiskCategory
from socbox.visit import Request, Screen, Visit

PASTED, LANDING = "https://tracker.com/c/1", "https://evil.com/login"
FAKE_LOGIN = """<title>Netflix</title><h1>Sign in to Netflix</h1>
    <form action="/in"><input type="password"></form>"""


class _Whois(BaseAnalyzer):
    name = "WHOIS/DNS Inspection"
    weight = 15.0

    def analyze(self, url, config):
        new = "evil.com" in url
        text = "Domain registered very recently (3 days ago)" if new else "Domain is old"
        points = 30.0 if new else 0.0
        return AnalyzerResult(
            self.name, AnalyzerStatus.COMPLETED, points, self.weight,
            [Finding(text, points, "info")],
        )


class _Feeds(BaseAnalyzer):
    name = "Threat Feed Integration"
    weight = 0.0

    def analyze(self, url, config):
        self.last_feed_results = [
            FeedResult("VirusTotal", False, details="0 of 70" if "tracker" in url else "2 of 70",
                       raw_response={"malicious": 0 if "tracker" in url else 2}),
        ]
        return AnalyzerResult(self.name, AnalyzerStatus.COMPLETED, 0.0, self.weight)


def _scan(monkeypatch, *addresses: str):
    """Scan a link that leads over *addresses* to a fake sign-in page."""
    monkeypatch.setattr(scanner, "ADDRESS_ANALYZERS", [_Whois, _Feeds])
    monkeypatch.setattr(scanner, "_get_browser", lambda **kwargs: (None, None))
    monkeypatch.setattr(scanner, "open_link", lambda url, *args, **kwargs: Visit(
        url, [Screen("", addresses[-1], "Netflix", FAKE_LOGIN)],
        hops=[Request("GET", a, "document") for a in addresses],
    ))
    events: list[tuple[str, dict]] = []
    report = scanner.scan_url(
        addresses[0], load_config(), on_event=lambda name, data: events.append((name, data)),
    )
    return report, events


def test_the_landing_domain_is_checked_too(monkeypatch) -> None:
    report, events = _scan(monkeypatch, PASTED, LANDING)
    whois = next(r for r in report.analyzer_results if r.analyzer_name == _Whois.name)
    assert [f.description for f in whois.findings] == [
        "Domain is old: tracker.com", "Domain registered very recently (3 days ago): evil.com",
    ]
    assert whois.score == 30.0
    [feed] = report.feed_results
    assert feed.details == "2 of 70: evil.com"
    assert report.final_url == LANDING
    assert report.redirect_chain == [PASTED, LANDING]
    # The new domain is the second sign that makes the fake sign-in page a sure thing.
    assert report.risk_category is RiskCategory.MALICIOUS
    assert report.attack_type == "phishing"
    assert "evil.com" in report.reasons[0]
    score = next(data for name, data in events if name == "score")
    assert (score["attack_type"], score["reasons"]) == (report.attack_type, report.reasons)


def test_one_domain_is_checked_once(monkeypatch) -> None:
    report, _ = _scan(monkeypatch, LANDING)
    whois = next(r for r in report.analyzer_results if r.analyzer_name == _Whois.name)
    assert [f.description for f in whois.findings] == [
        "Domain registered very recently (3 days ago)",
    ]


def test_an_analyzer_that_fails_does_not_stop_the_scan(monkeypatch) -> None:
    def fail(self, url, config):
        raise RuntimeError("no answer")

    monkeypatch.setattr(_Whois, "analyze", fail)
    report, _ = _scan(monkeypatch, LANDING)
    whois = next(r for r in report.analyzer_results if r.analyzer_name == _Whois.name)
    assert whois.status is AnalyzerStatus.ERROR
    assert report.risk_category is RiskCategory.UNCERTAIN


def test_a_human_check_alone_is_no_all_clear(monkeypatch) -> None:
    gate = Screen("", PASTED, "Check", "<title>Check</title><p>Verify you are human</p>")
    page = Screen('Clicked "Verify"', PASTED, "Bakery", "<title>Bakery</title><p>" + "Bread. " * 9)

    def verdict(*screens: Screen) -> RiskCategory:
        monkeypatch.setattr(scanner, "ADDRESS_ANALYZERS", [_Feeds])
        monkeypatch.setattr(scanner, "_get_browser", lambda **kwargs: (None, None))
        monkeypatch.setattr(scanner, "open_link", lambda url, *args, **kwargs: Visit(
            url, list(screens), hops=[Request("GET", PASTED, "document")],
        ))
        return scanner.scan_url(PASTED, load_config()).risk_category

    gone = Screen("", PASTED, "", "<h1>This page is unavailable</h1><p>Contact support.</p>")
    assert verdict(gone) is RiskCategory.COULD_NOT_CHECK
    assert verdict(gate) is RiskCategory.COULD_NOT_CHECK
    assert verdict(gate, page) is RiskCategory.NOTHING_FOUND
