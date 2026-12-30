"""Domain age over RDAP, with WHOIS for endings that have no server there."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from socbox import rdap
from socbox.analyzers import whois_dns
from socbox.analyzers.whois_dns import WhoisDNSAnalyzer

NEW = (datetime.now(timezone.utc) - timedelta(days=3, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
SERVERS = {"services": [[["com", "net"], ["https://rdap.test/v1/"]]]}
ANSWER = {
    "events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
               {"eventAction": "registration", "eventDate": NEW}],
    "entities": [{"roles": ["registrar"], "vcardArray": [
        "vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Demo Privacy Inc"]]]}],
}


@pytest.fixture
def registry(monkeypatch):
    """Answer RDAP from a table, and return the lists of what RDAP and WHOIS were asked."""
    asked: list[str] = []
    old_way: list[str] = []
    answers = {"https://data.iana.org/rdap/dns.json": (200, SERVERS),
               "https://rdap.test/v1/domain/evil.com": (200, ANSWER),
               "https://rdap.test/v1/domain/broken.com": (200, {"events": [{}, "x"]}),
               "https://rdap.test/v1/domain/gone.com": (404, {})}

    def request(method, url, **kwargs):
        asked.append(url)
        code, data = answers[url]

        def check():
            if code >= 400:
                raise OSError(code)
        return SimpleNamespace(status_code=code, json=lambda: data, raise_for_status=check)

    def old(domain, **kwargs):
        old_way.append(domain)
        return SimpleNamespace(creation_date=datetime(2001, 1, 1), registrar=None)

    monkeypatch.setattr(rdap, "_ask_again", 0.0)
    monkeypatch.setattr(rdap, "_servers", {})
    monkeypatch.setattr(rdap.egress, "request", request)
    monkeypatch.setattr(whois_dns.whois, "whois", old)
    return asked, old_way


def _texts(domain: str) -> list[str]:
    return [f.description for f in WhoisDNSAnalyzer()._check_whois(domain)]


def test_the_registry_knows_the_age(registry) -> None:
    asked, old_way = registry
    for _ in range(2):
        assert _texts("evil.com") == [
            "Domain registered very recently (3 days ago)",
            "Domain uses privacy/proxy registration: Demo Privacy Inc",
        ]
    assert len(asked) == 3  # the list of servers is loaded once
    assert old_way == []


@pytest.mark.parametrize("domain", ["shop.zz", "broken.com"])
def test_whois_answers_where_rdap_cannot(registry, domain) -> None:
    assert _texts(domain) == []
    assert registry[1] == [domain]


def test_an_unknown_domain_needs_no_second_question(registry) -> None:
    assert "lookup failed" in _texts("gone.com")[0]
    assert registry[1] == []
