"""Tests for the live test's counting and for feed errors that must show."""

import pytest

from socbox import livetest
from socbox.feeds import google_safebrowsing
from socbox.feeds.google_safebrowsing import GoogleSafeBrowsingFeed


@pytest.mark.parametrize(
    ("kind", "verdict", "expected"),
    [
        ("phishing", "Malicious", "caught"),
        ("phishing", "Uncertain", "needs a person"),
        ("phishing", "Nothing Found", "missed"),
        ("phishing", "Could Not Check", "not checked"),
        ("phishing", "Error", "not checked"),
        ("good", "Malicious", "false alarm"),
        ("good", "Nothing Found", "correct"),
    ],
)
def test_outcome(kind, verdict, expected):
    assert livetest.outcome(kind, verdict) == expected


def test_one_link_per_host():
    urls = ["https://a.test/1", "https://A.test/2", "https://b.test/", "https://c.test/"]
    assert livetest.one_per_host(urls, 2) == ["https://a.test/1", "https://b.test/"]


def test_summary_counts_and_names_no_link():
    rows = [
        {"kind": "phishing", "outcome": "caught", "feeds": "", "own_verdict": "Malicious",
         "url": "https://bad.test"},
        {"kind": "phishing", "outcome": "caught", "feeds": "VirusTotal",
         "own_verdict": "Nothing Found", "url": "https://bad2.test"},
        {"kind": "phishing", "outcome": "not checked", "own_verdict": "", "feeds": "",
         "url": "https://gone.test"},
        {"kind": "good", "outcome": "false alarm", "feeds": "", "url": "https://ok.test"},
    ]
    text = livetest.summary(rows)
    assert "| Phishing pages that could be opened | 2 |" in text
    assert "| Without the feeds: missed | 1 |" in text
    assert "| Normal pages called Malicious (false alarms) | 1 |" in text
    assert ".test" not in text


class _Refused:
    status_code = 400


def test_google_reports_a_bad_key(monkeypatch):
    """A refused key must not look like "Google doesn't know this link"."""
    monkeypatch.setattr(google_safebrowsing.requests, "post", lambda *a, **k: _Refused())
    result = GoogleSafeBrowsingFeed("bad").check("https://a.test/", "a.test", None)
    assert not result.matched
    assert result.details == "API returned status 400"


def test_check_keys_never_prints_the_key(monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise google_safebrowsing.requests.exceptions.ConnectionError("no route: ?key=SECRET1")

    monkeypatch.setattr(google_safebrowsing.requests, "post", fail)
    assert not livetest.check_keys({"api_keys": {"google_safebrowsing": "SECRET1"}})
    out = capsys.readouterr().out
    assert "SECRET1" not in out
    assert "PROBLEM" in out


def test_google_must_match_the_whole_hash(monkeypatch):
    """Another page that shares the first 4 bytes made a real bank Malicious."""
    url = "https://www.bank.test/"
    ours = next(iter(GoogleSafeBrowsingFeed._expression_hashes(url)))
    answer = {"hash": ours[:6] + "A" * (len(ours) - 7) + "="}

    class _Reply:
        status_code = 200

        def __init__(self, matches):
            self.matches = matches

        def json(self):
            return {"matches": self.matches}

    def post(address, **kwargs):
        if "threatMatches" in address:
            return _Reply([])
        return _Reply([{"threatType": "SOCIAL_ENGINEERING", "threat": answer}])

    monkeypatch.setattr(google_safebrowsing.requests, "post", post)
    feed = GoogleSafeBrowsingFeed("key")
    assert not feed.check(url, "bank.test", None).matched
    answer["hash"] = ours
    assert feed.check(url, "bank.test", None).matched


def test_us_bank_is_not_the_page_that_google_lists() -> None:
    """A real answer from Google: its hash starts like U.S. Bank's, and is another page's."""
    listed = "Ljy4SI5Yfdo5c4ouSrO2znOvtIV6oYtzz9gkG7dWRqg="
    ours = GoogleSafeBrowsingFeed._expression_hashes("https://www.usbank.com/")
    assert listed[:5] in {full[:5] for full in ours}
    assert listed not in ours
