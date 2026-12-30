"""Tests for the URLhaus feed. Its answers are made up here."""

from __future__ import annotations

import pytest
import requests

from socbox.config import load_config
from socbox.feeds import urlhaus
from socbox.feeds.urlhaus import UrlhausFeed
from socbox.models import AnalyzerResult, AnalyzerStatus, FeedResult, RiskCategory
from socbox.scoring import calculate_score


@pytest.fixture
def ask(monkeypatch):
    """Return a function that asks the feed, with the given answers of URLhaus."""
    def run(url: str, answers: dict[str, dict], status: int = 200) -> tuple[FeedResult, list[str]]:
        asked = []

        def post(address, data, headers, timeout):
            what = address.rstrip("/").rsplit("/", 1)[-1]
            asked.append(what)
            assert headers == {"Auth-Key": "SECRET"}
            response = requests.Response()
            response.status_code = status
            answer = {"query_status": "ok", **answers[what]} if what in answers else {
                "query_status": "no_results"}
            response.json = lambda: answer
            return response

        monkeypatch.setattr(urlhaus.requests, "post", post)
        return UrlhausFeed("SECRET", config=load_config()).check(url, "", None), asked
    return run


def test_the_exact_address(ask) -> None:
    result, _ = ask("https://github.com/x/a.exe", {
        "url": {"threat": "malware_download", "url_status": "online"}})
    assert result.matched and result.raw_response == {"match": "url"}


@pytest.mark.parametrize("host", ["github.com", "drive.google.com", "bucket.s3.amazonaws.com"])
def test_a_shared_host_is_not_asked_about(ask, host) -> None:
    result, asked = ask(f"https://{host}/x", {"host": {"urls": [{"url_status": "online"}]}})
    assert not result.matched
    assert asked == ["url"]


def test_other_addresses_of_the_host(ask) -> None:
    url = "https://hacked-demo.com/x"
    assert ask(url, {"host": {"urls": [{"url_status": "online"}]}})[0].matched
    assert not ask(url, {"host": {"urls": [{"url_status": "offline"}]}})[0].matched
    assert not ask(url, {})[0].matched


def test_a_refused_key_is_no_answer(ask) -> None:
    result, _ = ask("https://a-demo.com/", {}, status=403)
    assert not result.matched and result.details == "API returned status 403"


@pytest.mark.parametrize("match, category", [
    ("url", RiskCategory.MALICIOUS), ("host", RiskCategory.UNCERTAIN),
])
def test_what_a_match_does_to_the_score(match, category) -> None:
    quiet = [AnalyzerResult("URL Lexical Analysis", AnalyzerStatus.COMPLETED, 5.0, 15.0)]
    feeds = [FeedResult("VirusTotal", False), FeedResult("URLhaus", True, "", {"match": match})]
    assert calculate_score(quiet, feeds, load_config())[1] is category


def test_a_file_counts_only_with_a_name(monkeypatch) -> None:
    feed = UrlhausFeed("SECRET")
    monkeypatch.setattr(feed, "_ask", lambda *a: {"signature": "AgentTesla"})
    assert feed.file_name("0" * 64) == "AgentTesla"
    monkeypatch.setattr(feed, "_ask", lambda *a: {"signature": None})
    assert feed.file_name("0" * 64) == ""
