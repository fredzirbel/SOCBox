"""Tests for the SQLite scan/disposition store (socbox.store)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import socbox.store as store
import socbox.web.app as app_module
import socbox.web.auth as auth


def _entry(scan_id: str = "abc") -> dict:
    return {
        "scan_id": scan_id,
        "domain": "x.com",
        "ip": "1.2.3.4",
        "disposition": None,
        "report": {
            "url": "http://x.com",
            "final_url": "http://x.com/final",
            "risk_category": "Malicious",
            "overall_score": 80,
            "confidence": 100,
            "timestamp": "2026-01-01T00:00:00+00:00",
        },
    }


def test_roundtrip(tmp_path) -> None:
    store.init(tmp_path / "t.db")
    store.save_entries([_entry()])
    loaded = store.load_entries()
    assert len(loaded) == 1
    assert loaded[0]["scan_id"] == "abc"
    assert loaded[0].get("disposition") is None


def test_disposition_set_and_preserved_on_resave(tmp_path) -> None:
    store.init(tmp_path / "t.db")
    store.save_entries([_entry()])

    assert store.set_disposition("abc", "TP", "fred", "malicious", "2026-01-01T01:00:00+00:00")
    assert store.load_entries()[0]["disposition"]["disposition"] == "TP"

    # Re-saving scan data must NOT clobber the disposition.
    store.save_entries([_entry()])
    assert store.load_entries()[0]["disposition"]["disposition"] == "TP"


def test_set_disposition_unknown_scan(tmp_path) -> None:
    store.init(tmp_path / "t.db")
    assert store.set_disposition("nope", "FP", "a", "", "t") is False


OLD_SCORE = {
    "analyzer_results": [{
        "analyzer_name": "URL Lexical Analysis", "status": "COMPLETED", "score": 10.0,
        "max_weight": 20.0, "error_message": "",
        "findings": [{"description": "Long URL", "score_contribution": 10.0, "severity": "low"}],
    }],
    "feed_results": [{"feed_name": "VirusTotal", "matched": False, "details": "0 of 90"}],
    "score_breakdown": {
        "analyzers": [{"name": "URL Lexical Analysis", "contribution": 2.0}],
        "threat_feeds": None, "composite": 2.0, "raised_to": 90.0,
    },
}
NEW_SCORE = {
    "analyzer_results": [{
        "analyzer_name": "URL Lexical Analysis", "status": "COMPLETED", "error_message": "",
        "findings": [{"description": "Long URL", "severity": "low", "sign": "long_url"}],
    }],
    "feed_results": [{"feed_name": "VirusTotal", "matched": False, "details": "API returned "
                      "status 429", "answered": False}],
    "score_breakdown": {"version": 2, "score": 95.0, "clues": [], "noted": [], "coverage": []},
}


@pytest.mark.parametrize("score", [OLD_SCORE, NEW_SCORE])
def test_reports_with_the_old_and_the_new_score_open(tmp_path, monkeypatch, score) -> None:
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled", "service_tokens": [], "oidc": {}})
    entry = _entry()
    entry["report"].update(score)
    store.init(tmp_path / "t.db")
    store.save_entries([entry])
    scans = app_module._deserialize_scans(store.load_entries())
    report = scans["abc"]["report"]
    assert report.analyzer_results[0].findings[0].description == "Long URL"
    assert report.feed_results[0].answered is (score is OLD_SCORE)
    monkeypatch.setitem(app_module._scans, "abc", scans["abc"])
    page = TestClient(app_module.app).get("/results/abc")
    assert page.status_code == 200
    assert "Long URL" in page.text
