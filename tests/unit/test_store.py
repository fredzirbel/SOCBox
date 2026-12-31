"""Tests for the database of scans, and for what the web app does with old ones."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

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


def test_roundtrip() -> None:
    store.save_entries([_entry()])
    assert store.load_entry("abc") == _entry()
    assert store.load_entry("abd") is None


def test_disposition_set_and_preserved_on_resave() -> None:
    store.save_entries([_entry()])

    assert store.set_disposition("abc", "TP", "fred", "malicious", "2026-01-01T01:00:00+00:00")
    assert store.load_entry("abc")["disposition"]["disposition"] == "TP"

    # Re-saving scan data must NOT clobber the disposition.
    store.save_entries([_entry()])
    assert store.load_entry("abc")["disposition"]["disposition"] == "TP"


def test_set_disposition_unknown_scan() -> None:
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
def test_reports_with_the_old_and_the_new_score_open(monkeypatch, score) -> None:
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled", "service_tokens": [], "oidc": {}})
    entry = _entry()
    entry["report"].update(score)
    store.save_entries([entry])
    monkeypatch.setattr(app_module, "_scans", {})
    report = app_module._find_scan("abc")["report"]
    assert report.analyzer_results[0].findings[0].description == "Long URL"
    assert report.feed_results[0].answered is (score is OLD_SCORE)
    page = TestClient(app_module.app).get("/results/abc")
    assert page.status_code == 200
    assert "Long URL" in page.text


# --- Old scans ------------------------------------------------------------------------


def _old(scan_id: str, days: float, **report) -> dict:
    entry = _entry(scan_id)
    date = datetime.now(timezone.utc) - timedelta(days=days)
    entry["report"].update({"timestamp": date.isoformat(), "analyzer_results": [],
                            "page_text": "Hello"} | report)
    return entry


@pytest.fixture
def client(monkeypatch):
    """The web app right after a restart: nothing in memory."""
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled", "service_tokens": [], "oidc": {}})
    monkeypatch.setattr(app_module, "_scans", {})
    return TestClient(app_module.app)


def test_an_old_scan_opens_everywhere_and_keeps_what_the_analyst_said(client) -> None:
    store.save_entries([_old("abc", 60)])
    app_module._scans.clear()
    answers = {"clicked": "yes", "clicks": 3, "emails": None, "requested": [], "priority": ""}
    requests = {
        "/results/abc": None, "/api/results/abc": None, "/api/kql/abc": None,
        "/api/v1/scan/abc": None, "/api/v1/url/text?scan_id=abc": {},
        "/api/v1/scan/abc/disposition": {"disposition": "TP", "note": "Known"},
        "/api/escalation/abc": {"answers": answers},
    }
    for path, body in requests.items():
        app_module._scans.clear()
        reply = client.get(path) if body is None else client.post(path, json=body)
        assert reply.status_code == 200, path
    app_module._scans.clear()
    assert "already_complete" in client.get("/stream/abc").text
    app_module._scans.clear()
    page = client.get("/results/abc").text
    assert 'data-disposition="TP" aria-pressed="true"' in page and 'value="Known"' in page
    assert 'name="clicked" value="yes" checked' in page


def test_the_memory_holds_only_the_recent_scans(client, monkeypatch) -> None:
    monkeypatch.setattr(app_module, "_MAX_IN_MEMORY", 3)
    store.save_entries([_old(f"s{i}", 1) for i in range(6)])
    assert all(app_module._find_scan(f"s{i}") for i in range(6))
    assert list(app_module._scans) == ["s3", "s4", "s5"]


def test_the_start_page_shows_the_last_ten_after_a_restart(client) -> None:
    store.save_entries([_old(f"s{i:02}", 1) for i in range(12)])
    page = client.get("/").text
    shown = [f"s{i:02}" for i in range(12) if f"/results/s{i:02}" in page]
    assert shown == [f"s{i:02}" for i in range(2, 12)]
    assert page.index("/results/s11") < page.index("/results/s02")


def test_old_scans_and_their_pictures_go(client, monkeypatch, tmp_path) -> None:
    folder = tmp_path / "shots"
    folder.mkdir()
    monkeypatch.setattr(app_module, "_SCREENSHOT_DIR", folder)
    outside = tmp_path / "out_20250101_000000.png"
    names = {name: f"{name}_20250101_000000_123456.png" for name in ("old", "new", "odd", "lost")}
    kept = ["scan_cache.json", "bulk_cache.json", "socbox.db", "mine.png", names["new"],
            names["odd"]]
    for path in [outside, folder / "path_20250101_000000.png",
                 *(folder / name for name in [*names.values(), *kept])]:
        path.write_text("x")
        os.utime(path, (1, 1))
    os.utime(folder / names["new"])

    def shot(name: str) -> dict:
        return {"filename": name, "url": "", "action": ""}

    store.save_entries([
        _old("old", 91, screens=[shot(names["old"]), shot(f"../{outside.name}"),
                                 shot(str(outside)), shot("socbox.db"), shot(None), "x"],
             screenshot_path="/app/screenshots/path_20250101_000000.png"),
        _old("new", 89, screens=[shot(names["new"])]),
        _old("odd", 0, timestamp="yesterday", screens=[shot(names["odd"])]),
        _old("none", 0, timestamp=None),
        _old("naive", 0, timestamp="2020-01-01T00:00:00"),
        _old("damaged", 99),
    ])
    with sqlite3.connect(store._db_path) as conn:
        conn.execute("UPDATE scans SET entry_json='{' WHERE scan_id='damaged'")
    store.save_bulk({"bulk_id": "a"}, "2020-01-01T00:00:00+00:00")
    store.save_bulk({"bulk_id": "b"})
    app_module._find_scan("old")

    app_module._clean_up()
    assert [i for i in ("old", "new", "odd", "none", "naive", "damaged") if store.load_entry(i)] \
        == ["new", "odd", "none"]
    assert client.get("/results/old").status_code == 404
    assert sorted(path.name for path in folder.iterdir()) == sorted(kept)
    assert outside.exists()
    assert store.load_bulk("a") is None and store.load_bulk("b")

    monkeypatch.setitem(app_module._config, "storage", {"keep_days": 0})  # forever
    store.save_entries([_old("ancient", 9999)])
    app_module._clean_up()
    assert store.load_entry("ancient")


def test_the_app_cleans_up_when_it_starts(client, monkeypatch) -> None:
    done = threading.Event()
    monkeypatch.setattr(app_module, "_clean_up", done.set)
    monkeypatch.setattr(app_module, "shutdown_browser", lambda: None)
    monkeypatch.setattr(app_module._scan_executor, "shutdown", lambda wait: None)
    with client:
        assert done.wait(5)


def test_a_damaged_row_leaves_the_others_alone(client) -> None:
    store.save_entries([_old(f"s{i}", 1) for i in range(5)])
    for i in range(5):
        store.set_disposition(f"s{i}", "FP", "", "", "")
    with sqlite3.connect(store._db_path) as conn:
        conn.execute("UPDATE scans SET entry_json='{' WHERE scan_id='s0'")
        conn.execute("UPDATE scans SET entry_json='[1]' WHERE scan_id='s1'")
        conn.execute("UPDATE scans SET url=CAST(X'FF' AS TEXT), score='x', confidence='x', "
                     "created_at=NULL WHERE scan_id='s2'")
        conn.execute("UPDATE scans SET url=NULL, verdict=NULL WHERE scan_id='s3'")
    for page in ("/", "/compare"):
        assert "/results/s4" in client.get(page).text
    assert [client.get(f"/results/s{i}").status_code for i in (0, 1, 4)] == [404, 404, 200]


def test_a_database_from_before_still_works(client, monkeypatch, tmp_path) -> None:
    """With the table as it was in December 2026, and the files from before that."""
    old = tmp_path / "old.db"
    with sqlite3.connect(old) as conn:
        conn.execute(
            "CREATE TABLE scans (scan_id TEXT PRIMARY KEY, url TEXT, final_url TEXT, verdict TEXT, "
            "score REAL, confidence REAL, created_at TEXT, disposition TEXT, disposition_by TEXT, "
            "disposition_at TEXT, disposition_note TEXT, entry_json TEXT NOT NULL)")
        conn.execute("INSERT INTO scans VALUES ('abc', 'http://x.com', '', 'Likely Phishing', 55, "
                     "50, '2026-01-01', 'TP', '', '', 'Why', ?)", (json.dumps(_entry()),))
    bulk = {"bulk_id": "0123456789ab", "urls": ["https://a.test"], "results": [None]}
    (tmp_path / "bulk.json").write_text(json.dumps(["x", {"bulk_id": 1}, bulk]))
    (tmp_path / "scans.json").write_text(json.dumps([_entry("gone")]))
    monkeypatch.setattr(app_module, "_DB_PATH", old)
    monkeypatch.setattr(app_module, "_BULK_CACHE_FILE", tmp_path / "bulk.json")
    monkeypatch.setattr(app_module, "_CACHE_FILE", tmp_path / "scans.json")
    app_module._open_store()
    assert app_module._find_scan("abc")["disposition"]["note"] == "Why"
    assert app_module._find_scan("gone") is None  # only for a database without scans
    assert "https://a.test" in client.get("/bulk?id=0123456789ab").text

    monkeypatch.setattr(app_module, "_DB_PATH", tmp_path / "new.db")
    (tmp_path / "scans.json").write_text(json.dumps([7, {"scan_id": "bad"}, _entry("gone")]))
    app_module._open_store()
    assert app_module._find_scan("gone")
