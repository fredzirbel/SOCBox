""""You vs SOC Box": how a verdict compares with the analyst's conclusion."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import socbox.web.app as webapp
import socbox.web.auth as auth
from socbox import store
from socbox.web import compare

NOTED = "<b>The brand's name</b> in the address"


@pytest.mark.parametrize(("verdict", "tp", "btp", "fp"), [
    ("Malicious", "Agree", "Agree", "False alarm"),
    ("Malicious File Download", "Agree", "Agree", "False alarm"),
    ("Confirmed Phishing", "Agree", "Agree", "False alarm"),  # of an older version
    ("Nothing Found", "Missed attack", "Open", "Agree"),
    ("Uncertain", "Open", "Open", "Open"),
    ("Suspicious File Download", "Open", "Open", "Open"),
    ("Could Not Check", "Open", "Open", "Open"),
    (None, "Open", "Open", "Open"),
])
def test_what_counts_as_agreement(verdict, tp, btp, fp) -> None:
    said = [compare.match(compare.category(verdict), kind) for kind in ("TP", "BTP", "FP")]
    assert said == [tp, btp, fp]


def test_the_summary() -> None:
    def say(*matches: str) -> str:
        return compare.summary([{"match": match} for match in matches])

    assert say(*["Agree"] * 7, "Missed attack", "False alarm") == (
        "You agree on 7 of 9. SOC Box missed 1 attack and gave 1 false alarm.")
    assert say("Agree", "Open") == (
        "You agree on 1 of 1. SOC Box missed no attacks and gave no false alarms. "
        "Left open, without a clear yes or no: 1.")
    assert say("Open", "Open") == "Left open, without a clear yes or no: 2."


def test_the_page(monkeypatch) -> None:
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled"})
    client = TestClient(webapp.app)
    assert "Nothing to compare yet" in client.get("/compare").text
    for scan_id, verdict, said in (("one", "Malicious", "FP"), ("two", "Malicious", "TP"),
                                   ("three", "Malicious", None)):
        store.save_entries([{"scan_id": scan_id, "report": {
            "url": f"https://{scan_id}.example.com/", "risk_category": verdict,
            "overall_score": 88, "timestamp": "2026-12-01T10:00:00+00:00",
            "score_breakdown": {"clues": [{"text": NOTED}, {"text": "weaker"}]},
        }}])
        if said:
            store.set_disposition(scan_id, said, "", "", "")
    page = client.get("/compare").text
    assert "You agree on 1 of 2. SOC Box missed no attacks and gave 1 false alarm." in page
    assert page.index("/results/one") < page.index("/results/two")  # disagreements first
    assert "three" not in page and "weaker" not in page and "2026-12-01" in page
    assert page.count("Strongest clue: &lt;b&gt;The brand") == 1 and "<b>The brand" not in page
    assert 'href="/compare"' in client.get("/").text
