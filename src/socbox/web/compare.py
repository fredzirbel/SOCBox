"""You vs SOC Box: what the analyst concluded next to what SOC Box said."""

from __future__ import annotations

from typing import Any

from socbox.models import RiskCategory

ATTACK = (RiskCategory.MALICIOUS, RiskCategory.MALICIOUS_DOWNLOAD)

# Verdicts of older versions
_OLD_NAMES = {
    "Safe": RiskCategory.NOTHING_FOUND,
    "Suspicious": RiskCategory.UNCERTAIN,
    "Likely Phishing": RiskCategory.UNCERTAIN,
    "Confirmed Phishing": RiskCategory.MALICIOUS,
}
_CONCLUSIONS = {"TP": "True positive", "BTP": "Benign true positive", "FP": "False positive"}

AGREE, MISSED, FALSE_ALARM, OPEN = "Agree", "Missed attack", "False alarm", "Open"


def category(name: str) -> RiskCategory:
    """Return the verdict that a saved scan calls *name*."""
    try:
        return RiskCategory(name)
    except ValueError:
        return _OLD_NAMES.get(name, RiskCategory.COULD_NOT_CHECK)


def match(verdict: RiskCategory, conclusion: str) -> str:
    """Compare a verdict with the analyst's conclusion (TP, BTP or FP)."""
    if verdict in ATTACK:
        # A harmless attack, such as a phishing test, still looks like one.
        return FALSE_ALARM if conclusion == "FP" else AGREE
    if verdict is RiskCategory.NOTHING_FOUND and conclusion != "BTP":
        return MISSED if conclusion == "TP" else AGREE
    return OPEN


def judge(marked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add the comparison to each scan of store.marked(), disagreements first."""
    rows = []
    for row in marked:
        verdict = category(row["verdict"])
        rows.append({
            **row,
            "risk_category": verdict,
            "conclusion": _CONCLUSIONS.get(row["disposition"], row["disposition"]),
            "match": match(verdict, row["disposition"]),
        })
    return sorted(rows, key=lambda row: row["match"] not in (MISSED, FALSE_ALARM))


def summary(rows: list[dict[str, Any]]) -> str:
    """Say in plain words how often both came to the same answer."""
    found = [row["match"] for row in rows]
    agreed, missed, false = (found.count(kind) for kind in (AGREE, MISSED, FALSE_ALARM))
    clear, still_open = agreed + missed + false, found.count(OPEN)
    parts = []
    if clear:
        parts.append(f"You agree on {agreed} of {clear}.")
        parts.append(
            f"SOC Box missed {_count(missed, 'attack')} and gave {_count(false, 'false alarm')}."
        )
    if still_open:
        parts.append(f"Left open, without a clear yes or no: {still_open}.")
    return " ".join(parts)


def _count(number: int, noun: str) -> str:
    return f"{number or 'no'} {noun}{'' if number == 1 else 's'}"
