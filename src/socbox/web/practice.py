"""The Practice page: saved, made-up cases that the learner decides before SOC Box speaks.

The texts are in practice_cases/cases.yaml, the scans of the cases next to it, and the
pictures in static/practice. tests/practice/save_cases.py makes the last two.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from socbox.web import writeup
from socbox.web.escalation import generate_kql_queries

_CASES = Path(__file__).resolve().parent / "practice_cases"

VERDICTS = ("Malicious", "Uncertain", "Harmless", "Could not check")
MARKS = {"proof": "Proof", "hint": "Hint", "nothing": "Says nothing"}

router = APIRouter()


@functools.cache
def cases() -> dict[str, dict[str, Any]]:
    """Return all cases in their order, each with the saved scan as "entry"."""
    # app.py imports this module, so its helpers are only there later.
    from socbox.web.app import _deserialize_scans

    found = yaml.safe_load((_CASES / "cases.yaml").read_text(encoding="utf-8"))
    scans = _deserialize_scans([
        json.loads((_CASES / f"{case['id']}.json").read_text(encoding="utf-8")) for case in found
    ])
    return {case["id"]: {**case, "entry": scans[case["id"]]} for case in found}


def _page(request: Request, name: str, context: dict[str, Any], status: int = 200) -> HTMLResponse:
    from socbox.web.app import templates

    return templates.TemplateResponse(request, name, context, status_code=status)


def _unknown(request: Request) -> HTMLResponse:
    return _page(request, "error.html", {"message": "There is no such practice case."}, 404)


@router.get("/practice", response_class=HTMLResponse)
def practice_page(request: Request) -> HTMLResponse:
    """List the cases."""
    return _page(request, "practice.html", {"cases": list(cases().values())})


@router.get("/practice/{case_id}", response_class=HTMLResponse)
def practice_case(request: Request, case_id: str) -> HTMLResponse:
    """Show one case. The answers are in the page, but hidden until the learner has chosen."""
    if case_id not in cases():
        return _unknown(request)
    names = list(cases())
    number = names.index(case_id)
    case = cases()[case_id]
    return _page(request, "practice_case.html", {
        "case": case, "report": case["entry"]["report"], "number": number + 1,
        "total": len(names), "verdicts": VERDICTS, "marks": MARKS,
        "before": names[number - 1] if number else "",
        "after": names[number + 1] if number + 1 < len(names) else "",
    })


@router.get("/practice/{case_id}/report", response_class=HTMLResponse)
def practice_report(request: Request, case_id: str) -> HTMLResponse:
    """Show SOC Box's report of a case like any other, but only to read."""
    if case_id not in cases():
        return _unknown(request)
    case = cases()[case_id]
    entry, alert = case["entry"], case["alert"]
    report = entry["report"]
    level, reason = writeup.priority(report)
    return _page(request, "results.html", {
        **entry, "practice": case, "streaming": False, "bulk_id": "", "alert": alert,
        "breakdown": report.score_breakdown, "headline": writeup.headline(report),
        "why": writeup.why(report), "listed_by": [],
        "queries": generate_kql_queries(report, alert),
        "priority": level, "priority_reason": reason,
        # Without an address of SOC Box: these pictures are not among the screenshots.
        "escalation": writeup.escalation(report, alert),
    })
