"""Detectors: each one looks for a kind of attack in the recording of a visit.

A detector is a module with ``detect(visit, facts, config) -> list[Evidence]``.
*facts* holds one ``PageFacts`` for each screen of the visit.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Evidence:
    """One reason to call a link an attack."""

    type: str  # "phishing", "aitm", "device_code", "consent", "clickfix", "malware" or "scam"
    proof: bool  # True decides Malicious alone, False means at least Uncertain
    reason: str  # one plain sentence, shown to the analyst
    technique: str = ""  # MITRE ATT&CK id
    kind: str = "page"  # what it is about: "page", "file" or "feeds", see socbox.scoring.KINDS
