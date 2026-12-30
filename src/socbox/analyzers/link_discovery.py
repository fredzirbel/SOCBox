"""Finds out where the page's buttons lead.

Many phishing pages start with a harmless page, such as a shared document, whose
button leads to the fake sign-in page on another site. The visit clicked that
button already. This analyzer judges where it ended up.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import tldextract

from socbox.analyzers.base import VisitAnalyzer
from socbox.brands import owned_by_brand
from socbox.models import AnalyzerResult, AnalyzerStatus, DiscoveredLink, Finding, PageFacts
from socbox.visit import Visit


class LinkDiscoveryAnalyzer(VisitAnalyzer):
    """Judge the pages that the visit reached by walking on."""

    name = "Link Discovery Analysis"
    weight = 15.0

    def __init__(self) -> None:
        self.links: list[DiscoveredLink] = []

    def analyze(
        self, visit: Visit, facts: list[PageFacts], config: dict[str, Any],
    ) -> AnalyzerResult:
        """Report each step of the walk that led to another site or to a sign-in form."""
        findings: list[Finding] = []
        steps = zip(visit.screens[visit.landing:], visit.screens[visit.landing + 1:],
                    facts[visit.landing + 1:])
        for before, after, page in steps:
            host = urlparse(after.url).hostname or ""
            if owned_by_brand(host, config):
                findings.append(Finding(
                    f"{after.action}: leads to {host}, which a known brand owns", 0.0, "info",
                ))
                continue
            source, target = (
                tldextract.extract(u).registered_domain or urlparse(u).hostname
                for u in (before.url, after.url)
            )
            link = DiscoveredLink(
                element_text=after.action,
                source_url=before.url,
                destination_url=after.url,
                has_credential_form=page.asks_password,
                is_cross_domain=source != target,
                brand_detected=page.brand,
            )
            if link.is_cross_domain:
                self.links.append(link)
            if link.is_cross_domain or link.has_credential_form:
                findings.append(self._build_finding(link))

        if not visit.screens[visit.landing + 1:]:
            findings.append(Finding("No button or form led to another page", 0.0, "info"))
        score = min(100.0, sum(f.score_contribution for f in findings))
        return AnalyzerResult(
            self.name, AnalyzerStatus.COMPLETED, score, self.weight, findings,
        )

    def _build_finding(self, link: DiscoveredLink) -> Finding:
        """Rate where a step led."""
        if link.is_cross_domain and link.has_credential_form:
            what, score, severity = "a sign-in form on another site", 35.0, "critical"
        elif link.is_cross_domain and link.brand_detected:
            what = f"another site that names {link.brand_detected}"
            score, severity = 25.0, "high"
        elif link.is_cross_domain:
            what, score, severity = "another site", 15.0, "medium"
        else:
            what, score, severity = "a sign-in form", 10.0, "low"
        return Finding(
            f"{link.element_text}: leads to {what}: {link.destination_url}", score, severity,
        )
