"""HTTP response analysis for phishing detection."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import tldextract

from socbox.analyzers.base import VisitAnalyzer
from socbox.models import AnalyzerResult, AnalyzerStatus, Finding, PageFacts
from socbox.visit import Request, Visit


class HTTPResponseAnalyzer(VisitAnalyzer):
    """Analyze how the site answered: redirects, headers and content type.
    """

    name = "HTTP Response Analysis"

    def analyze(
        self, visit: Visit, facts: list[PageFacts], config: dict[str, Any],
    ) -> AnalyzerResult:
        """Check the pages from the pasted link to the landing page."""
        if not visit.hops or not visit.hops[-1].status:
            return AnalyzerResult(
                self.name, AnalyzerStatus.ERROR,
                error_message="The site did not answer",
            )
        most = config.get("requests", {}).get("max_redirects", 10)
        findings = self._check_redirects(visit, most)
        findings += self._check_suspicious_headers(visit.hops[-1])
        ct_finding = self._check_content_type(visit.hops[-1])
        if ct_finding:
            findings.append(ct_finding)
        return AnalyzerResult(
            self.name, AnalyzerStatus.COMPLETED, findings,
        )

    @staticmethod
    def _check_redirects(visit: Visit, most: int) -> list[Finding]:
        """Judge the redirects. Steps to https or to www don't count."""
        findings: list[Finding] = []
        chain = visit.redirect_chain
        count = len(chain) - 1
        if count > most:
            findings.append(Finding(f"Excessive redirects (>{most})", "medium", "many_redirects"))
        elif count > 3:
            findings.append(
                Finding(f"Long redirect chain ({count} redirects)", "low", "many_redirects"),
            )
        if chain:
            first, last = (tldextract.extract(u).registered_domain for u in (chain[0], chain[-1]))
            if first and last and first != last:
                findings.append(
                    Finding(f"Cross-domain redirect: {first} -> {last}", "low", "other_site"),
                )
        schemes = [urlparse(hop.url).scheme for hop in visit.hops]
        if ("https", "http") in zip(schemes, schemes[1:]):
            findings.append(
                Finding("Protocol downgrade detected (HTTPS -> HTTP)", "medium", "downgrade"),
            )
        return findings

    def _check_suspicious_headers(self, response: Request) -> list[Finding]:
        """Check response headers for suspicious patterns."""
        findings: list[Finding] = []
        headers = response.headers

        # Missing security headers on a page that serves HTML
        content_type = headers.get("content-type", "").lower()
        if "text/html" in content_type:
            if "x-frame-options" not in headers and "content-security-policy" not in headers:
                findings.append(
                    Finding(
                        description="Missing X-Frame-Options and CSP headers (clickjacking risk)",
                        severity="info",
                        sign="no_frame_rules",
                    )
                )

        # Check for suspicious server headers
        server = headers.get("server", "").lower()
        if any(kw in server for kw in ["nginx", "apache"]) and "x-powered-by" in headers:
            powered_by = headers["x-powered-by"].lower()
            if "php" in powered_by:
                findings.append(
                    Finding(
                        description=f"Server exposes technology stack: {headers['x-powered-by']}",
                        severity="info",
                        sign="server_software",
                    )
                )

        return findings

    def _check_content_type(self, response: Request) -> Finding | None:
        """Check for content type mismatches and executable downloads.

        Args:
            response: The HTTP response to inspect.

        Returns:
            Finding if content type is unexpected for a web page.
        """
        content_type = response.headers.get("content-type", "").lower()
        ct_base = content_type.split(";")[0].strip()

        # URL looks like a webpage but serves non-HTML content
        if response.url.endswith((".html", ".htm", "/")) and "text/html" not in content_type:
            if content_type and "application/octet-stream" in content_type:
                return Finding(
                    description=(
                        f"Content-type mismatch: URL appears to be HTML "
                        f"but serves '{content_type}'"
                    ),
                    severity="medium",
                    sign="file_type",
                )

        # Flag executable/binary download regardless of URL pattern
        executable_types = {
            "application/octet-stream",
            "application/x-msdownload",
            "application/x-executable",
            "application/x-msi",
            "application/vnd.microsoft.portable-executable",
            "application/x-dosexec",
        }
        if ct_base in executable_types:
            return Finding(
                description=f"URL serves executable download: {ct_base}",
                severity="medium",
                sign="file_type",
            )

        return None
