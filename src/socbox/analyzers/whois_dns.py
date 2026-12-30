"""WHOIS and DNS analysis for phishing detection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import tldextract
import whois

from socbox import egress, rdap
from socbox.analyzers.base import BaseAnalyzer
from socbox.dns_util import doh_answers, is_address
from socbox.models import AnalyzerResult, AnalyzerStatus, Finding

# The library opens its own connections. This makes them leave the same way as the scan.
whois.NICClient.get_socket = staticmethod(egress.TunnelSocket)
_WHOIS_TIMEOUT = 4  # seconds for each server. Many registries have switched theirs off.


def _has_records(name: str, kind: str) -> bool:
    """Does *name* have records of this kind? Raises if nobody could say."""
    if egress.through_vpn():
        answers = doh_answers(name, kind)
        if answers is None:
            raise OSError("no answer")
        return bool(answers)
    try:
        dns.resolver.resolve(name, kind)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    return True


class WhoisDNSAnalyzer(BaseAnalyzer):
    """Analyze WHOIS records and DNS configuration for phishing indicators.

    Checks domain age, registrar reputation, and DNS record anomalies.
    """

    name = "WHOIS/DNS Inspection"

    def analyze(self, url: str, config: dict[str, Any]) -> AnalyzerResult:
        """Run WHOIS and DNS checks against the URL's domain.

        Args:
            url: The URL to analyze.
            config: The loaded configuration dictionary.

        Returns:
            AnalyzerResult with WHOIS/DNS findings.
        """
        findings: list[Finding] = []
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        extracted = tldextract.extract(url)
        domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else hostname

        # WHOIS check
        whois_findings = self._check_whois(domain)
        findings.extend(whois_findings)

        # DNS checks
        dns_findings = self._check_dns(domain, hostname)
        findings.extend(dns_findings)


        return AnalyzerResult(
            analyzer_name=self.name,
            status=AnalyzerStatus.COMPLETED,
            findings=findings,
        )

    def _check_whois(self, domain: str) -> list[Finding]:
        """Query WHOIS and check domain age and registrar.

        Args:
            domain: The registered domain to look up.

        Returns:
            List of findings from WHOIS data.
        """
        findings: list[Finding] = []

        try:
            if egress.through_vpn() and is_address(domain):
                raise ValueError("the reverse lookup of an address would not take the VPN")
            known = None if is_address(domain) else rdap.registration(domain)
            if known is None:  # an old registry, mostly of a country
                answer = whois.whois(domain, timeout=_WHOIS_TIMEOUT)
                known = answer.creation_date, str(answer.registrar or "")
        except Exception:
            findings.append(
                Finding(
                    description="WHOIS lookup failed (domain may be unregistered or protected)",
                    severity="low",
                    sign="age_unknown",
                )
            )
            return findings

        # Check domain age
        creation_date, registrar = known
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            try:
                if not creation_date.tzinfo:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - creation_date).days

                if age_days < 30:
                    findings.append(
                        Finding(
                            description=f"Domain registered very recently ({age_days} days ago)",
                            severity="high",
                            sign="new_domain",
                        )
                    )
                elif age_days < 90:
                    findings.append(
                        Finding(
                            description=f"Domain registered recently ({age_days} days ago)",
                            severity="medium",
                            sign="young_domain",
                        )
                    )
            except (TypeError, AttributeError):
                creation_date = None
        if not creation_date:
            findings.append(
                Finding("The registry doesn't say how old the domain is", "info", "age_unknown"),
            )

        # Check privacy protection (common in phishing domains)
        if any(kw in registrar.lower() for kw in ["privacy", "proxy", "protect", "redacted"]):
            findings.append(
                Finding(
                    description=f"Domain uses privacy/proxy registration: {registrar}",
                    severity="info",
                    sign="private_owner",
                )
            )

        return findings

    def _check_dns(self, domain: str, hostname: str) -> list[Finding]:
        """Check DNS records for anomalies.

        Args:
            domain: The registered domain.
            hostname: The full hostname from the URL.

        Returns:
            List of findings from DNS analysis.
        """
        findings: list[Finding] = []

        # Check if domain resolves at all
        try:
            resolves = _has_records(hostname, "A")
        except Exception:
            findings.append(
                Finding(
                    description="DNS resolution failed",
                    severity="low",
                )
            )
            return findings
        if not resolves:
            findings.append(
                Finding(
                    description="Domain does not resolve (NXDOMAIN or no A record)",
                    severity="high",
                    sign="no_dns",
                )
            )
            return findings

        # Check for no MX records (legitimate sites usually have email)
        try:
            has_mail = _has_records(domain, "MX")
        except Exception:
            has_mail = True  # nobody knows
        if not has_mail:
            findings.append(
                Finding(
                    description="Domain has no MX records (no email infrastructure)",
                    severity="low",
                    sign="no_mail",
                )
            )

        # Reverse DNS (PTR) checking was intentionally removed: it relied on the
        # OS resolver (ignoring the configured DNS servers), routinely stalled
        # several seconds before timing out, and produced near-zero signal -
        # modern phishing is overwhelmingly CDN-fronted, where PTR records are
        # absent or shared and a "mismatch" means nothing.

        return findings
