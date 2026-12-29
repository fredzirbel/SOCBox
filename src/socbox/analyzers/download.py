"""Checks the file that a visit received: its name, its host and what VirusTotal knows."""

from __future__ import annotations

import hashlib
import logging
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

import requests
import tldextract
from Levenshtein import distance as levenshtein_distance

from socbox.analyzers.base import VisitAnalyzer
from socbox.config import get_api_key
from socbox.feeds.virustotal import scanned_engine_total
from socbox.models import (
    AnalyzerResult,
    AnalyzerStatus,
    FileDownloadInfo,
    Finding,
    PageFacts,
)
from socbox.visit import Visit

logger = logging.getLogger(__name__)


class DownloadAnalyzer(VisitAnalyzer):
    """Judge a delivered file by its name, its host and its hash."""

    name = "Download Analysis"
    weight = 15.0

    def __init__(self) -> None:
        self.file: FileDownloadInfo | None = None

    def analyze(
        self, visit: Visit, facts: list[PageFacts], config: dict[str, Any],
    ) -> AnalyzerResult:
        """Check the most dangerous file that the visit received."""
        if not visit.downloads:
            return AnalyzerResult(
                self.name, AnalyzerStatus.COMPLETED, 0.0, self.weight,
                [Finding("The site did not deliver a file", 0.0, "info")],
            )
        suspicious = [e.lower() for e in config.get("suspicious_extensions", [])]
        download = next(
            (d for d in visit.downloads if self._get_extension(d.filename) in suspicious),
            visit.downloads[0],
        )
        # A file that a script made has no host of its own ("blob:https://...").
        address = urlparse(download.url.removeprefix("blob:"))
        host = address.hostname or urlparse(visit.landing_url).hostname or ""
        self.file = file = FileDownloadInfo(
            detected=True,
            filename=download.filename,
            extension=self._get_extension(download.filename),
            content_type=next(
                (r.headers.get("content-type", "") for r in visit.requests
                 if r.url == download.url), "",
            ),
            hosting_domain=host,
            trigger=download.trigger,
        )

        how = download.trigger or "It started by itself"
        findings = [Finding(f"The site delivers a file. {how}", 10.0, "low")]
        if len(visit.downloads) > 1:
            names = ", ".join(d.filename for d in visit.downloads)
            findings.append(Finding(f"All files: {names}", 0.0, "info"))
        if self._check_abused_host(host, config.get("abused_hosting_domains", [])):
            file.is_abused_host = True
            findings.append(
                Finding(f"File hosted on commonly-abused domain: {host}", 25.0, "high"),
            )
        if file.extension in suspicious:
            findings.append(Finding(
                f"Suspicious file extension detected: {file.extension}", 20.0, "medium",
            ))
        typo_finding = self._check_path_typosquatting(address.path, config.get("brands", []))
        if typo_finding:
            findings.append(typo_finding)

        if download.path:
            with open(download.path, "rb") as saved:
                file.sha256 = hashlib.file_digest(saved, "sha256").hexdigest()
                file.size_bytes = saved.tell()
                saved.seek(0)
                file.sha1 = hashlib.file_digest(  # file identity, not crypto
                    saved, lambda: hashlib.sha1(usedforsecurity=False),
                ).hexdigest()
            vt_key = get_api_key(config, "virustotal")
            if vt_key:
                timeout = config.get("requests", {}).get("timeout", 10)
                vt_finding = self._check_virustotal_hash(file.sha256, vt_key, timeout, file)
                if vt_finding:
                    findings.append(vt_finding)

        score = min(100.0, sum(f.score_contribution for f in findings))
        return AnalyzerResult(
            self.name, AnalyzerStatus.COMPLETED, score, self.weight, findings,
        )

    @staticmethod
    def _get_extension(filename: str) -> str:
        """Return the file extension in lower case (such as ".exe"), or ""."""
        return PurePosixPath(filename).suffix.lower()

    def _check_abused_host(self, hostname: str, abused_domains: list[str]) -> bool:
        """Check if hostname matches a commonly-abused hosting domain.

        Args:
            hostname: The hostname to check.
            abused_domains: List of known-abused domain patterns.

        Returns:
            True if hostname matches an abused domain.
        """
        hostname_lower = hostname.lower()
        for domain in abused_domains:
            if hostname_lower == domain.lower() or hostname_lower.endswith("." + domain.lower()):
                return True
        return False

    def _check_path_typosquatting(
        self, path: str, brands: list[str],
    ) -> Finding | None:
        """Check URL path segments for brand typosquatting.

        Args:
            path: The URL path string.
            brands: List of brand FQDNs from config.

        Returns:
            Finding if a path segment is a typosquat of a known brand.
        """
        segments = [s.lower() for s in path.strip("/").split("/") if len(s) >= 4]

        for segment in segments:
            for brand_fqdn in brands:
                brand_name = tldextract.extract(brand_fqdn).domain.lower()
                if segment == brand_name:
                    continue
                dist = levenshtein_distance(segment, brand_name)
                if dist <= 2 and len(segment) >= 4:
                    return Finding(
                        description=(
                            f"Path segment '{segment}' is {dist} edit(s) away "
                            f"from brand '{brand_name}' (possible typosquatting)"
                        ),
                        score_contribution=30.0,
                        severity="high",
                    )
        return None

    def _check_virustotal_hash(
        self, sha256: str, api_key: str, timeout: int,
        file_info: FileDownloadInfo,
    ) -> Finding | None:
        """Look up file hash on VirusTotal.

        Args:
            sha256: The SHA-256 hash of the downloaded file.
            api_key: VirusTotal API key.
            timeout: Request timeout in seconds.
            file_info: FileDownloadInfo to update with VT results.

        Returns:
            Finding if VirusTotal flags the file.
        """
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": api_key},
                timeout=timeout,
            )

            file_info.vt_link = f"https://www.virustotal.com/gui/file/{sha256}"

            if resp.status_code == 404:
                return Finding(
                    description="File hash not found in VirusTotal database",
                    score_contribution=0.0,
                    severity="info",
                )

            if resp.status_code != 200:
                return None

            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get(
                "last_analysis_stats", {},
            )
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = scanned_engine_total(stats)

            file_info.vt_detections = malicious + suspicious
            file_info.vt_total_engines = total

            # Extract popular threat classification
            attrs = data.get("data", {}).get("attributes", {})
            ptc = attrs.get("popular_threat_classification", {})
            threat_label = ptc.get("popular_threat_name", [])
            if threat_label:
                file_info.popular_threat_label = threat_label[0].get("value", "")
            threat_cat = ptc.get("popular_threat_category", [])
            if threat_cat:
                file_info.threat_category = threat_cat[0].get("value", "")

            detection_count = malicious + suspicious

            if detection_count >= 3 or (total > 0 and detection_count / total > 0.05):
                return Finding(
                    description=(
                        f"VirusTotal: {malicious} malicious, {suspicious} suspicious "
                        f"detections out of {total} engines"
                    ),
                    score_contribution=50.0,
                    severity="critical",
                )

            if detection_count > 0:
                return Finding(
                    description=(
                        f"VirusTotal: low confidence - {detection_count} detection(s) "
                        f"out of {total} engines"
                    ),
                    score_contribution=5.0,
                    severity="low",
                )

            return Finding(
                description=f"VirusTotal: clean - 0 detections out of {total} engines",
                score_contribution=0.0,
                severity="info",
            )

        except requests.exceptions.RequestException as exc:
            logger.debug("VirusTotal hash lookup failed: %s", exc)
            return None
