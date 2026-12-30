"""Checks the file that a visit received: its name, its host and what VirusTotal knows."""

from __future__ import annotations

import hashlib
import io
import logging
import re
from typing import Any, BinaryIO
from urllib.parse import urlparse

import requests
import tldextract
from Levenshtein import distance as levenshtein_distance

from socbox.analyzers.base import VisitAnalyzer
from socbox.brands import brand_names, owned_by_brand, uses_name
from socbox.config import get_api_key
from socbox.feeds.urlhaus import UrlhausFeed
from socbox.feeds.virustotal import scanned_engine_total
from socbox.files import Look, look_into, suffix
from socbox.models import (
    AnalyzerResult,
    AnalyzerStatus,
    FileDownloadInfo,
    Finding,
    PageFacts,
)
from socbox.visit import Download, Visit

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
        """Look into every file that the visit received, and report the most dangerous one."""
        if not visit.downloads:
            return AnalyzerResult(
                self.name, AnalyzerStatus.COMPLETED, 0.0, self.weight,
                [Finding("The site did not deliver a file", 0.0, "info")],
            )
        files = [self._describe(download, visit, config) for download in visit.downloads]
        self.file = file = max(files, key=_danger)
        download = visit.downloads[files.index(file)]
        host = file.hosting_domain

        how = download.trigger or "It started by itself"
        findings = [Finding(f"The site delivers a file. {how}", 10.0, "low")]
        if len(files) > 1:
            names = ", ".join(d.filename for d in visit.downloads)
            findings.append(Finding(f"All files: {names}", 0.0, "info"))
        if self._check_abused_host(host, config.get("abused_hosting_domains", [])):
            file.is_abused_host = True
            findings.append(
                Finding(f"File hosted on commonly-abused domain: {host}", 25.0, "high"),
            )
        if file.extension in config.get("suspicious_extensions", []):
            findings.append(Finding(
                f"Suspicious file extension detected: {file.extension}", 20.0, "medium",
            ))
        findings += _content_findings(file)
        address = urlparse(download.url.removeprefix("blob:"))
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
            timeout = config.get("requests", {}).get("timeout", 10)
            vt_key = get_api_key(config, "virustotal")
            if vt_key:
                vt_finding = self._check_virustotal_hash(file.sha256, vt_key, timeout, file)
                if vt_finding:
                    findings.append(vt_finding)
            urlhaus_key = get_api_key(config, "urlhaus")
            if urlhaus_key:
                file.urlhaus_name = UrlhausFeed(urlhaus_key, timeout).file_name(file.sha256)
                if file.urlhaus_name:
                    findings.append(Finding(
                        f"URLhaus knows the file as {file.urlhaus_name}", 50.0, "critical",
                    ))

        score = min(100.0, sum(f.score_contribution for f in findings))
        return AnalyzerResult(
            self.name, AnalyzerStatus.COMPLETED, score, self.weight, findings,
        )

    def _describe(
        self, download: Download, visit: Visit, config: dict[str, Any],
    ) -> FileDownloadInfo:
        """Return what one file is, without running it."""
        # A file that a script made has no host of its own ("blob:https://...").
        built = download.url.startswith(("blob:", "data:"))
        page_host = urlparse(visit.landing_url).hostname or ""
        host = urlparse(download.url.removeprefix("blob:")).hostname or page_host
        file = FileDownloadInfo(
            detected=True,
            filename=download.filename,
            extension=self._get_extension(download.filename),
            content_type=next(
                (r.headers.get("content-type", "") for r in visit.requests
                 if r.url == download.url), "",
            ),
            hosting_domain=host,
            trigger=download.trigger,
            built_by_page=built,
        )
        if not download.path:  # too big or too slow, so there is only the name
            look = look_into(io.BytesIO(), download.filename)
            look.harmless = False
        else:
            with open(download.path, "rb") as saved:
                look = look_into(saved, download.filename)
                file.remote_tool = _remote_tool(saved, look, file, config)
        file.kind, file.contents, file.links = look.kind, look.names, look.links
        file.danger, file.trap, file.locked = look.danger, look.trap, look.locked
        if "javascript" in file.content_type:  # a part of a web page, opened by itself
            file.trap = file.danger = ""
        file.lure_link = _lure_link(look, {host, page_host}, config)
        file.harmless = look.harmless and not file.lure_link and not file.trap
        return file

    @staticmethod
    def _get_extension(filename: str) -> str:
        """Return the file extension in lower case (such as ".exe"), or ""."""
        return suffix(filename)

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
        segments = [s.lower() for s in path[:2000].strip("/").split("/") if len(s) >= 4]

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


# Words in the address of a page that asks for an account
_SIGN_IN = re.compile(
    r"log-?in|sign-?in|verif|secur|account|auth(?!or)|password|m365|o365|office-?365|sharepoint"
    r"|onedrive|docusign|portal|webmail|sso",
    re.IGNORECASE,
)


def _danger(file: FileDownloadInfo) -> int:
    """Order the files of a visit: the last one is the most dangerous."""
    return next((rank for rank, sign in (
        (5, file.trap), (4, file.remote_tool), (3, file.danger), (2, file.lure_link),
        (1, not file.harmless),
    ) if sign), 0)


def _content_findings(file: FileDownloadInfo) -> list[Finding]:
    """List what a look into the file showed."""
    findings = []
    if file.trap or file.danger:
        findings.append(Finding(
            f"The file holds {file.trap or file.danger}", 30.0, "high" if file.trap else "medium",
        ))
    if file.contents:
        findings.append(Finding(f"Files inside: {', '.join(file.contents[:20])}", 0.0, "info"))
    if file.locked:
        findings.append(Finding("The file needs a password to open", 15.0, "medium"))
    if file.built_by_page:
        findings.append(Finding(
            "A script of the page built the file, so filters on the way don't see it",
            15.0, "medium",
        ))
    if file.links:
        findings.append(Finding(f"Links in the file: {', '.join(file.links[:10])}", 0.0, "info"))
    return findings


def _remote_tool(
    saved: BinaryIO, look: Look, file: FileDownloadInfo, config: dict[str, Any],
) -> str:
    """Return the remote support tool that this file installs, unless its maker sends it."""
    if not look.danger or look.kind not in ("program", "installer", "archive", "script"):
        return ""
    names = re.sub(r"[^a-z0-9]", "", " ".join([file.filename, *look.names[:20]]).lower())
    saved.seek(0)
    data = saved.read(30 * 1024 * 1024).lower()
    for tool, about in (config.get("remote_tools") or {}).items():
        if on_domain(file.hosting_domain, about["domains"]):
            continue
        for word in about["words"]:
            # A program that only mentions the tool does so once or twice.
            inside = data.count(word.encode()) + data.count(word.encode("utf-16-le"))
            if word in names or inside >= 3:
                return str(tool)
    return ""


def on_domain(host: str, domains: list[str]) -> bool:
    """Is *host* one of these domains, or below one of them?"""
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _lure_link(look: Look, own_hosts: set[str], config: dict[str, Any]) -> str:
    """Return the link of a document that is probably only there to be clicked, or "".

    A lure is a page or two whose links all lead to one unknown site. A brochure links to
    its own site, and a report has many pages and sources.
    """
    if look.danger or look.kind not in ("PDF", "Office document") or look.pages > 3:
        return ""
    own = {tldextract.extract(host).registered_domain or host for host in own_hosts}
    foreign: dict[str, str] = {}
    for link in look.links:
        try:
            address = urlparse(link)
        except ValueError:
            continue
        host = (address.hostname or "").lower()
        site = tldextract.extract(host).registered_domain or host
        if address.scheme in ("http", "https") and host and site not in own and (
            not owned_by_brand(host, config)
        ):
            foreign.setdefault(site, link)
    for link in foreign.values():
        host = urlparse(link).hostname or ""
        if _SIGN_IN.search(link.split("?")[0]) or re.fullmatch(r"[\d.]+", host) or on_domain(
            host, [*config.get("free_hosts", []), *config.get("url_shorteners", [])],
        ) or _names_brand(host, config):
            return link
    # Only a PDF says how many pages it has.
    return next(iter(foreign.values())) if len(foreign) == 1 and look.pages else ""


def _names_brand(host: str, config: dict[str, Any]) -> bool:
    names = (brand_names(brand, config)[1][0] for brand in config.get("brands", []))
    return any(uses_name(host, name, config) for name in names)
