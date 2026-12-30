"""Threat feed orchestrator analyzer for SOC Box."""

from __future__ import annotations

import concurrent.futures
from typing import Any
from urllib.parse import urlparse

import tldextract

from socbox.analyzers.base import BaseAnalyzer
from socbox.config import get_api_key
from socbox.dns_util import resolve_host
from socbox.feeds.abuseipdb import AbuseIPDBFeed
from socbox.feeds.google_safebrowsing import GoogleSafeBrowsingFeed
from socbox.feeds.urlhaus import UrlhausFeed
from socbox.feeds.virustotal import VirusTotalFeed
from socbox.models import AnalyzerResult, AnalyzerStatus, FeedResult, Finding

_FEED_DISPLAY_ORDER: dict[str, int] = {
    "VirusTotal": 1,
    "AbuseIPDB": 2,
    "Google Safe Browsing": 3,
    "URLhaus": 4,
}


class ThreatFeedAnalyzer(BaseAnalyzer):
    """Orchestrate all threat feed checks against a URL.

    Initializes each feed that has a valid API key (or doesn't need one),
    runs all checks concurrently, and aggregates results. Feed results are
    stored in `last_feed_results` for the scanner to extract.
    """

    name = "Threat Feed Integration"

    def __init__(self) -> None:
        """Initialize the analyzer with an empty feed results list."""
        self.last_feed_results: list[FeedResult] = []

    def analyze(self, url: str, config: dict[str, Any]) -> AnalyzerResult:
        """Run all configured threat feeds against the URL.

        Args:
            url: The URL to check.
            config: The loaded configuration dictionary.

        Returns:
            AnalyzerResult summarizing threat feed findings.
        """
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        extracted = tldextract.extract(url)
        domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else hostname
        timeout = config.get("requests", {}).get("timeout", 10)

        # Resolve IP
        ip = self._resolve_ip(hostname)

        # Build list of feeds with valid config
        feeds = self._build_feeds(config, timeout)

        if not feeds:
            self.last_feed_results = []
            return AnalyzerResult(
                analyzer_name=self.name,
                status=AnalyzerStatus.SKIPPED,
                error_message="No threat feeds configured (add API keys to config)",
            )

        # Run all feeds concurrently
        feed_results: list[FeedResult] = []
        findings: list[Finding] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(feeds)) as executor:
            future_to_feed = {
                executor.submit(self._check_feed, feed, url, domain, ip): feed
                for feed in feeds
            }
            for future in concurrent.futures.as_completed(future_to_feed):
                result, finding = future.result()
                feed_results.append(result)
                findings.append(finding)

        for fr in feed_results:
            fr.display_order = _FEED_DISPLAY_ORDER.get(fr.feed_name, 99)
        self.last_feed_results = feed_results

        return AnalyzerResult(
            analyzer_name=self.name,
            status=AnalyzerStatus.COMPLETED,
            findings=findings,
        )

    def _check_feed(
        self, feed: Any, url: str, domain: str, ip: str | None
    ) -> tuple[FeedResult, Finding]:
        """Run a single feed check. An error in it must not stop the others.

        Args:
            feed: The feed instance to check.
            url: The URL to check.
            domain: The extracted domain.
            ip: Resolved IP address, or None.

        Returns:
            Tuple of (FeedResult, Finding).
        """
        try:
            result = feed.check(url, domain, ip)
        except Exception as e:
            result = FeedResult(feed.name, False, f"Error: {e}", answered=False)
        return result, Finding(
            f"{result.feed_name}: {result.details}", "critical" if result.matched else "info",
        )

    def _resolve_ip(self, hostname: str) -> str | None:
        """Resolve hostname to IP address.

        Uses the system resolver first, then a public DoH fallback, so feeds
        that key off the IP (e.g. AbuseIPDB) still work when the local
        resolver cannot reach the target host.

        Args:
            hostname: The hostname to resolve.

        Returns:
            IP address string, or None if resolution failed.
        """
        return resolve_host(hostname) or None

    def _build_feeds(self, config: dict[str, Any], timeout: int) -> list:
        """Build the list of feeds that have valid configuration.

        Args:
            config: The loaded configuration dictionary.
            timeout: Request timeout in seconds.

        Returns:
            List of initialized feed instances.
        """
        feeds = []

        vt_key = get_api_key(config, "virustotal")
        if vt_key:
            feeds.append(VirusTotalFeed(api_key=vt_key, timeout=timeout))

        gsb_key = get_api_key(config, "google_safebrowsing")
        if gsb_key:
            feeds.append(GoogleSafeBrowsingFeed(api_key=gsb_key, timeout=timeout))

        abuseipdb_key = get_api_key(config, "abuseipdb")
        if abuseipdb_key:
            feeds.append(AbuseIPDBFeed(api_key=abuseipdb_key, timeout=timeout))

        urlhaus_key = get_api_key(config, "urlhaus")
        if urlhaus_key:
            feeds.append(UrlhausFeed(api_key=urlhaus_key, timeout=timeout, config=config))

        return feeds
