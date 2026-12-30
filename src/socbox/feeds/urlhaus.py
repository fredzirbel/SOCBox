"""URLhaus (abuse.ch): addresses and files that spread malware."""

from __future__ import annotations

from typing import Any
from urllib.parse import urldefrag, urlparse

import requests

from socbox.brands import owned_by_brand
from socbox.feeds.base import BaseFeed
from socbox.models import FeedResult

_API = "https://urlhaus-api.abuse.ch/v1"


class UrlhausFeed(BaseFeed):
    """Ask URLhaus about an address, its host, or a file. Needs a free Auth-Key."""

    name = "URLhaus"

    def __init__(
        self, api_key: str, timeout: int = 10, config: dict[str, Any] | None = None,
    ) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.config = config or {}

    def check(self, url: str, domain: str, ip: str | None) -> FeedResult:
        """Look for the exact address first, then for other addresses of the same host."""
        try:
            entry = self._ask("url", {"url": urldefrag(url).url})
            if entry:
                return FeedResult(
                    self.name, True,
                    f"Listed as {entry.get('threat') or 'malware'} "
                    f"({entry.get('url_status') or 'status unknown'})",
                    {"match": "url"},
                )
            host = urlparse(url).hostname or ""
            if self._is_shared(host):
                return FeedResult(self.name, False, "This address is not listed")
            urls = self._ask("host", {"host": host}).get("urls") or []
            online = sum(u.get("url_status") == "online" for u in urls)
            if online:
                return FeedResult(
                    self.name, True, f"{online} other address(es) of {host} spread malware now",
                    {"match": "host"},
                )
            if urls:
                return FeedResult(
                    self.name, False, f"Only old entries for {host} ({len(urls)}, all offline)",
                )
            return FeedResult(self.name, False, "Not listed")
        except requests.HTTPError as exc:
            return FeedResult(
                self.name, False, f"API returned status {exc.response.status_code}", answered=False,
            )
        except (requests.RequestException, ValueError, AttributeError) as exc:
            return FeedResult(self.name, False, f"Request failed: {exc}", answered=False)

    def file_name(self, sha256: str) -> str:
        """Return the malware family of a file, or "" if URLhaus names none.

        Without a family the file proves nothing: URLhaus keeps everything that a listed
        address ever returned, error pages too.
        """
        try:
            return str(self._ask("payload", {"sha256_hash": sha256}).get("signature") or "")[:100]
        except (requests.RequestException, ValueError, AttributeError):
            return ""

    def _ask(self, what: str, question: dict[str, str]) -> dict[str, Any]:
        """Return the entry, or {} if there is none."""
        response = requests.post(
            f"{_API}/{what}/", data=question, headers={"Auth-Key": self.api_key},
            timeout=self.timeout,
        )
        response.raise_for_status()
        answer = response.json()
        return answer if answer.get("query_status") == "ok" else {}

    def _is_shared(self, host: str) -> bool:
        """Do strangers share this host? Then only the exact address says something."""
        shared = [
            name for key in ("shared_hosts", "abused_hosting_domains", "url_shorteners",
                             "software_hosts", "free_hosts")
            for name in self.config.get(key) or []
        ]
        return owned_by_brand(host, self.config) or any(
            host == name or host.endswith("." + name) for name in shared
        )
