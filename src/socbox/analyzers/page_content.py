"""Page content analysis for phishing detection."""

from __future__ import annotations

import logging
import re
import unicodedata
from difflib import SequenceMatcher
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

import requests
import tldextract
from bs4 import BeautifulSoup

from socbox import egress
from socbox.analyzers.base import BaseAnalyzer
from socbox.browser import GATE_TEXT_LENGTH, captcha_stayed_closed, captcha_was_solved
from socbox.models import AnalyzerResult, AnalyzerStatus, Finding, PageFacts

logger = logging.getLogger(__name__)

# Cap the HTML we pull from a (potentially hostile) server so a giant or
# slow-drip body can't exhaust memory. Downstream page_text is capped at 200k
# chars anyway, so 3 MB of markup is far more than analysis needs.
_MAX_HTML_BYTES = 3 * 1024 * 1024

_PASSWORD = re.compile(r"^\s*password\s*$", re.IGNORECASE)

# File types that run something when a visitor opens them.
_PROGRAM_SUFFIXES = frozenset({
    ".exe", ".msi", ".msix", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".hta", ".wsf", ".lnk", ".iso", ".img", ".jar", ".dmg", ".pkg", ".apk",
})

# Nearly every site names these companies for their apps, maps and sign-ins.
_EVERYDAY_MENTIONS = re.compile(
    r"google (?:play|maps|pay|analytics|calendar|chrome|recaptcha)|(?:apple )?app store"
    r"|apple (?:pay|wallet|music)"
    r"|(?:sign (?:in|up)|log ?in|continue|share|connect|follow us)\s+(?:with|on|to|using|via)\s+"
    r"(?:google|apple|facebook|microsoft|github|linkedin|instagram|twitter|x|discord|whatsapp|tiktok)",
)

# Words that may stand next to "password" in the label of a password field.
_PASSWORD_LABEL_WORDS = frozenset({
    "your", "enter", "email", "mail", "account", "confirm", "current", "the", "webmail",
})
_TEXT_INPUT = re.compile(r"^\s*(?:text|email|tel|search)?\s*$", re.IGNORECASE)

_CAPTCHA_MARKERS = ("challenges.cloudflare.com", "hcaptcha.com", "recaptcha")


def _plain(text: str) -> str:
    """Lowercase, and without accents: "K\u00daC\u00d4IN" reads as "kucoin"."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def unmask(name: str) -> str:
    """Map characters that look alike to one form, so that "robiox" equals "roblox"."""
    name = _plain(name).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return name.translate(str.maketrans("i1|05", "lllos"))


class PageContentAnalyzer(BaseAnalyzer):
    """Analyze the HTML page content for phishing indicators.

    Detects login forms, brand keyword mismatches, hidden form fields,
    and favicon fingerprinting.
    """

    name = "Page Content Analysis"
    weight = 15.0

    def analyze(self, url: str, config: dict[str, Any], *, browser: Any = None) -> AnalyzerResult:
        """Fetch and parse the page content for phishing indicators.

        Args:
            url: The URL to analyze.
            config: The loaded configuration dictionary.

        Returns:
            AnalyzerResult with page content findings.
        """
        timeout = config.get("requests", {}).get("timeout", 10)
        user_agent = config.get("requests", {}).get(
            "user_agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        )
        verify_ssl = config.get("requests", {}).get("verify_ssl", False)

        extra_findings: list[Finding] = []
        # Read by the scanner for the threat labels and the verdict.
        self.facts = facts = PageFacts()

        html_text = ""
        status_code = 0
        page_url = url
        try:
            # stream=True + a capped read so a hostile server can't exhaust
            # memory with an unbounded/slow-drip body.
            response = egress.request(
                "GET",
                url,
                headers={"User-Agent": user_agent},
                timeout=timeout,
                verify=verify_ssl,
                stream=True,
            )
            html_text = self._read_capped(response, _MAX_HTML_BYTES)
            status_code = response.status_code
            page_url = response.url
            content_type = response.headers.get("Content-Type", "").lower()
            response.close()
        except requests.exceptions.RequestException as exc:
            logger.debug("Plain request failed for %s: %s", url, exc)
            hop = urlparse(getattr(exc.request, "url", None) or "").hostname or ""
            if egress.is_private(hop):
                facts.problem = (
                    f"The site leads to a private address ({hop}). SOC Box doesn't open those."
                )
        else:
            blocked_finding = self._detect_security_block(status_code, html_text)
            if blocked_finding is not None:
                extra_findings.append(blocked_finding)
                facts.blocked_as = blocked_finding.description
            elif status_code < 400 and "text/html" not in content_type:
                kind = content_type.split(";")[0].strip() or "an unknown type"
                facts.problem = f"The address returns a file ({kind}), not a web page."
                return AnalyzerResult(
                    analyzer_name=self.name,
                    status=AnalyzerStatus.COMPLETED,
                    score=0.0,
                    max_weight=self.weight,
                    findings=[
                        Finding(
                            description="Response is not HTML, skipping content analysis",
                            score_contribution=0.0,
                            severity="info",
                        )
                    ],
                )

        # What counts is the page that a visitor sees. Many kits draw it with
        # JavaScript, and some servers block plain requests, so the browser's
        # version replaces the raw HTML whenever there is one.
        rendered = self._fetch_with_browser(url, browser=browser)
        if rendered is not None:
            html_text, page_url, status_code = rendered
        elif not html_text and not extra_findings:
            return AnalyzerResult(
                analyzer_name=self.name,
                status=AnalyzerStatus.ERROR,
                score=0.0,
                max_weight=self.weight,
                error_message="Failed to fetch page via requests and browser",
            )

        soup = BeautifulSoup(html_text, "html.parser")
        # A page can replace itself with one that it made up ("blob:https://...").
        hostname = urlparse(page_url.removeprefix("blob:")).hostname or ""

        # The provider's warning can also reach only the browser.
        if not facts.blocked_as and self._is_cloudflare_warning(soup):
            finding = Finding(
                description="Cloudflare blocked this page as suspected phishing",
                score_contribution=30.0,
                severity="high",
            )
            extra_findings.append(finding)
            facts.blocked_as = finding.description

        for tag in soup.find_all("script"):
            src = tag.get("src")
            if src:
                facts.scripts.append(src)
            body = tag.string or tag.get_text()
            if body and body.strip():
                facts.scripts.append(body[:50000])
        facts.host = hostname
        facts.text = soup.get_text(" ", strip=True)[:200000]
        brand, _, prominent = self._foreign_brand(soup, hostname, config)
        if prominent:
            facts.brand = brand
            facts.brand_address = self._brand_address(brand, hostname, config)
            facts.brand_leads_title = self._brand_leads_title(soup, brand, config)
        facts.asks_password = soup.find("input", {"type": _PASSWORD}) is not None
        if not facts.asks_password:
            facts.disguised_password = self._disguised_password(soup)
            facts.asks_password = bool(facts.disguised_password)
        facts.free_host = any(
            hostname.endswith("." + host) for host in config.get("free_hosts", []) or []
        )
        facts.form_target = self._foreign_form_target(soup, hostname, password_only=True)
        facts.program_link = self._program_link(soup)
        facts.problem = self._page_problem(soup, facts, status_code)

        findings: list[Finding] = list(extra_findings)

        checks = [
            self._detect_login_forms(soup),
            self._detect_brand_mismatch(soup, hostname, config),
            self._detect_hidden_fields(soup),
            self._detect_password_input(soup),
            self._detect_form_action_mismatch(soup, hostname),
            self._detect_data_exfil_indicators(soup),
        ]

        for result in checks:
            if result is not None:
                if isinstance(result, list):
                    findings.extend(result)
                else:
                    findings.append(result)

        score = min(100.0, sum(f.score_contribution for f in findings))

        return AnalyzerResult(
            analyzer_name=self.name,
            status=AnalyzerStatus.COMPLETED,
            score=score,
            max_weight=self.weight,
            findings=findings,
        )

    @staticmethod
    def _read_capped(resp: requests.Response, max_bytes: int) -> str:
        """Read at most *max_bytes* of the response body and decode to text.

        Reads from the raw stream (decoding transfer/content-encoding) so an
        oversized or slow-drip body is truncated rather than buffered whole.
        """
        try:
            raw = resp.raw.read(max_bytes + 1, decode_content=True) or b""
        except Exception:
            return ""
        raw = raw[:max_bytes]
        encoding = resp.encoding or "utf-8"
        try:
            return raw.decode(encoding, errors="replace")
        except (LookupError, TypeError):
            return raw.decode("utf-8", errors="replace")

    @staticmethod
    def _detect_security_block(status_code: int, body_text: str) -> Finding | None:
        """Detect if the HTTP response is a security-provider phishing block.

        Checks for known interstitial pages from Cloudflare, Google Safe
        Browsing, and similar services that flag the URL as malicious.

        Args:
            status_code: The HTTP status code.
            body_text: The (capped) response body text.

        Returns:
            A Finding if a security block was detected, otherwise None.
        """
        if status_code not in (403, 503):
            return None

        body = body_text.lower()

        # Cloudflare phishing/malware block
        if "suspected phishing" in body and "cloudflare" in body:
            return Finding(
                description=(
                    "Cloudflare blocked this page as suspected phishing "
                    f"(HTTP {status_code})"
                ),
                score_contribution=30.0,
                severity="high",
            )
        if "suspected malware" in body and "cloudflare" in body:
            return Finding(
                description=(
                    "Cloudflare blocked this page as suspected malware "
                    f"(HTTP {status_code})"
                ),
                score_contribution=30.0,
                severity="high",
            )

        # Cloudflare generic security block
        if "cloudflare" in body and ("attention required" in body or "ray id" in body):
            if "phish" in body or "malware" in body or "deceptive" in body:
                return Finding(
                    description=(
                        "Cloudflare security block detected - page flagged "
                        f"as dangerous (HTTP {status_code})"
                    ),
                    score_contribution=25.0,
                    severity="high",
                )

        # Google Safe Browsing interstitial
        if "deceptive site" in body or "the site ahead contains" in body:
            return Finding(
                description=(
                    "Browser/proxy blocked this page as deceptive "
                    f"(HTTP {status_code})"
                ),
                score_contribution=30.0,
                severity="high",
            )

        return None

    @staticmethod
    def _fetch_with_browser(url: str, *, browser: Any = None) -> tuple[str, str, int] | None:
        """Open the page in a real browser and return what a visitor would see.

        Args:
            url: The URL to open.
            browser: Optional shared Playwright Browser instance. Without one,
                a new browser is started and closed again.

        Returns:
            The page's HTML after its scripts ran, its final URL and its HTTP
            status, or None if the page could not be opened.
        """
        from playwright.sync_api import sync_playwright

        from socbox.browser import (
            create_context,
            launch_browser,
            navigate_with_bypass,
        )

        own_playwright = None
        context = None
        try:
            if browser is None:
                own_playwright = sync_playwright().start()
                browser = launch_browser(own_playwright)
            context = create_context(browser)
            page = context.new_page()
            status = navigate_with_bypass(page, url)
            if status == 0:
                return None
            try:
                page.wait_for_load_state("networkidle", timeout=3000)
            except Exception as exc:
                logger.debug("Page kept loading, using it as it is: %s", exc)
            return page.content()[:_MAX_HTML_BYTES], page.url, status
        except Exception as exc:
            logger.error("Browser fetch failed for %s: %s", url, exc)
            return None
        finally:
            if context is not None:
                context.close()
            if own_playwright is not None:
                if browser is not None:
                    browser.close()
                own_playwright.stop()

    @staticmethod
    def _page_problem(soup: BeautifulSoup, facts: PageFacts, status_code: int) -> str:
        """Return why this page says nothing about the site, or "" if it does."""
        if facts.asks_password:
            return ""
        if captcha_stayed_closed():
            return "The site's CAPTCHA didn't let the browser in. Open the page in your own sandbox."
        if status_code >= 400:
            return f"The site answered with an error (HTTP {status_code})."
        scripts = "\n".join(facts.scripts).lower()
        # A short sign-in page can load a CAPTCHA too. A gate has no fields to fill in.
        has_field = any(_TEXT_INPUT.match(i.get("type") or "") for i in soup.find_all("input"))
        if (
            not has_field and len(facts.text) < GATE_TEXT_LENGTH
            and any(m in scripts for m in _CAPTCHA_MARKERS)
        ):
            if captcha_was_solved():
                return "The CAPTCHA was solved, but no other page came after it."
            return "A CAPTCHA hides the page."
        if len(facts.text) < 20 and soup.find(["input", "img", "canvas", "video", "svg"]) is None:
            return "The page is empty."
        return ""

    @staticmethod
    def _program_link(soup: BeautifulSoup) -> str:
        """Return the file name of the first program that the page links to."""
        for link in soup.find_all("a", href=True):
            try:
                path = PurePosixPath(unquote(urlparse(link["href"]).path))
            except ValueError:
                continue
            if path.suffix.lower() in _PROGRAM_SUFFIXES:
                return path.name[:120]
        return ""

    def _detect_login_forms(self, soup: BeautifulSoup) -> Finding | None:
        """Detect login/credential entry forms on the page.

        Args:
            soup: Parsed HTML content.

        Returns:
            Finding if login forms are detected.
        """
        forms = soup.find_all("form")
        for form in forms:
            inputs = form.find_all("input")
            input_types = {inp.get("type", "text").lower() for inp in inputs}
            input_names = {(inp.get("name") or "").lower() for inp in inputs}

            has_password = "password" in input_types
            has_credential_field = bool(
                input_names & {"username", "email", "user", "login", "password", "passwd"}
            )

            if has_password or has_credential_field:
                return Finding(
                    description="Page contains a login/credential entry form",
                    score_contribution=20.0,
                    severity="medium",
                )

        return None

    def _detect_brand_mismatch(
        self, soup: BeautifulSoup, hostname: str, config: dict[str, Any]
    ) -> Finding | None:
        """Report a brand that the page names on a domain that isn't the brand's.

        Args:
            soup: Parsed HTML content.
            hostname: The host of the page.
            config: Configuration with brand list.

        Returns:
            Finding if brand mismatch is detected.
        """
        brand, count, prominent = self._foreign_brand(soup, hostname, config)
        if not brand:
            return None
        return Finding(
            description=(
                f"Brand '{brand}' referenced {count}x in page "
                f"(in title or heading: {prominent}) but domain is "
                f"'{tldextract.extract(hostname).domain.lower() or hostname}'"
            ),
            score_contribution=30.0 if prominent else 10.0,
            severity="high" if prominent else "low",
        )

    @staticmethod
    def _is_cloudflare_warning(soup: BeautifulSoup) -> bool:
        """Is this Cloudflare's "Suspected Phishing" page, not a page about it?"""
        title = soup.title.get_text().lower() if soup.title else ""
        return "suspected phishing" in title and "cloudflare" in title

    @staticmethod
    def _brand_names(brand_fqdn: str, config: dict[str, Any]) -> tuple[str, list[str]]:
        """Return the brand's domain name and how it is written, main name first."""
        key = tldextract.extract(brand_fqdn).domain.lower()
        names = (config.get("brand_names", {}) or {}).get(key, key.capitalize())
        return key, [names] if isinstance(names, str) else list(names)

    @staticmethod
    def _owns(key: str, brand_fqdn: str, hostname: str, config: dict[str, Any]) -> bool:
        """Does the brand own this host? The name alone is no proof (paypal.com.pt)."""
        site = tldextract.extract(hostname)
        domain = site.registered_domain.lower()
        owned = (config.get("brand_domains", {}) or {}).get(key, [])
        if domain == brand_fqdn.lower() or domain in owned:
            return True
        return site.domain.lower() == key and key in (config.get("brands_worldwide", []) or [])

    def _brand_address(self, brand: str, hostname: str, config: dict[str, Any]) -> str:
        """Say how the address uses the brand's name: "copy", "part" or ""."""
        domain = tldextract.extract(hostname).domain
        # Every page on github.io has "github" in its address. Only the rest counts.
        for host in config.get("free_hosts", []) or []:
            if hostname.endswith("." + host):
                hostname, domain = hostname.removesuffix("." + host), ""
        for brand_fqdn in config.get("brands", []):
            key, names = self._brand_names(brand_fqdn, config)
            if names[0] != brand:
                continue
            if unmask(domain) == unmask(key):
                return "copy"
            if len(key) >= 5 and unmask(key) in unmask(hostname.replace("-", "")):
                return "part"
        return ""

    def _brand_leads_title(
        self, soup: BeautifulSoup, brand: str, config: dict[str, Any]
    ) -> bool:
        """Does the title start with the brand, as on the brand's own site?

        "Netflix - Sign in" does, "How we use GitHub" doesn't.
        """
        start = " ".join(_plain(soup.title.get_text() if soup.title else "").split()[:4])
        for brand_fqdn in config.get("brands", []):
            key, names = self._brand_names(brand_fqdn, config)
            if names[0] == brand:
                words = "|".join(re.escape(_plain(name)) for name in [key, *names])
                return re.match(rf"(?:the )?(?:official )?(?:{words})(?![a-z])", start) is not None
        return False

    @staticmethod
    def _disguised_password(soup: BeautifulSoup) -> str:
        """Return the label of a normal text field that asks for a password, or "".

        Site builders have no password field in their forms, so phishing pages
        made there use a text field, often with a misspelled label.
        """
        labels = {tag.get("for"): tag.get_text(" ") for tag in soup.find_all("label")}
        for field in soup.find_all("input"):
            if not _TEXT_INPUT.match(field.get("type") or ""):
                continue
            outer = field.find_parent("label")
            for label in (
                labels.get(field.get("id")) if field.get("id") else None,
                outer.get_text(" ") if outer else None,
                field.get("placeholder"),
                field.get("aria-label"),
            ):
                words = re.findall(r"[^\W_]+", (label or "").lower())
                rest = [w for w in words if _plain(w) not in _PASSWORD_LABEL_WORDS]
                if len(rest) != 1:
                    continue
                likeness = SequenceMatcher(None, unmask(rest[0]), unmask("password")).ratio()
                if likeness >= 0.85:
                    return " ".join(words)
        return ""

    def _foreign_brand(
        self, soup: BeautifulSoup, hostname: str, config: dict[str, Any]
    ) -> tuple[str, int, bool]:
        """Return (brand, mentions, prominent) for a brand that doesn't own the site.

        A brand is prominent if the title, a heading or a logo names it. Three
        mentions in the text alone are only a small sign: banks and shops name
        Apple and Google all the time.
        """
        brands = [(*self._brand_names(b, config), b) for b in config.get("brands", [])]
        # A brand's own site may name every other brand.
        if any(self._owns(key, fqdn, hostname, config) for key, _, fqdn in brands):
            return "", 0, False

        def clean(text: str) -> str:
            return _EVERYDAY_MENTIONS.sub(" ", " ".join(_plain(text).split()))

        text = clean(soup.get_text(separator=" "))
        heads = [soup.title.get_text()] if soup.title else []
        heads += [tag.get_text(" ") for tag in soup.find_all(["h1", "h2"])[:5]]
        heads += [tag.get("alt") or "" for tag in soup.find_all("img", alt=True)[:3]]
        head = " \n ".join(clean(part) for part in heads)

        mentioned = ("", 0, False)
        for key, names, _ in brands:
            words = "|".join(re.escape(_plain(name)) for name in [key, *names])
            word = re.compile(rf"(?<![a-z0-9])(?:{words})(?![a-z])")
            count = len(word.findall(text))
            if word.search(head):
                return names[0], count, True
            if count >= 3 and not mentioned[0]:
                mentioned = (names[0], count, False)
        return mentioned

    def _detect_hidden_fields(self, soup: BeautifulSoup) -> Finding | None:
        """Detect suspiciously hidden form fields.

        Args:
            soup: Parsed HTML content.

        Returns:
            Finding if excessive hidden fields are found.
        """
        hidden_inputs = soup.find_all("input", {"type": "hidden"})
        # Filter out common legitimate hidden fields (CSRF tokens, etc.)
        suspicious_hidden = [
            inp for inp in hidden_inputs
            if (inp.get("name") or "").lower() not in {"csrf", "csrftoken", "_token", "csrf_token"}
        ]

        if len(suspicious_hidden) > 5:
            return Finding(
                description=f"Page has {len(suspicious_hidden)} hidden form fields",
                score_contribution=10.0,
                severity="low",
            )

        return None

    def _detect_password_input(self, soup: BeautifulSoup) -> Finding | None:
        """Detect password inputs outside of proper form context.

        Args:
            soup: Parsed HTML content.

        Returns:
            Finding if orphaned password fields are found.
        """
        password_inputs = soup.find_all("input", {"type": "password"})
        for pw_input in password_inputs:
            # Check if it's inside a form with an action
            parent_form = pw_input.find_parent("form")
            if parent_form is None:
                return Finding(
                    description="Password input found outside of a form element",
                    score_contribution=15.0,
                    severity="medium",
                )

        return None

    def _detect_form_action_mismatch(
        self, soup: BeautifulSoup, hostname: str
    ) -> Finding | None:
        """Report a form that sends its input to another domain.

        Args:
            soup: Parsed HTML content.
            hostname: The hostname of the page.

        Returns:
            Finding if forms submit to external domains.
        """
        target = self._foreign_form_target(soup, hostname)
        if not target:
            return None
        return Finding(
            description=(
                f"Form submits to external domain: {target} "
                f"(page is on {tldextract.extract(hostname).registered_domain or hostname})"
            ),
            score_contribution=25.0,
            severity="high",
        )

    @staticmethod
    def _foreign_form_target(
        soup: BeautifulSoup, hostname: str, *, password_only: bool = False,
    ) -> str:
        """Return the other domain that a form sends to, or "" if there is none."""
        site = tldextract.extract(hostname).registered_domain or hostname
        for form in soup.find_all("form"):
            if password_only and form.find("input", {"type": _PASSWORD}) is None:
                continue
            action = (form.get("action") or "").strip()
            if not action.lower().startswith(("http://", "https://", "//")):
                continue
            target_host = urlparse(action).hostname or ""
            target = tldextract.extract(target_host).registered_domain or target_host
            if target and site and target != site:
                return target
        return ""

    def _detect_data_exfil_indicators(self, soup: BeautifulSoup) -> Finding | None:
        """Detect JavaScript patterns that may exfiltrate data.

        Args:
            soup: Parsed HTML content.

        Returns:
            Finding if suspicious JS patterns are detected.
        """
        scripts = soup.find_all("script")
        suspicious_patterns = [
            "document.cookie",
            "localStorage",
            "sessionStorage",
            "XMLHttpRequest",
            "navigator.credentials",
        ]

        for script in scripts:
            script_text = script.string or ""
            matches = [p for p in suspicious_patterns if p in script_text]
            if len(matches) >= 2:
                return Finding(
                    description=f"Inline script accesses sensitive APIs: {', '.join(matches)}",
                    score_contribution=15.0,
                    severity="medium",
                )

        return None
