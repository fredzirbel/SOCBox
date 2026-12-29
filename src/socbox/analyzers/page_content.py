"""Page content analysis for phishing detection."""

from __future__ import annotations

import re
from difflib import SequenceMatcher
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

import tldextract
from bs4 import BeautifulSoup

from socbox.analyzers.base import VisitAnalyzer
from socbox.brands import brand_names, owned_by_brand, plain, unmask
from socbox.browser import GATE_TEXT_LENGTH
from socbox.models import AnalyzerResult, AnalyzerStatus, Finding, PageFacts
from socbox.visit import Screen, Visit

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


class PageContentAnalyzer(VisitAnalyzer):
    """Analyze the screens of a visit for phishing indicators.

    Detects login forms, brand keyword mismatches, hidden form fields,
    and favicon fingerprinting.
    """

    name = "Page Content Analysis"
    weight = 15.0

    def analyze(
        self, visit: Visit, facts: list[PageFacts], config: dict[str, Any],
    ) -> AnalyzerResult:
        """Return the findings of the screen that looks worst."""
        if not facts:
            return AnalyzerResult(
                self.name, AnalyzerStatus.ERROR, 0.0, self.weight, error_message=visit.problem,
            )
        scores = [min(100.0, sum(f.score_contribution for f in p.findings)) for p in facts]
        worst = scores.index(max(scores))
        findings = list(facts[worst].findings)
        if visit.screens[worst].action:
            findings.append(Finding(f"Seen after: {visit.screens[worst].action}", 0.0, "info"))
        return AnalyzerResult(
            self.name, AnalyzerStatus.COMPLETED, scores[worst], self.weight, findings,
        )

    def read(self, screen: Screen, visit: Visit, config: dict[str, Any]) -> PageFacts:
        """Turn one screen into facts for the verdict and findings for the report."""
        facts = PageFacts()
        soup = BeautifulSoup(screen.html, "html.parser")
        # A page can replace itself with one that it made up ("blob:https://...").
        hostname = urlparse(screen.url.removeprefix("blob:")).hostname or ""

        warning = self._detect_security_block(screen.status, screen.html)
        if warning is None and self._is_cloudflare_warning(soup):
            warning = Finding(
                description="Cloudflare blocked this page as suspected phishing",
                score_contribution=30.0,
                severity="high",
            )
        if warning is not None:
            facts.blocked_as = warning.description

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
        facts.problem = self._page_problem(soup, facts, screen, visit)

        facts.findings = [finding for finding in (
            warning,
            self._detect_login_forms(soup),
            self._detect_brand_mismatch(soup, hostname, config),
            self._detect_hidden_fields(soup),
            self._detect_password_input(soup),
            self._detect_form_action_mismatch(soup, hostname),
            self._detect_data_exfil_indicators(soup),
        ) if finding is not None]
        return facts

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
    def _page_problem(
        soup: BeautifulSoup, facts: PageFacts, screen: Screen, visit: Visit,
    ) -> str:
        """Return why this page says nothing about the site, or "" if it does."""
        if facts.asks_password:
            return ""
        if visit.captcha == "closed":
            return "The site's CAPTCHA didn't let the browser in. A person has to look."
        if screen.status >= 400:
            return f"The site answered with an error (HTTP {screen.status})."
        if visit.hops and screen is visit.screens[visit.landing]:
            kind = visit.hops[-1].headers.get("content-type", "text/html").split(";")[0].strip()
            if "html" not in kind:
                return f"The address returns a file ({kind}), not a web page."
        scripts = "\n".join(facts.scripts).lower()
        # A short sign-in page can load a CAPTCHA too. A gate has no fields to fill in.
        has_field = any(_TEXT_INPUT.match(i.get("type") or "") for i in soup.find_all("input"))
        if (
            not has_field and len(facts.text) < GATE_TEXT_LENGTH
            and any(m in scripts for m in _CAPTCHA_MARKERS)
        ):
            if visit.captcha == "solved":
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

    def _brand_address(self, brand: str, hostname: str, config: dict[str, Any]) -> str:
        """Say how the address uses the brand's name: "copy", "part" or ""."""
        domain = tldextract.extract(hostname).domain
        # Every page on github.io has "github" in its address. Only the rest counts.
        for host in config.get("free_hosts", []) or []:
            if hostname.endswith("." + host):
                hostname, domain = hostname.removesuffix("." + host), ""
        for brand_fqdn in config.get("brands", []):
            key, names = brand_names(brand_fqdn, config)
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
        start = " ".join(plain(soup.title.get_text() if soup.title else "").split()[:4])
        for brand_fqdn in config.get("brands", []):
            key, names = brand_names(brand_fqdn, config)
            if names[0] == brand:
                words = "|".join(re.escape(plain(name)) for name in [key, *names])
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
                rest = [w for w in words if plain(w) not in _PASSWORD_LABEL_WORDS]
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
        # A brand's own site may name every other brand.
        if owned_by_brand(hostname, config):
            return "", 0, False

        def clean(text: str) -> str:
            return _EVERYDAY_MENTIONS.sub(" ", " ".join(plain(text).split()))

        text = clean(soup.get_text(separator=" "))
        heads = [soup.title.get_text()] if soup.title else []
        heads += [tag.get_text(" ") for tag in soup.find_all(["h1", "h2"])[:5]]
        heads += [tag.get("alt") or "" for tag in soup.find_all("img", alt=True)[:3]]
        head = " \n ".join(clean(part) for part in heads)

        mentioned = ("", 0, False)
        for brand_fqdn in config.get("brands", []):
            key, names = brand_names(brand_fqdn, config)
            words = "|".join(re.escape(plain(name)) for name in [key, *names])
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
