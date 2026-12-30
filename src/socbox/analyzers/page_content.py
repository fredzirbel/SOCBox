"""Page content analysis for phishing detection."""

from __future__ import annotations

import html
import re
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup, NavigableString, Tag

from socbox.analyzers.base import VisitAnalyzer
from socbox.brands import (
    brand_names,
    brand_words,
    on_free_host,
    owned_by_brand,
    plain,
    unmask,
    unmix,
    uses_name,
    without_own_name,
)
from socbox.browser import GATE_TEXT_LENGTH
from socbox.classification import HUMAN_CHECK, LURE_TEXT_LENGTH
from socbox.models import AnalyzerResult, AnalyzerStatus, Finding, PageFacts
from socbox.visit import Screen, Visit

_PASSWORD = re.compile(r"^\s*password\s*$", re.IGNORECASE)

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

_ACCOUNT_FIELD = re.compile(r"e-?mail|user|login|account|phone|identifier", re.IGNORECASE)

# What the title of any sign-in page may say. Another word there is probably a name.
_SIGN_IN_WORDS = frozenset(
    "sign signin in into log login logon on to your you my the a an and or of for with by us is at "
    "account accounts access secure security online portal page web site website app home official "
    "welcome back please continue enter verify verification identity password passwords email mail "
    "webmail mailbox user username id sso single service services center support help office "
    "document documents file files pdf shared share view viewer open review download invoice "
    "message messages voicemail voice new cloud storage loading redirecting admin customer "
    "customers client clients member members employee employees "
    "logo banner organization organisation company brand image img icon inc com "
    "anmelden anmeldung konto ihr ihrem bei willkommen connexion connectez vous votre compte se "
    "connecter iniciar sesion su cuenta acceso acceder entrar conta accedi accesso aanmelden "
    "inloggen log-in e".split()
)
# Longer than this, the text is a website with a login on it, not a sign-in page.
_SIGN_IN_TEXT_LENGTH = 1500

# Parts of the live sign-in pages. The names belong to these pages alone, so two of
# them mean that the page is a copy, or the real one passed on by somebody else.
_MICROSOFT_FIELDS = ("i0116", "i0118", "idSIButton9", "loginfmt")
_MICROSOFT_SETTINGS = ("urlPost", "sFT", "sCtx", "sFTName", "urlGetCredentialType", "apiCanary")
_GOOGLE_FIELDS = ("identifierId", "hiddenPassword", "identifierNext", "passwordNext")
_GOOGLE_SCRIPT = "boq-identity"
_OKTA_CODE = re.compile(
    r"okta-sign-?in(?:-widget)?[^\s\"']{0,40}\.js|\boktaData\b|new OktaSignIn\(",
)

# Links to the real sign-in services that a lure page sends its visitor to
_IDENTITY_LINK = re.compile(
    r"(?<![\w.-])(?:login\.microsoftonline\.com/|login\.microsoft\.com/|login\.live\.com/"
    r"|(?:login|sts)\.windows\.net/|login\.microsoftonline\.us/"
    r"|accounts\.google\.com/|(?:www\.)?microsoft\.com/(?:devicelogin|link)\b|aka\.ms/devicelogin"
    r"|(?:www\.)?google\.com/device\b|github\.com/login/device)[^\s\"'<>\\`]{0,2000}",
    re.IGNORECASE,
)
# A page around a code. An article with an example code is longer.
_SHORT_TEXT_LENGTH = 2000
_USER_CODE = re.compile(r"[A-Z0-9]{8,9}|[A-Z0-9]{4}[- ][A-Z0-9]{4}")
# What hosts show after they took a page down
_TAKEN_DOWN = re.compile(
    r"(?:this|the) (?:page|site|website|account|deployment)(?: you \w+ \w+ \w+)?"
    r" (?:is|has been|was) (?:currently |temporarily )?(?:unavailable|(?:not|no longer) available"
    r"|suspended|disabled|removed|blocked|deactivated|taken down)",
    re.IGNORECASE,
)
_CARD_FIELD = re.compile(
    r"cc-?num|card[ _-]?(?:num|no\b)|credit[ _-]?card|\bcvv\b|\bcvc\b", re.IGNORECASE,
)
_NATIONAL_ID = re.compile(
    r"\b(?:cpf|ssn|curp|dni|pesel|aadhaar)\b|social[ _-]?security|national[ _-]?id\b",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}")
# An address in a script that lets a page write straight into somebody's chat
_CHAT_BOT = re.compile(
    r"(api\.telegram\.org)/bot|(discord(?:app)?\.com)/api/webhooks|(hooks\.slack\.com)/", re.I,
)

_MAX_FIELDS = 1000  # that are looked at closely

_CAPTCHA_MARKERS = ("challenges.cloudflare.com", "hcaptcha.com", "recaptcha")


def is_user_code(text: str) -> bool:
    """Is this a one-time code such as FJ7K2QWXN or WDJB-MJHT, and no word like DOWNLOAD?"""
    return _USER_CODE.fullmatch(text) is not None and not text.isdigit() and (
        any(c.isdigit() for c in text) or not re.search("[AEIOUY]", text)
    )


_INVISIBLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|font-size\s*:\s*0"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,}|(?:width|height)\s*:\s*[01](?:px)?\s*(?:;|$)",
    re.IGNORECASE,
)


def visible_text(markup: str) -> str:
    """Return the text of a page without the parts that it plainly hides."""
    soup = BeautifulSoup(markup, "html.parser")
    for tag in soup.find_all(["script", "style", "template", "noscript"]):
        tag.decompose()
    for tag in soup.find_all(style=_INVISIBLE) + soup.find_all(hidden=True):
        if not tag.decomposed:
            tag.decompose()
    shown = [i.get("value") or "" for i in soup.find_all("input")
             if (i.get("type") or "text").lower() == "text"]
    return " ".join([soup.get_text(" ", strip=True), *shown])


def outermost(soup: BeautifulSoup, name: str) -> list[Tag]:
    """Return the tags with this name that are not inside of each other.

    HTML knows no form in a form. Reading each one of thousands of nested ones takes forever.
    """
    tags: list[Tag] = []
    nested: set[int] = set()
    for tag in soup.find_all(name):
        if id(tag) not in nested:
            tags.append(tag)
            nested.update(id(inner) for inner in tag.find_all(name))
    return tags


def field_labels(soup: BeautifulSoup) -> dict[Any, str]:
    """Return the text of the label for each id of a field."""
    return {tag.get("for"): tag.get_text(" ")[:1000] for tag in outermost(soup, "label")}


def _other_words(text: str) -> list[str]:
    """Return the words that a plain sign-in page would not use. They are likely a name."""
    return [w for w in re.findall(r"[^\W\d_]{2,}", text) if w not in _SIGN_IN_WORDS]


class PageContentAnalyzer(VisitAnalyzer):
    """Analyze the screens of a visit for phishing indicators.

    Detects login forms, brand keyword mismatches, hidden form fields,
    and favicon fingerprinting.
    """

    name = "Page Content Analysis"
    known: frozenset[str] = frozenset()  # words of brand names

    def analyze(
        self, visit: Visit, facts: list[PageFacts], config: dict[str, Any],
    ) -> AnalyzerResult:
        """Return the findings of all screens."""
        if not facts:
            return AnalyzerResult(
                self.name, AnalyzerStatus.ERROR, error_message=visit.problem,
            )
        # The same finding on two screens is one finding.
        findings = {finding.description: finding for page in facts for finding in page.findings}
        return AnalyzerResult(self.name, AnalyzerStatus.COMPLETED, list(findings.values()))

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
        self.known = brand_words(config)
        facts.links = [str(a["href"])[:2000] for a in soup.find_all("a", href=True, limit=2000)]
        facts.text = self._text(soup, screen)
        named = self._foreign_brand(soup, hostname, config)
        brand, _, prominent = named
        if prominent:
            facts.brand = brand
            facts.brand_address = self._brand_address(brand, hostname, config)
            facts.brand_leads_title = self._brand_leads_title(soup, brand, config)
        facts.asks_password = soup.find("input", {"type": _PASSWORD}) is not None
        if not facts.asks_password:
            facts.disguised_password = self._disguised_password(soup)
            facts.asks_password = bool(facts.disguised_password)
        facts.asks_card = any(_CARD_FIELD.search(
            " ".join(str(i.get(a) or "") for a in ("name", "id", "autocomplete", "placeholder"))
        ) for i in soup.find_all("input"))
        facts.free_host = on_free_host(hostname, config)
        self._read_form(soup, facts)
        facts.names_itself = self._names_itself(soup, facts)
        facts.form_target = self._foreign_form_target(soup, hostname, password_only=True)
        if not owned_by_brand(hostname, config):
            self._read_sign_in(soup, facts, config)
        self._read_identity_links(soup, screen.html, facts)
        facts.problem = self._page_problem(soup, facts, screen, visit)

        facts.findings = [finding for finding in (
            warning,
            self._detect_login_forms(soup),
            self._detect_brand_mismatch(named, hostname),
            self._detect_hidden_fields(soup),
            self._detect_password_input(soup),
            self._detect_form_action_mismatch(soup, hostname),
            self._detect_data_exfil_indicators(soup),
        ) if finding is not None]
        return facts

    def _text(self, soup: BeautifulSoup, screen: Screen) -> str:
        """Return the text of the page, as the rules read it.

        Attackers hide long texts in short lures, so that these look like articles. So a
        long page counts only with the text that a visitor sees.
        """
        text = unmix(soup.get_text(" ", strip=True), self.known)
        if len(text) > LURE_TEXT_LENGTH:
            title = soup.title.get_text(" ", strip=True)[:300] if soup.title else ""
            seen = f"{title} {screen.text}" if screen.text else visible_text(screen.html)
            text = unmix(seen, self.known) if seen.strip() else text
        return text[:200000]

    def _read_sign_in(
        self, soup: BeautifulSoup, facts: PageFacts, config: dict[str, Any],
    ) -> None:
        """Note what kind of sign-in page this is, and whose."""
        fields = [
            i for i in soup.find_all("input")
            if (i.get("type") or "text").strip().lower() in ("email", "text", "tel")
        ]
        facts.asks_account = any(
            i.get("type", "").strip().lower() == "email" or _ACCOUNT_FIELD.search(
                " ".join(str(i.get(a) or "") for a in ("name", "id", "autocomplete", "placeholder"))
            ) for i in fields
        )
        typed = str(config.get("interaction", {}).get("email", "")).lower()
        filled = (_EMAIL.fullmatch((i.get("value") or "").strip()[:200]) for i in fields)
        facts.prefilled = next((m.group() for m in filled if m and m.group().lower() != typed), "")
        self._read_sign_in_code(soup, facts)
        if not (facts.asks_password or facts.asks_account):
            return
        facts.organization = self._organization(soup, facts.host)
        if facts.brand:
            facts.own_sign_in = self._is_own_sign_in(soup, facts, config)
        if not facts.asks_password:
            return
        described = any(
            i.get(a) for i in [*fields, *soup.find_all("input", {"type": _PASSWORD})]
            for a in ("placeholder", "aria-label", "title")
        )
        body = soup.body.get_text(" ", strip=True) if soup.body else facts.text
        facts.only_picture = len(body) < 10 and not described and (
            soup.find("img") is not None or bool(soup.find(style=re.compile(r"url\(")))
            or any("url(" in style.get_text() for style in soup.find_all("style"))
        )

    @staticmethod
    def _names_itself(soup: BeautifulSoup, facts: PageFacts) -> bool:
        """Does the page call itself by the name of its domain?"""
        name = tldextract.extract(facts.host).domain.lower()
        if len(name) < 5:
            return False
        title = soup.title.get_text(" ", strip=True)[:300] if soup.title else ""
        site = soup.find("meta", property="og:site_name")
        labels = f"{title} {str(site.get('content') or '')[:300] if site else ''}".lower()
        return name in labels.replace(" ", "") or facts.text.lower().count(name) > 1

    @staticmethod
    def _read_form(soup: BeautifulSoup, facts: PageFacts) -> None:
        """Note if the visitor has to give an ID number, and if a chat gets what they type."""
        fields = [
            i for i in soup.find_all("input", limit=_MAX_FIELDS)
            if (i.get("type") or "text").strip().lower() in ("text", "tel", "number", "email")
        ]
        if not fields and not facts.asks_password:
            return
        words = " ".join([
            *(str(i.get(a) or "")[:200] for i in fields
              for a in ("name", "id", "placeholder", "aria-label")),
            *field_labels(soup).values(),
            facts.text if len(facts.text) < _SIGN_IN_TEXT_LENGTH else "",
        ])
        facts.asks_national_id = bool(fields) and _NATIONAL_ID.search(words) is not None
        # A contact form may well write to a chat. A page that only collects data may not.
        if soup.find("textarea") is None:
            facts.several_forms = len(outermost(soup, "form")) > 1
            bot = _CHAT_BOT.search("\n".join(facts.scripts))
            facts.chat_bot = next(filter(None, bot.groups()), "") if bot else ""

    @staticmethod
    def _read_sign_in_code(soup: BeautifulSoup, facts: PageFacts) -> None:
        """Recognise the program code of the big sign-in pages."""
        scripts = "\n".join(facts.scripts)
        tags = soup.find_all(["input", "button", "div"])
        named = {tag.get(name) for tag in tags for name in ("id", "name")}
        start = scripts.find("$Config")
        settings = scripts[start:start + 50000] if start >= 0 else ""
        known = [n for n in _MICROSOFT_SETTINGS if f'"{n}"' in settings or f"{n}:" in settings]
        if (
            len(known) > 2 or len(named.intersection(_MICROSOFT_FIELDS)) > 1
        ):
            facts.sign_in_code = "Microsoft"
            addresses = re.findall(
                r"\"url\w{1,40}\"\s{0,3}:\s{0,3}\"https?:(?:\\?/){2}([\w.-]{1,253})", settings,
            )
            facts.code_rewritten = facts.host in addresses
        elif len(named.intersection(_GOOGLE_FIELDS)) > 1 or (
            _GOOGLE_SCRIPT in scripts and "identifierId" in named
        ):
            facts.sign_in_code = "Google"
        elif _OKTA_CODE.search(scripts) and (
            soup.find(id=re.compile(r"^(?:okta-(?:sign-in|login)|signin-container)")) is not None
        ):
            facts.sign_in_code = "Okta"

    @staticmethod
    def _logos(soup: BeautifulSoup) -> list[str]:
        """Return the names of the first pictures, without "Sign in with" buttons and the footer."""
        names: list[str] = []
        for tag in soup.find_all(["img", "svg"], limit=200):
            name = tag.get("alt") or tag.get("aria-label") or tag.get("title") or ""
            if not name.strip():
                continue
            link = tag.find_parent("a")
            if tag.find_parent(["button", "footer"]) or tag.find_parent(role="button") or (
                # A logo links to the start page.
                isinstance(link, Tag) and (link.get("href") or "/").strip() not in ("/", "#", "./")
                and re.search(r"auth|sso|login|signin|connect|saml", link.get("href") or "", re.I)
            ):
                continue
            names.append(name[:200])
            if len(names) == 3:
                break
        return names

    @staticmethod
    def _headings(soup: BeautifulSoup) -> list[str]:
        tags = soup.find_all(["h1", "h2"])[:5] + soup.find_all(role="heading")[:3]
        return [tag.get_text(" ")[:500] for tag in tags]

    def _is_own_sign_in(
        self, soup: BeautifulSoup, facts: PageFacts, config: dict[str, Any],
    ) -> bool:
        """Does the page look like the brand's own sign-in page?

        It shows the brand's logo, says little else, and names nobody else in its
        title, logo or main heading. A partner's or customer's login page names itself.
        """
        if len(facts.text) > _SIGN_IN_TEXT_LENGTH:
            return False
        written = next(
            names for fqdn in config.get("brands", [])
            if (names := brand_names(fqdn, config)[1])[0] == facts.brand
        )
        own_servers = config.get("self_hosted", []) or []
        words = "|".join(re.escape(plain(name)) for name in written if name not in own_servers)
        if not words:
            return False
        name = re.compile(rf"(?<![a-z0-9])(?:{words})(?![a-z0-9])")
        # "Sign in with Microsoft" is a button on other people's sites.
        text = " ".join(plain(facts.text, self.known).split())
        if any(name.search(m.group()) for m in _EVERYDAY_MENTIONS.finditer(text)):
            return False
        logos = [plain(logo, self.known) for logo in self._logos(soup)]
        if not any(name.search(logo) for logo in logos):
            return False
        # A company that runs the site puts its name somewhere on it.
        site = tldextract.extract(facts.host).domain.replace("-", "")
        if len(site) >= 4 and site in re.sub(r"[\W_]", "", text):
            return False
        title = plain(soup.title.get_text()[:300], self.known) if soup.title else ""
        heading = [plain(text, self.known) for text in self._headings(soup)[:1]]
        return not any(_other_words(name.sub(" ", text)) for text in [title, *heading, *logos])

    def _organization(self, soup: BeautifulSoup, hostname: str) -> str:
        """Return whose sign-in page this claims to be, if the address says nothing of it."""
        title = soup.title.get_text()[:300] if soup.title else ""
        parts = re.split(r"\s[-|\u2013\u2014:\u00b7]\s", title)
        host = plain(hostname).replace("-", "")
        for text in [*self._logos(soup)[:1], *parts]:
            words = _other_words(plain(text, self.known))
            if not words or len(words) > 5:
                continue
            initials = "".join(w[0] for w in words)
            site = tldextract.extract(hostname).domain.replace("-", "")
            if (
                any(len(w) > 2 and w in host for w in words) or site in "".join(words)
                or (len(initials) > 1 and initials in host)
            ):
                return ""
            return " ".join(text.split())[:80]
        return ""

    @staticmethod
    def _read_identity_links(soup: BeautifulSoup, source: str, facts: PageFacts) -> None:
        """Note links to real sign-in services, and a code to type in there."""
        source = html.unescape(source).replace("\\/", "/")
        links = (m.group() for m in _IDENTITY_LINK.finditer(source))
        facts.identity_links = [f"https://{link}" for link in list(dict.fromkeys(links))[:20]]
        if len(facts.text) > _SHORT_TEXT_LENGTH:
            return
        letters, tried = "", 0
        for text in soup.find_all(string=True):
            word = unmix(text.strip())
            if not word or type(text) is not NavigableString:
                continue
            letters = letters + word if len(word) == 1 else ""  # one box for each letter
            code = next((code for code in (word, letters) if is_user_code(code)), "")
            if code and text.find_parent(["pre", "code", "title"]) is None:
                facts.user_code = code
                return
            tried += bool(code)
            if tried > _MAX_FIELDS:
                break
        for field in soup.find_all("input", readonly=True):
            if is_user_code((field.get("value") or "").strip()):
                facts.user_code = field["value"].strip()
                return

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
                severity="high",
            )
        if "suspected malware" in body and "cloudflare" in body:
            return Finding(
                description=(
                    "Cloudflare blocked this page as suspected malware "
                    f"(HTTP {status_code})"
                ),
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
                    severity="high",
                )

        # Google Safe Browsing interstitial
        if "deceptive site" in body or "the site ahead contains" in body:
            return Finding(
                description=(
                    "Browser/proxy blocked this page as deceptive "
                    f"(HTTP {status_code})"
                ),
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
        if not has_field and len(facts.text) < GATE_TEXT_LENGTH and HUMAN_CHECK.search(facts.text):
            return "The site only showed a human check, not the page behind it."
        if not has_field and len(facts.text) < 300 and _TAKEN_DOWN.search(facts.text):
            return "The host only shows that the page is unavailable."
        if len(facts.text) < 20 and soup.find(["input", "img", "canvas", "video", "svg"]) is None:
            return "The page is empty."
        return ""

    def _detect_login_forms(self, soup: BeautifulSoup) -> Finding | None:
        """Detect login/credential entry forms on the page.

        Args:
            soup: Parsed HTML content.

        Returns:
            Finding if login forms are detected.
        """
        for form in outermost(soup, "form"):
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
                    severity="low",
                    sign="login_form",
                )

        return None

    def _detect_brand_mismatch(
        self, named: tuple[str, int, bool], hostname: str,
    ) -> Finding | None:
        """Report a brand that the page names on a domain that isn't the brand's.

        Args:
            named: What _foreign_brand found.
            hostname: The host of the page.

        Returns:
            Finding if brand mismatch is detected.
        """
        brand, count, prominent = named
        if not brand:
            return None
        return Finding(
            description=(
                f"Brand '{brand}' referenced {count}x in page "
                f"(in title or heading: {prominent}) but domain is "
                f"'{tldextract.extract(hostname).domain.lower() or hostname}'"
            ),
            severity="medium" if prominent else "low",
            sign="brand_named",
        )

    @staticmethod
    def _is_cloudflare_warning(soup: BeautifulSoup) -> bool:
        """Is this Cloudflare's "Suspected Phishing" page, not a page about it?"""
        title = soup.title.get_text().lower() if soup.title else ""
        return "suspected phishing" in title and "cloudflare" in title

    def _brand_address(self, brand: str, hostname: str, config: dict[str, Any]) -> str:
        """Say how the address uses the brand's name: "copy", "part" or ""."""
        domain = tldextract.extract(hostname).domain
        if not on_free_host(hostname, config) and any(
            unmask(domain) == unmask(key) for key, names in (
                brand_names(fqdn, config) for fqdn in config.get("brands", [])
            ) if names[0] == brand
        ):
            return "copy"
        return "part" if uses_name(hostname, brand, config) else ""

    def _brand_leads_title(
        self, soup: BeautifulSoup, brand: str, config: dict[str, Any]
    ) -> bool:
        """Does the title start with the brand, as on the brand's own site?

        "Netflix - Sign in" does, "How we use GitHub" doesn't.
        """
        start = " ".join(plain(soup.title.get_text() if soup.title else "", self.known).split()[:4])
        for brand_fqdn in config.get("brands", []):
            key, names = brand_names(brand_fqdn, config)
            if names[0] == brand:
                words = "|".join(re.escape(plain(name)) for name in [key, *names])
                return re.match(rf"(?:the )?(?:official )?(?:{words})(?![a-z])", start) is not None
        return False

    def _disguised_password(self, soup: BeautifulSoup) -> str:
        """Return the label of a normal text field that asks for a password, or "".

        Site builders have no password field in their forms, so phishing pages
        made there use a text field, often with a misspelled label.
        """
        labels = field_labels(soup)
        outer_labels: dict[int, str] = {}
        fields = [f for f in soup.find_all("input") if _TEXT_INPUT.match(f.get("type") or "")]
        for field in fields[:_MAX_FIELDS]:
            outer = field.find_parent("label")
            if outer and id(outer) not in outer_labels:
                outer_labels[id(outer)] = outer.get_text(" ")[:1000]
            for label in (
                labels.get(field.get("id")) if field.get("id") else None,
                outer_labels[id(outer)] if outer else None,
                field.get("placeholder"),
                field.get("aria-label"),
            ):
                words = re.findall(r"[^\W_]+", unmix(label or "", self.known).lower())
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
            return _EVERYDAY_MENTIONS.sub(" ", " ".join(plain(text, self.known).split()))

        text = clean(soup.get_text(separator=" "))
        heads = [soup.title.get_text()] if soup.title else []
        heads += [*self._headings(soup), *self._logos(soup)]
        head = " \n ".join(clean(part) for part in heads)

        mentioned = ("", 0, False)
        for brand_fqdn in config.get("brands", []):
            key, names = brand_names(brand_fqdn, config)
            words = "|".join(re.escape(plain(name)) for name in [key, *names])
            word = re.compile(rf"(?<![a-z0-9])(?:{words})(?![a-z])")
            count = len(word.findall(text))
            if word.search(head):
                # The rest of the page has to name a brand such as Apple too, if the title
                # only says "Apple Orchard Farm" on appleorchardfarm.com.
                everyday = names[0] in (config.get("everyday_names") or [])
                others = head if everyday else f"{head}\n{text}"
                if word.search(without_own_name(others, hostname, names[0], config)):
                    return names[0], count, True
                continue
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
                severity="low",
                sign="hidden_fields",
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
                    severity="low",
                    sign="password_alone",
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
            severity="medium",
            sign="form_elsewhere",
        )

    @staticmethod
    def _foreign_form_target(
        soup: BeautifulSoup, hostname: str, *, password_only: bool = False,
    ) -> str:
        """Return the other domain that a form sends to, or "" if there is none."""
        site = tldextract.extract(hostname).registered_domain or hostname
        for form in outermost(soup, "form"):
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
                    severity="low",
                    sign="script_apis",
                )

        return None
