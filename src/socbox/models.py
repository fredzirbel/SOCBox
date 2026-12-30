"""Data models for SOC Box scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class RiskCategory(Enum):
    """Overall risk classification for a scanned URL."""

    NOTHING_FOUND = "Nothing Found"
    COULD_NOT_CHECK = "Could Not Check"
    UNCERTAIN = "Uncertain"
    MALICIOUS = "Malicious"
    MALICIOUS_DOWNLOAD = "Malicious File Download"
    SUSPICIOUS_DOWNLOAD = "Suspicious File Download"


class AnalyzerStatus(Enum):
    """Status of an individual analyzer run."""

    COMPLETED = "COMPLETED"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


@dataclass
class Finding:
    """A single observation from an analyzer."""

    description: str
    severity: str  # "info", "low", "medium", "high", "critical"
    sign: str = ""  # what it is in one word, see socbox.scoring.WEIGHTS


@dataclass
class AnalyzerResult:
    """Output from a single analysis layer."""

    analyzer_name: str
    status: AnalyzerStatus
    findings: list[Finding] = field(default_factory=list)
    error_message: str = ""


@dataclass
class FeedResult:
    """Output from a single threat feed check."""

    feed_name: str
    matched: bool
    details: str = ""
    raw_response: dict = field(default_factory=dict)
    display_order: int = 99
    answered: bool = True  # False after an error. That is not the same as "no match"


@dataclass
class FileDownloadInfo:
    """Metadata about a file download detected during scanning."""

    detected: bool
    filename: str = ""
    extension: str = ""
    content_type: str = ""
    size_bytes: int = 0
    sha1: str = ""
    sha256: str = ""
    vt_detections: int = 0
    vt_total_engines: int = 0
    vt_link: str = ""
    hosting_domain: str = ""
    is_abused_host: bool = False
    popular_threat_label: str = ""
    threat_category: str = ""
    trigger: str = ""  # what SOC Box did to get it, "" if it came by itself
    # What a look into the file showed, see socbox.files.Look
    kind: str = ""
    contents: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    danger: str = ""
    trap: str = ""
    locked: bool = False
    harmless: bool = False
    built_by_page: bool = False  # a script of the page made it (HTML smuggling)
    lure_link: str = ""  # the link of a document that looks like the next step of an attack
    remote_tool: str = ""  # a remote support tool that doesn't come from its maker
    urlhaus_name: str = ""  # malware family, if URLhaus knows the file


@dataclass
class ThreatClassification:
    """A detected attack technique, orthogonal to the overall risk verdict.

    A single URL may carry several classifications (e.g. ClickFix + encoded
    command). Each maps to a MITRE ATT&CK technique for analyst pivoting.
    """

    id: str  # stable slug, e.g. "clickfix"
    label: str  # human-readable, e.g. "ClickFix"
    attack_id: str  # MITRE ATT&CK technique id, e.g. "T1204.004"
    attack_name: str  # ATT&CK technique name, e.g. "Malicious Copy and Paste"
    severity: str  # "info", "low", "medium", "high", "critical"
    evidence: list[str] = field(default_factory=list)  # what triggered it


@dataclass
class PageFacts:
    """What the page analysis saw on one screen, as plain facts for the verdict."""

    problem: str = ""  # why the page can't be judged, "" if it can
    host: str = ""
    text: str = ""  # of a long page only what a visitor sees
    links: list[str] = field(default_factory=list)  # of all <a> tags, as they stand there
    scripts: list[str] = field(default_factory=list)
    brand: str = ""  # known brand that the page names on a domain that isn't the brand's
    # "copy": the domain is the brand's name or a lookalike. "part": the host contains the name.
    brand_address: str = ""
    brand_leads_title: bool = False  # the title starts with that brand, as on its own site
    asks_password: bool = False
    asks_card: bool = False  # a field for the number of a payment card
    asks_national_id: bool = False  # such as a social security number or a Brazilian CPF
    names_itself: bool = False  # the page calls itself by the name of its domain
    several_forms: bool = False  # like a website with a login on it, or a page in steps
    disguised_password: str = ""  # label of a normal text field that asks for a password
    free_host: bool = False  # anybody can publish on this host within minutes
    form_target: str = ""  # other domain that a password form sends to
    own_sign_in: bool = False  # it looks like that brand's own sign-in page: logo, no other name
    asks_account: bool = False  # a visible field for an email address or a user name
    # "Microsoft", "Google" or "Okta": the page runs on the code of their sign-in page
    sign_in_code: str = ""
    code_rewritten: bool = False  # that code has this host where the brand's own host was
    organization: str = ""  # name in the title or logo that the address doesn't contain
    prefilled: str = ""  # email address that the page filled in by itself
    only_picture: bool = False  # it asks for a password, but nothing on it is text
    chat_bot: str = ""  # chat service that the script of a page with a form sends to
    identity_links: list[str] = field(default_factory=list)  # to sign-in and device code pages
    user_code: str = ""  # one-time code that stands on its own, as for a device sign-in
    blocked_as: str = ""  # a security provider's warning shown in place of the page
    findings: list[Finding] = field(default_factory=list)  # for the report
    # What the checks of the page's address found, "" if nothing
    address_sign: str = ""
    new_domain: str = ""
    new_certificate: str = ""


@dataclass
class DiscoveredLink:
    """A button or link that led the visit to another site."""

    element_text: str
    source_url: str
    destination_url: str
    has_credential_form: bool
    is_cross_domain: bool
    brand_detected: str = ""


@dataclass
class ScanReport:
    """Final aggregated scan report."""

    url: str
    overall_score: float
    risk_category: RiskCategory
    confidence: float
    analyzer_results: list[AnalyzerResult]
    feed_results: list[FeedResult]
    redirect_chain: list[str]
    recommendation: str
    timestamp: str
    screenshot_path: str = ""
    osint_links: list[dict] = field(default_factory=list)
    resolved_ip: str = ""
    discovered_links: list[DiscoveredLink] = field(default_factory=list)
    file_download: FileDownloadInfo | None = None
    screens: list[dict] = field(default_factory=list)  # filename, url and action of each picture
    threat_classifications: list[ThreatClassification] = field(default_factory=list)
    score_breakdown: dict = field(default_factory=dict)  # see socbox.scoring.add_up
    final_url: str = ""
    page_text: str = ""
    attack_type: str = ""  # type of the strongest evidence, see socbox.detectors
    reasons: list[str] = field(default_factory=list)  # all evidence, strongest first
    indicators: list[dict] = field(default_factory=list)  # see socbox.indicators
    # url and how of each page after the link: redirects, and pages reached by a click
    path: list[dict] = field(default_factory=list)
    # What the verdict would be if no threat feed or provider knew the page
    verdict_without_feeds: str = ""
