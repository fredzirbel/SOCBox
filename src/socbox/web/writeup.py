"""What a verdict means for the analyst: the kind of attack in words, and the escalation.

The escalation is a write-up in Markdown, after the owner's template "Phishing Snippet.md".
SOC Box can't see what the queries find, so the analyst answers a few questions. They decide
the priority. The advice follows Microsoft's guidance (links checked in December 2026).
SOC Box doesn't touch any account, device or mailbox.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

from socbox.indicators import host_of
from socbox.models import RiskCategory, ScanReport
from socbox.visit import is_trivial_redirect
from socbox.web.defang import defang
from socbox.web.osint import lookup_link, site_domain, vt_url_link

_ATTACKS = {
    "phishing": "Phishing: steals the user's credentials, such as their email address and password",
    "aitm": "AiTM phishing: steals the user's password and signed-in session, even with MFA",
    "device_code": "Device code phishing: gets the user to enter a code that signs the attacker in",
    "consent": "Consent phishing: gets the user to give the attacker's app access to their account",
    "clickfix": "ClickFix: gets the user to paste and run a harmful command",
    "malware": "Malware: gets the user to download a harmful file or program",
    "scam": "Scam: gets the user to give away money or personal data",
}

_LEARN = "https://learn.microsoft.com/en-us/"
_ACCOUNT = _LEARN + "defender-office-365/responding-to-a-compromised-email-account"
_TOKENS = _LEARN + "security/zero-trust/security-operations-playbook-token-theft"
_PURGE = _LEARN + "defender-office-365/step-by-step-guides/search-for-emails-and-remediate-threats"
_BLOCK = _LEARN + "defender-endpoint/indicator-ip-domain"
_BLOCK_FILE = _LEARN + "defender-endpoint/indicator-file"
_DEVICE = _LEARN + "defender-endpoint/respond-machine-alerts"
_CODE_FLOW = _LEARN + "entra/identity/conditional-access/policy-block-authentication-flows"
_CONSENT = _LEARN + "defender-office-365/detect-and-remediate-illicit-consent-grants"
_CONSENT_CASE = _LEARN + "security/operations/incident-response-playbook-app-consent"
_CONSENT_LIMIT = _LEARN + "entra/identity/enterprise-apps/protect-against-consent-phishing"


def _step(text: str, link: str = "") -> dict[str, str]:
    return {"text": text, "link": link}


_CLEAN_UP = _step("Delete the email from all mailboxes and block the addresses under Indicators.",
                  _PURGE)
_MAILBOX = _step("Check the MFA methods, inbox rules and forwarding of these users, and remove "
                 "what they don't know.", _ACCOUNT)

_RESET = _step("Reset the password of each user who typed it, and revoke their sessions.", _ACCOUNT)

_ACTIONS = {
    "phishing": [
        _step("Use the hunting queries to find out who clicked, and ask if they typed anything."),
        _RESET,
        _step("Look for sign-ins from new addresses after the click."),
        _MAILBOX,
        _CLEAN_UP,
    ],
    "aitm": [
        _step("Revoke all sessions of each user who signed in on the page. The attacker may "
              "already be signed in, also with MFA.", _TOKENS),
        _step("Reset the password. Do both: a new password alone may leave a stolen session "
              "open.", _ACCOUNT),
        _step("Look for sign-ins from new addresses and for one session at several addresses."),
        _MAILBOX,
        _CLEAN_UP,
    ],
    "device_code": [
        _step("Revoke the sessions of each user who entered the code. They signed in on the "
              "real Microsoft page, so the page itself must not be blocked.", _ACCOUNT),
        _step("Look for device code sign-ins after the click, and for devices that were "
              "registered since. Remove unknown devices.", _TOKENS),
        _MAILBOX,
        _step("Block device code flow in Conditional Access where nobody needs it.", _CODE_FLOW),
        _CLEAN_UP,
    ],
    "consent": [
        _step("Use the hunting queries to find out who gave the app access."),
        _step("Disable the app in Entra ID. Don't only delete it: it can come back with the "
              "next consent.", _CONSENT_CASE),
        _step("Remove the access that users gave to the app. A new password or MFA doesn't end "
              "it.", _CONSENT),
        _step("Check what the app read or changed, and the inbox rules of these users."),
        _step("Let users give access only to apps of verified publishers.", _CONSENT_LIMIT),
        _step("Delete the email from all mailboxes.", _PURGE),
    ],
    "clickfix": [
        _step("Find out who ran the command: ask the user, and check the hunting queries."),
        _step("Isolate each device where it ran.", _DEVICE),
        _step("Collect the investigation package, and look at what the command started and "
              "downloaded.", _DEVICE),
        _step("If it ran, reset the user's passwords and revoke the sessions from a clean "
              "device. These commands often install programs that steal them.", _ACCOUNT),
        _step("Block the addresses under Indicators, and delete the email if there was one.",
              _BLOCK),
    ],
    "malware": [
        _step("Use the hunting queries to find the devices that have the file or started it."),
        _step("Isolate each device where it ran.", _DEVICE),
        _step("Collect the investigation package and run an antivirus scan.", _DEVICE),
        _step("If it ran, reset the user's passwords and revoke the sessions from a clean "
              "device.", _ACCOUNT),
        _step("Block the file's hash and the addresses under Indicators.", _BLOCK_FILE),
        _step("Delete the email from all mailboxes if there was one.", _PURGE),
    ],
    "scam": [
        _step("Warn the user: don't pay, don't call, don't install anything."),
        _step("Ask if they paid, gave card or account data, or let somebody on their computer."),
        _step("If somebody had access to the computer, isolate it.", _DEVICE),
        _step("If they gave card data, have the bank block the card. If they typed a password, "
              "reset it."),
        _CLEAN_UP,
    ],
    "": [
        _step("Use the hunting queries to find out who clicked, and ask what they did there."),
        _step("If they typed a password, reset it and revoke the sessions.", _ACCOUNT),
        _step("If they started a file, isolate the device.", _DEVICE),
        _CLEAN_UP,
    ],
}

_DECIDE = _step("Decide first if it is an attack: look at the screens and the address, and ask "
                "the sender through another channel.")
_NOTHING_FOUND = [
    _step("Compare the screens with what the user saw. A page can show scanners something "
          "else, or lead away after the first visit."),
    _step("Check the email: the sender, what it asks for, and if the user expected it."),
    _step("Close it as harmless only if the page and the email both make sense. Otherwise scan "
          "the full link again, with everything after a # sign."),
]
_COULD_NOT_CHECK = [
    _step("Scan the link again. If there is a CAPTCHA, solve it in the live viewer."),
    _step("Look up the address under Indicators and the threat feeds."),
    _step("Use the hunting queries to find out who clicked, and ask what they saw."),
    _step("Treat the link as suspicious until somebody has seen the page."),
]

_CERTAIN = (RiskCategory.MALICIOUS, RiskCategory.MALICIOUS_DOWNLOAD)
_DOWNLOADS = (RiskCategory.MALICIOUS_DOWNLOAD, RiskCategory.SUSPICIOUS_DOWNLOAD)

# What each kind of indicator is called on the page and in the write-up
KIND_NAMES = {
    "domain": "Domain", "host": "Host name", "url": "Address", "ip": "IP address",
    "resolved ip": "Resolved IP", "file": "File name", "sha256": "SHA-256",
    "command": "Clipboard", "app link": "App link", "app id": "App ID",
    "telegram": "Telegram bot", "webhook": "Webhook", "wallet": "Wallet",
}


def _attack(report: ScanReport) -> str:
    return report.attack_type or ("malware" if report.risk_category in _DOWNLOADS else "")


def headline(report: ScanReport) -> str:
    """Say in words what kind of attack it is, or what a verdict without one means."""
    if report.risk_category is RiskCategory.NOTHING_FOUND:
        return "SOC Box saw the page and no signs of an attack. That is no proof that it is safe."
    if report.risk_category is RiskCategory.COULD_NOT_CHECK:
        return "SOC Box didn't see the page, so this says nothing about whether it is safe."
    words = _ATTACKS.get(_attack(report), "")
    words += "." if words else ""
    if report.risk_category in _CERTAIN:
        return words or "Known or likely as harmful. The kind of attack isn't clear."
    if not words:
        return "A person has to decide: there are signs of an attack, but no proof."
    return f"Possible {words if words.startswith(('AiTM', 'ClickFix')) else _lower(words)}"


def _lower(text: str) -> str:
    return text[:1].lower() + text[1:]


def actions(report: ScanReport) -> list[dict[str, str]]:
    """Return the next steps, each a ``text`` and the ``link`` of a help page (or "")."""
    if report.risk_category is RiskCategory.NOTHING_FOUND:
        return _NOTHING_FOUND
    if report.risk_category is RiskCategory.COULD_NOT_CHECK:
        return _COULD_NOT_CHECK
    steps = _ACTIONS.get(_attack(report), _ACTIONS[""])
    return steps if report.risk_category in _CERTAIN else [_DECIDE, *steps][:6]


def why(report: ScanReport) -> list[str]:
    """Return the reason of the verdict and all further evidence, without doubles."""
    # Without a finding, the reason only repeats the headline.
    first = "" if report.risk_category is RiskCategory.NOTHING_FOUND else report.recommendation
    return list(dict.fromkeys(r for r in (first, *report.reasons) if r))


def defang_indicator(row: dict[str, str]) -> str:
    """Return the value so that nobody can click on it."""
    if row["kind"] in ("domain", "host", "url", "ip", "resolved ip", "webhook"):
        return defang(row["value"])
    return re.sub(r"(?i)http(s?)://", r"hxxp\1://", row["value"])


# --- Questions and priority ----------------------------------------------------

_YES_NO = (("", "Unknown"), ("no", "No"), ("yes", "Yes"))
_SIGN_INS = (("", "Not checked"), ("none", "None"), ("failed", "Failed"),
             ("succeeded", "Succeeded"))
_SIGN_IN_ATTACKS = ("phishing", "aitm", "device_code")
_FILE_ATTACKS = ("clickfix", "malware")
PRIORITIES = ("Low", "Medium", "High")
_NUMBERS = {"clicks": "URL clicks", "emails": "Similar emails"}
_MAX_NUMBER = 1_000_000


def questions(report: ScanReport) -> list[dict[str, Any]]:
    """Return what only the analyst can know: ``name``, ``text``, ``row`` and ``options``.

    *row* is what the write-up calls it. The first option of each stands for no answer.
    """
    kind = _attack(report)
    code = kind == "device_code"
    asked = [("clicked", "Did the user click?", "Clicked the link", _YES_NO)]
    if kind in _SIGN_IN_ATTACKS:
        asked.append(("entered", f"Did they enter {'the code' if code else 'a password'}?",
                      f"Entered {'the code' if code else 'a password'}", _YES_NO))
    if kind == "consent":
        asked.append(("access", "Did they give the app access?", "Gave the app access", _YES_NO))
    if kind in _FILE_ATTACKS:
        what = "command" if kind == "clickfix" else "file"
        asked.append(("ran", f"Did the {what} run?", f"The {what} ran", _YES_NO))
    asked.append(("signins", "Unusual sign-ins?", "Unusual sign-ins", _SIGN_INS))
    if kind in (*_SIGN_IN_ATTACKS, "consent"):
        asked.append(("changed", "New MFA method or inbox rule?", "New MFA method or inbox rule",
                      _YES_NO))
    return [dict(zip(("name", "text", "row", "options"), one)) for one in asked]


def requests(report: ScanReport) -> dict[str, str]:
    """Return what the analyst may have requested from others."""
    more = {} if _attack(report) in (*_SIGN_IN_ATTACKS, "consent") else {
        "isolation": "Device isolation"}
    return {"session": "User session revocation", "password": "Password reset",
            "domain": "Domain block indicator", "email": "Email deletion"} | more


def read_answers(report: ScanReport, raw: Any) -> dict[str, Any]:
    """Check the answers that a client sent. Raise ValueError if one isn't allowed."""
    if not isinstance(raw, dict):
        raise ValueError("answers must be an object")
    allowed = {q["name"]: [value for value, _ in q["options"]] for q in questions(report)}
    allowed["priority"] = ["", *PRIORITIES]
    answers: dict[str, Any] = {}
    for name, value in raw.items():
        if name in allowed:
            if value not in allowed[name]:
                raise ValueError(f"{name} must be one of: {', '.join(filter(None, allowed[name]))}")
        elif name in _NUMBERS:
            if value is not None and (type(value) is not int or not 0 <= value <= _MAX_NUMBER):
                raise ValueError(f"{name} must be a number from 0 to {_MAX_NUMBER}")
        elif name == "requested":
            known = requests(report)
            if not isinstance(value, list) or any(v not in list(known) for v in value):
                raise ValueError(f"requested can have: {', '.join(known)}")
            value = [v for v in known if v in value]
        else:
            raise ValueError("This scan has no such question")
        answers[name] = value
    return answers


def priority(report: ScanReport, answers: dict[str, Any] | None = None) -> tuple[str, str]:
    """Return the priority of the case and the reason for it."""
    answers = answers or {}
    level, reason = _suggest(report, answers)
    if chosen := answers.get("priority"):
        return chosen, f"You chose this. SOC Box suggests {level}: {_lower(reason)}"
    return level, reason


def _suggest(report: ScanReport, answers: dict[str, Any]) -> tuple[str, str]:
    kind, signins = _attack(report), answers.get("signins")

    def yes(name: str) -> bool:
        return answers.get(name) == "yes"

    if signins == "succeeded":
        return "High", "An unusual sign-in succeeded, so the account may be taken over."
    if report.risk_category is RiskCategory.NOTHING_FOUND:
        return "Low", "SOC Box found no signs of an attack."
    if report.risk_category is RiskCategory.COULD_NOT_CHECK:
        return "Low", "SOC Box didn't see the page, so nothing shows an attack yet."
    sure = report.risk_category in _CERTAIN
    bad = "malicious" if sure else "suspicious"
    if yes("ran"):
        level, reason = 2, f"The {'command' if kind == 'clickfix' else 'file'} ran on a device"
    elif yes("access"):
        level, reason = 2, "The user gave the app access to their account"
    elif yes("changed"):
        level, reason = 2, "A new MFA method or inbox rule can keep an attacker in the account"
    elif yes("entered") and kind == "aitm":
        level, reason = 2, "The user entered a password, and this attack steals the session too"
    elif yes("entered") and kind == "device_code":
        level, reason = 2, "The user entered the code, and it signs the attacker in"
    elif signins == "failed":
        level, reason = 1, "Somebody tried the account, but the sign-ins failed"
    elif yes("entered"):
        level, reason = 1, "The user entered a password, and no unusual sign-in is known"
    elif yes("clicked"):
        level, reason = 1, f"The user clicked a {bad} link"
    elif answers.get("clicked") == "no":
        level, reason = 0, f"The link is {bad}, but nobody clicked"
    else:
        level, reason = 1, f"The link is {bad}, and it is not known yet who clicked"
    if not sure and level:
        level -= 1
        reason += ". It is one step lower, because the verdict is not certain"
    return PRIORITIES[level], reason + "."


# --- The escalation ------------------------------------------------------------

UNKNOWN = "[not known]"
_FINAL = "Final landing page URL"
_DISPOSITIONS = {"TP": "True positive", "BTP": "Benign true positive", "FP": "False positive"}

_FOUND = {
    RiskCategory.MALICIOUS: "identified a malicious URL",
    RiskCategory.MALICIOUS_DOWNLOAD: "identified a malicious file download",
    RiskCategory.SUSPICIOUS_DOWNLOAD: "identified a suspicious file download",
    RiskCategory.UNCERTAIN: "identified a suspicious URL",
    RiskCategory.NOTHING_FOUND: "found no signs of an attack behind a URL",
    RiskCategory.COULD_NOT_CHECK: "could not check a URL",
}

# In the words of the template
_PHISHING_STEPS = [
    _step("Ensure the removal of this email and any related emails."),
    _step("Block the sender address and IP if they are not required for business operations."),
    _step("Monitor the user's account for anomalous follow-on activity."),
]

_RISKS = {
    "phishing": "Phishing involves malicious actors sending deceptive emails containing suspicious "
                "links or attachments, often accompanied by social engineering tactics, with the "
                "intent to harvest credentials or execute malicious code on the victim's machine.",
    "aitm": "Adversary-in-the-middle (AiTM) phishing involves a fake sign-in page that passes "
            "everything on to the real one. The attacker gets the password and the signed-in "
            "session, so MFA does not stop them.",
    "device_code": "Device code phishing involves malicious actors sending a code that the user "
                   "enters on the real Microsoft page. The code signs the attacker in to the "
                   "user's account, although the address of the page is genuine.",
    "consent": "Consent phishing involves a malicious app that asks the user for access to their "
               "account. The app can keep its access to emails and files even after a password "
               "reset, until somebody removes it.",
    "clickfix": "ClickFix involves a page with a fake check or error message that tells the user "
                "to paste and run a command. Such commands often install programs that steal "
                "passwords and sessions.",
    "malware": "Malware delivery involves malicious actors getting the user to download and open "
               "a harmful file. It can steal passwords, give the attacker control of the device or "
               "encrypt files.",
    "scam": "Scams involve malicious actors who pretend to be a company or a support service, with "
            "the intent to get money, card data or access to the computer.",
    "": "The link shows signs of an attack, but the kind of attack is not clear. Such pages can "
        "steal credentials or deliver harmful files.",
}
# The technique behind each kind of attack. The report can add more.
_TECHNIQUES = {
    "phishing": ("T1566", "Phishing"),
    "aitm": ("T1557", "Adversary-in-the-Middle"),
    "device_code": ("T1528", "Steal Application Access Token"),
    "consent": ("T1528", "Steal Application Access Token"),
    "clickfix": ("T1204.004", "User Execution: Malicious Copy and Paste"),
    "malware": ("T1204.002", "User Execution: Malicious File"),
    "scam": ("T1656", "Impersonation"),
}


# Control characters, and those that hide or turn the direction of a text around
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069]")


def _one_line(value: Any, limit: int) -> str:
    return " ".join(_HIDDEN.sub(" ", str(value or "")).split())[:limit]


def _code(value: str, limit: int = 600) -> str:
    """Put *value* between backticks. Nothing in there is read as Markdown."""
    text = _one_line(value, limit)
    longest = max(map(len, re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {text} {fence}" if longest else f"`{text}`"


def _address(url: str) -> str:
    return _code(defang(url))


class _Plain:
    """Makes hostile text harmless: one line, no Markdown, no address that can be clicked."""

    def __init__(self, report: ScanReport) -> None:
        hosts = {host_of(u) for u in (
            report.url, report.final_url, *report.redirect_chain,
            *(page["url"] for page in report.path),
            *(s.get("url", "") for s in report.screens),
        )} | {i["value"] for i in report.indicators if i["kind"] in ("domain", "host", "ip")}
        # Longer names first, so that "evil.com" doesn't break up "login.evil.com".
        names = sorted((h for h in hosts if "." in h), key=len, reverse=True)
        self.names = re.compile("|".join(map(re.escape, names)), re.IGNORECASE) if names else None

    def __call__(self, value: Any, limit: int = 400) -> str:
        line = _one_line(value, limit)
        line = re.sub(r"([\\`*\[\]<~|])", r"\\\1", line)
        line = re.sub(r"^([#>+=_-])", r"\\\1", line)
        line = re.sub(r"^(\d+)([.)])(?=\s|$)", r"\1\\\2", line)
        line = re.sub(r"(?i)http(s?)://", r"hxxp\1://", line)
        line = re.sub(r"(?i)\bftp://", "fxp://", line)
        if self.names:
            line = self.names.sub(lambda m: m.group().replace(".", "[.]"), line)
        return re.sub(r"(?i)\b(www)\.(?=\w)", r"\1[.]", line)


def _engines(report: ScanReport) -> tuple[str, str]:
    """Return which address VirusTotal was asked about, and its answer in words."""
    feed = next((f for f in report.feed_results if f.feed_name == "VirusTotal"), None)
    if feed is None:
        return report.url, "not asked"
    about = feed.details.rpartition(": ")[2]  # after two lookups, the domain stands at the end
    second = about == site_domain(report.final_url) != site_domain(report.url)
    counts = re.search(r"(?:(\d+) malicious, (\d+) suspicious )?detections out of (\d+) engines",
                       feed.details)
    if counts:
        words = f"{int(counts[1] or 0) + int(counts[2] or 0)} of {counts[3]} engines"
    elif "not found" in feed.details:
        words = "doesn't know the address"
    else:
        words = "no answer"
    return report.final_url if second else report.url, words


def _way(report: ScanReport) -> Iterator[tuple[str, str]]:
    """Return the addresses of the scan, each with what it is."""
    # After the password, many kits lead to the real site. The page that asked is the one
    # that counts.
    typed = next((n for n, page in enumerate(report.path)
                  if page["how"].startswith("Typed a password")), len(report.path))
    yield "Initial URL" if typed else f"Initial and {_FINAL[0].lower()}{_FINAL[1:]}", report.url
    for n, page in enumerate(report.path, 1):
        name = "Redirect" if n < typed else _FINAL if n == typed else "After the password"
        yield name, page["url"]


def _url_rows(report: ScanReport, base: str) -> Iterator[str]:
    # Nobody else can open a picture on the analyst's own computer.
    shared = base and host_of(base) not in ("localhost", "127.0.0.1")
    asked, answer = _engines(report)
    for name, url in _way(report):
        final = name.endswith(_FINAL[1:])
        picture = next((s["filename"] for s in report.screens if shared and final
                        and is_trivial_redirect(s["url"], url)), "")
        yield f"  * {name}: {_address(url)}" + (
            f" | [Screenshot]({base.rstrip('/')}/screenshots/{quote(picture)})" if picture else "")
        about = is_trivial_redirect(url, asked)
        if about or final or name == "Initial URL":
            yield f"    * [VirusTotal]({vt_url_link(url)})" + (f" - {answer}" if about else "")


def _sender_rows(alert: dict[str, Any], plain: _Plain) -> Iterator[str]:
    def field(name: str) -> str:
        return plain(alert.get(name)) or UNKNOWN

    yield f"  * Subject: {field('subject')}"
    yield f"  * Network message ID: {UNKNOWN}"
    yield f"  * Sender: {field('sender')}"
    yield f"  * Sender IP address: {field('sender_ip')}"
    try:
        ip = str(ipaddress.ip_address(str(alert.get("sender_ip") or "").strip()))
    except ValueError:
        return
    yield f"    * [VirusTotal]({lookup_link('ip', ip)})"
    yield f"    * [AbuseIPDB](https://www.abuseipdb.com/check/{quote(ip, safe='')})"


def _requested(done: list[str]) -> Iterator[str]:
    names = [f"a `{name}`" for key, name in (("session", "user session revocation"),
                                             ("password", "password reset")) if key in done]
    if names:
        yield f"* Requested {' and '.join(names)} as a precaution."
    for key, name in (("domain", "a `domain block indicator`"), ("email", "an `email deletion`"),
                      ("isolation", "a `device isolation`")):
        if key in done:
            yield f"* Requested {name}."
    if not done:
        yield "* None yet."


def _risks(report: ScanReport) -> list[str]:
    if report.risk_category in (RiskCategory.NOTHING_FOUND, RiskCategory.COULD_NOT_CHECK):
        return [headline(report)]
    kind = _attack(report)
    techniques = dict([_TECHNIQUES[kind]] if kind in _TECHNIQUES else [])
    for found in report.threat_classifications:
        if found.severity != "info":
            techniques.setdefault(found.attack_id, found.attack_name)
    return [_RISKS.get(kind, _RISKS[""])] + [
        f"* [MITRE | {name}](https://attack.mitre.org/techniques/{number.replace('.', '/')}/)"
        for number, name in techniques.items()]


def _recommendations(report: ScanReport, answers: dict[str, Any]) -> Iterator[str]:
    def line(step: dict[str, str]) -> str:
        return step["text"] + (f" ([Microsoft Learn]({step['link']}))" if step["link"] else "")

    steps = actions(report)
    if report.risk_category in (RiskCategory.NOTHING_FOUND, RiskCategory.COULD_NOT_CHECK):
        yield from (f"* {line(step)}" for step in steps)
        return
    if _attack(report) == "phishing":
        steps = ([] if report.risk_category in _CERTAIN else [_DECIDE]) + _PHISHING_STEPS
        if answers.get("entered") == "yes" and not {"session", "password"} <= set(
            answers.get("requested") or []
        ):
            steps = [_RESET, *steps]
    yield "* If this activity is unexpected,"
    yield from (f"  * {line(step)}" for step in steps)
    yield ("* If this activity is expected, orchestration can be implemented to suppress future "
           "alerts for this behavior, or this alert may be closed with a comment.")


def escalation(
    report: ScanReport, alert: dict[str, Any] | None = None,
    answers: dict[str, Any] | None = None, disposition: dict[str, Any] | None = None,
    base: str = "",
) -> str:
    """Return the write-up for the case in Markdown.

    *base* is the address of SOC Box, for the link to the screenshot.
    """
    alert, answers, plain = alert or {}, answers or {}, _Plain(report)
    user = plain(alert.get("user"))
    sure = f" - {report.confidence:.0f}% confidence" if report.confidence else ""

    lines = [
        f"#### {priority(report, answers)[0]} Priority", "***", "#### Observations",
        f"SOC Box {_FOUND[report.risk_category]}{f' involving the user {user}' if user else ''} "
        "with the following details:",
        f"* UPN: {user or UNKNOWN}",
    ]
    lines += [f"  * {q['row']}: {dict(q['options']).get(answers.get(q['name']) or '', 'Unknown')}"
              for q in questions(report)]
    lines += ["", "* Source email details:", *_sender_rows(alert, plain)]
    lines += ["", "* URL details:", *_url_rows(report, base)]
    if alert.get("unpacked"):
        lines.append(f"  * Unpacked from: {plain(alert['unpacked'])}")
    lines += [f"  * Scan time: {report.timestamp[:16].replace('T', ' ')} UTC",
              f"  * SOC Box verdict: {report.risk_category.value}{sure}. {headline(report)}"]
    lines += [f"    * {plain(reason)}" for reason in why(report)]
    lines += [f"    * {feed.feed_name} lists it: {plain(feed.details)}"
              for feed in report.feed_results if feed.matched]
    if disposition and disposition.get("disposition"):
        said = _DISPOSITIONS.get(disposition["disposition"], ""), plain(disposition.get("note"))
        lines.append(f"  * Analyst's conclusion: {'. '.join(filter(None, said))}")
    if report.indicators:
        clean = report.risk_category is RiskCategory.NOTHING_FOUND
        lines += ["", "* Seen during the visit, no reason to block:" if clean else "* Indicators:"]
        lines += [f"  * {KIND_NAMES.get(i['kind'], i['kind'])}: {_code(defang_indicator(i))} "
                  f"({plain(i['note']).rstrip('.')})" for i in report.indicators[:30]]
    lines += ["", "* Advanced hunting queries:"]
    lines += [f"  * {name} - " + (UNKNOWN if answers.get(key) is None else
                                  f"`{answers[key]}` {key}") for key, name in _NUMBERS.items()]
    lines += ["", "### Actions Taken", *_requested(answers.get("requested") or [])]
    lines += ["", "### Risks", *_risks(report)]
    lines += ["", "### Recommendations", *_recommendations(report, answers)]
    lines += ["", "`If further action or clarification is needed, return this case to the security "
              "operations queue.`"]
    return "\n".join(lines)
