"""What a verdict means for the analyst: the kind of attack in words, what to do, a ticket note.

The steps follow Microsoft's guidance (each has a link to its page, checked in December
2026). They are suggestions: SOC Box doesn't touch any account, device or mailbox.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from socbox.indicators import host_of
from socbox.models import RiskCategory, ScanReport
from socbox.web.defang import defang

_ATTACKS = {
    "phishing": "Phishing: steals what the user types, such as the password",
    "aitm": "AiTM phishing: steals the password and the signed-in session",
    "device_code": "Device code phishing: a code signs the attacker in to the user's account",
    "consent": "Consent phishing: gives an app of the attacker access to the account",
    "clickfix": "ClickFix: makes the user run a command",
    "malware": "Malware: delivers a harmful file or program",
    "scam": "Scam: tricks the user out of money or data",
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

_ACTIONS = {
    "phishing": [
        _step("Find out who clicked (KQL queries) and ask if they typed anything."),
        _step("Reset the password of each user who typed it, and revoke their sessions.",
              _ACCOUNT),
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
        _step("Find out who gave the app access (KQL queries)."),
        _step("Disable the app in Entra ID. Don't only delete it: it can come back with the "
              "next consent.", _CONSENT_CASE),
        _step("Remove the access that users gave to the app. A new password or MFA doesn't end "
              "it.", _CONSENT),
        _step("Check what the app read or changed, and the inbox rules of these users."),
        _step("Let users give access only to apps of verified publishers.", _CONSENT_LIMIT),
        _step("Delete the email from all mailboxes.", _PURGE),
    ],
    "clickfix": [
        _step("Find out who ran the command: ask the user, and check the KQL queries."),
        _step("Isolate each device where it ran.", _DEVICE),
        _step("Collect the investigation package, and look at what the command started and "
              "downloaded.", _DEVICE),
        _step("If it ran, reset the user's passwords and revoke the sessions from a clean "
              "device. These commands often install programs that steal them.", _ACCOUNT),
        _step("Block the addresses under Indicators, and delete the email if there was one.",
              _BLOCK),
    ],
    "malware": [
        _step("Find the devices that have the file or started it (KQL queries)."),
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
        _step("Find out who clicked (KQL queries) and ask what they did on the page."),
        _step("If they typed a password, reset it and revoke the sessions.", _ACCOUNT),
        _step("If they started a file, isolate the device.", _DEVICE),
        _CLEAN_UP,
    ],
}

_DECIDE = _step("Decide first if it is an attack: look at the screens and the address, and ask "
                "the sender through another channel. If it is one, go on:")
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
    _step("Find out who clicked (KQL queries) and ask what they saw."),
    _step("Treat the link as suspicious until somebody has seen the page."),
]

_CERTAIN = (RiskCategory.MALICIOUS, RiskCategory.MALICIOUS_DOWNLOAD)
_DOWNLOADS = (RiskCategory.MALICIOUS_DOWNLOAD, RiskCategory.SUSPICIOUS_DOWNLOAD)

# What each kind of indicator is called on the page and in the note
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


def note(
    report: ScanReport, alert: dict[str, Any] | None, queries: list[dict[str, str]],
    disposition: dict[str, Any] | None = None, base: str = "",
) -> str:
    """Return the plain text for the ticket. It leaves out what isn't known.

    *base* is the address of SOC Box, for the link to the screenshot.
    """
    alert = alert or {}
    hosts = {host_of(u) for u in (
        report.url, report.final_url, *report.redirect_chain,
        *(s.get("url", "") for s in report.screens),
    )} | {i["value"] for i in report.indicators if i["kind"] in ("domain", "host", "ip")}
    # Longer names first, so that "evil.com" doesn't break up "login.evil.com".
    names = sorted((h for h in hosts if "." in h), key=len, reverse=True)
    any_name = re.compile("|".join(map(re.escape, names)), re.IGNORECASE) if names else None

    def text(value: Any, limit: int = 400) -> str:
        """Put hostile text on one line, so that it can't pretend to be a part of the note."""
        line = re.sub(r"(?i)http(s?)://", r"hxxp\1://", " ".join(str(value or "").split()))
        line = any_name.sub(lambda m: m.group().replace(".", "[.]"), line) if any_name else line
        return line[:limit]

    def address(url: str) -> str:
        return " ".join(defang(url).split())[:600]

    sure = f" ({report.confidence:.0f}% confidence)" if report.confidence else ""
    lines = [f"SOC Box verdict: {report.risk_category.value}{sure}", headline(report)]
    if disposition and disposition.get("disposition"):
        said = [disposition["disposition"], text(disposition.get("note"))]
        lines.append("Analyst: " + ". ".join(s for s in said if s))
    lines += ["", f"Link: {address(report.url)}"]
    if alert.get("unpacked"):
        lines.append(f"Unpacked from: {text(alert['unpacked'])}")
    if report.final_url and report.final_url != report.url:
        lines.append(f"Landing page: {address(report.final_url)}")
    lines.append(f"Scanned: {report.timestamp[:16].replace('T', ' ')} UTC")
    for key, label in (("user", "User"), ("sender", "Sender"), ("sender_ip", "Sender IP"),
                       ("subject", "Subject")):
        if alert.get(key):
            lines.append(f"{label}: {text(alert[key])}")

    if reasons := why(report):
        lines += ["", "Why:", *(f"- {text(r)}" for r in reasons)]
    if report.redirect_chain:
        lines += ["", "Way to the page:", *(f"{n}. {address(hop)}" for n, hop in
                                            enumerate(report.redirect_chain[:15], 1))]
    steps = [s for s in report.screens if s.get("action")]
    if steps:
        lines += ["", "What SOC Box did on the page (with a made-up account):"]
        lines += [f"- {text(s['action'])}, then saw {address(s['url'])}" for s in steps[:10]]
    if report.indicators:
        clean = report.risk_category is RiskCategory.NOTHING_FOUND
        lines += ["", "Seen during the visit (no reason to block):" if clean else "Indicators:"]
        lines += [f"- {KIND_NAMES.get(i['kind'], i['kind'])}: {defang_indicator(i)} "
                  f"({text(i['note']).rstrip('.')})" for i in report.indicators[:30]]
    if report.feed_results:
        lines += ["", "Threat feeds:"]
        lines += [f"- {f.feed_name}: {'match' if f.matched else 'no match'}"
                  + (f", {text(f.details)}" if f.details else "") for f in report.feed_results]
    lines += ["", "Suggested next steps (nothing of this was done by SOC Box):"]
    lines += [f"- {step['text']}" for step in actions(report)]
    lines += ["", "KQL queries: " + ", ".join(q["name"] for q in queries)]
    if base and report.screenshot_path:
        lines.append(f"Screenshot: {base.rstrip('/')}/screenshots/"
                     f"{Path(report.screenshot_path).name}")
    return "\n".join(lines)
