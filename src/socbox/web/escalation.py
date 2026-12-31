"""KQL hunting queries for Microsoft Defender XDR and Microsoft Sentinel.

``generate_kql_queries`` picks the queries that fit the kind of attack and fills in all
indicators of a scan. The small builders are shared with the KQL tool (``socbox.web.kql``).

Tables and columns were checked against the schema pages on learn.microsoft.com in
December 2026: UrlClickEvents, EmailUrlInfo, EmailEvents, DeviceNetworkEvents,
DeviceFileEvents, DeviceProcessEvents, DeviceRegistryEvents, CloudAppEvents,
EntraIdSignInEvents (it replaced AADSignInEventsBeta in October 2026), SigninLogs,
AADNonInteractiveUserSignInLogs, AuditLogs.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from socbox.models import RiskCategory, ScanReport
from socbox.web.kql_lessons import lesson

LOOKBACK = "7d"
# Apps renew a sign-in without the user, and so does a thief with a stolen session. Those are
# in the second table. isfuzzy: a workspace without that table still gives an answer.
# Status, DeviceDetail and LocationDetails have other types there, so don't use them.
SIGN_INS = "union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs"

_SHELLS = (
    "powershell", "pwsh", "cmd", "mshta", "msiexec", "rundll32", "regsvr32", "wscript",
    "cscript", "curl", "certutil", "bitsadmin", "conhost", "wt",
)
_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _kql_str(value: str) -> str:
    """Escape a value for safe interpolation into a double-quoted KQL literal.

    The generated queries are pasted by an analyst into Defender/Sentinel, and
    some pivots (notably the download filename from ``Content-Disposition``) are
    attacker-controlled. Escaping backslashes/quotes and replacing control
    characters, such as all kinds of line breaks,
    stops a crafted value from breaking out of the string or injecting extra
    query lines.
    """
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", " ", str(value or ""))
    return text.replace("\\", "\\\\").replace('"', '\\"')


def kql_list(values: list[str]) -> str:
    """Render values as a quoted, escaped KQL ``in``/``has_any`` list body."""
    return ", ".join(f'"{_kql_str(v)}"' for v in values)


def kql(name: str, description: str, query: str, platform: str = "Defender XDR") -> dict[str, str]:
    """Build a query dict in the shape the UI expects, with its lesson."""
    return {"name": name, "description": description, "query": query, "platform": platform,
            **lesson(name)}


def _sentinel(let: str) -> str:
    """Where a query on Sentinel tables runs. *let* reads UrlClickEvents, a Defender table."""
    return "Defender portal with Sentinel" if let else "Sentinel"


# --- Builders, also used by the KQL tool -------------------------------------


def url_clicks(targets: list[str]) -> dict[str, str]:
    return kql(
        "URL Clicks (Safe Links)",
        "Who clicked a link to one of the addresses, and if Safe Links let them through.",
        f"UrlClickEvents\n{_clicked(targets)}\n"
        "| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, Workload, "
        "IPAddress, NetworkMessageId\n"
        "| sort by Timestamp desc",
    )


def _clicked(targets: list[str]) -> str:
    values = kql_list(targets)
    return (
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where Url has_any ({values}) or UrlChain has_any ({values})"
    )


def email_delivery(targets: list[str]) -> dict[str, str]:
    return kql(
        "Email Delivery",
        "Emails with a link to one of the addresses: sender, recipients and where they are now.",
        "EmailUrlInfo\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where Url has_any ({kql_list(targets)})\n"
        "| distinct NetworkMessageId, Url\n"
        f"| join kind=inner (EmailEvents | where Timestamp > ago({LOOKBACK})) "
        "on NetworkMessageId\n"
        "| project Timestamp, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, "
        "DeliveryAction, LatestDeliveryLocation, Url, NetworkMessageId\n"
        "| sort by Timestamp desc",
    )


def email_from(sender: list[str], ips: list[str]) -> dict[str, str]:
    tests = []
    if sender:
        tests += [f"SenderFromAddress in~ ({kql_list(sender)})",
                  f"SenderMailFromAddress in~ ({kql_list(sender)})"]
    if ips:
        tests += [f"SenderIPv4 in ({kql_list(ips)})", f"SenderIPv6 in~ ({kql_list(ips)})"]
    return kql(
        "Email From Sender(s)",
        "All emails from the sender, also those with another link.",
        "EmailEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where {' or '.join(tests)}\n"
        "| project Timestamp, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, "
        "DeliveryAction, ThreatTypes, NetworkMessageId\n"
        "| sort by Timestamp desc",
    )


def connections(hosts: list[str], ips: list[str]) -> dict[str, str]:
    tests = []
    if hosts:
        tests.append(f"RemoteUrl has_any ({kql_list(hosts)})")
    if ips:
        tests.append(f"RemoteIP in~ ({kql_list(ips)})")
    return kql(
        "Endpoint Connections",
        "Devices that connected to one of the addresses, also without a click in an email.",
        "DeviceNetworkEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where {' or '.join(tests)}\n"
        "| project Timestamp, DeviceName, InitiatingProcessAccountName, "
        "InitiatingProcessFileName, RemoteUrl, RemoteIP, RemotePort, ActionType\n"
        "| sort by Timestamp desc",
    )


def file_on_disk(test: str) -> dict[str, str]:
    return kql(
        "File on Disk", "Devices where the file was created or downloaded.",
        "DeviceFileEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where {test}\n"
        "| project Timestamp, DeviceName, InitiatingProcessAccountName, "
        "FileName, FolderPath, SHA256, FileOriginUrl, ActionType\n"
        "| sort by Timestamp desc",
    )


def file_execution(test: str) -> dict[str, str]:
    return kql(
        "File Execution", "Devices where the file was started.",
        "DeviceProcessEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where {test}\n"
        "| project Timestamp, DeviceName, AccountName, FileName, "
        "ProcessCommandLine, SHA256, InitiatingProcessFileName\n"
        "| sort by Timestamp desc",
    )


# --- Queries of a scan -------------------------------------------------------


def _new_signins(let: str, users: str) -> dict[str, str]:
    return kql(
        "Sign-ins From New Addresses",
        "IP addresses with successful sign-ins that the user didn't use in the 30 days before. "
        "The column Type tells sign-ins by the user from those by apps in the background.",
        f"{let}let Known = {SIGN_INS}\n"
        "| where TimeGenerated between (ago(37d) .. ago(7d))\n"
        f"| where UserPrincipalName in~ ({users}) and ResultType == \"0\"\n"
        "| distinct UserPrincipalName, IPAddress;\n"
        f"{SIGN_INS}\n"
        f"| where TimeGenerated > ago({LOOKBACK})\n"
        f"| where UserPrincipalName in~ ({users}) and ResultType == \"0\"\n"
        "| join kind=leftanti Known on UserPrincipalName, IPAddress\n"
        "| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), "
        "SignIns = count(), Apps = make_set(AppDisplayName, 20), "
        "Browsers = make_set(UserAgent, 20), Risk = make_set(RiskLevelDuringSignIn), "
        "Sessions = make_set(SessionId, 20) by UserPrincipalName, IPAddress, Location, Type\n"
        "| sort by LastSeen desc",
        _sentinel(let),
    )


def _session_reuse(let: str, users: str) -> dict[str, str]:
    return kql(
        "Session Used From Several Addresses",
        "One signed-in session that shows up at more than one IP address: a sign of a stolen "
        "session. Phones and VPNs change addresses too, so compare country and browser. "
        "The table needs Entra ID P2.",
        f"{let}EntraIdSignInEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        f"| where AccountUpn in~ ({users}) and ErrorCode == 0 and isnotempty(SessionId)\n"
        "| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), "
        "Addresses = make_set(IPAddress, 20), Countries = make_set(Country, 20), "
        "Browsers = make_set(UserAgent, 20) by AccountUpn, SessionId\n"
        "| where array_length(Addresses) > 1\n"
        "| sort by LastSeen desc",
    )


def _inbox_rules(let: str, users: str) -> dict[str, str]:
    return kql(
        "Inbox Rules and Forwarding",
        "New or changed inbox rules and mailbox settings. Attackers hide or forward mail "
        "with them.",
        f"{let}CloudAppEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        '| where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", '
        '"Set-Mailbox")\n'
        "| extend User = tostring(RawEventData.UserId)\n"
        f"| where User in~ ({users})\n"
        "| project Timestamp, User, ActionType, IPAddress, CountryCode, "
        "Rule = RawEventData.Parameters\n"
        "| sort by Timestamp desc",
    )


def _mfa_changes(let: str, users: str) -> dict[str, str]:
    return kql(
        "MFA Methods Added",
        "New or changed sign-in methods. With one of their own, attackers come back after a "
        "password reset.",
        f"{let}AuditLogs\n"
        f"| where TimeGenerated > ago({LOOKBACK})\n"
        '| where ActivityDisplayName in ("User registered security info", '
        '"User registered all required security info", "User updated security info", '
        '"User changed default security info", "Admin registered security info")\n'
        "| extend User = tostring(TargetResources[0].userPrincipalName), "
        "By = tostring(InitiatedBy.user.userPrincipalName), "
        "FromIP = tostring(InitiatedBy.user.ipAddress)\n"
        f"| where User in~ ({users})\n"
        "| project TimeGenerated, User, ActivityDisplayName, By, FromIP, ResultDescription\n"
        "| sort by TimeGenerated desc",
        _sentinel(let),
    )


def _device_code() -> list[dict[str, str]]:
    return [
        kql(
            "Device Code Sign-ins",
            "All sign-ins with a device code. Compare them with the users who clicked. "
            "The IP address is often the attacker's.",
            "SigninLogs\n"
            f"| where TimeGenerated > ago({LOOKBACK})\n"
            '| where AuthenticationProtocol == "deviceCode"\n'
            "| project TimeGenerated, UserPrincipalName, AppDisplayName, ResourceDisplayName, "
            "IPAddress, Location, UserAgent, ResultType, ResultDescription, SessionId\n"
            "| sort by TimeGenerated desc",
            "Sentinel",
        ),
        kql(
            "Devices Registered",
            "New devices in Entra ID. Attackers register one to keep their access.",
            "AuditLogs\n"
            f"| where TimeGenerated > ago({LOOKBACK})\n"
            '| where ActivityDisplayName in ("Register device", '
            '"Add registered owner to device")\n'
            "| project TimeGenerated, ActivityDisplayName, Result, InitiatedBy, TargetResources\n"
            "| sort by TimeGenerated desc",
            "Sentinel",
        ),
    ]


def _app_consent(app_ids: list[str]) -> list[dict[str, str]]:
    queries = [kql(
        "Consent to an Application",
        "Who gave an app access to their account, and to which app.",
        "AuditLogs\n"
        f"| where TimeGenerated > ago({LOOKBACK})\n"
        '| where OperationName == "Consent to application"\n'
        "| extend User = tostring(InitiatedBy.user.userPrincipalName), "
        "FromIP = tostring(InitiatedBy.user.ipAddress), "
        "App = tostring(TargetResources[0].displayName)\n"
        "| project TimeGenerated, User, FromIP, App, Result, TargetResources, "
        "AdditionalDetails\n"
        "| sort by TimeGenerated desc",
        "Sentinel",
    )]
    if app_ids:
        queries.append(kql(
            "Sign-ins to the App", "Who signed in to the app that the link asks access for.",
            "SigninLogs\n"
            f"| where TimeGenerated > ago({LOOKBACK})\n"
            f"| where AppId in~ ({kql_list(app_ids)})\n"
            "| project TimeGenerated, UserPrincipalName, AppDisplayName, AppId, IPAddress, "
            "Location, ResultType, ResultDescription\n"
            "| sort by TimeGenerated desc",
            "Sentinel",
        ))
    return queries


def _pasted_commands(commands: list[str], hosts: list[str]) -> list[dict[str, str]]:
    # Windows replaces the first word with the full path of the program.
    parts = [c.partition(" ")[2].strip()[:80] for c in commands]
    tests = [f'ProcessCommandLine contains "{_kql_str(p)}"' for p in parts if len(p) >= 8][:3]
    if hosts:
        tests.append(f"ProcessCommandLine has_any ({kql_list(hosts)})")
    queries = [kql(
        "Commands in the Run Dialog",
        "What users typed or pasted into Windows + R and that starts a shell. "
        "Commands pasted into a terminal or the Explorer address bar don't show here.",
        "DeviceRegistryEvents\n"
        f"| where Timestamp > ago({LOOKBACK})\n"
        '| where RegistryKey has "RunMRU"\n'
        f"| where RegistryValueData has_any ({kql_list([*_SHELLS, *hosts])})\n"
        "| project Timestamp, DeviceName, InitiatingProcessAccountName, RegistryValueName, "
        "RegistryValueData\n"
        "| sort by Timestamp desc",
    )]
    if tests:
        queries.append(kql(
            "Pasted Command Started", "Processes with the command or the addresses of the page.",
            "DeviceProcessEvents\n"
            f"| where Timestamp > ago({LOOKBACK})\n"
            f"| where {' or '.join(tests)}\n"
            "| project Timestamp, DeviceName, AccountUpn, AccountName, FileName, "
            "ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine\n"
            "| sort by Timestamp desc",
        ))
    return queries


def _without_scheme(url: str) -> str:
    return url.partition("://")[2] or url


def generate_kql_queries(
    report: ScanReport, alert: dict[str, Any] | None = None, user: str | None = None,
) -> list[dict[str, str]]:
    """Return the queries for a finished scan, each with name, description, query, platform.

    *alert* is what is known from the alert (user, sender, sender_ip). *user* replaces the
    user of the alert. Without one, the account queries look at everybody who clicked.
    """
    alert = alert or {}
    user = str((alert.get("user") if user is None else user) or "").strip()
    values: dict[str, list[str]] = {}
    for row in report.indicators:
        values.setdefault(row["kind"], []).append(row["value"])
    hosts = values.get("domain", []) + values.get("host", [])
    ips = values.get("ip", [])
    app_ids = [v for v in values.get("app id", []) if _GUID.fullmatch(v)]
    targets = hosts + ips + app_ids + [_without_scheme(u) for u in values.get("url", [])]
    if not targets:
        link = urlsplit(report.url)
        targets = [f"{link.hostname or ''}{link.path.rstrip('/')}" or report.url]

    queries = [url_clicks(targets), email_delivery(targets)]
    sender, sender_ip = (str(alert.get(k) or "").strip() for k in ("sender", "sender_ip"))
    if sender or sender_ip:
        queries.append(email_from([sender] if sender else [], [sender_ip] if sender_ip else []))
    if report.risk_category is RiskCategory.NOTHING_FOUND:
        return queries
    if hosts or ips:
        queries.append(connections(hosts, ips))

    let, users = "", kql_list([user])
    if not user:
        let = f"let Users = UrlClickEvents\n{_clicked(targets)}\n| distinct AccountUpn;\n"
        users = "Users"
    kind = report.attack_type
    file = report.file_download
    if kind == "device_code":
        queries += _device_code()
    if kind == "consent":
        queries += _app_consent(app_ids)
    if kind in ("phishing", "aitm", "device_code") or (not kind and file is None):
        queries.append(_new_signins(let, users))
    if kind == "aitm":
        queries.append(_session_reuse(let, users))
    if kind in ("phishing", "aitm", "device_code", "consent"):
        queries.append(_inbox_rules(let, users))
    if kind in ("phishing", "aitm"):
        queries.append(_mfa_changes(let, users))
    if kind == "clickfix":
        queries += _pasted_commands(values.get("command", []), hosts)
    if file is not None and (file.sha256 or file.filename):
        tests = [f'SHA256 =~ "{_kql_str(file.sha256)}"'] if file.sha256 else []
        tests += [f'FileName =~ "{_kql_str(file.filename)}"'] if file.filename else []
        queries += [file_on_disk(" or ".join(tests)), file_execution(" or ".join(tests))]
    return queries
