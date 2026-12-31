"""What a hit of each KQL query means, and a task to change the query yourself.

Keyed by the name of the query. An answer that starts with "|" takes the place of the last
two lines of the query, any other answer is a whole query. Tables and columns were checked
against the schema pages on learn.microsoft.com in December 2026.
"""

from __future__ import annotations

_LESSONS: dict[str, tuple[str, str, str]] = {
    "URL Clicks (Safe Links)": (
        "Somebody opened the link. If ActionType is ClickAllowed or IsClickedThrough is true, "
        "they got to the page, so ask what they typed there. ClickBlocked means that Safe Links "
        "stopped them, and a click by your own security team is harmless.",
        "Count the clicks and the people for each link, with the first click, so that you see "
        "how far it spread. Use summarize with count(), dcount() and min().",
        "| summarize Clicks = count(), People = dcount(AccountUpn), FirstClick = min(Timestamp) "
        "by Url\n"
        "| sort by People desc",
    ),
    "Email Delivery": (
        "These people got the email. It still needs to be removed where LatestDeliveryLocation is "
        "the inbox. A newsletter or a reply that quotes the same link is a harmless hit.",
        "Show only the recipients who also clicked a link in that email. Join the result with "
        "UrlClickEvents on NetworkMessageId.",
        "| join kind=inner (\n"
        "    UrlClickEvents\n"
        "    | where Timestamp > ago(7d)\n"
        "    | project NetworkMessageId, ClickTime = Timestamp, AccountUpn, ActionType\n"
        ") on NetworkMessageId\n"
        "| where AccountUpn =~ RecipientEmailAddress\n"
        "| project Timestamp, ClickTime, AccountUpn, Subject, ActionType, Url\n"
        "| sort by ClickTime asc",
    ),
    "Email From Sender(s)": (
        "The sender wrote to these people, maybe with other links or subjects too. A long, calm "
        "history points to a real contact, whose mailbox can still be hacked.",
        "Is the sender new to your company? Look back 30 days instead of 7, and show the first "
        "and the last email for each sending server.",
        "EmailEvents\n"
        "| where Timestamp > ago(30d)\n"
        '| where SenderFromAddress =~ "sender@example.net"\n'
        "| summarize Emails = count(), Recipients = dcount(RecipientEmailAddress), "
        "FirstSeen = min(Timestamp), LastSeen = max(Timestamp) "
        "by SenderFromAddress, SenderIPv4\n"
        "| sort by FirstSeen asc",
    ),
    "Endpoint Connections": (
        "A device talked to the address. A browser as the program points to a click, a shell or "
        "an Office program to malware. A host that many people share, such as docs.google.com, "
        "gives many harmless hits, and so does a security scanner.",
        "Show only the first connection of each device, to find the one where it started. "
        "Use arg_min, which keeps the whole row with the smallest time.",
        "| summarize arg_min(Timestamp, *) by DeviceName\n"
        "| project Timestamp, DeviceName, InitiatingProcessAccountName, "
        "InitiatingProcessFileName, RemoteUrl, RemoteIP\n"
        "| sort by Timestamp asc",
    ),
    "File on Disk": (
        "The file reached the device, which doesn't mean that anybody started it. A copy in a "
        "quarantine folder or in a sandbox of your team is harmless, and a common file name "
        "alone proves nothing: compare the SHA256.",
        "Which of these devices also started the file? Join the result with DeviceProcessEvents "
        "on the device and the hash.",
        "| where isnotempty(SHA256)\n"
        "| distinct DeviceName, SHA256\n"
        "| join kind=inner (\n"
        "    DeviceProcessEvents\n"
        "    | where Timestamp > ago(7d)\n"
        "    | project Started = Timestamp, DeviceName, SHA256, AccountName, ProcessCommandLine\n"
        ") on DeviceName, SHA256\n"
        "| project Started, DeviceName, AccountName, ProcessCommandLine\n"
        "| sort by Started asc",
    ),
    "File Execution": (
        "The program ran, so treat the device as infected until you know better. A test in a "
        "sandbox is harmless. No hit doesn't clear a script or a document, because another "
        "program such as wscript.exe or Word opens it.",
        "Find a script too: search for its name in the command line of all programs, instead of "
        "for the program itself.",
        "DeviceProcessEvents\n"
        "| where Timestamp > ago(7d)\n"
        '| where ProcessCommandLine has "invoice.js" // the name of your file\n'
        "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine\n"
        "| sort by Timestamp desc",
    ),
    "Sign-ins From IP(s)": (
        "Accounts were used from the address. ResultType 0 is a success, and from an attacker's "
        "address it means a stolen account. The address of an office, a VPN or a mobile network "
        "shows many users and is harmless.",
        "Make one row for each user: how many sign-ins worked, how many failed, and to which "
        "apps. Use countif and make_set.",
        '| summarize Worked = countif(ResultType == "0"), Failed = countif(ResultType != "0"), '
        "Apps = make_set(AppDisplayName, 20) by UserPrincipalName, IPAddress\n"
        "| sort by Worked desc",
    ),
    "Risky Sign-ins for User(s)": (
        "Failed sign-ins, or ones that Microsoft finds risky. Many failures and then a success "
        "from the same address are bad. A few wrong passwords from the usual address are "
        "somebody's typing.",
        "Does somebody guess passwords? Count the wrong passwords (ResultType 50126) for each "
        "hour. Use bin on the time.",
        '| where ResultType == "50126"\n'
        "| summarize Failures = count(), Addresses = dcount(IPAddress) "
        "by UserPrincipalName, bin(TimeGenerated, 1h)\n"
        "| sort by Failures desc",
    ),
    "Sign-ins From New Addresses": (
        "The user signed in from somewhere new. With a strange country, provider or browser "
        "right after the click, take it as a stolen account. A trip, a new phone network or a "
        "VPN is harmless, so ask the user.",
        "Leave out a network that you know is good, such as the company VPN 203.0.113.0/24. "
        "Careful: ipv4_is_in_range gives null for an IPv6 address, and such rows must stay.",
        '| where not(coalesce(ipv4_is_in_range(IPAddress, "203.0.113.0/24"), false))\n'
        "| summarize FirstSeen = min(TimeGenerated), SignIns = count(), "
        "Apps = make_set(AppDisplayName, 20) by UserPrincipalName, IPAddress, Location, Type\n"
        "| sort by FirstSeen desc",
    ),
    "Session Used From Several Addresses": (
        "One session at several addresses can be a stolen cookie, above all with two countries "
        "or two browsers at nearly the same time. A laptop that moves from the office to home, "
        "or a phone, does the same and is harmless.",
        "Keep only the sessions from more than one country, and show how many hours lie between "
        "the first and the last sign-in. Few hours are suspicious.",
        "| where array_length(Countries) > 1\n"
        '| extend Hours = datetime_diff("hour", LastSeen, FirstSeen)\n'
        "| sort by Hours asc",
    ),
    "Inbox Rules and Forwarding": (
        "A rule that deletes, hides or forwards mail, made after the click, is a strong sign of a "
        "stolen mailbox. Rules that sort newsletters into folders are harmless.",
        "The settings of a rule are one long list. Give each one a row with mv-expand, and keep "
        "those that forward, move or delete.",
        "| mv-expand Setting = RawEventData.Parameters\n"
        "| extend Name = tostring(Setting.Name), Value = tostring(Setting.Value)\n"
        '| where Name in ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", '
        '"ForwardingSmtpAddress", "MoveToFolder", "DeleteMessage")\n'
        "| project Timestamp, User, ActionType, Name, Value\n"
        "| sort by Timestamp desc",
    ),
    "MFA Methods Added": (
        "Somebody added a way to sign in. If the user doesn't know about it, remove the method "
        "and end all sessions. A new phone or a new colleague is the harmless reason.",
        "Keep only the changes from addresses where the user had no sign-in in the 30 days "
        "before. Use a leftanti join with SigninLogs: it keeps what has no partner.",
        "| extend User = tolower(User)\n"
        "| join kind=leftanti (\n"
        "    SigninLogs\n"
        "    | where TimeGenerated between (ago(37d) .. ago(7d))\n"
        '    | where ResultType == "0"\n'
        "    | project User = tolower(UserPrincipalName), FromIP = IPAddress\n"
        ") on User, FromIP\n"
        "| project TimeGenerated, User, ActivityDisplayName, By, FromIP\n"
        "| sort by TimeGenerated desc",
    ),
    "Device Code Sign-ins": (
        "Somebody typed a code from another device. If the user got the code from an email or a "
        "chat, the attacker has the session. Meeting room screens, TVs and command line tools "
        "sign in like this too and are harmless.",
        "One address that signs in several users is suspicious. Make one row for each address "
        "with the list of its users.",
        '| where ResultType == "0"\n'
        "| summarize UserCount = dcount(UserPrincipalName), "
        "People = make_set(UserPrincipalName, 50) by IPAddress, Location\n"
        "| sort by UserCount desc",
    ),
    "Devices Registered": (
        "A device was added to Entra ID. One that the user doesn't know, minutes after a strange "
        "sign-in, belongs to the attacker: remove it. New laptops and phones are harmless.",
        "The names hide in two columns with JSON. Take out who did it and the name of the first "
        "target. Sometimes an app did it, so use coalesce to show the app then.",
        "| extend User = coalesce(tostring(InitiatedBy.user.userPrincipalName), "
        "tostring(InitiatedBy.app.displayName)), "
        "Target = tostring(TargetResources[0].displayName)\n"
        "| project TimeGenerated, ActivityDisplayName, User, Target, Result\n"
        "| sort by TimeGenerated desc",
    ),
    "Consent to an Application": (
        "The app can now read data of this user without a password, also after a password reset. "
        "Remove the app if nobody knows it. An app that your company uses is harmless.",
        "Show only the latest consent for each user and app. Use arg_max, which keeps the whole "
        "row with the largest time.",
        "| extend User = tostring(InitiatedBy.user.userPrincipalName), "
        "App = tostring(TargetResources[0].displayName)\n"
        "| summarize arg_max(TimeGenerated, *) by User, App\n"
        "| project TimeGenerated, User, App, Result\n"
        "| sort by TimeGenerated desc",
    ),
    "Sign-ins to the App": (
        "These users opened the app of the link. With ResultType 0 it may have access to their "
        "data. If your company knows the app, the hits are harmless.",
        "An app often renews its access in the background. Search the non-interactive sign-ins "
        "too, and count them for each user and table.",
        "union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs\n"
        "| where TimeGenerated > ago(7d)\n"
        '| where AppId =~ "00000000-0000-0000-0000-000000000000" // the ID of your app\n'
        "| summarize SignIns = count(), LastSeen = max(TimeGenerated) "
        "by UserPrincipalName, AppDisplayName, Type\n"
        "| sort by LastSeen desc",
    ),
    "Commands in the Run Dialog": (
        "Somebody started a shell with Windows + R. A long command with an address or with "
        "hidden or encoded parts is an attack. Administrators who open cmd are harmless.",
        "Leave out those who only opened an empty shell. Windows stores such an entry as cmd\\1, "
        "and in a KQL string you write the backslash twice.",
        '| where RegistryValueData !in~ ("cmd\\\\1", "cmd.exe\\\\1", "powershell\\\\1", '
        '"powershell.exe\\\\1")\n'
        "| project Timestamp, DeviceName, InitiatingProcessAccountName, RegistryValueData\n"
        "| sort by Timestamp desc",
    ),
    "Pasted Command Started": (
        "The command of the page ran on this device: isolate it and look at what happened next. "
        "A test by your own team is harmless.",
        "Where did the process connect to? Join it with DeviceNetworkEvents. Windows uses "
        "process numbers again, so compare the start time too.",
        "| join kind=inner (\n"
        "    DeviceNetworkEvents\n"
        "    | where Timestamp > ago(7d)\n"
        "    | project ConnectedAt = Timestamp, DeviceName, ProcessId = InitiatingProcessId, "
        "ProcessCreationTime = InitiatingProcessCreationTime, RemoteUrl, RemoteIP\n"
        ") on DeviceName, ProcessId, ProcessCreationTime\n"
        "| project ConnectedAt, DeviceName, AccountName, ProcessCommandLine, RemoteUrl, RemoteIP\n"
        "| sort by ConnectedAt asc",
    ),
}


def lesson(name: str) -> dict[str, str]:
    """Return ``meaning``, ``task`` and ``answer`` for the query *name*."""
    meaning, task, answer = _LESSONS[name]
    if answer.startswith("|"):
        answer = f"// In place of the last two lines of the query\n{answer}"
    return {"meaning": meaning, "task": task, "answer": answer}
