"""What an analyst pastes: links in all disguises, lists and whole alerts."""

from __future__ import annotations

import json
import time

import pytest

from socbox.alert import clean_context, read_alert, refang, unpack, why_no_link

EVIL = "https://evil-shop.com/login"
SAFE = "https://nam02.safelinks.protection.outlook.com/?url={}&data=05%7C02&reserved=0"
WRAPPED = SAFE.format("https%3A%2F%2Fevil-shop.com%2Flogin")


@pytest.mark.parametrize("pasted", [
    EVIL, f"  <{EVIL}> ", f'"{EVIL}"', f"({EVIL}).", "HTTPS://Evil-Shop.com/login",
    "hxxps://evil-shop[.]com/login", "hXXps[:]//evil-shop(.)com/login",
    "hxxps[://]evil-shop[dot]com/login", "hxxps://evil-shop{.}com/login,",
    "h**ps://evil-shop [.] com/login", "evil-shop.com/login", "evil-shop[.]com/login",
    "https:\\/\\/evil-shop.com\\/login", f"[Open the file]({EVIL})", WRAPPED,
    f"<p>Hello</p><a href='x' data-u=\"{EVIL}\">Pay</a>",
])
def test_one_link(pasted: str) -> None:
    assert read_alert(pasted).links == [EVIL]


@pytest.mark.parametrize("link", [
    "https://a.com/x(1)", "https://a.com/?a[]=1&b=it's", "http://1.2.3.4:8080/x",
    "http://[2606:4700::1111]/", "https://user@a.com/", "https://a.com/a|b",
    "https://a.com/%2e/?q=a,b", "http://localhost/", "https://aka.ms/abc",
])
def test_a_plain_link_stays_as_it_is(link: str) -> None:
    assert read_alert(link).links == [link]


def test_refang_leaves_normal_text_alone() -> None:
    assert refang("Meet at 10:30 (Room 4). See http://[::1]/") == (
        "Meet at 10:30 (Room 4). See http://[::1]/")


@pytest.mark.parametrize(("link", "inner", "name"), [
    (WRAPPED, EVIL, "Microsoft Safe Links"),
    ("https://gcc02.safelinks.protection.office365.us/?url=https%3A%2F%2Fa.com%2F&data=1",
     "https://a.com/", "Microsoft Safe Links"),
    ("https://urldefense.proofpoint.com/v1/url?u=http%3A%2F%2Fa.com%2Fx%3Fb%3D1&k=abc",
     "http://a.com/x?b=1", "Proofpoint URL Defense"),
    ("https://urldefense.proofpoint.com/v2/url?u=https-3A__my-2Dshop.com_x-3Fa-3Db-5Fc&d=x&c=y",
     "https://my-shop.com/x?a=b_c", "Proofpoint URL Defense"),
    # Proofpoint's own example
    ("https://urldefense.com/v3/__https://google.com:443/search?q=a*test&gs=ps__;Kw!-612Flbf0J!Ue$",
     "https://google.com:443/search?q=a+test&gs=ps", "Proofpoint URL Defense"),
    # "**C" stands for four characters
    ("https://urldefense.com/v3/__https:/a.com/**Cx*y__;IyMjIyE!!abc!def$",
     "https://a.com/####x!y", "Proofpoint URL Defense"),
    ("https://urldefense.us/v3/__https://a.com/x__;!!abc!def$", "https://a.com/x",
     "Proofpoint URL Defense"),
    ("https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fa.com%2fx&c=E,1,abc", "https://a.com/x",
     "Barracuda Link Protection"),
    ("https://secure-web.cisco.com/1abc-def/https%3A%2F%2Fa.com%2Fx", "https://a.com/x",
     "Cisco Secure Email"),
    ("https://www.google.com/url?q=https://a.com/x&sa=D", "https://a.com/x", "Google redirect"),
])
def test_wrapped_links_are_unpacked(link: str, inner: str, name: str) -> None:
    assert unpack(link) == (inner, [name])


def test_nested_wrapping_is_unpacked_and_noted() -> None:
    coded = WRAPPED.replace("%", "%25").replace(":", "%3A").replace("/", "%2F").replace(
        "?", "%3F").replace("=", "%3D").replace("&", "%26")
    alert = read_alert(f"https://www.google.com/url?q={coded}")
    assert alert.links == [EVIL]
    assert alert.unpacked[EVIL][0] == ["Google redirect", "Microsoft Safe Links"]


@pytest.mark.parametrize("link", [
    "https://safelinks.protection.outlook.com.evil.com/?url=https%3A%2F%2Fa.com",
    "https://xsafelinks.protection.outlook.com/?url=https%3A%2F%2Fa.com",
    "https://urldefense.com.evil.com/v3/__https://a.com__;!!a!b$",
    "https://url.us.m.mimecastprotect.com/s/abcdef?domain=a.com",
    "https://nam02.safelinks.protection.outlook.com/?url=javascript%3Aalert(1)",
    "https://www.google.com/search?q=https://a.com",
])
def test_other_links_are_not_unpacked(link: str) -> None:
    assert unpack(link) == (link, [])


ALERT = f"""A potentially malicious URL click was detected
Severity: High
User: Jane Doe (jane.doe@contoso.com)
Sender: "support@microsoft.com" <billing@evil-shop[.]com>
Sender IP: 203[.]0[.]113[.]9
Subject: Your invoice Sender IP: 8.8.8.8 to: boss@contoso.com
File name: invoice.zip
URL: {WRAPPED}
Details: https://security.microsoft.com/alerts/abc
Learn more: https://aka.ms/safelinks
"""


def test_a_pasted_alert() -> None:
    alert = read_alert(ALERT)
    assert alert.links == [EVIL]
    assert alert.context() == {
        "user": "jane.doe@contoso.com", "sender": "billing@evil-shop.com",
        "sender_ip": "203.0.113.9",
        "subject": "Your invoice Sender IP: 8.8.8.8 to: boss@contoso.com",
    }
    assert alert.unpacked[EVIL] == (["Microsoft Safe Links"], WRAPPED)
    assert alert.left_out == [
        "https://security.microsoft.com/alerts/abc", "https://aka.ms/safelinks",
    ]


def test_labels_on_their_own_lines() -> None:
    alert = read_alert(
        "User\njane@contoso.com\nSender\nbad@evil.com\nURL\nevil-shop.com/login\nSubject\nHello")
    assert (alert.links, alert.user, alert.sender, alert.subject) == (
        [EVIL], "jane@contoso.com", "bad@evil.com", "Hello")


def test_labels_in_the_plural_and_links_that_start_with_www() -> None:
    alert = read_alert("Users: jane@contoso.com\nURL(s): evil.com, bad.net/x")
    assert (alert.links, alert.user) == (["https://evil.com", "https://bad.net/x"],
                                         "jane@contoso.com")
    mail = "Subject: Invoice\n\nHi, open www.evil-shop.com/pay now. Yours, ACME Inc.Sales"
    assert read_alert(mail).links == ["https://www.evil-shop.com/pay"]


def test_an_alert_in_one_sentence() -> None:
    alert = read_alert("User jane@contoso.com clicked evil-shop[.]com/login, sent by a@evil[.]com")
    assert (alert.links, alert.user) == ([EVIL], "jane@contoso.com")


def test_a_sentinel_alert() -> None:
    entities = [
        {"$id": "1", "Name": "jane", "UPNSuffix": "contoso.com", "Type": "account"},
        {"$id": "2", "Url": EVIL, "Type": "url"},
        {"$id": "3", "Sender": "bad@evil.com", "SenderIP": "203.0.113.9", "Subject": "Pay now",
         "Recipient": "jane@contoso.com", "Type": "mailMessage"},
    ]
    alert = read_alert(json.dumps({
        "AlertName": "URL click", "Entities": json.dumps(entities),
        "AlertLink": "https://portal.azure.com/#blade/x",
    }))
    assert alert.links == [EVIL]
    assert alert.context() == {"user": "jane@contoso.com", "sender": "bad@evil.com",
                               "sender_ip": "203.0.113.9", "subject": "Pay now"}


def test_a_defender_alert() -> None:
    alert = read_alert(json.dumps({
        "@odata.context": "https://graph.microsoft.com/v1.0/$metadata",
        "alertWebUrl": "https://security.microsoft.com/alerts/1",
        "evidence": [
            {"@odata.type": "#microsoft.graph.security.urlEvidence", "url": EVIL},
            {"p1Sender": {"emailAddress": "bounce@mailer.com"},
             "p2Sender": {"emailAddress": "bad@evil.com", "domainName": "evil.com"},
             "senderIp": "2001:db8::1", "recipientEmailAddress": "jane@contoso.com",
             "subject": "Pay\nnow", "urls": [EVIL]},
        ],
    }))
    assert alert.links == [EVIL]
    assert alert.context() == {"user": "jane@contoso.com", "sender": "bad@evil.com",
                               "sender_ip": "2001:db8::1", "subject": "Pay now"}


def test_a_forwarded_mail_has_no_clear_sender() -> None:
    alert = read_alert(f"From: jane@contoso.com\nTo: soc@contoso.com\n\n"
                       f"From: bad@evil.com\nTo: jane@contoso.com\n{EVIL}")
    assert (alert.links, alert.user, alert.sender) == ([EVIL], "", "")


@pytest.mark.parametrize("text", [
    f"Pay here:\n<{EVIL}/averyvery\n longpath>",
    "Pay here: =\nhttps://evil-shop.com/login/avery=\nverylongpath?a=3D",
])
def test_links_that_a_mail_program_broke(text: str) -> None:
    [link] = read_alert(text).links
    assert link.startswith(f"{EVIL}/averyverylongpath")


def test_a_long_link_goes_on_in_the_next_line() -> None:
    long = f"{EVIL}/this/is/a/very/long/path/that/goes/on?token=abcdef"
    assert read_alert(f"Click {long}\n0123&x=1\nThanks").links == [f"{long}0123&x=1"]
    for other in ("Regards", "bad.com/x", "Status: open", "a" * 64, "jane@contoso.com"):
        assert long in read_alert(f"Click {long}\n{other}").links


def test_lists() -> None:
    assert read_alert("a.com\nhxxp://b[.]net/x, c.org;https://a.com").links == [
        "https://a.com", "http://b.net/x", "https://c.org"]
    assert read_alert("a.com\nnot a url\nhttps://b.com").links == ["https://a.com", "https://b.com"]


@pytest.mark.parametrize(("text", "says"), [
    ("", "Paste a link"), ("  \n", "Paste a link"), ("not a url", "no web link"),
    ("word", "no web link"), ("https://", "no web link"),
    ("javascript:alert(1)", "not javascript: links"), ("ftp://a.com/x", "not ftp: links"),
    ("file:///etc/passwd", "not file: links"),
    ("Sender: bad@evil.com\nTo: jane@contoso.com", "no web link"),
    ("Alert details https://security.microsoft.com/alerts/1", "portal"),
])
def test_nothing_to_scan(text: str, says: str) -> None:
    alert = read_alert(text)
    assert alert.links == []
    assert says in why_no_link(text, alert)


def test_context_from_a_client_is_checked() -> None:
    assert clean_context({
        "user": 'x" or true', "sender": ["a@b.com"], "sender_ip": "1.2.3.4 | where 1",
        "subject": "a\nb" + "x" * 1000, "more": "y",
    }) == {"user": "", "sender": "a@b.com", "sender_ip": "1.2.3.4",
           "subject": ("a b" + "x" * 1000)[:300]}
    assert clean_context("text")["user"] == ""


@pytest.mark.parametrize("text", [
    "<" * 200_000, "https://" * 25_000, "https://a.com/" + ")" * 8000, "user " * 40_000,
    "a." * 100_000, "[.]" * 66_000, "<http://" * 25_000, "a@" * 100_000, "[" * 200_000,
    " " * 199_999 + "x", "User: " + " " * 100_000, "https://urldefense.com/v3/" + "__;" * 2700,
    "x[.]" * 50_000, "&url=" * 40_000,
], ids=range(14))
def test_hostile_text_is_read_quickly(text: str) -> None:
    started = time.monotonic()
    read_alert(text)
    assert time.monotonic() - started < 5
