"""Unit tests for the standalone KQL generator."""

from __future__ import annotations

import time

import pytest

from socbox.config import load_config
from socbox.web.kql import (
    classify_indicators,
    generate,
    generate_from_text,
)

_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_MD5 = "d41d8cd98f00b204e9800998ecf8427e"


def test_classify_mixed_defanged_blob():
    text = (
        "45[.]134[.]26[.]7, evil-login[.]com https://bad-portal.io/x "
        "sender@phish.tld " + _SHA256 + " " + _MD5
    )
    ind = classify_indicators(text)
    assert ind["ips"] == ["45.134.26.7"]
    assert "evil-login.com" in ind["domains"]
    assert "bad-portal.io" in ind["domains"]    # URL host folded into domains
    assert ind["urls"] == ["https://bad-portal.io/x"]
    assert ind["emails"] == ["sender@phish.tld"]
    assert ind["sha256"] == [_SHA256]
    assert ind["md5"] == [_MD5]


def test_classify_dedupes():
    ind = classify_indicators("8.8.8.8, 8.8.8.8, evil.com, EVIL.com")
    assert ind["ips"] == ["8.8.8.8"]
    assert ind["domains"] == ["evil.com"]  # lowercased + deduped


def test_generate_only_emits_present_types():
    queries = generate(classify_indicators("1.2.3.4"))
    tables = " ".join(q["query"] for q in queries)
    assert "DeviceNetworkEvents" in tables and "SigninLogs" in tables
    # No hash/email tables when only an IP was supplied.
    assert "DeviceFileEvents" not in tables and "EmailEvents" not in tables


def test_generate_hash_queries():
    queries = generate(classify_indicators(_SHA256))
    tables = "\n".join(q["query"] for q in queries)
    assert "DeviceFileEvents" in tables and "DeviceProcessEvents" in tables
    assert _SHA256 in tables


def test_kql_injection_escaped():
    # A domain containing a quote must not break out of the KQL string literal.
    queries = generate({"domains": ['evil.com" or true //'], "ips": [], "urls": [],
                         "sha256": [], "sha1": [], "md5": [], "emails": []})
    blob = "\n".join(q["query"] for q in queries)
    assert '\\"' in blob and 'evil.com" or true' not in blob


def test_generate_from_text_wraps_everything():
    out = generate_from_text("8.8.8.8")
    assert set(out) == {"indicators", "queries"}
    assert out["indicators"]["ips"] == ["8.8.8.8"]
    assert out["queries"]


@pytest.mark.parametrize("text, ips", [
    ("198.51.100.7:443", ["198.51.100.7"]),
    ("[2001:db8::1]:443 and (8.8.8.8).", ["2001:db8::1", "8.8.8.8"]),
    ("http://198.51.100.9:8080/a", ["198.51.100.9"]),
    ("https://[2001:db8::7]:8443/x", ["2001:db8::7"]),
    ("https://www.abuseipdb.com/check/8.8.8.8", ["8.8.8.8"]),
    ("fe80::1%eth0, ::1; 2606:4700:4700::1111 ::ffff:1.2.3.4",
     ["fe80::1", "::1", "2606:4700:4700::1111", "::ffff:1.2.3.4"]),
    ("source:2001:db8::1 ip=9.9.9.9 10.0.0.0/8", ["2001:db8::1", "9.9.9.9", "10.0.0.0"]),
    ("at 12:30:45 from aa:bb:cc:dd:ee:ff or 00:11:22:33:44:55:66:77", []),
    ("version 1.2.3.4, v1.2.3.4, 1.2.3.4.5, Chrome/120.0.0.0, 999.1.1.1", []),
    ("https://cdn.example.com/jquery/3.4.1.2/x.js", []),
    ("std::deque Foo::Add ::", []),
])
def test_finds_whole_ips_and_nothing_else(text, ips):
    assert classify_indicators(text)["ips"] == ips


def test_file_names_are_no_domains_unless_somebody_defanged_them():
    found = classify_indicators("invoice.zip setup.py readme.md, evil[.]zip https://x.zip/ b.zip/a")
    assert set(found["domains"]) == {"evil.zip", "x.zip", "b.zip"}


def test_wrapped_links_are_unpacked():
    found = classify_indicators("https://nam02.safelinks.protection.outlook.com/"
                                "?url=https%3A%2F%2Fevil.com%2Fa&data=05")
    assert found["urls"] == ["https://evil.com/a"] and found["domains"] == ["evil.com"]


def _hunted(text: str) -> dict[str, str]:
    return {q["name"]: q["query"] for q in generate_from_text(text, load_config())["queries"]}


def test_a_link_on_a_shared_site_is_hunted_by_itself():
    for link in ("docs.google.com/forms/d/abc", "app.box.com/s/1"):
        queries = _hunted(f"https://{link}")
        for name in ("URL Clicks (Safe Links)", "Email Delivery"):
            assert f'has_any ("{link}")' in queries[name]
        # A connection shows only the host
        assert f'RemoteUrl has_any ("{link.partition("/")[0]}")' in queries["Endpoint Connections"]


@pytest.mark.parametrize("text, host", [
    ("https://x.github.io/a", "x.github.io"), ("https://y.pages.dev/", "y.pages.dev"),
    ("docs.google.com", "docs.google.com"), ("https://docs.google.com/", "docs.google.com"),
    ("login.evil.com", "login.evil.com"), ("https://login.evil.com/a", "evil.com"),
])
def test_what_is_hunted_for_a_host(text, host):
    queries = _hunted(text)
    for name in ("URL Clicks (Safe Links)", "Email Delivery", "Endpoint Connections"):
        assert f'has_any ("{host}")' in queries[name]


@pytest.mark.parametrize("text", [
    "1." * 100_000, "a:" * 100_000, "a@" * 100_000, "[" * 200_000, "a[.]b" * 40_000,
    "a@" + "." * 200_000, "2001:db8::1 " * 16_000, "https://a.com" + "/1.1.1.1" * 20_000,
])
def test_hostile_text_is_read_quickly(text):
    start = time.monotonic()
    classify_indicators(text)
    assert time.monotonic() - start < 3
