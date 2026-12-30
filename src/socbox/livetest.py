"""Live test: how often does SOC Box get real pages right?

Scans fresh phishing links from the OpenPhish community feed and well-known
sign-in pages through a running SOC Box, then counts hits, misses and false
alarms, and shows how well the score fits. ``--check-keys`` only asks every
configured threat feed one question, to see whether its API key works.

The phishing links are live. Run SOC Box on a machine that can be thrown away
and that can't reach the rest of your network, not on your everyday PC.

    socbox-livetest --check-keys
    socbox-livetest --phishing 30 --output livetest-results
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from socbox.config import get_api_key, load_config
from socbox.feeds.abuseipdb import AbuseIPDBFeed
from socbox.feeds.google_safebrowsing import GoogleSafeBrowsingFeed
from socbox.feeds.urlhaus import UrlhausFeed
from socbox.feeds.virustotal import VirusTotalFeed
from socbox.feeds_import import fetch_openphish

# Real sign-in and home pages. Any "Malicious" here is a false alarm.
GOOD_SITES = [
    "https://accounts.google.com/",
    "https://login.microsoftonline.com/",
    "https://www.paypal.com/signin",
    "https://www.amazon.com/",
    "https://www.netflix.com/login",
    "https://www.facebook.com/login/",
    "https://www.linkedin.com/login",
    "https://github.com/login",
    "https://www.dropbox.com/login",
    "https://www.chase.com/",
    "https://www.wellsfargo.com/",
    "https://www.bankofamerica.com/",
    "https://account.apple.com/",
    "https://www.instagram.com/accounts/login/",
    "https://pypi.org/account/login/",
    "https://www.wikipedia.org/",
    "https://www.mozilla.org/",
    "https://www.python.org/",
    "https://www.nasa.gov/",
    "https://www.cisa.gov/",
    "https://www.roblox.com/login",
    "https://store.steampowered.com/login/",
    "https://discord.com/login",
    "https://accounts.spotify.com/en/login",
    "https://www.coinbase.com/signin",
    "https://www.ebay.com/signin/",
    "https://login.yahoo.com/",
    "https://account.docusign.com/",
    "https://www.capitalone.com/",
    "https://www.americanexpress.com/",
    "https://www.usps.com/",
    "https://www.dhl.com/",
    "https://www.walmart.com/",
    "https://www.usbank.com/",
    "https://www.pnc.com/",
    "https://www.reddit.com/login/",
    "https://gitlab.com/users/sign_in",
    "https://stackoverflow.com/users/login",
    "https://www.amazon.de/",
    "https://www.bbc.com/",
]

# Google's own test page, which Safe Browsing always lists as phishing.
_GOOGLE_TEST_URL = "http://testsafebrowsing.appspot.com/s/phishing.html"

# VirusTotal's free key allows 4 requests a minute.
_SECONDS_BETWEEN_SCANS = 16.0

_CAUGHT = {"Malicious", "Malicious File Download"}
_FLAGGED = {"Uncertain", "Suspicious File Download"}


def outcome(kind: str, verdict: str) -> str:
    """Say in one word what a verdict means for a page whose answer is known."""
    if verdict in _CAUGHT:
        return "caught" if kind == "phishing" else "false alarm"
    if verdict in _FLAGGED:
        return "needs a person"
    if verdict == "Nothing Found":
        return "missed" if kind == "phishing" else "correct"
    return "not checked"


def _host(url: str) -> str:
    return urlsplit(url).netloc.lower().removeprefix("www.")


def one_per_host(urls: list[str], limit: int, seen: set[str] | None = None) -> list[str]:
    """Keep one link per host, so that one campaign can't fill the whole test.

    Hosts in *seen* are left out: rules that were improved on some pages have
    to prove themselves on others.
    """
    by_host: dict[str, str] = {}
    for url in urls:
        if _host(url) not in (seen or set()):
            by_host.setdefault(_host(url), url)
    return list(by_host.values())[:limit]


def hosts_in(path: str) -> set[str]:
    """Return the hosts of an earlier results.csv."""
    with open(path, newline="", encoding="utf-8") as fh:
        return {_host(row["url"]) for row in csv.DictReader(fh)}


def _error(reason: object) -> dict[str, str]:
    return {"verdict": "Error", "reason": str(reason)[:200], "own_verdict": "", "feeds": ""}


def scan(server: str, url: str, token: str = "") -> dict[str, str]:
    """Scan one URL through the running SOC Box and return a result row."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        resp = requests.post(
            f"{server}/api/scan/sync", json={"url": url}, headers=headers, timeout=240,
        )
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        return _error(exc)
    report = data.get("report")
    if not report:
        reason = data.get("error") or data.get("detail") or f"HTTP {resp.status_code}"
        return _error(reason)
    feeds = report.get("feed_results", [])
    matched = [f["feed_name"] for f in feeds if f.get("matched")]
    counts = [f.get("raw_response") or {} for f in feeds
              if f["feed_name"] == "VirusTotal" and f.get("answered", True)]
    return {
        "verdict": report["risk_category"],
        "score": f"{report['overall_score']:.1f}",
        "confidence": f"{report.get('confidence') or 0:.0f}",
        # Empty if VirusTotal wasn't asked or didn't answer
        "vt_engines": str(sum(int(c.get(k) or 0) for c in counts
                              for k in ("malicious", "suspicious"))) if counts else "",
        "clues": ", ".join(
            c["kind"] for c in (report.get("score_breakdown") or {}).get("clues", [])
        ),
        "feeds": ", ".join(sorted(matched)),
        "reason": report.get("recommendation", ""),
        "own_verdict": report.get("verdict_without_feeds", ""),
        "text": " ".join(report.get("page_text", "").split())[:300],
    }


def calibration(rows: list[dict[str, str]], safe: float, malicious: float) -> str:
    """Return a Markdown table: how many of the pages in each band of the score were phishing.

    The share holds only for this mix of pages, not for the links that people report.
    """
    judged = [(float(r["score"]), r["kind"]) for r in rows
              if r.get("score") and r["outcome"] != "not checked"]
    lines = ["| Score | Pages | Phishing | Share |", "|---|---|---|---|"]
    for label, inside in (
        ("90 and more", lambda s: s >= 90),
        (f"{malicious:.0f} to 89 (Malicious)", lambda s: malicious <= s < 90),
        ("In between (Uncertain)", lambda s: safe < s < malicious),
        (f"Up to {safe:.0f} (Nothing Found)", lambda s: s <= safe),
    ):
        kinds = [kind for score, kind in judged if inside(score)]
        bad = kinds.count("phishing")
        share = f"{100 * bad / len(kinds):.0f}%" if kinds else ""
        lines.append(f"| {label} | {len(kinds)} | {bad} | {share} |")
    return "\n".join(lines) + "\n"


def urls_in(path: str) -> list[str]:
    """Return the addresses of a text file, one on each line. Lines with # are notes."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def summary(rows: list[dict[str, str]]) -> str:
    """Return the counts as Markdown. It names no phishing link."""
    phishing = Counter(r["outcome"] for r in rows if r["kind"] == "phishing")
    good = Counter(r["outcome"] for r in rows if r["kind"] == "good")
    own = Counter(outcome("phishing", r["own_verdict"]) for r in rows
                  if r["kind"] == "phishing" and r["outcome"] != "not checked")
    seen = sum(phishing.values()) - phishing["not checked"]
    lines = [
        "| Real pages | Count |",
        "|---|---|",
        f"| Phishing pages that could be opened | {seen} |",
        f"| Caught (Malicious) | {phishing['caught']} |",
        f"| Handed to a person (Uncertain) | {phishing['needs a person']} |",
        f"| Missed (Nothing Found) | {phishing['missed']} |",
        f"| Without the feeds: caught by SOC Box's own checks | {own['caught']} |",
        f"| Without the feeds: handed to a person | {own['needs a person']} |",
        f"| Without the feeds: missed | {own['missed']} |",
        f"| Without the feeds: page hidden or empty | {own['not checked']} |",
        f"| Phishing links that were offline or blocked the scan | {phishing['not checked']} |",
        f"| Normal pages judged correctly | {good['correct']} |",
        f"| Normal pages called Malicious (false alarms) | {good['false alarm']} |",
        f"| Normal pages handed to a person | {good['needs a person']} |",
        f"| Normal pages that could not be checked | {good['not checked']} |",
    ]
    return "\n".join(lines) + "\n"


def check_keys(config: dict[str, Any]) -> bool:
    """Ask every threat feed one question. Never prints a key."""
    feeds = {
        "virustotal": VirusTotalFeed,
        "google_safebrowsing": GoogleSafeBrowsingFeed,
        "abuseipdb": AbuseIPDBFeed,
        "urlhaus": UrlhausFeed,
    }
    all_ok = True
    for name, feed_class in feeds.items():
        key = get_api_key(config, name)
        if not key:
            print(f"{feed_class.name}: no key")
            all_ok = False
            continue
        result = feed_class(key).check(_GOOGLE_TEST_URL, "appspot.com", "8.8.8.8")
        ok = result.answered
        if name == "google_safebrowsing":
            ok = ok and result.matched
        all_ok = all_ok and ok
        # A failed request can carry the key in its address, so cut it out.
        details = result.details.replace(key, "***")
        print(f"{feed_class.name}: {'works' if ok else 'PROBLEM'} ({details})")
    return all_ok


def main() -> None:
    """CLI entry point of the live test."""
    parser = argparse.ArgumentParser(prog="socbox-livetest", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check-keys", action="store_true", help="Only test the API keys")
    parser.add_argument("--server", default="http://127.0.0.1:8000",
                        help="Running SOC Box (default: the one in this container)")
    parser.add_argument("--phishing", type=int, default=30,
                        help="How many live phishing links to scan (default: 30, 0 = none)")
    parser.add_argument("--skip", metavar="CSV", nargs="+", default=[],
                        help="Leave out the phishing hosts of an earlier results.csv")
    parser.add_argument("--no-good", action="store_true", help="Skip the good sites")
    parser.add_argument("--good-list", metavar="FILE",
                        help="Scan these good sites, one URL per line, not the built-in ones")
    parser.add_argument("--output", default="livetest-results", help="Folder for the results")
    args = parser.parse_args()

    if args.check_keys:
        sys.exit(0 if check_keys(load_config()) else 1)

    good = urls_in(args.good_list) if args.good_list else GOOD_SITES
    jobs = [] if args.no_good else [("good", url) for url in good]
    if args.phishing > 0:
        try:
            links = [item["url"] for item in fetch_openphish(limit=1000)]
        except requests.RequestException as exc:
            sys.exit(f"Could not load the OpenPhish feed: {exc}")
        seen = {host for path in args.skip for host in hosts_in(path)}
        jobs += [("phishing", url) for url in one_per_host(links, args.phishing, seen)]

    token = os.environ.get("SOCBOX_API_TOKENS", "").split(",")[0].strip()
    folder = Path(args.output)
    folder.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, str]] = []
    fields = [
        "kind", "outcome", "verdict", "score", "confidence", "vt_engines", "clues", "feeds",
        "own_verdict", "reason", "url", "text",
    ]
    with open(folder / "results.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, restval="")
        writer.writeheader()
        for number, (kind, url) in enumerate(jobs, 1):
            started = time.monotonic()
            row = {"kind": kind, "url": url, **scan(args.server.rstrip("/"), url, token)}
            row["outcome"] = outcome(kind, row["verdict"])
            rows.append(row)
            writer.writerow(row)
            fh.flush()
            print(f"[{number}/{len(jobs)}] {kind}: {row['verdict']} ({row['outcome']})", flush=True)
            if number < len(jobs):
                time.sleep(max(0.0, _SECONDS_BETWEEN_SCANS - (time.monotonic() - started)))

    bands = load_config()["scoring"]["thresholds"]
    text = summary(rows) + "\n" + calibration(rows, bands["safe"], bands["malicious"])
    (folder / "summary.md").write_text(text, encoding="utf-8")
    print("\n" + text)


if __name__ == "__main__":
    main()
