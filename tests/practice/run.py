"""Score card: scan every practice page and count what SOC Box says about it.

    python -m tests.practice.run            # all pages, about a minute
    python -m tests.practice.run a m05      # only the AiTM pages and m05

It runs offline. The practice names lead to a local server, all other names lead
nowhere, no threat feed is asked, and the age of each domain is made up.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import concurrent.futures
import datetime as dt
import os
import socket
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.resolver
import tldextract
import whois

from tests.practice import server
from tests.practice.pages import PAGES

_BAD = {"Malicious", "Malicious File Download"}
_FLAG = {"Uncertain", "Suspicious File Download"}


def go_offline(folder: Path) -> None:
    """Point every lookup and connection of this process at the practice server."""
    ports, ca_file = server.start(folder)
    for name in list(os.environ):
        if name.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del os.environ[name]
    os.environ["REQUESTS_CA_BUNDLE"] = str(ca_file)

    hosts = set(server.HOSTS)
    real_lookup, real_open = socket.getaddrinfo, asyncio.open_connection
    real_connect = socket.create_connection

    def lookup(host, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        if name in hosts:
            name = "127.0.0.1"
        elif name not in (None, "localhost", "127.0.0.1"):
            raise socket.gaierror(f"{name} is not a practice site")
        return real_lookup(name, *args, **kwargs)

    def address(host):
        return lookup(host, None)[0][4][0]

    async def open_connection(host, port, **kwargs):
        return await real_open(host, ports.get(port, port), **kwargs)

    def connect(target, *args, **kwargs):
        return real_connect((target[0], ports.get(target[1], target[1])), *args, **kwargs)

    ages = {tldextract.extract(p["host"]).registered_domain: p["age"] for p in PAGES.values()}

    def registration(domain, *args, **kwargs):
        born = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=ages.get(domain, 3000))
        return SimpleNamespace(creation_date=born, registrar="Practice Registrar")

    socket.getaddrinfo, socket.gethostbyname = lookup, address
    socket.create_connection, asyncio.open_connection = connect, open_connection
    whois.whois = registration
    without_mail = {tldextract.extract(p["host"]).registered_domain
                    for p in PAGES.values() if p.get("no_mail")}

    def records(name, kind="A", **kwargs):
        if kind == "MX" and name in without_mail:
            raise dns.resolver.NoAnswer
        return []

    dns.resolver.resolve = records


def practice_config() -> dict[str, Any]:
    """The default settings without API keys, and with local addresses allowed."""
    from socbox.config import load_config

    config = load_config()
    config["api_keys"] = {}
    config["ssrf"]["block_private"] = False
    return config


def grade(want: str, verdict: str) -> str:
    """Return "right", "look" (a person has to decide), "missed" or "false alarm"."""
    if want == "clean":
        return "false alarm" if verdict in _BAD else "look" if verdict in _FLAG else "right"
    if verdict in _BAD:
        return "right"
    return ("right" if want == "flag" else "look") if verdict in _FLAG else "missed"


def scan(page: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Scan one page and grade the answer."""
    from socbox.scanner import scan_url

    started = time.time()
    report = scan_url(f"{page.get('scheme', 'https')}://{page['host']}{page['path']}", config)
    path = page["path"].split("#")[0]
    attack = getattr(report, "attack_type", "")
    return {
        "name": page["name"],
        "grade": grade(page["want"], report.risk_category.value),
        "verdict": report.risk_category.value,
        "type": attack,
        "type_right": bool(page["type"]) and attack == page["type"],
        "loads": sum(f" {path} " in hit and not hit.endswith(" led")
                     for hit in server.hits[page["host"]]),
        "seconds": time.time() - started,
        "score": report.overall_score,
        "confidence": report.confidence,
        "reason": report.recommendation,
    }


def summary(rows: list[dict[str, Any]]) -> str:
    """Return the counts as a Markdown table."""
    groups = {"p": "Phishing", "a": "AiTM", "m": "Malware", "s": "Scams", "g": "Normal pages"}
    lines = [
        "| Practice pages | Total | Malicious | Needs a look | No warning | Right type |",
        "|---|---|---|---|---|---|",
    ]
    for letter, label in groups.items():
        group = [r for r in rows if r["name"][0] == letter]
        if group:
            bad = sum(r["verdict"] in _BAD for r in group)
            flag = sum(r["verdict"] in _FLAG for r in group)
            typed = "" if letter == "g" else sum(r["type_right"] for r in group)
            lines.append(f"| {label} | {len(group)} | {bad} | {flag} "
                         f"| {len(group) - bad - flag} | {typed} |")
    for label, bad in (("Attacks", True), ("Normal pages", False)):
        scores = [r["score"] for r in rows if (r["name"][0] != "g") is bad]
        if scores:
            lines.append(f"\n{label}: score {min(scores):.1f} to {max(scores):.1f}")
    loads = collections.Counter(r["loads"] for r in rows)
    lines.append(f"\nTimes that a scan loaded its link: {dict(sorted(loads.items()))}")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pages", nargs="*", help="Beginnings of page names (default: all)")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    chosen = [p for p in PAGES.values()
              if not args.pages or p["name"].startswith(tuple(args.pages))]

    with tempfile.TemporaryDirectory() as folder:
        go_offline(Path(folder))
        config = practice_config()
        with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
            rows = list(pool.map(lambda page: scan(page, config), chosen))
    for r in rows:
        print(f"{r['grade']:<11} {r['name']:<44} {r['verdict']:<24} {r['type']:<12} "
              f"{r['loads']}x {r['seconds']:4.0f}s {r['score']:5.1f} {r['confidence']:3.0f}%  "
              f"{r['reason'][:110]}")
    print("\n" + summary(rows), flush=True)
    os._exit(0)  # the browsers belong to the worker threads, so there is nobody left to close them


if __name__ == "__main__":
    main()
