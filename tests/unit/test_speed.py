"""Hostile input of the maximum size must not keep SOC Box busy."""

from __future__ import annotations

import io
import time

import pytest

from socbox.alert import read_alert
from socbox.classification import classify
from socbox.config import load_config
from socbox.detectors import aitm, malware, oauth, phishing
from socbox.files import look_into
from socbox.models import PageFacts
from socbox.visit import Screen, Visit

MEGABYTE = 1024 * 1024
# Seconds of computing. The slowest case takes about 1.3 on a normal machine, all of it in
# Python's HTML parser, and twice that on a build server. A pattern that grows with the square
# of its input takes far longer.
LIMIT = 4.0


def _fill(part: str, size: int) -> str:
    return (part * (size // len(part) + 1))[:size]


@pytest.mark.parametrize("text, code", [
    ("claim ", "for" + " " * 40_000), ("call 1", "while (a) " + " " * 40_000),
    ("send btc ", "'\\"), ("your chrome ", "`\\"), ("a\u200b", "' ' "), (" ", "\\n"),
    ("explorer ", "clipboard" + " " * 40_000), ("wallet ", "<a "), ("(", "<textarea "),
    ("mailbox is ", " data-a="), ("powershell ", "setInterval("), ("out of date ", "&"),
])
def test_pages(text, code) -> None:
    config, url = load_config(), "https://site-demo.com/"
    page = PageFacts(
        host="site-demo.com", text=f"call microsoft now, virus found {_fill(text, 200_000)}",
        scripts=["navigator.clipboard.writeText(a)", *[_fill(code, 50_000)] * 10],
        asks_password=True,
    )
    visit = Visit(url, [Screen("", url, "", _fill(code, MEGABYTE))], clipboard=["iex a"])
    started = time.process_time()
    for detector in (aitm, oauth, phishing, malware):
        detector.detect(visit, [page], config)
    classify(page_text=page.text, scripts=page.scripts)
    assert time.process_time() - started < LIMIT


@pytest.mark.parametrize("name, start, part, size", [
    ("a.lnk", b"L\0\0\0\x01\x14\x02\0", "cmd.exe", 1), ("a.lnk", b"L\0\0\0\x01\x14\x02\0", "a", 1),
    ("a.pdf", b"%PDF-", "/URI(", 30), ("a.pdf", b"%PDF-", "/URI<41>", 30),
    ("a.pdf", b"%PDF-", "/F (", 30), ("a.html", b"", "<input ", 3), ("a.iso", b"", ";1", 10),
    ("a.one", b"", "-\0", 30), ("a.one", b"", ".\0", 30),
    ("a.zip", b"PK\x03\x04", "PK\x03\x04", 30),
])
def test_files(name, start, part, size) -> None:
    data = start + _fill(part, size * MEGABYTE).encode("latin-1")
    started = time.process_time()
    look_into(io.BytesIO(data), name)
    assert time.process_time() - started < LIMIT


@pytest.mark.parametrize("part", [
    ")", "https://a.co/)", ".(", "[.]", "a.co ", "(dot) ", "user ", "<https://a\n", "'", "\n ",
    "https://aka.ms/1 ", "=3D=\n", "hxxp[:]",
])
def test_alerts(part) -> None:
    started = time.process_time()
    read_alert("https://site-demo.com/" + _fill(part, 200_000))
    read_alert(_fill(part, 200_000))
    assert time.process_time() - started < 2 * LIMIT
