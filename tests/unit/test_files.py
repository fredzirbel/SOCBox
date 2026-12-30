"""Tests for the look into delivered files. All of them are harmless and made here."""

from __future__ import annotations

import io
import time
import zipfile
import zlib

import pytest

from socbox import files
from socbox.analyzers.download import DownloadAnalyzer
from socbox.config import load_config
from socbox.detectors import Evidence, malware
from socbox.files import disguise, look_into
from socbox.models import FileDownloadInfo, PageFacts
from socbox.visit import Download, Screen, Visit

PROGRAM = b"MZ" + b"\0" * 200


def _zip(files: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _pdf(*links: str, extra: bytes = b"", pages: int = 1, packed: bool = False) -> bytes:
    body = b"".join(b"<</S/URI/URI(" + link.encode() + b")>>" for link in links) + extra
    if packed:
        body = b"9 0 obj<</Filter/FlateDecode>>stream\r\n" + zlib.compress(body) + b"\nendstream"
    return b"%PDF-1.7\n" + b"<</Type/Page/X 1>>" * pages + body + b"\n%%EOF"


def _judge(
    tmp_path, name: str, data: bytes, *, url: str = "", text: str = "Your file is ready.",
) -> tuple[FileDownloadInfo, list[Evidence]]:
    (tmp_path / "0").write_bytes(data)
    page = "https://files-demo.com/"
    visit = Visit(page, [Screen("", page, "", f"<p>{text}</p>")], downloads=[
        Download(name, url or page + "get", str(tmp_path / "0")),
    ])
    facts = [PageFacts(host="files-demo.com", text=text)]
    analyzer, config = DownloadAnalyzer(), load_config()
    config["api_keys"] = {}
    analyzer.analyze(visit, facts, config)
    return analyzer.file, malware.detect(visit, facts, config, analyzer.file)


def _grade(evidence: list[Evidence]) -> str:
    return "proof" if any(e.proof for e in evidence) else "hint" if evidence else ""


BLOB = "blob:https://files-demo.com/1"
SHORTCUT = b"L\x00\x00\x00\x01\x14\x02\x00" + b"\0" * 68
ONE_NOTE = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d" + b"\0" * 8


@pytest.mark.parametrize("name, data, more, grade", [
    # Traps
    ("Invoice.zip", _zip({"Invoice_88.js": b"//"}), {}, "proof"),
    ("a.zip", _zip({"b.zip": _zip({"Report.pdf.lnk": b"x"})}), {}, "proof"),
    ("a.zip", _zip({f"{n}.txt": b"" for n in range(80)} | {"cv.vbs": b""}), {}, "proof"),
    ("a.zip", _zip({"holiday.lnk": SHORTCUT + "cmd.exe /c start x".encode("utf-16-le")}), {},
     "proof"),
    ("Scan_0231.iso", b"\0" * 100, {}, "proof"),
    ("photos.iso", b"\x01INVOICE.LNK;1", {}, "proof"),
    ("Statement.pdf", PROGRAM, {}, "proof"),
    ("a.url", b"[InternetShortcut]\r\nURL=file://evil-demo.com@80/x/a.exe", {}, "proof"),
    ("tool.zip", _zip({"tool.exe": PROGRAM}), {"url": BLOB}, "proof"),
    ("ScreenConnect.ClientSetup.exe", PROGRAM, {"text": "View your statement"}, "proof"),
    ("a.rar", b"Rar!\x1a\x07", {"text": "Archive password: 8841"}, "proof"),
    # Things that a person has to look at
    ("tool.zip", _zip({"tool.exe": PROGRAM}), {}, "hint"),
    ("photos.zip", _zip({"readme.bin": b"x"}), {"url": BLOB}, "hint"),
    ("setup.ps1", b"Get-Date", {"url": BLOB}, "hint"),
    ("list.docm", _zip({"word/document.xml": b"", "word/vbaProject.bin": b""}), {}, "hint"),
    ("list.docx", _zip({"word/document.xml": b"", "word/_rels/settings.xml.rels":
     b'<Relationship Type="http://x/attachedTemplate" Target="https://a-demo.com/t" '
     b'TargetMode="External"/>'}), {}, "hint"),
    ("notes.one", ONE_NOTE + "click.hta".encode("utf-16-le") + b"\0\0", {}, "hint"),
    ("logo.svg", b"<svg onload='location=1'></svg>", {}, "hint"),
    ("ScreenConnect.ClientSetup.exe", PROGRAM, {"text": "Remote support. Join a session."}, "hint"),
    ("a.pdf", _pdf("https://portal-demo.com/x"), {}, "hint"),
    ("a.pdf", _pdf("https://verify-demo.com/", packed=True), {}, "hint"),
    ("a.pdf", _pdf(extra=b"<</S/Launch/F(cmd.exe)>>"), {}, "hint"),
    # Nothing to warn about
    ("a.pdf", _pdf(), {}, ""),
    ("a.pdf", _pdf(), {"url": BLOB}, ""),
    ("a.pdf", _pdf("https://www.files-demo.com/shop", "mailto:a@b.test"), {}, ""),
    ("a.pdf", _pdf("https://www.linkedin.com/company/x"), {}, ""),
    ("paper.pdf", _pdf(*(f"https://journal{n}-demo.org/a" for n in range(9)), pages=12), {}, ""),
    ("list.xlsx", _zip({"xl/workbook.xml": b"<a/>"}), {}, ""),
    ("list.csv", b"a,b\n1,2\n", {"url": BLOB}, ""),
    ("photos.zip", _zip({"1.jpg": b"\xff\xd8", "a.pdf": _pdf()}), {}, ""),
])
def test_files(tmp_path, name, data, more, grade) -> None:
    file, evidence = _judge(tmp_path, name, data, **more)
    assert _grade(evidence) == grade, evidence
    assert file.harmless is (grade == "")


def test_source_code_is_no_trap(tmp_path) -> None:
    code = _zip({"p/package.json": b"{}", "p/src/invoice.js": b"//", "p/readme.md": b""})
    file, evidence = _judge(tmp_path, "main.zip", code)
    assert not evidence
    assert not file.harmless  # nobody read the code


@pytest.mark.parametrize("name, trap", [
    ("invoice-generator.js", False), ("InvoiceManager.exe", False), ("7z2301-x64.exe", False),
    ("setup.exe", False), ("de.json.js", False), ("ubuntu-24.04.iso", False),
    ("Invoice_8841.exe", True), ("photo.jpg.scr", True), ("Invoice\u202efdp.exe", True),
    ("report.pdf" + " " * 40 + ".exe", True), ("Rechnung 11.vbs", True),
])
def test_disguises(name, trap) -> None:
    assert bool(disguise(name)) is trap


def test_a_zip_bomb_stays_small() -> None:
    bomb = _zip({f"{n}.pdf": b"\0" * (12 * 1024 * 1024) for n in range(3)})
    look = look_into(io.BytesIO(bomb), "a.zip")
    assert len(look.names) == 3 and not look.harmless
    # Python has no output limit for this method, so the file in it is left alone.
    look = look_into(io.BytesIO(_zip({"a.pdf": _pdf()}, zipfile.ZIP_BZIP2)), "a.zip")
    assert look.names == ["a.pdf"] and not look.harmless


def test_archives_in_archives_share_one_limit(monkeypatch) -> None:
    opened = []
    unpack = files._Budget.unpack

    def count(budget, archive, member, limit):
        data = unpack(budget, archive, member, limit)
        opened.append(len(data or b""))
        return data

    monkeypatch.setattr(files._Budget, "unpack", count)
    big = _zip({f"{n}.pdf": b"%PDF-" + bytes(9 * 1024 * 1024) for n in range(30)})
    small = _zip({f"{n}.txt": b"x" for n in range(40)})
    for inner, limit in ((big, 50 * 1024 * 1024), (small, 100_000)):
        opened.clear()
        started = time.monotonic()
        look = look_into(io.BytesIO(_zip({f"{n}.zip": inner for n in range(30)})), "a.zip")
        assert time.monotonic() - started < 5
        assert sum(opened) <= limit and sum(map(bool, opened)) <= 100
        assert not look.harmless
    # Padding doesn't push the dangerous file out.
    trap = _zip({f"{n:03}.txt": b"x" for n in range(200)} | {"z.zip": _zip({"cv.pdf.lnk": b"x"})})
    assert "cv.pdf.lnk" in look_into(io.BytesIO(trap), "a.zip").trap
    late = files._Budget(until=0)
    assert look_into(io.BytesIO(small), "a.zip", 0, late).harmless is False


def test_a_broken_zip_still_shows_its_names() -> None:
    whole = _zip({"Payslip.lnk": b"x"})
    # Cut off, and damaged by a script that treated it as text
    for data in (whole[:-22], whole.decode("latin-1").encode()):
        assert "Payslip.lnk" in look_into(io.BytesIO(data), "a.zip").trap


@pytest.mark.parametrize("name", ["a.zip", "a.pdf", "a.lnk", "a.url", "a.one", "a.iso", "a.docx"])
@pytest.mark.parametrize("data", [b"", b"PK\x03\x04" + b"\xff" * 99, b"%PDF-" + b"stream" * 999])
def test_garbage_is_not_harmless_and_raises_nothing(name, data) -> None:
    look = look_into(io.BytesIO(data), name)
    assert not look.harmless or name == "a.pdf" or data.startswith(b"%PDF")


def test_an_encrypted_archive_with_its_password_on_the_page(tmp_path) -> None:
    data = bytearray(_zip({"photo.exe": PROGRAM}))
    for mark, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.find(mark) + offset] |= 1
    file, evidence = _judge(tmp_path, "a.zip", bytes(data), text="The password is 4471")
    assert file.locked
    assert _grade(evidence) == "proof"


def test_the_worst_file_counts(tmp_path) -> None:
    (tmp_path / "0").write_bytes(_pdf())
    (tmp_path / "1").write_bytes(b"x")
    visit = Visit("https://a-demo.com/", downloads=[
        Download("a.pdf", "https://a-demo.com/a", str(tmp_path / "0")),
        Download("Invoice.vbs", "https://a-demo.com/b", str(tmp_path / "1")),
    ])
    analyzer = DownloadAnalyzer()
    analyzer.analyze(visit, [], load_config())
    assert analyzer.file.filename == "Invoice.vbs"
