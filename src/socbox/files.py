"""Look into a delivered file without running it, opening it or unpacking it to disk.

Everything here reads hostile bytes. So each step has a limit for size and count,
and an error only means that the file could not be read.
"""

from __future__ import annotations

import io
import itertools
import logging
import re
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import BinaryIO

from socbox.commands import hides, runs_command

logger = logging.getLogger(__name__)

_MAX_READ = 30 * 1024 * 1024  # of one file
_MAX_MEMBER = 10 * 1024 * 1024  # of a file in an archive
_MAX_PARTS = 30  # of an Office document
_MAX_DIRECTORY = 2 * 1024 * 1024  # the list of names in a ZIP
_MAX_NAMES = 100
_MAX_LINKS = 50
_MAX_STREAMS = 500
_MAX_PDF_LINKS = 10_000
_MAX_MARKS = 1_000_000  # places in a file that could hold a link or a name. More is junk.
_MAX_STREAM = 2 * 1024 * 1024
_MAX_UNPACKED = 20 * 1024 * 1024  # of all streams of a PDF

# What a file is, by its name. The first group is what lures use: nobody sends these
# to a visitor who expects a document.
_LURES = {
    **dict.fromkeys((".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta"), "script"),
    **dict.fromkeys((".lnk", ".url", ".pif"), "shortcut"),
    **dict.fromkeys((".scr", ".com", ".cpl", ".chm", ".xll"), "program"),
    **dict.fromkeys((".search-ms", ".library-ms", ".settingcontent-ms"), "shortcut"),
    **dict.fromkeys((".iso", ".img", ".vhd", ".vhdx"), "disk image"),
}
_PROGRAMS = {
    **dict.fromkeys((".exe", ".dll", ".jar", ".apk", ".dmg", ".pkg"), "program"),
    **dict.fromkeys((".msi", ".msix", ".appx", ".msixbundle", ".appinstaller"), "installer"),
    **dict.fromkeys((".bat", ".cmd", ".ps1", ".reg", ".sh", ".command"), "script"),
}
RUNNABLE = _LURES | _PROGRAMS

_ZIPPED_OFFICE = frozenset({
    ".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".ppsm", ".ppsx",
})
_OLD_OFFICE = frozenset({".doc", ".xls", ".ppt", ".dot", ".xlt"})
_ARCHIVES = frozenset({".zip", ".rar", ".7z", ".cab", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".ace"})
_TEXTS = frozenset({".txt", ".csv", ".tsv", ".json", ".xml", ".log", ".md"})
_DATA = _TEXTS - {".txt"}  # "de.json.js" is a normal name for a program's file
_MEDIA = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".heic",
    ".mp3", ".mp4", ".m4a", ".mov", ".wav", ".webm", ".ogg", ".woff", ".woff2", ".ttf",
})
_DOCUMENTS = frozenset({".pdf", ".rtf", *_ZIPPED_OFFICE, *_OLD_OFFICE, *_MEDIA, *_TEXTS})

# Files that show that an archive holds source code. There, a script is nothing special.
_SOURCE = re.compile(
    r"(?:^|/)(?:package\.json|makefile|license|readme[^/]*|[^/]+\.(?:css|ts|tsx|jsx|py|php|map|md|c"
    r"|h|cs|java|go|rs|html?))$",
    re.IGNORECASE,
)

# Names of papers that people open without thinking
_PAPER = re.compile(
    r"(?:^|[^a-z])(?:invoices?|pay ?slips?|pay ?stubs?|receipts?|statements?|remittances?"
    r"|vouchers?|quotations?|contracts?|agreements?|resume|cv|purchase ?orders?|shipments?"
    r"|shipping|waybills?|salary|bonus|tax|w-?2|1099|invitations?|rechnung|mahnung|faktura"
    r"|factura|facture|fattura|bewerbung|lebenslauf|e-?statements?)(?![a-z])",
    re.IGNORECASE,
)
_MAYBE_PAPER = re.compile(
    r"(?:^|[^a-z])(?:documents?|docs?|scans?|scanned|orders?|reports?|forms?|payments?|bills?"
    r"|files?|fax|po)(?![a-z])",
    re.IGNORECASE,
)
# "invoice-generator.js" is a tool, not an invoice
_TOOL = re.compile(
    r"generator|creator|manager|maker|parser|builder|template|plugin|module|util|config|test"
    r"|export|import|convert|viewer|reader|printer|install|setup|controller|service|helper"
    r"|\bmin\b|\blib\b|\bapp\b|client|merge|software",
    re.IGNORECASE,
)
_NUMBER = re.compile(r"\d{3}")

_REMOTE_PATH = re.compile(
    r"^(?:file:)?[\\/]{2,}[\w.-]+(?:@\w+)*[\\/]|^search(?:-ms)?:", re.IGNORECASE,
)


@dataclass
class _Budget:
    """What a look into one file may cost. The archives in it share it, on all levels."""

    size: int = 50 * 1024 * 1024  # unpacked
    members: int = 100  # that are looked into. The names of all are read.
    until: float = field(default_factory=lambda: time.monotonic() + 20)

    def unpack(self, archive: zipfile.ZipFile, member: zipfile.ZipInfo, limit: int) -> bytes | None:
        """Return the start of a file in an archive, or None if it can't be read or is too much."""
        if (
            self.members < 1 or self.size < 1 or time.monotonic() > self.until
            or member.flag_bits & 1
            # Python limits the output of these two only
            or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
        ):
            return None
        self.members -= 1
        with archive.open(member) as packed:
            data = packed.read(min(limit, self.size))
        self.size -= len(data)
        return data


@dataclass
class Look:
    """What a file turned out to be."""

    kind: str = "file"
    names: list[str] = field(default_factory=list)  # files in it
    links: list[str] = field(default_factory=list)  # where it leads
    danger: str = ""  # what in it can run something, such as "the script a.js"
    # The same, if there is no harmless reason for it: "Invoice.js, a script named like a document"
    trap: str = ""
    locked: bool = False  # it needs a password
    source: bool = False  # an archive with source code
    pages: int = 0  # of a PDF, 0 = not known
    harmless: bool = False  # SOC Box read all of it, and nothing in it can run


def suffix(name: str) -> str:
    """Return the ending in lower case (such as ".exe"), or ""."""
    # Windows ignores spaces and dots at the end of a name.
    return PurePosixPath(name.replace("\\", "/").rstrip(" .")).suffix.lower()


def disguise(name: str) -> str:
    """Say how a file that runs something is named like a document, or return ""."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    ending = suffix(base)
    kind = RUNNABLE.get(ending)
    if not kind:
        return ""
    stem = base.rstrip(" .")[:-len(ending)]
    article = "an" if kind == "installer" else "a"
    # U+202E turns the text around: "Invoice[U+202E]fdp.exe" reads as "Invoiceexe.pdf".
    if "\u202e" in base or re.search(r"\s{8}", stem):
        return f"{base}, {article} {kind} that hides its real ending"
    if suffix(stem) in _DOCUMENTS and suffix(stem) not in _DATA:
        return f"{base}, {article} {kind} that is named like a document"
    if _TOOL.search(stem):
        return ""
    paper, number = _PAPER.search(stem), _NUMBER.search(stem)
    if ending in _LURES and (paper or (_MAYBE_PAPER.search(stem) and number)) or (
        kind == "program" and paper and number
    ):
        return f"{base}, {article} {kind} that is named like a document"
    return ""


def look_into(
    file: BinaryIO, name: str, depth: int = 0, budget: _Budget | None = None,
) -> Look:
    """Read *file*, which the site calls *name*. It never raises."""
    ending = suffix(name)
    look = Look(kind=RUNNABLE.get(ending, "file"))
    if ending in RUNNABLE:
        look.danger = f"the {look.kind} {name}"
        look.trap = disguise(name)
    try:
        file.seek(0)
        _read(file, name, ending, look, depth, budget or _Budget())
    except Exception as exc:  # hostile files break parsers in every possible way
        logger.debug("Could not read %r: %s", name, exc)
        look.harmless = False
    return look


def _read(
    file: BinaryIO, name: str, ending: str, look: Look, depth: int, budget: _Budget,
) -> None:
    start = file.read(4096)
    file.seek(0)
    if start.startswith(b"MZ"):
        look.kind = look.kind if ending in RUNNABLE else "program"
        look.danger = f"the {look.kind} {name}"
        if ending in _DOCUMENTS:
            look.trap = f"{name}, a program that is named like a document"
    elif start.startswith(b"PK\x03\x04") and ending not in _PROGRAMS:
        _read_zip(file, name, ending, look, depth, budget)
    elif b"%PDF-" in start[:1024]:
        look.kind = "PDF"
        whole = _read_pdf(file.read(_MAX_READ), look) and file.read(1) == b""
        look.harmless = whole and not look.danger and not look.locked
    elif start.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        _read_shortcut(file.read(1024 * 1024), name, look)
    elif ending == ".url":
        _read_url_file(file.read(64 * 1024), name, look)
    elif start.startswith(b"\xd0\xcf\x11\xe0") and ending not in RUNNABLE:
        look.kind = "Office document"
        if "_VBA_PROJECT".encode("utf-16-le") in file.read(_MAX_READ):
            look.danger = f"macros in {name}"
    elif start.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d") or ending == ".one":
        look.kind = "OneNote notebook"
        _read_notebook(file.read(_MAX_READ), look)
    elif ending in (".iso", ".img") or start.startswith((b"conectix", b"vhdxfile")):
        look.kind = "disk image"
        look.danger = look.danger or f"the disk image {name}"
        _read_image(file.read(_MAX_MEMBER), look)
    elif ending in (".html", ".htm", ".xhtml", ".shtml", ".svg"):
        _read_web_file(file.read(3 * 1024 * 1024).decode("utf-8", "replace"), name, ending, look)
    elif ending in _ARCHIVES or start.startswith((b"Rar!", b"7z\xbc\xaf", b"MSCF")):
        look.kind = "archive"
    elif ending in _TEXTS:
        look.kind = "text"
        look.harmless = b"\x00" not in start
    elif ending in _MEDIA:
        look.kind = "media file"
        look.harmless = not start.lstrip().startswith((b"<", b"#!"))


def _read_zip(
    file: BinaryIO, name: str, ending: str, look: Look, depth: int, budget: _Budget,
) -> None:
    office = ending in _ZIPPED_OFFICE
    look.kind = "Office document" if office else "archive"
    try:
        archive = zipfile.ZipFile(file) if _short_directory(file) else None
    except zipfile.BadZipFile:
        archive = None
    if archive is None:
        file.seek(0)
        _read_broken_zip(file.read(_MAX_READ), look)
        return
    with archive:
        members = [m for m in archive.infolist() if not m.is_dir()]
        names = [m.filename[:255] for m in members]
        if office or any(n in ("word/document.xml", "xl/workbook.xml", "ppt/presentation.xml")
                         for n in names):
            look.kind = "Office document"
            _read_office(archive, members, name, look, budget)
            return
        look.names = names[:_MAX_NAMES]
        look.locked = any(m.flag_bits & 1 for m in members)
        look.source = any(_SOURCE.search(n) for n in names)
        safe = 0
        # The dangerous names come first, so that padding can't push them out.
        members.sort(key=lambda m: (suffix(m.filename) not in RUNNABLE,
                                    suffix(m.filename) not in _ARCHIVES))
        for member in members:
            inner = member.filename[:255]
            kind = RUNNABLE.get(suffix(inner), "")
            ordinary = look.source and suffix(inner) in (".js", ".sh")
            if kind and not ordinary:
                look.danger = look.danger or f"the {kind} {inner}"
                look.trap = look.trap or disguise(inner)
            data = budget.unpack(archive, member, _MAX_MEMBER) if depth < 2 else None
            if data is None:
                continue
            inside = look_into(io.BytesIO(data), inner, depth + 1, budget)
            look.links += inside.links[:_MAX_LINKS - len(look.links)]
            look.names += [f"{inner} > {n}" for n in inside.names][:_MAX_NAMES - len(look.names)]
            look.locked = look.locked or inside.locked
            if not ordinary:
                look.danger = look.danger or inside.danger
                look.trap = look.trap or inside.trap
            safe += inside.harmless and len(data) == member.file_size
        look.harmless = bool(members) and safe == len(members)


def _short_directory(file: BinaryIO) -> bool:
    """Is the list of names short enough to read? Python would load any length of it."""
    size = file.seek(0, io.SEEK_END)
    file.seek(max(0, size - 65_557))
    tail = file.read()
    file.seek(0)
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or tail[max(0, end - 20):end].startswith(b"PK\x06\x07"):  # ZIP64
        return False
    return int.from_bytes(tail[end + 12:end + 16], "little") <= _MAX_DIRECTORY


def _read_broken_zip(data: bytes, look: Look) -> None:
    """Find the names of runnable files in a ZIP that has no usable list of names."""
    for start in itertools.islice(re.finditer(rb"PK\x03\x04", data), 1000):
        if len(look.names) >= _MAX_NAMES:
            break
        header = data[start.end():start.end() + 300].decode("latin-1")
        for name in re.findall(r"[\w .()/-]{1,200}\.[a-z0-9]{2,4}", header, re.ASCII | re.I)[:1]:
            look.names.append(name)
            if suffix(name) in RUNNABLE:
                look.danger = look.danger or f"the {RUNNABLE[suffix(name)]} {name}"
                look.trap = look.trap or disguise(name)


def _read_office(
    archive: zipfile.ZipFile, members: list[zipfile.ZipInfo], name: str, look: Look,
    budget: _Budget,
) -> None:
    if any(m.filename.lower().endswith("vbaproject.bin") for m in members):
        look.danger = f"macros in {name}"
    for member in [m for m in members if m.filename.endswith(".rels")][:_MAX_PARTS]:
        text = (budget.unpack(archive, member, _MAX_STREAM) or b"").decode("utf-8", "replace")
        for tag in re.findall(r"<Relationship\s[^<>]{1,4000}", text)[:_MAX_NAMES]:
            target = re.search(r'\bTarget="([^"]{1,2000})"', tag)
            if not target or 'TargetMode="External"' not in tag:
                continue
            if re.search(r"/(?:attachedTemplate|oleObject|frame)\"", tag):
                look.danger = look.danger or f"a part that {name} loads from {target[1][:200]}"
            _add_link(look, target[1])
    look.harmless = not look.danger


# A string in brackets, with \) inside, or in hex
_PDF_LINK = re.compile(rb"/URI\s{0,20}(?:\(((?:[^()\\]|\\.){1,2000})\)|<([0-9A-Fa-f\s]{2,4000})>)",
                       re.DOTALL)
_PDF_NAME = re.compile(rb"/U?F\s{0,20}\(((?:[^()\\]|\\.){1,255})\)", re.DOTALL)


def _read_pdf(data: bytes, look: Look) -> bool:
    """Read the links and actions of a PDF. Return False if some part is only junk."""
    look.locked = b"/Encrypt" in data
    parts, unpacked, position = [data], 0, 0
    marks, whole = 0, True
    for _ in range(_MAX_STREAMS):
        position = data.find(b"stream", position)
        if position < 0 or unpacked > _MAX_UNPACKED:
            break
        before = data[max(0, position - 500):position]
        position += len(b"stream")
        # Pictures and fonts are in the same format, but hold no links.
        dictionary = before[before.rfind(b" obj") + 1:]
        if before.endswith(b"end") or b"FlateDecode" not in dictionary or (
            b"/Image" in dictionary or b"/Length1" in dictionary
        ):
            continue
        try:
            start = position + len(data[position:position + 2]) - len(
                data[position:position + 2].lstrip(b"\r\n"))
            parts.append(zlib.decompressobj().decompress(data[start:start + _MAX_STREAM],
                                                         _MAX_STREAM))
            unpacked += len(parts[-1])
        except zlib.error:
            continue
    for part in parts:
        look.pages += len(re.findall(rb"/Type\s{0,5}/Page(?![a-zA-Z])", part))
        if re.search(rb"/S\s{0,5}/Launch(?![a-zA-Z])", part):
            look.danger = "an action that starts a program"
        marks += sum(part.count(mark) for mark in (b"/URI", b"/F", b"/UF"))
        if marks > _MAX_MARKS:
            whole = False
            continue
        for match in itertools.islice(_PDF_LINK.finditer(part), _MAX_PDF_LINKS):
            text, code = match[1] or b"", match[2]
            if code:
                digits = re.sub(rb"\s", b"", code)
                text = bytes.fromhex(digits[:len(digits) // 2 * 2].decode())
            _add_link(look, re.sub(rb"\\(.)", rb"\1", text, flags=re.DOTALL).decode("latin-1"))
        for match in itertools.islice(_PDF_NAME.finditer(part), _MAX_NAMES):
            attached = match[1].decode("latin-1")
            if suffix(attached) in RUNNABLE:
                look.danger = look.danger or f"the attached {RUNNABLE[suffix(attached)]} {attached}"
    return whole


def _read_shortcut(data: bytes, name: str, look: Look) -> None:
    """Read the target of a Windows shortcut. Its texts are UTF-16 or plain."""
    look.kind = "shortcut"
    look.danger = f"the shortcut {name}"
    for text in (data.decode("latin-1"), data.decode("utf-16-le", "replace"),
                 data[1:].decode("utf-16-le", "replace")):
        words = " ".join(re.findall(r"[\x20-\x7e]{4,2000}", text))
        # The path of the program and its arguments are two texts.
        if runs_command(words) or hides(words) or _starts_program(words):
            look.trap = look.trap or f"{name}, a shortcut that starts a command"
        for link in re.findall(r"https?://[^\s\"'<>|]{4,500}", words)[:_MAX_LINKS]:
            _add_link(look, link)


_STARTS = re.compile(
    r"(powershell|mshta|wscript|cscript|rundll32|cmd)\.exe"
    r"|https?://|\\\\[\w.-]{1,200}\\|-enc|/c ", re.IGNORECASE,
)


def _starts_program(words: str) -> bool:
    """Does an address or a command follow soon after the name of a program that runs it?"""
    program = -5000
    for match in _STARTS.finditer(words):
        if match[1]:
            program = match.end()
        elif match.start() - program <= 2000:
            return True
    return False


def _read_url_file(data: bytes, name: str, look: Look) -> None:
    target = re.search(
        r"^[ \t]{0,20}URL[ \t]{0,20}=[ \t]{0,20}(\S.{0,1000})", data.decode("utf-8", "replace"),
        re.IGNORECASE | re.MULTILINE,
    )
    if target:
        address = target[1].strip()
        _add_link(look, address)
        if _REMOTE_PATH.match(address):
            look.trap = look.trap or f"{name}, a shortcut to a file on another computer"


# ".hta" and the like in UTF-16
_NOTEBOOK_FILE = re.compile(
    rb"\.\0(?:%b)(?![a-z0-9])" % b"|".join(
        re.escape(ending[1:].encode("utf-16-le")) for ending in sorted(RUNNABLE)
    ), re.IGNORECASE,
)


def _read_notebook(data: bytes, look: Look) -> None:
    look.danger = ""
    if data.count(b".\0") > _MAX_MARKS:
        return
    for end in itertools.islice(_NOTEBOOK_FILE.finditer(data), 1000):
        before = data[max(0, end.start() - 160):end.start()]
        text = before[len(before) % 2:].decode("utf-16-le", "replace")
        stem = re.search(r"[\w -]{1,80}\Z", text, re.ASCII)
        if stem and len(look.names) < _MAX_NAMES:
            name = stem[0] + end[0].decode("utf-16-le")
            look.names.append(name)
            look.danger = look.danger or f"the attached {RUNNABLE[suffix(name)]} {name}"


def _read_image(data: bytes, look: Look) -> None:
    """Find the names in a disk image. They stand near its start, plain and in UTF-16."""
    found = []
    for end in itertools.islice(re.finditer(rb"\x00?;\x00?1", data), 1000):
        before = data[max(0, end.start() - 200):end.start()]
        if end[0].startswith(b"\x00"):
            before = before.replace(b"\x00", b"")
        found += re.findall(rb"[\w .-]{1,100}\.\w{2,4}\Z", before[-105:])
    for name in dict.fromkeys(n.decode("latin-1").strip() for n in found):
        if len(look.names) < _MAX_NAMES:
            look.names.append(name)
        look.trap = look.trap or disguise(name)


def _read_web_file(text: str, name: str, ending: str, look: Look) -> None:
    """Judge an HTML or SVG file that arrives as a download, not as a page."""
    look.kind = "picture" if ending == ".svg" else "web page"
    script = re.search(r"<script|<foreignobject|\bon(?:load|error|click|begin)\s*=", text,
                       re.IGNORECASE)
    if re.search(r"createObjectURL|msSaveOrOpenBlob", text) and re.search(
        r"\batob\b|fromCharCode|charCodeAt|Uint8Array", text,
    ):
        look.danger = f"a script in {name} that builds another file"
    elif re.search(r"<input[^<>]{0,500}type\s*=\s*[\"']?password", text, re.IGNORECASE):
        look.danger = f"a password form in {name}"
    elif ending == ".svg" and script:
        look.danger = f"a script in the picture {name}"
    else:
        look.harmless = not script
    for link in re.findall(r"\bhref\s*=\s*[\"'](https?://[^\"'\s<>]{4,1000})", text)[:_MAX_LINKS]:
        _add_link(look, link)


def _add_link(look: Look, link: str) -> None:
    link = link.strip()[:1000]
    if link and link not in look.links and len(look.links) < _MAX_LINKS:
        look.links.append(link)
