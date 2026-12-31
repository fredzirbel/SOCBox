"""Scan the pages of the Practice page's cases, and save what SOC Box says about them.

    python -m tests.practice.save_cases                 # all cases, about a minute
    python -m tests.practice.save_cases bonus-file      # only this one

Run it after a change to the detectors or the scoring, then read the texts in
src/socbox/web/practice_cases/cases.yaml again: they say what SOC Box found.
It runs offline, like tests.practice.run.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
from pathlib import Path

import tldextract.tldextract

import socbox
from tests.practice import run, server
from tests.practice.case_pages import CASES, EXTRA

_WEB = Path(socbox.__file__).parent / "web"
_WIDTH, _HEIGHT = 1000, 760  # of a saved picture

# A browser is here anyway, and it can write WebP.
_SHRINK = """async ([data, width, height]) => {
    const image = new Image();
    image.src = 'data:image/png;base64,' + data;
    await image.decode();
    const scale = width / image.width, canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = Math.min(height, Math.round(image.height * scale));
    const pen = canvas.getContext('2d');
    pen.imageSmoothingQuality = 'high';
    pen.drawImage(image, 0, 0, width, image.height * scale);
    return canvas.toDataURL('image/webp', 0.8).split(',')[1];
}"""


def _use_case_pages() -> None:
    """Let the practice server play the pages of the cases."""
    run.PAGES.clear()
    run.PAGES.update(CASES)
    server.BY_HOST.clear()
    for page in CASES.values():
        server.BY_HOST[page["host"]].append(page)
    server.EXTRA.clear()
    server.EXTRA.update(EXTRA)
    server.HOSTS[:] = sorted(set(server.BY_HOST) | set(EXTRA))
    # .example is on no list of endings, so its names would have no registered domain.
    tldextract.tldextract.TLD_EXTRACTOR = tldextract.TLDExtract(
        suffix_list_urls=(), extra_suffixes=("example",))


def _keep_plain_pictures() -> None:
    """Take each picture twice: SOC Box's red marks on a page would give the answer away."""
    from socbox import screenshot, visit

    marked = visit.take_screenshot

    def both(page, path, redirected_from=""):
        marks, screenshot._MARKS = screenshot._MARKS, "() => {}"
        try:
            marked(page, path.with_suffix(".plain.png"), redirected_from)
        finally:
            screenshot._MARKS = marks
        return marked(page, path, redirected_from)

    visit.take_screenshot = both


def _save_pictures(case: str, screens: list[dict], folder: Path) -> None:
    """Save the pictures as small WebP files, and put their new names into *screens*."""
    from socbox.scanner import _get_browser

    target = _WEB / "static" / "practice"
    target.mkdir(exist_ok=True)
    for old in target.glob(f"{case}-*.webp"):
        old.unlink()
    page = _get_browser(interactive=False)[1].new_page()
    for number, screen in enumerate(screens, 1):
        source = folder / screen["filename"]
        for file, name in ((source, f"{case}-{number}.webp"),
                           (source.with_suffix(".plain.png"), f"{case}-{number}-plain.webp")):
            data = base64.b64encode(file.read_bytes()).decode()
            small = page.evaluate(_SHRINK, [data, _WIDTH, _HEIGHT])
            (target / name).write_bytes(base64.b64decode(small))
        screen["filename"] = f"{case}-{number}.webp"
    page.close()


def main() -> None:
    chosen = sys.argv[1:] or [name for name in CASES if " " not in name]
    _use_case_pages()
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        run.go_offline(folder)
        _keep_plain_pictures()
        from socbox.scanner import scan_url
        from socbox.web.app import _serialize_scan

        for case in chosen:
            page = CASES[case]
            report = scan_url(f"https://{page['host']}{page['path']}", run.practice_config(),
                              screenshot_dir=name)
            _save_pictures(case, report.screens, folder)
            report.screenshot_path = ""
            entry = {"scan_id": case, "domain": "", "ip": "", "report": report}
            (_WEB / "practice_cases" / f"{case}.json").write_text(
                json.dumps(_serialize_scan(entry), indent=1) + "\n", encoding="utf-8")
            print(f"{case:<18} {report.risk_category.value:<24} {report.overall_score:5.1f}  "
                  f"{report.recommendation}", flush=True)
    os._exit(0)  # the browser belongs to this thread, and nothing else is left to do


if __name__ == "__main__":
    main()
