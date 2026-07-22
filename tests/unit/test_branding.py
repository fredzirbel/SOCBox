"""Checks for SOC Box's own logo and favicon."""

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "src" / "socbox" / "web"


def test_page_uses_only_socbox_images_that_exist() -> None:
    page = (WEB / "templates" / "base.html").read_text(encoding="utf-8")
    images = set(re.findall(r"/static/img/([\w.-]+)", page))

    assert images == {"socbox-mark.svg", "socbox-favicon.svg"}
    for name in images:
        assert (WEB / "static" / "img" / name).is_file()
