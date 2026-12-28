"""The banner with the address on every screenshot."""

from __future__ import annotations

import os

import pytest
from playwright.sync_api import sync_playwright

from socbox.screenshot import _annotate_suspicious_elements, _inject_url_banner

STRICT = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"require-trusted-types-for 'script'\"><p>Page</p>"
)


@pytest.mark.parametrize("html", ["<p>Page</p>", STRICT])
def test_the_banner_shows_any_address_as_text(html) -> None:
    address = "https://demo.test/`${document.title='owned'}`<b>x</b>'\\"
    path = os.environ.get("SOCBOX_TEST_BROWSER")
    with sync_playwright() as pw:
        try:
            shown = pw.chromium.launch(
                **({"executable_path": path} if path else {"channel": "chrome"}),
            )
        except Exception as exc:
            pytest.skip(f"no browser here: {exc}")
        page = shown.new_page()
        page.set_content(html)
        _inject_url_banner(page, address, "https://short.test/a")
        text = page.inner_text("#socbox-url-banner")
        assert address in text
        assert "Redirected from: https://short.test/a" in text
        assert page.title() == ""
        assert page.locator("#socbox-url-banner b").count() == 0
        shown.close()


def test_a_site_without_eval_still_gets_a_picture() -> None:
    class _Page:
        def evaluate(self, *args):
            raise RuntimeError("eval is disabled")

    _inject_url_banner(_Page(), "https://a.test/", "https://a.test/")
    assert _annotate_suspicious_elements(_Page()) == 0
