"""The banner with the address on every screenshot."""

from __future__ import annotations

import pytest

from socbox.screenshot import _decorate, take_screenshot

STRICT = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"require-trusted-types-for 'script'\"><p>Page</p>"
)


@pytest.mark.parametrize("html", ["<p>Page</p>", STRICT])
def test_the_banner_shows_any_address_as_text(html, chrome) -> None:
    address = "https://demo.test/`${document.title='owned'}`<b>x</b>'\\"
    page = chrome.new_page()
    page.set_content(html + "<input type=password>")
    _decorate(page, address, "https://short.test/a")
    text = page.inner_text("#socbox-url-banner")
    assert address in text
    assert "Redirected from: https://short.test/a" in text
    assert page.title() == ""
    assert page.locator("#socbox-url-banner b").count() == 0
    assert "PASSWORD FIELD" in page.inner_text("#socbox-marks")
    page.close()


def test_nothing_stays_in_the_page_after_the_picture(chrome, tmp_path) -> None:
    page = chrome.new_page()
    page.set_content("<p>Verify your account</p><input type=password>")
    assert take_screenshot(page, tmp_path / "page.png")
    assert (tmp_path / "page.png").stat().st_size > 0
    assert page.locator("[id^=socbox]").count() == 0
    page.close()


def test_a_site_without_eval_still_gets_a_picture(tmp_path) -> None:
    class _Page:
        url = "https://a.test/"

        def evaluate(self, *args):
            raise RuntimeError("eval is disabled")

        def screenshot(self, **kwargs):
            pass

    assert take_screenshot(_Page(), tmp_path / "page.png")
