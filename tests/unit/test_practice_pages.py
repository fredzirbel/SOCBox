"""The practice pages themselves: the score card is only worth something if they are sound."""

import re

from tests.practice.pages import EXTRA, PAGES
from tests.practice.run import grade


def test_every_page_has_a_type_and_an_expected_answer():
    for page in PAGES.values():
        assert page["want"] in {"malicious", "flag", "clean"}
        assert bool(page["type"]) != (page["want"] == "clean") or (
            page["name"][:3] in ("m12", "s04")  # either type is right
        )


def test_pages_only_point_to_practice_hosts():
    known = {p["host"] for p in PAGES.values()} | set(EXTRA)
    for page in PAGES.values():
        for host in re.findall(r"https?://([a-z0-9.-]+\.[a-z]+)", str(page.get("page"))):
            assert host in known, f"{page['name']} points to {host}"


def test_grading():
    assert grade("malicious", "Malicious") == "right"
    assert grade("malicious", "Uncertain") == "look"
    assert grade("flag", "Uncertain") == "right"
    assert grade("malicious", "Could Not Check") == "missed"
    assert grade("clean", "Malicious") == "false alarm"
    assert grade("clean", "Nothing Found") == "right"
