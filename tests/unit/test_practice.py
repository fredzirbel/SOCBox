"""The Practice page: every case is complete, and doesn't tell its answer too early."""

from __future__ import annotations

from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

import socbox.web.app as app_module
import socbox.web.auth as auth
from socbox.web import practice

STATIC = Path(practice.__file__).parent / "static" / "practice"
CASES = practice.cases()
each_case = pytest.mark.parametrize("case", CASES.values(), ids=list(CASES))


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(auth._cfg, "auth", {"mode": "disabled", "service_tokens": [], "oidc": {}})
    return TestClient(app_module.app)


def visible(html: str) -> str:
    """Return the text that is on the page before the learner has answered."""
    page = BeautifulSoup(html, "html.parser")
    for hidden in page.select("[hidden], script, header"):
        hidden.decompose()
    return " ".join(page.main.get_text(" ").split())


def test_the_cases_are_a_good_mix() -> None:
    verdicts = [case["verdict"] for case in CASES.values()]
    assert len(verdicts) == 12
    assert set(verdicts) == set(practice.VERDICTS)
    assert verdicts.count("Harmless") >= 4
    places = [next(i for i, a in enumerate(case["actions"]) if a.get("best"))
              for case in CASES.values()]
    assert max(map(places.count, range(4))) <= 4  # nobody can guess it from the position


@each_case
def test_a_case_is_complete(case) -> None:
    assert case["verdict"] in practice.VERDICTS
    assert len(case["actions"]) == 4
    assert [a["best"] for a in case["actions"] if "best" in a] == [True]
    assert all(a["text"] and a["why"] for a in case["actions"])
    assert len(case["clues"]) >= 4
    assert all(c["mark"] in practice.MARKS and c["why"] and c["from"] for c in case["clues"])
    # Without proof there is no attack, and with proof there is no open question.
    proof = any(c["mark"] == "proof" for c in case["clues"])
    assert proof or case["verdict"] != "Malicious"
    assert not proof or case["verdict"] in ("Malicious", "Harmless")
    assert 3 <= case["explanation"].count(". ") + 1 <= 5


@each_case
def test_the_text_fits_what_soc_box_said(case) -> None:
    assert case["entry"]["report"].risk_category.value == case["socbox"]["verdict"]


@each_case
def test_the_pictures_exist(case) -> None:
    screens = case["entry"]["report"].screens
    assert screens
    for screen in screens:
        file = STATIC / screen["filename"]
        assert file.is_file() and file.with_name(f"{file.stem}-plain.webp").is_file()


def test_the_pictures_are_small() -> None:
    assert sum(file.stat().st_size for file in STATIC.iterdir()) < 1_500_000


@each_case
def test_nothing_gives_the_answer_away(client, case) -> None:
    html = client.get(f"/practice/{case['id']}").text
    text = visible(html)
    page = BeautifulSoup(html, "html.parser")
    secrets = [case["explanation"], case["socbox"]["text"],
               *(a["why"] for a in case["actions"]), *(c["why"] for c in case["clues"])]
    everything = " ".join(page.get_text(" ").split())
    for secret in secrets:
        assert " ".join(secret.split()) in everything
        assert " ".join(secret.split()) not in text
    assert "Best" not in text and "score" not in text
    assert not any("SOC Box" in a["text"] for a in case["actions"])
    # The verdicts are only there to choose from, and nothing is chosen, red or green.
    assert text.count("Malicious") == text.count("Harmless") == text.count("Uncertain") == 1
    assert not page.select("main :checked, main [checked]")
    assert not [el for el in page.select(".bad, .unsure, .fine") if not el.find_parent(hidden=True)]
    # SOC Box's red marks are only in the other picture.
    assert all(i["src"].endswith("-plain.webp") for i in page.select("main img"))


def test_the_list(client) -> None:
    html = client.get("/practice").text
    for case in CASES.values():
        assert f'href="/practice/{case["id"]}"' in html
    text = visible(html)
    assert not any(word in text for word in ("Malicious", "Harmless", "done"))
    current = BeautifulSoup(html, "html.parser").select("[aria-current]")
    assert [link.text for link in current] == ["Practice"]


@each_case
def test_the_report_is_only_for_reading(client, case) -> None:
    response = client.get(f"/practice/{case['id']}/report")
    assert response.status_code == 200
    page = BeautifulSoup(response.text, "html.parser")
    assert case["socbox"]["verdict"] in page.h1.text
    assert not page.select("main form, main input, [data-disposition]")
    assert page.select_one("#escalation-text").has_attr("readonly")
    assert case["alert"]["user"] in page.select_one("#escalation-text").text
    assert "report.js" not in response.text
    for picture in page.select("#screens img"):
        assert client.get(picture["src"]).status_code == 200


def test_an_unknown_case(client) -> None:
    assert client.get("/practice/nope").status_code == 404
    assert client.get("/practice/nope/report").status_code == 404


def test_the_home_page_leads_to_an_example(client) -> None:
    page = BeautifulSoup(client.get("/").text, "html.parser")
    link = next(a["href"] for a in page.select("main a") if a.text == "See an example report")
    assert client.get(link).status_code == 200


def test_answering_a_case(chrome, client) -> None:
    def answer(route) -> None:
        file = client.get(route.request.url.replace("http://socbox.test", ""))
        route.fulfill(status=file.status_code, content_type=file.headers["content-type"],
                      body=file.content)

    page = chrome.new_page()
    page.route("**/*", answer)
    page.goto("http://socbox.test/practice/staff-login")
    page.click("#compare")
    assert page.locator("#result").is_hidden()  # nothing is chosen yet

    page.locator(".clue label", has_text="Hint").first.click()
    page.locator(".seg label", has_text="Harmless").click()
    page.locator(".pick label").last.click()
    page.click("#compare")
    assert page.locator("#result").is_visible()
    assert page.evaluate("document.activeElement.id") == "result-title"
    assert page.locator("#your-verdict").text_content() == "Harmless"
    assert "1 of 5 clues, 1 of them" in page.locator("#marks").text_content()

    page.click("#again")
    assert page.locator(".answer:visible").count() == 0
    page.goto("http://socbox.test/practice")
    assert page.locator("[data-done]:visible").count() == 1
    page.close()
