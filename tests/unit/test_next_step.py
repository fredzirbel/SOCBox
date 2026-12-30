"""What the visit presses. A link from an alert must never act for a real person."""

from __future__ import annotations

import pytest

from socbox.visit import _NEXT_STEP, _STEP_PATTERNS

LOGIN = "<input type=email name=u><input type=password name=p>"
NEW = LOGIN + "<input type=password name=p2>"

LEFT_ALONE = {
    "the form's address": """<h1>Hi</h1><form action=/api/unsubscribe><button>Continue</button>
        </form>""",
    "the button's address": """<h1>Hi</h1><form><button formaction=/x/opt-out>Continue</button>
        </form>""",
    "the script": "<h1>Hi</h1><button onclick='optOut(5)'>Continue</button>",
    "a hidden field": """<h1>Hi</h1><form><input type=hidden name=do value=approve_leave>
        <button>Continue</button></form>""",
    "the heading": "<h1>Delete your account?</h1><button onclick=go()>Yes, continue</button>",
    "the title": "<title>Cancel your subscription</title><button onclick=go()>Continue</button>",
    "the text next to it": """<p>Do you want to delete your account?</p>
        <button onclick=go()>Continue</button><button>Back</button>""",
    "the link": "<h1>Invoice 4711</h1><a href=/approvals/4711/ok>Proceed</a>",
    "an amount": "<h1>Transfer 500 EUR to Bob</h1><button>Proceed</button>",
    "a team": "<h1>Join Acme on Workspace</h1><button>Continue</button>",
    "a message": """<h1>Contact</h1><form><input type=email name=e><textarea></textarea>
        <button>Submit</button></form>""",
    "a card": """<h1>Checkout</h1><form><input type=email><input autocomplete=cc-number>
        <button>Continue</button></form>""",
    "a new account": f"<h1>Create your account</h1><form>{NEW}<button>Continue</button></form>",
    "a new account with one password": f"""<h1>Welcome</h1><form action=/users/signUp>{LOGIN}
        <button>Continue</button></form>""",
    "a new password": """<h1>Accept your invitation</h1><form><label>Choose a password
        <input type=password></label><button>Continue</button></form>""",
    "a reply": "<h1>Party</h1><form action=/rsvp><input type=email><button>OK</button></form>",
}
SIGN_INS = {
    "approve": f"""<h1>Approve the document</h1><form action=/approve>{LOGIN}
        <button>Sign in</button></form>""",
    "accept": f"""<title>Accept shared file</title><form action=/accept.php>{LOGIN}
        <button>Accept and continue</button></form>""",
    "without a form": f"<h1>Sign in</h1>{LOGIN}<button onclick=send()>Next</button>",
    "next to a form for a new account": f"""<form action=/register>{NEW}<button>Sign up</button>
        </form><form action=/login>{LOGIN}<button>Sign in</button></form>""",
}
LURES = {
    "an order": "<h1>Purchase Order 4711</h1><a href=/v>Continue</a>",
    "a view button": "<h1>Please approve invoice</h1><a href=/d>Review document</a>",
    "a meeting": "<h1>Join the meeting</h1><button onclick=go()>Continue</button>",
    "small print": """<h1>Secure file</h1><button onclick=go()>Continue</button>
        <p>By clicking you accept the terms. We use cookies, you can reject them.</p>""",
    "a copied command": """<h1>Robot check</h1><button onclick="navigator.clipboard.writeText(
        'powershell Remove-Item x')">Verify</button>""",
    "hidden text": """<h1>File</h1><p hidden>Delete this file?</p><a href=/d>Continue</a>""",
}


@pytest.fixture(scope="module")
def step(chrome):
    page = chrome.new_page()

    def find(html: str) -> str:
        page.set_content(html)
        return page.evaluate(
            f"args => ({_NEXT_STEP})(args)?.kind || ''", [_STEP_PATTERNS, []],
        )

    yield find
    page.close()


@pytest.mark.parametrize("html", LEFT_ALONE.values(), ids=LEFT_ALONE)
def test_nothing_is_pressed_that_acts_for_somebody(step, html) -> None:
    assert step(html) == ""


@pytest.mark.parametrize("html", SIGN_INS.values(), ids=SIGN_INS)
def test_a_fake_sign_in_gets_the_made_up_account_whatever_it_is_called(step, html) -> None:
    assert step(html) == "password"


def test_a_sign_in_that_starts_with_the_email(step) -> None:
    assert step("""<h1>Sign in or create account</h1><form action=/ap/signin><input type=email>
        <button>Continue</button><p>You agree to the conditions.</p></form>""") == "email"


@pytest.mark.parametrize("html", LURES.values(), ids=LURES)
def test_lures_are_still_followed(step, html) -> None:
    assert step(html) == "click"
