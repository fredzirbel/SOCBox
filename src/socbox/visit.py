"""Open a link once, the way a visitor would, and record everything.

Phishing kits block scripts and serve many links only once. So a scan loads its
link a single time, in one browser window, and all checks read the recording: a
``Visit``. After the first screen the visit walks on like a victim would: it fills
in a made-up account or clicks the button that the page wants to be clicked.
"""

from __future__ import annotations

import base64
import functools
import logging
import re
import shutil
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlparse

import requests
from playwright.sync_api import Browser, BrowserContext, ElementHandle, Frame, Page
from playwright.sync_api import Request as BrowserRequest
from playwright.sync_api import TimeoutError as BrowserTimeout

from socbox import egress
from socbox.brands import owned_by_brand
from socbox.browser import (
    CAPTCHA_SIGNATURES,
    GATE_TEXT_LENGTH,
    BrowserProcess,
    bypass_cloudflare_warning,
    create_context,
    detect_interactive_captcha,
    hides_the_page,
    is_cloudflare_warning,
    is_waiting_room,
    launch_browser,
    simulate_human_behavior,
    wait_for_manual_captcha_solve,
    wait_in_takeover,
)
from socbox.commands import close_gaps
from socbox.screenshot import take_screenshot

logger = logging.getLogger(__name__)

EventCallback = Callable[[str, dict], None] | None

# Seconds for a whole visit, without the time that a person needs for a CAPTCHA. After
# the margin, SOC Box ends the browser: a page can block most calls to it forever.
_BUDGET = 45
_MARGIN = 15
# At the command line, a person may think about a CAPTCHA for this long.
_OPERATOR_TIME = 3600
_LOAD_TIMEOUT = 20
# A page is ready after this long without a new page, or without any request
_CALM = 3.0
_QUIET = 1.2
# Kits like to show a fake check or a loading screen for some seconds
_PATIENCE = 12

# Limits for what a hostile page can make us keep
_MAX_HTML = 3 * 1024 * 1024
_MAX_FILE = 100 * 1024 * 1024
_MAX_REQUESTS = 1000
_MAX_TEXTS = 20
_MAX_TEXT = 10_000
_MAX_BODY = 2000
_COMMENT_HOSTS = (".disqus.com",)  # nobody else can publish pages there
_MAX_FRAMES = 10
_MAX_PATH = 30

# What led to a page, see Visit.path
_REDIRECT, _SCRIPT = "Redirect", "Script redirect"

# Response headers that say something about the server behind a request
_HEADERS = re.compile(r"content-(?:type|disposition|length)|location|server|x-azure-ref"
                      r"|x-(?:ms|okta)-.*")

_BUSY = re.compile(
    r"checking your browser|verifying|please wait|just a moment|redirect|loading|preparing"
    r"|your (?:download|file)|download (?:will|should|starting)|generating|almost ready",
    re.IGNORECASE,
)

# What a lure wants to be clicked, and what sends a form with an account name on
_LURE = (
    r"\b(open|view|review|read|download|continue|proceed|verify|next|sign[ -]?in|log[ -]?in"
    r"|get started|start|copy|access|unlock|install|update|launch|show|listen|play|click here|claim"
    r"|(i'?m|i am) (not a robot|human))\b"
)
_SUBMIT = (
    r"\b(next|continue|proceed|sign[ -]?in|log[ -]?in|submit|verify|confirm|view|open"
    r"|access|unlock|download|enter|ok)\b"
)
# Words that do something for a real person. A scan never presses them.
_SIDE_EFFECT = (
    r"\b((un)?subscribe|opt[ -]?(in|out)|order|approve|accept|reject|decline|deny|pay|buy|purchase"
    r"|checkout|delete|remove|cancel|invite|rsvp|attend|donate|book|join|register|sign[ -]?up"
    r"|create (an )?account|allow|agree|send|reply|share|transfer|report)\b"
)
# The same in an address, a script or a name: /approvals/4711/ok, optOut(), id=delete-user.
# Without words that such names also use for harmless things (send, share, order, report).
_SIDE_EFFECT_TARGET = (
    r"\b((un)?subscri(be|ption)s?|opt ?(in|out)|approv(e|als?)|accept|reject(ion)?|decline|deny"
    r"|pay|buy|purchase(?! ?order)|checkout|delet(e|ion)|remov(e|al)|cancel(lation)?|rsvp|donate"
    r"|join|regist(er|ration)|sign ?up|create ?(an ?)?(account|user)|deactivate|revoke"
    r"|invite|vote)\b"
)
# The same in a sentence. It decides what "Continue" or "Yes" next to it means.
_SIDE_EFFECT_CONTEXT = (
    r"\b((un)?subscribe|opt[ -]?(in|out)|approve|accept|agree to|reject|decline|deny|delete"
    r"|remove|cancel|deactivate|close (your|my|the|this) account|withdraw|revoke|rsvp|attend"
    r"|donate|vote|register|sign[ -]?up|create (an |your |a new )?account"
    r"|join\b(?!.{0,20}\b(meeting|call|webinar|conference))"
    r"|pay (now|this|your|with|invoice|[$€£]?\d+)"
    r"|(transfer|send|release) (money|funds|(the |this |your )?payment|[$€£]?\d+)"
    r"|(confirm|place|submit|complete) (\w+ ){0,2}(order|purchase|booking|transfer|payment|report)"
    r"|report (a|an|the|this)|book (a|an|your))\b"
)
# Labels that say nothing about what happens. Others, like "View document", do.
_NEUTRAL = (
    r"\b(continue|proceed|next|verify|start(ed)?|click here|claim|update|confirm|submit|ok|yes"
    r"|enter|access|unlock)\b"
)
# Forms that make an account or set a password. All others with a password only let
# somebody in who has an account already, so the made-up one can't do anything there.
_NEW_ACCOUNT = (
    r"\b(regist(er|ration)|sign ?up|(create|open) ((an|a|my|your|new|free) )*(account|user)"
    r"|new (account|user)|join\b(?!.{0,20}\b(meeting|call|webinar|conference)))\b"
)
_NEW_PASSWORD = r"\b((re)?set|change|choose|create|pick|new) ((a|your|my|new|strong) )*password\b"
# Forms and pages where even a harmless word has such an effect
_LEAVE_ALONE = r"newsletter|mailing list|subscri|opt[ -]?out|rsvp"

_STEP_PATTERNS = {
    "lure": _LURE, "submit": _SUBMIT, "sideEffect": _SIDE_EFFECT, "target": _SIDE_EFFECT_TARGET,
    "context": _SIDE_EFFECT_CONTEXT, "neutral": _NEUTRAL, "newAccount": _NEW_ACCOUNT,
    "newPassword": _NEW_PASSWORD, "leaveAlone": _LEAVE_ALONE,
}

# Reports what the page copies, and keeps it off this computer's own clipboard.
_CLIPBOARD_HOOK = """(() => {
    const report = window.__socboxCopied;
    delete window.__socboxCopied;
    if (!report) return;
    if (window.Clipboard) {
        Clipboard.prototype.writeText = text => { report(String(text)); return Promise.resolve(); };
        Clipboard.prototype.write = async items => {
            for (const item of items) for (const type of item.types) {
                if (type.startsWith('text/')) report(await (await item.getType(type)).text());
            }
        };
    }
    addEventListener('copy', event => {
        report(event.clipboardData.getData('text/plain') || String(getSelection()));
        event.clipboardData.clearData();
        event.preventDefault();
    });
})()"""

# The text and the fields that a visitor sees now: if these change, it is a new screen.
_LOOK = """() => {
    const shown = [...document.querySelectorAll('input')].filter(i => i.getClientRects().length);
    return {
        text: document.body ? document.body.innerText.slice(0, 20000) : '',
        fields: shown.map(i => i.type).join(),
        empty: !document.querySelector('input,img,canvas,video,svg,iframe'),
    };
}"""

# Only the text that a visitor can read. Invisible text makes a lure look like an article.
_VISIBLE_TEXT = """() => {
    const hidden = new Set(), texts = [];
    const walker = document.createTreeWalker(document.body, 5);  // elements and texts
    for (let i = 0, node; i < 50000 && (node = walker.nextNode()); i++) {
        const isText = node.nodeType === 3, outer = node.parentElement;
        const el = isText ? outer : node;
        if (hidden.has(outer) || (
            outer.localName === 'details' && !outer.open && node.localName !== 'summary'
        )) { hidden.add(node); continue; }
        if (isText && !node.data.trim()) continue;
        const style = getComputedStyle(el), box = el.getBoundingClientRect();
        if (!isText) {
            if (style.display === 'none' || style.opacity < 0.05 ||
                (style.overflow !== 'visible' && (box.width < 2 || box.height < 2))) hidden.add(el);
            continue;
        }
        const range = document.createRange();
        range.selectNode(node);
        const place = range.getBoundingClientRect();
        if (place.width && place.right + scrollX > 0 && place.bottom + scrollY > 0 &&
            style.visibility === 'visible' && parseFloat(style.fontSize) > 1) {
            texts.push(node.data.trim());
        }
    }
    return texts.join(' ').slice(0, 200000);
}"""

# A script fills in fields without a trace in the HTML. This leaves one.
_SHOW_VALUES = """() => document
    .querySelectorAll('input:not([type]),input[type=text],input[type=email]')
    .forEach(field => field.value && field.setAttribute('value', field.value))"""

# Finds the next thing that a victim would do in this frame.
_NEXT_STEP = """([patterns, tried]) => {
    const is = {};
    for (const name in patterns) is[name] = new RegExp(patterns[name], 'i');
    const shown = el => {
        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
        return r.width > 1 && r.height > 1 && r.right > 0 && r.bottom > 0 && !el.disabled &&
            s.visibility === 'visible' && s.opacity !== '0' &&
            !el.closest('[aria-hidden=true]');
    };
    const tidy = text => text.replace(/\\s+/g, ' ').trim();
    const label = el => tidy(el.innerText || el.value || el.ariaLabel || el.title || '');
    const all = (root, css) => [...root.querySelectorAll(css)].filter(shown);
    const press = 'button,input[type=submit],input[type=button],[role=button]';
    const attributes = (el, ...names) => names.map(name => el?.getAttribute(name) || '').join(' ');
    // "/api/optOut?do=delete_user" as words. A few names are no words.
    const words = text => text.slice(0, 1000).replace(/pay(pal|slip|roll)|sharepoint/gi, ' ')
        .replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[^a-z0-9]+/gi, ' ');

    const top = document.title + ' ' + (document.querySelector('h1')?.innerText || '');
    if (is.leaveAlone.test(top)) return null;
    const headings = tidy([document.title, ...all(document, 'h1,h2').slice(0, 20)
        .map(h => h.innerText)].join('. ')).slice(0, 2000);
    const signIn = /\\b(sign|log)[ -]?(in|on)\\b/i;
    const signInOrUp = /in (or|and|\\/) (sign[ -]?up|register|create (an )?account)/gi;

    // What pressing *el* does, as far as its names and its form tell.
    const target = el => {
        const form = el.form || el.closest('form');
        let script = attributes(el, 'onclick');
        // Copying a command and changing the page are no actions for a person.
        if (/clipboard|execCommand/.test(script)) script = '';
        script = script.replace(/\\.remove\\w*\\(|cancelBubble/g, ' ');
        const hidden = form ? [...form.querySelectorAll('input[type=hidden]')].slice(0, 30)
            .map(i => i.name + ' ' + i.value).filter(text => text.length < 40) : [];
        return words([attributes(el, 'href', 'formaction', 'id', 'name', 'title'),
            attributes(form, 'action', 'id', 'name', 'onsubmit'), ...hidden,
            ...Object.values(el.dataset)].join(' ')) + ' ' + words(script);
    };
    // The text around *el*, without other buttons and without what every page says.
    const near = el => {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let before = '', after = '';
        for (let node = walker.nextNode(), n = 0; node && n < 5000; node = walker.nextNode(), n++) {
            const parent = node.parentElement;
            if (!node.data.trim() || el.contains(node) || !parent.checkVisibility() ||
                parent.closest('a,button,[role=button],nav,footer,option')) continue;
            if (el.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_PRECEDING) {
                before = (before + ' ' + node.data).slice(-400);
            } else if ((after += ' ' + node.data).length > 200) break;
        }
        return tidy(before + ' . ' + after.slice(0, 200)).replace(
            /[^.!?]{0,200}\\b(cookies?|terms|polic(y|ies)|conditions)\\b[^.!?]{0,200}/gi, ' ');
    };
    const forSomebody = el => is.target.test(target(el)) ||
        is.target.test(words(location.pathname + location.search)) ||
        is.context.test(headings.replace(signInOrUp, ' ')) || is.context.test(near(el));

    // Forms for a message, a payment or a new account are not for a made-up visitor.
    const card = /\\bcc-(number|csc|exp)|card.?(no|num)|\\bcv[vc]\\b|cc.?num/i;
    const refused = scope => {
        const passwords = all(scope, 'input[type=password]');
        const about = el => words(attributes(el, 'name', 'id', 'placeholder', 'aria-label') +
            ' ' + [...el.labels || []].map(l => l.innerText).join(' '));
        return passwords.length > 1 || all(scope, 'textarea').length > 0 ||
            all(scope, 'input').some(i => card.test(
                attributes(i, 'autocomplete', 'name', 'id', 'placeholder', 'aria-label'))) ||
            passwords.some(p => is.newPassword.test(headings) || is.newPassword.test(about(p)) ||
                (p.autocomplete === 'new-password' && !signIn.test(headings) &&
                    !accountIn(scope))) ||
            (passwords.length > 0 && (
                (is.newAccount.test(headings) && !signIn.test(headings)) ||
                is.newAccount.test(words(attributes(scope, 'action', 'id', 'name')))));
    };
    const fieldsIn = scope => all(scope, 'input').filter(i => !i.readOnly);
    const accountIn = scope => fieldsIn(scope).find(i => i.type === 'email' ||
        (['text', 'tel'].includes(i.type) &&
        /e-?mail|user|login|account|phone|identifier/i.test(
            [i.name, i.id, i.autocomplete, i.placeholder, i.ariaLabel].join(' '))));

    const scopeOf = el => el.form || document.body;
    const inputs = fieldsIn(document);
    const anchors = [...inputs.filter(i => i.type === 'password'), accountIn(document)];
    for (const anchor of anchors) {
        if (!anchor) continue;
        const form = scopeOf(anchor), passwords = fieldsIn(form).filter(i => i.type === 'password');
        if (refused(form)) continue;
        const buttons = all(form, press);
        // With a password, "Approve" and the like are only the name of the lure.
        const wrong = b => passwords.length ? is.newAccount.test(label(b) + ' ' + target(b)) ||
                (!anchor.form && is.target.test(target(b)))
            : is.sideEffect.test(label(b)) || is.target.test(target(b));
        const button = buttons.find(b => is.submit.test(label(b)) && !wrong(b));
        if (!button && buttons.some(wrong)) continue;
        if (!passwords.length) {
            if (is.leaveAlone.test(form.innerText)) continue;
            const el = button || anchor;
            if (signIn.test(headings + ' ' + label(el)) ? is.target.test(target(el))
                : forSomebody(el)) continue;
        }
        const account = accountIn(form);
        return {kind: passwords.length ? 'password' : 'email', score: 0, passwords,
            account: account && !account.value ? account : null, anchor,
            el: button || null, text: button ? label(button).slice(0, 60) : ''};
    }

    const links = all(document, 'a[href],[onclick],' + press);
    // Kits also make buttons out of plain boxes. The hand cursor gives them away.
    const boxes = [...document.querySelectorAll('div,span,label,li')].slice(0, 3000).filter(
        el => el.children.length < 3 && !el.closest('a[href],[onclick],' + press) &&
            getComputedStyle(el).cursor === 'pointer' && shown(el));
    const found = [];
    for (const el of [...links, ...boxes]) {
        const text = label(el), href = el.getAttribute('href') || '';
        if (!text || text.length > 60 || !is.lure.test(text) || tried.includes(text + href) ||
            is.sideEffect.test(text + ' ' + href.replace(/[_/?=&]/g, ' '))) continue;
        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
        const score = Math.min(r.width * r.height, 30000) / 30000 +
            (el.matches(press) ? 1 : 0) +
            (s.backgroundColor !== 'rgba(0, 0, 0, 0)' ? 0.5 : 0) +
            (r.top < innerHeight ? 0.5 : 0) -
            (el.closest('nav,header,footer') ? 1.5 : 0);
        found.push({kind: 'click', score, el, text, target: href});
    }
    return found.sort((a, b) => b.score - a.score).slice(0, 100).find(({el, text}) => {
        const form = el.form || el.closest('form');
        const sends = form && el.matches(press);
        const neutral = sends || is.neutral.test(text);
        return !is.target.test(target(el)) && !is.leaveAlone.test(form?.innerText || '') &&
            !(form && refused(form)) && !(neutral && (
                (el.matches(press) && refused(document.body)) || forSomebody(el)));
    }) || null;
}"""


def readable_url(url: str) -> str:
    """Return *url* so that ``urlparse`` accepts it. It refuses some that browsers take."""
    try:
        urlparse(url)
    except ValueError:
        return url.replace("[", "%5B").replace("]", "%5D")
    return url


class _Recorded:
    """Something with an address that the page chose."""

    url: str

    def __post_init__(self) -> None:
        self.url = readable_url(self.url)


@dataclass
class Screen(_Recorded):
    """One state of the page, after its scripts ran."""

    action: str  # what SOC Box did to get here, "" for the page that the link opens
    url: str
    title: str
    html: str  # with the HTML of the frames that are part of the page
    status: int = 200
    screenshot: str = ""  # file name in the screenshot folder
    text: str = ""  # what a visitor can read, of all frames. "" if nobody looked


@dataclass
class Request(_Recorded):
    """One request that the page made."""

    method: str
    url: str
    kind: str  # "document", "script", "fetch", "websocket", ...
    body: str = ""  # start of what was sent
    status: int = 0  # 0 = no answer
    headers: dict[str, str] = field(default_factory=dict)  # of the answer, names in lower case
    cookies: list[str] = field(default_factory=list)  # names of the cookies that it set
    how: str = ""  # for hops: "link", "redirect" (HTTP) or "script" (script or meta tag)


@dataclass
class Download(_Recorded):
    """One file that the site delivered."""

    filename: str
    url: str
    path: str = ""  # the saved file, "" if it was too big or too slow
    trigger: str = ""  # the action that started it, "" if it came by itself


@dataclass
class Visit:
    """Everything that happened after the link was opened."""

    url: str
    screens: list[Screen] = field(default_factory=list)
    landing: int = 0  # the number of the screen that the link led to
    # Pages from the pasted link to the landing page. They have all their headers.
    hops: list[Request] = field(default_factory=list)
    # Addresses after the landing page, each with what led to it
    later: list[tuple[str, str]] = field(default_factory=list)
    requests: list[Request] = field(default_factory=list)
    downloads: list[Download] = field(default_factory=list)
    clipboard: list[str] = field(default_factory=list)
    external_apps: list[str] = field(default_factory=list)  # such as search-ms:query=...
    captcha: str = ""  # "solved", or "closed" if a person was asked in vain
    problem: str = ""  # why the page could not be seen, or not to the end
    dead_step: str = ""  # the last action, if nothing came of it
    folder: str = ""  # holds the downloads

    @property
    def landing_url(self) -> str:
        if self.screens:
            # A page can replace itself with one that it made up ("blob:https://...").
            return self.screens[self.landing].url.removeprefix("blob:")
        return self.hops[-1].url if self.hops else self.url

    @property
    def redirect_chain(self) -> list[str]:
        """All addresses up to the landing page, or [] if there was only one."""
        chain: list[str] = []
        for hop in self.hops:
            if chain and is_trivial_redirect(chain[-1], hop.url):
                chain.pop()
            chain.append(hop.url)
        return chain if len(chain) > 1 else []

    @property
    def path(self) -> list[dict[str, str]]:
        """All pages after the pasted link, also those that SOC Box clicked its way to."""
        return way_from(
            self.url,
            [*((hop.url, _SCRIPT if hop.how == "script" else _REDIRECT) for hop in self.hops),
             (self.landing_url, _SCRIPT), *self.later],
            {file.url for file in self.downloads},
        )

    def clean_up(self) -> None:
        """Delete the downloaded files."""
        if self.folder:
            shutil.rmtree(self.folder, ignore_errors=True)


def way_from(
    link: str, steps: Iterable[tuple[str, str]], files: Collection[str] = (),
) -> list[dict[str, str]]:
    """Return ``url`` and ``how`` of each page after *link*, without steps that lead nowhere."""
    path = [{"url": link, "how": ""}]
    for url, how in steps:
        url = url.removeprefix("blob:")
        if is_trivial_redirect(path[-1]["url"], url):
            path[-1]["url"] = url
        else:
            path.append({"url": url, "how": how})
    if len(path) > 1:
        path[-1]["how"] += ", the file" if path[-1]["url"] in files else ", final page"
    return path[1:_MAX_PATH] + path[_MAX_PATH:][-1:]


def is_trivial_redirect(from_url: str, to_url: str) -> bool:
    """Is this only a step from http to https, or to the same address with www?"""
    a, b = urlparse(from_url), urlparse(to_url)
    return (
        (a.path.rstrip("/"), a.query) == (b.path.rstrip("/"), b.query)
        and (a.hostname or "").removeprefix("www.") == (b.hostname or "").removeprefix("www.")
    )


def open_link(
    url: str,
    config: dict[str, Any],
    browser: Browser | None,
    *,
    screenshot_dir: str = "",
    on_event: EventCallback = None,
    interactive: bool = False,
    human_present: bool = False,
) -> Visit:
    """Load *url* once and return the recording. It never raises.

    *interactive*: the browser is on the operator's screen (command line).
    *human_present*: an analyst can solve a CAPTCHA in the live viewer (web).
    """
    visit = Visit(url, folder=tempfile.mkdtemp(prefix="socbox_dl_"))
    visitor = _Visitor(
        visit, config, screenshot_dir, on_event or (lambda name, data: None),
        interactive, human_present,
    )
    try:
        if browser is None:
            raise RuntimeError("no browser")
        visitor.start(browser)
    except Exception as exc:
        logger.warning("The browser can't run, loading %s without it: %s", url, exc)
        visitor.close()
        _load_without_browser(visit, config)
        return visit
    try:
        visitor.run()
    except Exception as exc:
        logger.warning("The visit to %s ended early: %s", url, exc)
        visit.dead_step = visitor.action
    finally:
        visitor.close()
    if visitor.stuck or visitor.watchdog.fired:
        visit.problem = "The page stopped answering, so SOC Box could not check all of it."
    elif not visit.screens:
        visit.problem = _why_unseen(visit)
    if not visit.screens:
        visitor.emit("screenshot", {"filename": ""})
    return visit


def _why_unseen(visit: Visit) -> str:
    if visit.downloads:
        return "The address returns a file, not a web page."
    host = urlparse(visit.landing_url).hostname or ""
    if egress.is_private(host):
        return f"The site leads to a private address ({host}). SOC Box doesn't open those."
    return f"The page could not be opened{' through the VPN' if egress.through_vpn() else ''}."


def _guarded(handler: Callable[..., None]) -> Callable[..., None]:
    """Keep errors out of the browser's event loop. One there would end the whole visit."""
    @functools.wraps(handler)
    def call(*args: Any) -> None:
        try:
            handler(*args)
        except Exception as exc:
            logger.debug("An event of the page was not recorded: %s", exc)
    return call


class _Watchdog:
    """Ends the browsers of a visit when its time is over, whatever the page does.

    It ends the newest one first. If that was only the CAPTCHA viewer, the visit
    can go on in its own browser.
    """

    def __init__(self) -> None:
        self.fired = False
        self._browsers: list[tuple[Browser, BrowserProcess]] = []
        self._until = 0.0
        self._timer: threading.Timer | None = None
        self._lock = threading.RLock()

    def guard(self, browser: Browser) -> None:
        entry = browser, BrowserProcess(browser)
        with self._lock:
            self._browsers.append(entry)

    def release(self, browser: Browser) -> None:
        with self._lock:
            self._browsers = [entry for entry in self._browsers if entry[0] is not browser]

    def allow(self, seconds: float) -> None:
        """Give the visit this much time from now on."""
        with self._lock:
            self._until = time.monotonic() + seconds
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(seconds, self._time_over)
            self._timer.daemon = True
            self._timer.start()

    def stop(self) -> None:
        with self._lock:
            self._browsers.clear()
            if self._timer is not None:
                self._timer.cancel()

    def _time_over(self) -> None:
        with self._lock:
            # The visit can get more time, or end, in the moment that the timer runs out.
            if not self._browsers or time.monotonic() < self._until:
                return
            browser, process = self._browsers.pop()
            if browser.is_connected():
                logger.warning("A page stopped answering, ending its browser")
                self.fired = True
                process.kill()
            if self._browsers:
                self.allow(_MARGIN)


# There is one display for the live viewer, so analysts solve one CAPTCHA at a time.
_viewer = threading.Lock()


class _Visitor:
    """Drives one browser window and writes down what happens in it."""

    def __init__(
        self, visit: Visit, config: dict[str, Any], screenshot_dir: str,
        emit: Callable[[str, dict], None], interactive: bool, human_present: bool,
    ) -> None:
        self.visit = visit
        self.config = config
        self.screenshot_dir = screenshot_dir
        self.emit = emit
        self.interactive = interactive
        self.human_present = human_present
        self.action = ""
        self.acted = False  # the next page is the answer to the action
        self.landed = False
        self.gate_seen = False
        self.look: list = []  # what the last screen showed
        self.records: dict[BrowserRequest, Request] = {}
        self.open_requests: set[BrowserRequest] = set()
        self.next_page: BrowserRequest | None = None  # a page that has not answered yet
        self.files: dict[str, dict] = {}  # the browser's progress reports on downloads
        self.new_files: list[tuple[Any, str]] = []
        self.changed = time.monotonic()
        self.deadline = self.changed + _BUDGET
        self.viewer: Browser | None = None
        self.has_viewer = False
        self.watchdog = _Watchdog()
        self.stuck = False  # a part of what the page shows could not be read
        self.frame_missing = False
        self.stuck_frames: set[Frame] = set()

    # --- Recording ------------------------------------------------------------

    def start(self, browser: Browser) -> None:
        self.browser = browser
        self.watchdog.guard(browser)
        self.watchdog.allow(_BUDGET + _MARGIN)
        self._watch(create_context(browser))

    def _watch(self, context: BrowserContext) -> None:
        """Open a window in *context* and record everything that happens there."""
        self.context = context
        context.expose_binding(
            "__socboxCopied", _guarded(lambda source, text: self._copied(text)),
        )
        context.add_init_script(_CLIPBOARD_HOOK)
        context.on("request", _guarded(self._on_request))
        context.on("response", _guarded(self._on_response))
        context.on("requestfinished", _guarded(self._on_request_end))
        context.on("requestfailed", _guarded(self._on_request_end))
        context.on("page", _guarded(self._on_page))
        self._use(context.new_page())

    def _use(self, page: Page) -> None:
        """Make *page* the window of the visit."""
        self.page = page
        session = self.context.new_cdp_session(page)
        main_frame = session.send("Page.getFrameTree")["frameTree"]["frame"]["id"]

        def navigation(event: dict) -> None:
            url = readable_url(event["url"])
            if urlparse(url).scheme not in (
                "http", "https", "about", "blob", "data", "javascript", "file",
            ):
                _keep(self.visit.external_apps, url)

        def progress(event: dict) -> None:
            self.files.setdefault(event["guid"], {}).update(event)

        def answer(event: dict) -> None:
            """Turn a PDF or another file into a download. Chrome would show it in a viewer."""
            reply = {"requestId": event["requestId"]}
            headers = event.get("responseHeaders", [])
            kind = next((h["value"] for h in headers if h["name"].lower() == "content-type"), "")
            if event["frameId"] == main_frame and event.get("responseStatusCode") == 200 and (
                is_file(kind)
            ):
                headers.append({"name": "Content-Disposition", "value": "attachment"})
                reply |= {"responseCode": 200, "responseHeaders": headers}
            session.send("Fetch.continueResponse", reply)

        session.on("Page.frameRequestedNavigation", _guarded(navigation))
        session.on("Page.downloadWillBegin", _guarded(progress))
        session.on("Page.downloadProgress", _guarded(progress))
        session.on("Fetch.requestPaused", _guarded(answer))
        session.send("Page.enable")
        session.send("Fetch.enable", {
            "patterns": [{"resourceType": "Document", "requestStage": "Response"}],
        })

    def _on_page(self, page: Page) -> None:
        page.on("download", _guarded(self._on_download))
        page.on("websocket", _guarded(lambda socket: self._keep_request(
            Request("GET", socket.url[:_MAX_TEXT], "websocket"))))

    def _on_request(self, request: BrowserRequest) -> None:
        record = Request(
            request.method, request.url[:_MAX_TEXT], request.resource_type,
            body=(request.post_data_buffer or b"")[:_MAX_BODY].decode("utf-8", "replace"),
        )
        self.records[request] = record
        self.open_requests.add(request)
        self._keep_request(record)
        try:
            main = request.is_navigation_request() and request.frame == self.page.main_frame
        except Exception:  # a request of a service worker, or of a window that just opens
            return
        if main:
            self.changed = time.monotonic()
            self.next_page = request
            if not self.landed and len(self.visit.hops) < _MAX_REQUESTS:
                record.how = (
                    "redirect" if request.redirected_from
                    else "script" if self.visit.hops else "link"
                )
                self.visit.hops.append(record)
            elif self.landed:
                self._note_page(record.url, _REDIRECT if request.redirected_from else "")

    def _note_page(self, url: str, how: str = "") -> None:
        """Note a page after the landing page. Without *how*, the action or a script led there."""
        if url.startswith(("http", "blob:")) and len(self.visit.later) < _MAX_REQUESTS:
            how = how or (self.action if self.acted else _SCRIPT)
            self.visit.later.append((readable_url(url), how))
            self.acted = False

    def _keep_request(self, record: Request) -> None:
        if len(self.visit.requests) < _MAX_REQUESTS:
            self.visit.requests.append(record)

    def _on_response(self, response: Any) -> None:
        record = self.records.get(response.request)
        if record is not None:
            record.status = response.status
            record.headers = {
                name: value[:_MAX_TEXT] for name, value in response.headers.items()
                if record.how or _HEADERS.fullmatch(name)
            }
        if response.request == self.next_page:
            self.next_page = None
            self.changed = time.monotonic()

    def _on_request_end(self, request: BrowserRequest) -> None:
        self.open_requests.discard(request)
        if request == self.next_page:
            self.next_page = None

    def _on_download(self, download: Any) -> None:
        self.changed = time.monotonic()
        self.new_files.append((download, self.action))

    def _copied(self, text: str) -> None:
        if text:
            _keep(self.visit.clipboard, close_gaps(str(text)[:_MAX_HTML]))

    def _read_cookies(self) -> None:
        """Note the names of the cookies that pages set. Only finished answers have them."""
        for request, record in list(self.records.items()):
            if not record.status:
                continue
            del self.records[request]
            if record.kind != "document":
                continue
            try:
                record.cookies = [
                    header["value"].split("=", 1)[0].strip()
                    for header in request.response().headers_array()
                    if header["name"].lower() == "set-cookie"
                ]
            except Exception as exc:
                logger.debug("No cookies of %s: %s", record.url, exc)

    def _save_files(self) -> None:
        """Wait for the downloads that started, and keep them for the file check."""
        until = min(self.deadline, time.monotonic() + 15)
        while time.monotonic() < until and any(
            f.get("state", "inProgress") == "inProgress" and f.get("receivedBytes", 0) < _MAX_FILE
            for f in self.files.values()
        ):
            self.page.wait_for_timeout(200)
        done = {
            f.get("url") for f in self.files.values()
            if f.get("state") == "completed" and f["receivedBytes"] <= _MAX_FILE
        }
        for download, trigger in self.new_files[:_MAX_TEXTS]:
            file = Download(download.suggested_filename[:255], download.url[:_MAX_TEXT],
                            trigger=trigger)
            try:
                if download.url in done:
                    # The site chooses the name, so it is no name for a file here.
                    path = Path(self.visit.folder) / str(len(self.visit.downloads))
                    download.save_as(path)
                    file.path = str(path)
                else:
                    download.cancel()
            except Exception as exc:
                logger.debug("Download of %s failed: %s", file.url, exc)
            self.visit.downloads.append(file)
        self.new_files.clear()
        self.files.clear()

    # --- The visit --------------------------------------------------------------

    def run(self) -> None:
        try:
            self.page.goto(
                self.visit.url, wait_until="domcontentloaded", timeout=_LOAD_TIMEOUT * 1000,
            )
        except Exception as exc:
            logger.info("Loading %s ended with: %s", self.visit.url, exc)
            if self.next_page or self.page.url.startswith("chrome-error:"):
                return  # no answer
        self._check_alive()
        self._act_human()
        self._settle()
        if is_cloudflare_warning(self.page):
            # The warning itself is evidence. Behind it is the page that it is about.
            self._add_screen()
            self.action = "Went past Cloudflare's warning"
            if bypass_cloudflare_warning(self.page):
                self._settle()
        gated = self._pass_gate()
        if not gated:
            self._wait_while_busy()
        self._add_screen()
        self.landed = True
        self._save_files()
        if self.visit.screens:
            self.emit("screenshot", {"filename": self.visit.screens[-1].screenshot})
        if self.visit.redirect_chain:
            self.emit("redirect_chain", {"chain": self.visit.redirect_chain})
        if self.visit.screens and not self.visit.downloads and not gated:
            self._walk()

    def _settle(self) -> None:
        """Wait until redirects are over and the page's scripts had time to run."""
        while (now := time.monotonic()) < self.deadline:
            quiet = now - self.changed
            if not self.next_page and (
                quiet > _CALM or (quiet > _QUIET and not self.open_requests)
            ):
                break
            self.page.wait_for_timeout(200)
        self._check_alive()

    def _act_human(self) -> None:
        """Move the mouse. Over a frame that hangs, that would hang too."""
        if len(self.page.frames) > 1:
            self._settle()
            if not all(self._answers(frame) for frame in self.page.frames[1:]):
                return
        simulate_human_behavior(self.page)

    def _check_alive(self) -> None:
        """Raise if a script keeps the page busy forever. Most calls would wait for its end."""
        try:
            self.page.locator("html").wait_for(state="attached", timeout=5000)
        except BrowserTimeout:
            self.stuck = not self.next_page  # else it is only slow
            raise

    def _wait_while_busy(self) -> None:
        """Give a page that is still "checking your browser" the time to go on."""
        before = self._look()
        text = str(before[1])
        if len(text) >= GATE_TEXT_LENGTH or not (before[-1] or _BUSY.search(text)):
            return
        until = min(self.deadline, time.monotonic() + (4 if before[-1] else _PATIENCE))
        while time.monotonic() < until and not self.new_files:
            self.page.wait_for_timeout(300)
            if self.next_page or self._look() != before:
                self.changed = time.monotonic()
                self._settle()
                break

    def _look(self) -> list:
        """Return the address, text and fields of the page, and if it is empty."""
        seen = [self.page.url, "", ""]
        empty = True
        for frame in self._frames():
            try:
                look = frame.evaluate(_LOOK)
            except Exception:  # it is changing right now
                continue
            seen[1] += look["text"]
            seen[2] += look["fields"] + "|"
            empty = empty and look["empty"] and not look["text"].strip()
        return [*seen, empty]

    def _frames(self) -> list[Frame]:
        """Return the page and its visible frames, without what others put into it.

        A PayPal button or a CAPTCHA doesn't make a page look like PayPal or Google.
        A comment box has its own login, which isn't the login of the page.
        """
        frames = [self.page.main_frame]
        self.frame_missing = False
        for frame in self.page.frames[1:]:
            if len(frames) > _MAX_FRAMES:
                break
            host = urlparse(readable_url(frame.url)).hostname or ""
            if f".{host}".endswith(_COMMENT_HOSTS) or owned_by_brand(host, self.config) or any(
                part in frame.url for parts in CAPTCHA_SIGNATURES.values() for part in parts
            ):
                continue
            try:
                box = frame.frame_element().bounding_box()
            except Exception:  # it is gone already
                continue
            if not box or box["width"] < 50 or box["height"] < 20:
                continue
            if self._answers(frame):
                frames.append(frame)
            else:
                self.frame_missing = True
        return frames

    def _answers(self, frame: Frame) -> bool:
        """Is there an answer from this frame? One from another site can hang by itself."""
        try:
            frame.locator("html").wait_for(
                state="attached", timeout=100 if frame in self.stuck_frames else 1500,
            )
        except BrowserTimeout:
            self.stuck_frames.add(frame)
            return False
        except Exception:  # it is gone already
            return True
        self.stuck_frames.discard(frame)
        return True

    def _add_screen(self) -> bool:
        """Record what the window shows now. Return False if that is nothing new."""
        self._read_cookies()
        look = self._look()
        if look == self.look or not self.page.url.startswith(("http", "blob:")):
            return False
        self.look = look
        html = text = ""
        for frame in self._frames():
            try:
                frame.evaluate(_SHOW_VALUES)
                html += frame.content()[:_MAX_HTML] + "\n"
                text += frame.evaluate(_VISIBLE_TEXT) + " "
            except Exception as exc:
                logger.debug("Could not read a frame of %s: %s", self.page.url, exc)
        document = next((
            r for r in reversed(self.visit.requests) if r.kind == "document" and r.status
            and r.url.split("#")[0] == self.page.url.split("#")[0]
        ), None)
        screen = Screen(
            self.action, self.page.url, self.page.title(), html,
            document.status if document else 200, text=text.strip(),
        )
        self.visit.screens.append(screen)
        self.stuck = self.stuck or self.frame_missing
        if self.landed:
            self._note_page(self.page.url)
        else:
            self.visit.landing = len(self.visit.screens) - 1
        if self.screenshot_dir:
            host = re.sub(r"[^a-z0-9-]", "_", urlparse(self.visit.url).hostname or "unknown")
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
            name = f"{host}_{stamp}.png"
            start = self.visit.url
            moved = not is_trivial_redirect(start, screen.url)
            if take_screenshot(
                self.page, Path(self.screenshot_dir) / name, start if moved else "",
            ):
                screen.screenshot = name
            self.emit("multi_screenshots", {"screens": screenshots(self.visit)})
        return True

    # --- The CAPTCHA ------------------------------------------------------------

    def _pass_gate(self) -> bool:
        """Ask a person, at most once, to solve a CAPTCHA that hides the page.

        Return True if the CAPTCHA is still there.
        """
        provider = detect_interactive_captcha(self.page)
        if not provider or not hides_the_page(self.page):
            return False
        if self.gate_seen:
            return True
        self.gate_seen = True
        self.emit("action_required", {
            "kind": "captcha", "provider": provider, "url": self.visit.url,
        })
        if not self.interactive and not self.human_present:
            return True
        started = time.monotonic()
        if self.interactive:
            self.watchdog.allow(_OPERATOR_TIME)
            solved = wait_for_manual_captcha_solve(self.page, provider)
        else:
            solved = self._hand_over()
            self.emit("action_required", {
                "kind": "captcha_done", "provider": provider, "url": self.visit.url,
            })
        self.changed = time.monotonic()
        self.deadline += self.changed - started
        self.watchdog.allow(max(self.deadline - self.changed, 0) + _MARGIN)
        self.visit.captcha = "solved" if solved else "closed"
        if solved:
            self._settle()
        return not solved

    def _hand_over(self) -> bool:
        """Let an analyst open the gate in the live viewer. The visit goes on in that window.

        Many gates accept a solution only in the browser where it was solved.
        """
        timeout_ms = self.config.get("interactive", {}).get("session_timeout_ms", 180_000)
        self.watchdog.allow(timeout_ms / 1000 + _MARGIN)
        if not _viewer.acquire(timeout=timeout_ms / 1000):
            return False
        self.has_viewer = True
        # Also for starting the viewer and loading the page
        self.watchdog.allow(timeout_ms / 1000 + 30 + _MARGIN)
        old = self.context, self.page
        try:
            self.viewer = launch_browser(self.browser.browser_type, interactive=True)
            self.watchdog.guard(self.viewer)
            # A person sits in front of this one, so it doesn't pretend to be anything
            # else. CAPTCHA providers turn away browsers that contradict themselves.
            self._watch(self.viewer.new_context(
                # The page fills the window, which fills the viewer.
                no_viewport=True, ignore_https_errors=True,
                storage_state=self.context.storage_state(),
            ))
            self.page.goto(old[1].url, wait_until="domcontentloaded", timeout=30_000)
            if wait_in_takeover(self.page, timeout_ms) and not is_waiting_room(self.page):
                old[0].close()
                return True
        except Exception as exc:
            logger.warning("The CAPTCHA of %s was not solved: %s", self.visit.url, exc)
        self._close_viewer()
        self.context, self.page = old
        return False

    def _close_viewer(self) -> None:
        if self.viewer is not None:
            try:
                self.viewer.close()
            except Exception as exc:
                logger.debug("Closing the viewer failed: %s", exc)
            self.watchdog.release(self.viewer)
            self.viewer = None
        if self.has_viewer:
            self.has_viewer = False
            _viewer.release()

    def close(self) -> None:
        try:
            self.context.close()
        except Exception as exc:
            logger.debug("Closing the window failed: %s", exc)
        self._close_viewer()
        self.watchdog.stop()
        # Files that the end of the visit cut off. Their names still say something.
        self.visit.downloads += [
            Download(file.suggested_filename[:255], file.url[:_MAX_TEXT], trigger=trigger)
            for file, trigger in self.new_files[:_MAX_TEXTS]
        ]

    # --- Walking on -------------------------------------------------------------

    def _walk(self) -> None:
        """Do what the page wants from its visitor, for a few steps."""
        settings = self.config.get("interaction", {})
        if not settings.get("enabled", False):
            return
        tried: list[str] = []
        for _ in range(int(settings.get("max_steps", 4))):
            host = urlparse(self.page.url).hostname or ""
            if time.monotonic() > self.deadline or owned_by_brand(host, self.config):
                break
            step = self._next_step(tried)
            if step is None:
                break
            before = len(self.visit.clipboard) + len(self.visit.external_apps)
            windows = len(self.context.pages)
            self.changed = time.monotonic()
            self.acted = True
            self._act(step, settings)
            gated = self._settle_after_step(windows)
            new_screen = self._add_screen()
            self._save_files()
            if gated:  # a CAPTCHA is not ours to press
                break
            # With a file in hand there is nothing more to get. And a page that
            # does not react won't do so next time.
            if self.visit.downloads:
                break
            if not (
                new_screen or len(self.visit.clipboard) + len(self.visit.external_apps) > before
            ):
                self.visit.dead_step = self.action
                break

    def _settle_after_step(self, windows: int) -> bool:
        """Wait for the result of a step. Return True if a CAPTCHA is in the way."""
        self._settle()
        if len(self.context.pages) > windows:
            self._use(self.context.pages[-1])
            self._settle()
        gated = self._pass_gate()
        if not gated:
            self._wait_while_busy()
        return gated

    def _next_step(self, tried: list[str]) -> dict[str, Any] | None:
        """Find the best action in the page and its frames."""
        steps = []
        for frame in self._frames():
            try:
                found = frame.evaluate_handle(
                    _NEXT_STEP, [_STEP_PATTERNS, tried],
                )
                info = found.evaluate("s => s && [s.kind, s.score, s.text, s.target || '']")
                if info:
                    kind, score, text, target = info
                    steps.append({
                        "rank": (["click", "email", "password"].index(kind), score),
                        "kind": kind, "text": str(text)[:60], "found": found,
                        "key": str(text) + str(target),
                    })
            except Exception as exc:
                logger.debug("No next step in %s: %s", frame.url, exc)
        best = max(steps, key=lambda s: s["rank"], default=None)
        if best and best["kind"] == "click":
            tried.append(best["key"])
        return best

    def _act(self, step: dict[str, Any], settings: dict[str, Any]) -> None:
        """Fill in the made-up account if the page asks for one, then press the button."""
        found, text = step["found"], step["text"]

        def element(name: str) -> ElementHandle | None:
            return found.get_property(name).as_element()

        button = element("el")
        if step["kind"] == "click":
            self.action = f'Clicked "{text}"'
        else:
            what = "a password" if step["kind"] == "password" else "an email address"
            self.action = f"Typed {what} and pressed " + (f'"{text}"' if text else "Enter")
            if account := element("account"):
                account.fill(str(settings.get("email", "")), timeout=3000)
            for box in found.get_property("passwords").get_properties().values():
                if box.as_element():
                    box.as_element().fill(str(settings.get("password", "")), timeout=3000)
        if button is None:
            element("anchor").press("Enter", timeout=3000)
            return
        # Stay in this window, where everything is recorded.
        button.evaluate("el => el.closest('a')?.removeAttribute('target')")
        try:
            button.click(timeout=3000, no_wait_after=True)
        except Exception as exc:
            logger.debug("Something covers %r, clicking it by script: %s", text, exc)
            button.evaluate("el => el.click()")


def _keep(texts: list[str], text: str) -> None:
    if len(texts) < _MAX_TEXTS and text[:_MAX_TEXT] not in texts:
        texts.append(text[:_MAX_TEXT])


def screenshots(visit: Visit) -> list[dict[str, str]]:
    """Return the pictures of a visit, with what led to each of them."""
    return [
        {"filename": s.screenshot, "url": s.url, "action": s.action}
        for s in visit.screens if s.screenshot
    ]


def password_receivers(visit: Visit, config: dict[str, Any]) -> list[str]:
    """Return the hosts that got the made-up password, in the order that they got it."""
    password = str(config.get("interaction", {}).get("password", ""))
    if not password:
        return []
    forms = {password, quote(password), quote_plus(password)}
    # In base64 the text before the password shifts it. Its middle looks the same then.
    for shift in range(3):
        coded = base64.b64encode(b"\0" * shift + password.encode()).decode()
        forms.add(coded[4 if shift else 0:-4])
    return list(dict.fromkeys(
        urlparse(r.url).hostname or "" for r in visit.requests
        if any(form in r.body or form in r.url for form in forms)
    ))


def is_file(content_type: str) -> bool:
    """Is this something to save, not a page, text or picture to look at?"""
    kind = content_type.split(";")[0].strip().lower()
    return bool(kind) and not kind.startswith(("text/", "image/")) and kind not in (
        "application/xhtml+xml", "application/xml", "application/json",
    )


def _load_without_browser(visit: Visit, config: dict[str, Any]) -> None:
    """Get the raw page or file, so that a scan without a browser sees at least that."""
    visit.problem = (
        "SOC Box could not start its browser, so nobody saw the page the way a visitor does. "
        "This is a problem of SOC Box, not of the site."
    )
    settings = config.get("requests", {})
    session = requests.Session()
    session.max_redirects = settings.get("max_redirects", 10)
    try:
        with egress.request(
            "GET", visit.url, session=session, stream=True,
            headers={"User-Agent": settings.get("user_agent", "Mozilla/5.0")},
            timeout=settings.get("timeout", 10), verify=settings.get("verify_ssl", False),
        ) as response:
            for answer in [*response.history, response]:
                visit.hops.append(Request(
                    "GET", answer.url, "document", status=answer.status_code,
                    headers={k.lower(): v for k, v in answer.headers.items()},
                    cookies=list(answer.cookies.keys()), how="redirect" if visit.hops else "link",
                ))
            body = response.raw.read(_MAX_HTML, decode_content=True) or b""
            kind = response.headers.get("Content-Type", "")
            if not is_file(kind):
                visit.screens.append(Screen(
                    "", response.url, "", body.decode(response.encoding or "utf-8", "replace"),
                    response.status_code,
                ))
                return
            path = Path(visit.folder) / "0"
            with path.open("wb") as file:
                while body and file.tell() < _MAX_FILE:
                    file.write(body)
                    body = response.raw.read(_MAX_HTML, decode_content=True)
            name = re.search(
                r"filename=[\"']?([^\"';]+)", response.headers.get("Content-Disposition", ""),
            )
            visit.downloads.append(Download(
                name.group(1) if name else urlparse(response.url).path.rsplit("/", 1)[-1],
                response.url, str(path),
            ))
    except Exception as exc:
        logger.warning("Loading %s failed: %s", visit.url, exc)
    host = urlparse(visit.landing_url).hostname or ""
    if visit.downloads or (not visit.screens and egress.is_private(host)):
        visit.problem = _why_unseen(visit)
