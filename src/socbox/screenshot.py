"""Screenshots of the visited page, with its address and marks on suspicious elements.

The visit goes on in the same page afterwards. So the banner and the marks lie in
their own elements, and are gone as soon as the picture is taken.
"""

from __future__ import annotations

import logging
from pathlib import Path

from playwright.sync_api import Page

logger = logging.getLogger(__name__)

# Fields and forms that take a sign-in
_SUSPICIOUS_SELECTORS = [
    'input[type="password"]',
    'input[name*="pass" i]',
    'input[name*="credential" i]',
    'input[name*="login" i]',
    'input[name*="user" i]',
    'form[action*="login" i]',
    'form[action*="signin" i]',
    'form[action*="verify" i]',
    'form[action*="account" i]',
]

# Words that lures use, and the label for the mark. The first match counts.
_SUSPICIOUS_TEXT = [
    ["CLICKFIX ATTACK", ["press windows", "win+r", "windows + r", "copy and paste",
                         "run this command", "powershell", "cmd.exe"]],
    ["DOWNLOAD BUTTON", ["download now"]],
    ["CAPTCHA/VERIFICATION", ["captcha", "verify you are human"]],
    ["PERMISSION PROMPT", ["click allow", "enable notifications", "enable content"]],
    ["SUSPICIOUS BUTTON", ["click here to continue", "click to continue"]],
    ["SOCIAL ENGINEERING", ["verify your account", "confirm your identity",
                            "update your information", "your account has been", "suspended",
                            "unusual activity"]],
]

# The addresses go in as text, never as HTML or script: attackers write them.
# Some sites also refuse innerHTML (Trusted Types).
_BANNER = """([address, from]) => {
    const box = (parent, css, text) => {
        const el = document.createElement('div');
        el.style.cssText = css;
        if (text) el.textContent = text;
        parent.append(el);
        return el;
    };
    const banner = document.createElement('div');
    banner.id = 'socbox-url-banner';
    banner.style.cssText = `position: relative; width: 100%; background: #2d2d2d;
        color: #e0e0e0; font: 16px 'Segoe UI', Consolas, monospace; padding: 8px 16px;
        box-sizing: border-box; z-index: 999999; border-bottom: 2px solid #444;`;
    const row = box(banner, 'display: flex; align-items: center; gap: 8px;');
    box(row, `background: #c0392b; color: white; font-size: 10px; font-weight: bold;
        padding: 2px 6px; border-radius: 3px;`, 'SOC Box');
    box(row, `background: #3d3d3d; padding: 4px 12px; border-radius: 4px; flex: 1;
        overflow: hidden; text-overflow: ellipsis; white-space: nowrap;`, address);
    if (from) {
        box(banner, 'font-size: 13px; color: #ff6b6b; margin-top: 2px;',
            'Redirected from: ' + from);
    }
    document.body.prepend(banner);
}"""

_MARKS = """([selectors, texts]) => {
    const layer = document.createElement('div');
    layer.id = 'socbox-marks';
    const mark = (el, label) => {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height) return;
        const box = document.createElement('div');
        box.style.cssText = `position: absolute; left: ${r.left + scrollX}px;
            top: ${r.top + scrollY}px; width: ${r.width}px; height: ${r.height}px;
            outline: 3px solid #e74c3c; outline-offset: 2px; pointer-events: none;
            z-index: 999998;`;
        const tag = document.createElement('div');
        tag.textContent = label;
        tag.style.cssText = `position: absolute; top: -22px; left: 0; background: #e74c3c;
            color: white; font: bold 10px Arial, sans-serif; padding: 2px 6px;
            border-radius: 3px; white-space: nowrap;`;
        box.append(tag);
        layer.append(box);
    };
    for (const el of document.querySelectorAll(selectors.join())) {
        mark(el, el.tagName === 'FORM' ? 'SUSPICIOUS FORM' :
            el.type === 'password' ? 'PASSWORD FIELD' : 'SUSPICIOUS INPUT');
    }
    for (const el of document.querySelectorAll('a,button,div,span,p,h1,h2,h3,h4,li,label')) {
        const text = el.textContent.toLowerCase().trim();
        if (!text || text.length > 500 || el.closest('#socbox-url-banner')) continue;
        const hit = texts.find(([, words]) => words.some(word => text.includes(word)));
        if (hit) mark(el, hit[0]);
    }
    document.documentElement.append(layer);
}"""

_CLEAN_UP = """() => {
    for (const id of ['socbox-url-banner', 'socbox-marks']) document.getElementById(id)?.remove();
}"""


def take_screenshot(page: Page, path: Path, redirected_from: str = "") -> bool:
    """Save a picture of the whole page. Return False if there is none."""
    _decorate(page, page.url, redirected_from)
    try:
        page.screenshot(path=str(path), full_page=True, timeout=10_000)
        return True
    except Exception as exc:
        logger.warning("No screenshot of %s: %s", page.url, exc)
        return False
    finally:
        _run(page, _CLEAN_UP)


def _decorate(page: Page, address: str, redirected_from: str) -> None:
    _run(page, _BANNER, [address, redirected_from])
    _run(page, _MARKS, [_SUSPICIOUS_SELECTORS, _SUSPICIOUS_TEXT])


def _run(page: Page, script: str, argument: object = None) -> None:
    """Run a script. Some sites switch off what it needs: a plain picture is fine then."""
    try:
        page.evaluate(script, argument)
    except Exception as exc:
        logger.warning("No banner or marks on the screenshot: %s", exc)
