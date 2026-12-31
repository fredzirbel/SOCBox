"""The browser that ``socbox.visit`` opens a link with.

Provides the launch configuration, CAPTCHA detection and the way past
Cloudflare's phishing warning.

Key features:
- Uses system Chrome (``channel='chrome'``) for a legitimate TLS fingerprint.
- Runs headed but with the window off-screen so no GUI is visible.
- Disables Chrome's built-in Safe Browsing to avoid browser-level blocks.
- Detects and automatically bypasses Cloudflare "Suspected Phishing"
  interstitial pages by waiting for the Turnstile challenge to auto-solve,
  then submitting the bypass form.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import time
from typing import Any

from playwright.sync_api import (
    Browser,
    BrowserContext,
    BrowserType,
    Page,
    ProxySettings,
)

from socbox import egress

logger = logging.getLogger(__name__)

# Many attacks show up only for Windows visitors, so scans say they are one.
_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/{version}.0.0.0 Safari/537.36"
)

# Anti-detection init script injected into every browser context.
# Overrides the most commonly-checked fingerprinting properties so that
# the Linux container looks like a normal Windows desktop browser.
_INIT_SCRIPT = """
    Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
    Object.defineProperty(navigator, 'platform', {get: () => 'Win32'});
    Object.defineProperty(navigator, 'oscpu', {get: () => undefined});
    Object.defineProperty(navigator, 'plugins', {
        get: () => [1, 2, 3, 4, 5]
    });
    Object.defineProperty(navigator, 'languages', {
        get: () => ['en-US', 'en']
    });
    Object.defineProperty(navigator, 'hardwareConcurrency', {get: () => 8});
    Object.defineProperty(navigator, 'deviceMemory', {get: () => 8});

    // Override User-Agent Client Hints (used by modern fingerprinters)
    if (navigator.userAgentData) {
        Object.defineProperty(navigator, 'userAgentData', {
            get: () => ({
                brands: [
                    {brand: 'Chromium', version: '__VERSION__'},
                    {brand: 'Google Chrome', version: '__VERSION__'},
                    {brand: 'Not-A.Brand', version: '99'}
                ],
                mobile: false,
                platform: 'Windows',
                getHighEntropyValues: () => Promise.resolve({
                    architecture: 'x86',
                    bitness: '64',
                    model: '',
                    platform: 'Windows',
                    platformVersion: '15.0.0',
                    uaFullVersion: '__VERSION__.0.0.0',
                    fullVersionList: [
                        {brand: 'Chromium', version: '__VERSION__.0.0.0'},
                        {brand: 'Google Chrome', version: '__VERSION__.0.0.0'}
                    ]
                })
            })
        });
    }

    window.chrome = {runtime: {}};
"""


def _version(browser: Browser) -> str:
    return browser.version.split(".")[0]


def user_agent(browser: Browser) -> str:
    """Return the browser line for scans, with the version that really runs."""
    return _USER_AGENT.format(version=_version(browser))


def init_script(browser: Browser) -> str:
    """Return the script that makes a scan's pages see a Windows PC."""
    return _INIT_SCRIPT.replace("__VERSION__", _version(browser))


# Maximum time (ms) to wait for Cloudflare Turnstile to auto-solve.
_TURNSTILE_TIMEOUT_MS = 15000
_TURNSTILE_POLL_MS = 500

# Viewport used by create_context(); human-behavior simulation stays within it.
_VIEWPORT_WIDTH = 1280
_VIEWPORT_HEIGHT = 720

# How long to wait for a solved CAPTCHA without a terminal before giving up.
_CAPTCHA_SOLVE_TIMEOUT_MS = 180_000  # 3 minutes
_CAPTCHA_POLL_MS = 1000

# A page with more text than this, or with a field to fill in, can be read
# without solving its CAPTCHA.
GATE_TEXT_LENGTH = 600

# After the solve, the page needs a moment to go on, or a click on its button.
_AFTER_SOLVE_MS = 30_000
_SETTLE_MS = 2000

# Visible-iframe src signatures for CAPTCHA widgets. Includes the always-present
# anchor/checkbox frame (so a plain "I'm not a robot" gate pauses too), not just
# the image-challenge popup. A size filter in detect_interactive_captcha() skips
# hidden 0-size frames so we only fire on a rendered widget.
CAPTCHA_SIGNATURES = {
    "reCAPTCHA": [
        "recaptcha/api2/anchor", "recaptcha/api2/bframe",
        "recaptcha/enterprise/anchor", "recaptcha/enterprise/bframe",
    ],
    "hCaptcha": ["hcaptcha.com", "newassets.hcaptcha.com"],
    "Cloudflare Turnstile": ["challenges.cloudflare.com"],
}

# Names of the hidden field each provider populates once a challenge is solved.
_CAPTCHA_TOKEN_FIELDS = [
    "g-recaptcha-response",
    "h-captcha-response",
    "cf-turnstile-response",
]

def detect_interactive_captcha(page: Page) -> str:
    """Return the provider name of a *rendered* CAPTCHA widget, or ``""``.

    Matches any iframe whose src belongs to a known provider (checkbox/anchor
    or image-challenge frame) and that is actually rendered. Hidden frames -
    e.g. the reCAPTCHA image-challenge frame before it is shown - report a
    zero-size bounding box and are skipped, so this fires on a visible gate
    rather than on dormant markup.

    Args:
        page: The Playwright page to inspect.

    Returns:
        The provider name (e.g. ``"reCAPTCHA"``) or ``""`` when none is shown.
    """
    sigs_json = json.dumps(CAPTCHA_SIGNATURES)
    try:
        found = page.evaluate(f"""() => {{
            const sigs = {sigs_json};
            const frames = Array.from(document.querySelectorAll('iframe'));
            for (const f of frames) {{
                const src = f.src || '';
                const rect = f.getBoundingClientRect();
                // Skip hidden / collapsed frames; keep the ~300x78 checkbox
                // and the larger image-challenge popup.
                if (rect.width < 50 || rect.height < 20) continue;
                for (const name in sigs) {{
                    if (sigs[name].some(p => src.includes(p))) return name;
                }}
            }}
            return '';
        }}""") or ""
        return found or _captcha_in_shadow_dom(page)
    except Exception as exc:
        logger.debug("Interactive CAPTCHA detection failed: %s", exc)
        return ""


def _captcha_in_shadow_dom(page: Page) -> str:
    """Find a widget that the page's own scripts can't see, as Turnstile's."""
    for frame in getattr(page, "frames", [])[1:]:
        for name, parts in CAPTCHA_SIGNATURES.items():
            if any(part in frame.url for part in parts):
                box = frame.frame_element().bounding_box()
                if box and box["width"] >= 50 and box["height"] >= 20:
                    return name
    return ""


def hides_the_page(page: Page) -> bool:
    """Return True if the CAPTCHA is all there is: little text and nothing to fill in.

    A CAPTCHA inside a sign-in or contact form only guards the button. The page
    can be judged without it, so nobody has to solve it.
    """
    try:
        return bool(page.evaluate(f"""() => {{
            const types = ['text', 'email', 'password', 'tel', 'search'];
            const field = Array.from(document.querySelectorAll('input')).some(
                i => types.includes(i.type) && i.getBoundingClientRect().width > 0);
            const text = document.body ? document.body.innerText : '';
            return !field && text.length < {GATE_TEXT_LENGTH};
        }}"""))
    except Exception as exc:
        logger.debug("Could not look behind the CAPTCHA: %s", exc)
        return True


def _captcha_token_present(page: Page) -> bool:
    """Return True if a solved-CAPTCHA response token has been populated.

    Used as the no-terminal resume signal: a populated ``g-recaptcha-response``
    / ``h-captcha-response`` / ``cf-turnstile-response`` field means the
    challenge was solved, even though the widget itself stays on the page.
    """
    fields_json = json.dumps(_CAPTCHA_TOKEN_FIELDS)
    try:
        return bool(page.evaluate(f"""() => {{
            const names = {fields_json};
            for (const n of names) {{
                const el = document.querySelector(
                    `textarea[name="${{n}}"], input[name="${{n}}"]`
                );
                if (el && el.value && el.value.length > 20) return true;
            }}
            return false;
        }}"""))
    except Exception as exc:
        logger.debug("CAPTCHA token check failed: %s", exc)
        return False


def _poll_for_solve(page: Page, timeout_ms: int) -> bool:
    """Poll for a solved-CAPTCHA response token until *timeout_ms* elapses.

    The resume signal when there is no terminal: a filled response-token field
    means the challenge was solved (the widget itself stays on the page).

    Args:
        page: The Playwright page showing the challenge.
        timeout_ms: How long to wait before giving up.

    Returns:
        True if a solved token appeared, False on timeout.
    """
    elapsed = 0
    while elapsed < timeout_ms:
        if _captcha_token_present(page):
            return True
        page.wait_for_timeout(_CAPTCHA_POLL_MS)
        elapsed += _CAPTCHA_POLL_MS
    return False


def is_waiting_room(page: Page) -> bool:
    """Is this Cloudflare's page in between, which shows no CAPTCHA while it decides?"""
    try:
        return page.title().strip().lower().startswith(("just a moment", "attention required"))
    except Exception:  # the page is changing right now
        return True


def _document_id(page: Page) -> float:
    """Return a number that changes with every new page, or 0 while it loads."""
    try:
        return float(page.evaluate("() => performance.timeOrigin"))
    except Exception:
        return 0.0


def wait_in_takeover(page: Page, timeout_ms: int) -> bool:
    """Wait until the analyst has solved the CAPTCHA and the next page is there.

    The solve and the next page are two steps. Cloudflare takes the CAPTCHA
    away, thinks for some seconds, and only then opens the site. Other gates open the
    next page at once, so that nobody sees the solved token.
    """
    gate = 0.0  # the page that showed the CAPTCHA
    solved_at: int | None = None
    elapsed = 0
    while elapsed < timeout_ms:
        there = bool(detect_interactive_captcha(page))
        if there and not gate:
            gate = _document_id(page)
        if solved_at is None and (
            _captcha_token_present(page) or (gate and not there)
            # The scan's session can also be enough to get straight past the gate.
            or (not gate and elapsed >= _AFTER_SOLVE_MS and not hides_the_page(page))
        ):
            solved_at = elapsed
        if solved_at is not None:
            if there and not _captcha_token_present(page):
                solved_at = None  # it only loaded again
            elif elapsed - solved_at >= _AFTER_SOLVE_MS:
                return True
            elif not there and not is_waiting_room(page) and (
                _document_id(page) not in (0.0, gate) or not hides_the_page(page)
            ):
                page.wait_for_timeout(_SETTLE_MS)
                if not detect_interactive_captcha(page) and not is_waiting_room(page):
                    return True
        page.wait_for_timeout(_CAPTCHA_POLL_MS)
        elapsed += _CAPTCHA_POLL_MS
    return solved_at is not None


def wait_for_manual_captcha_solve(page: Page, provider: str) -> bool:
    """Pause the scan while the operator solves a CAPTCHA in the browser window.

    CLI path. With an interactive terminal, blocks until the operator presses
    Enter - reliable across every CAPTCHA type (the checkbox widget stays on the
    page after solving, so waiting for it to "disappear" does not work). Without
    a terminal, falls back to polling for a solved response token. The web UI
    uses ``wait_in_takeover`` instead.

    Args:
        page: The Playwright page showing the challenge.
        provider: Provider name for operator-facing messaging.

    Returns:
        True if the operator confirmed / a solved token appeared, False on
        timeout in the no-terminal fallback.
    """
    logger.warning("Interactive %s CAPTCHA detected - pausing for manual solve", provider)
    print(
        f"\n[SOC Box] {provider} CAPTCHA detected in the browser window.",
        flush=True,
    )

    if sys.stdin is not None and sys.stdin.isatty():
        try:
            input("[SOC Box] Solve it in the window, then press Enter here to continue… ")
            logger.info("Operator confirmed CAPTCHA solve - resuming")
            print("[SOC Box] Resuming analysis.\n", flush=True)
            return True
        except EOFError:
            pass  # No usable stdin after all - fall through to token polling.

    timeout_s = _CAPTCHA_SOLVE_TIMEOUT_MS // 1000
    print(
        f"[SOC Box] No interactive terminal; waiting up to {timeout_s}s for a "
        f"solved token…",
        flush=True,
    )
    if _poll_for_solve(page, _CAPTCHA_SOLVE_TIMEOUT_MS):
        logger.info("Solved CAPTCHA token detected - resuming")
        print("[SOC Box] CAPTCHA solved - resuming analysis.\n", flush=True)
        return True

    logger.warning("CAPTCHA not solved within %ds - continuing", timeout_s)
    print("[SOC Box] Timed out waiting for CAPTCHA - continuing analysis.\n", flush=True)
    return False


_NO_SANDBOX = (
    "Chrome's sandbox can't run {why}. SOC Box doesn't open hostile pages without it. {fix} "
    "SOCBOX_CHROME_SANDBOX=0 turns the sandbox off: only on a machine you can throw away."
)


class SandboxError(RuntimeError):
    """Chrome's sandbox can't run, so there is no browser."""


def _use_sandbox() -> bool:
    """Return whether Chrome runs in its sandbox: always, unless the environment says 0."""
    if os.environ.get("SOCBOX_CHROME_SANDBOX", "").strip() == "0":
        logger.warning("SOCBOX_CHROME_SANDBOX=0: Chrome opens this page without its sandbox")
        return False
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SandboxError(_NO_SANDBOX.format(why="as root", fix="Run SOC Box as a normal user."))
    return True


def _start(chromium: BrowserType, **settings: Any) -> Browser:
    """Start a browser, and say it in plain words if its sandbox is the problem."""
    try:
        return chromium.launch(**settings)
    except Exception as exc:
        if re.search("no usable sandbox|sandboxing failed", str(exc), re.IGNORECASE):
            raise SandboxError(_NO_SANDBOX.format(
                why="here", fix="The system has to allow user namespaces.",
            )) from exc
        raise


def launch_browser(chromium: BrowserType, *, interactive: bool = False) -> Browser:
    """Launch a browser configured for phishing analysis.

    Uses the system-installed Chrome (headed) to get a real TLS fingerprint
    that passes Cloudflare Turnstile.  Falls back to bundled Chromium if
    system Chrome is unavailable. Chrome's own sandbox is on.

    By default the window is pushed off-screen so no GUI is visible. In
    ``interactive`` mode the window is kept on-screen (and the fallback runs
    headed) so a human operator can solve a CAPTCHA the tool cannot.

    Args:
        chromium: ``chromium`` of a running Playwright.
        interactive: When True, keep the browser window visible and on-screen
            for human-in-the-loop CAPTCHA solving.

    Returns:
        A launched Browser instance.
    """
    base_args = [
        "--disable-blink-features=AutomationControlled",
        "--disable-features=SafeBrowsing,DnsOverHttps",
        "--disable-client-side-phishing-detection",
        "--safebrowsing-disable-download-protection",
        # Keep WebRTC from opening connections next to the proxy.
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ]
    # Every connection is checked there, see socbox.egress.
    proxy: ProxySettings = {"server": egress.proxy_url()}
    sandbox = _use_sandbox()  # Playwright turns it off unless told otherwise

    if interactive:
        # Fill the virtual display so the live noVNC viewer shows a large,
        # easy-to-read browser. The container has no window manager, so set the
        # geometry explicitly rather than relying on --start-maximized alone.
        base_args.extend([
            "--window-position=0,0",
            "--window-size=1920,1080",
            "--start-maximized",
        ])

    # Off-screen unless the operator needs to see and click the window.
    chrome_args = list(base_args)
    if not interactive:
        chrome_args.append("--window-position=-9999,-9999")

    # Try system Chrome first (headed)
    try:
        browser = _start(
            chromium,
            chromium_sandbox=sandbox,
            headless=False,
            channel="chrome",
            args=chrome_args,
            proxy=proxy,
        )
        logger.debug(
            "Launched system Chrome (headed, %s)",
            "on-screen/interactive" if interactive else "off-screen",
        )
        return browser
    except SandboxError:
        raise  # another browser has the same problem
    except Exception as exc:
        logger.debug("System Chrome not available: %s", exc)

    # Fallback: bundled Chromium. Must be headed in interactive mode so the
    # operator can actually see and solve the challenge.
    browser = _start(
        chromium,
        chromium_sandbox=sandbox,
        headless=not interactive,
        args=base_args,
        proxy=proxy,
    )
    logger.debug(
        "Launched bundled Chromium (%s)",
        "headed/interactive" if interactive else "headless",
    )
    return browser


class BrowserProcess:
    """The process of a browser, to end it when it doesn't listen any more."""

    def __init__(self, browser: Browser) -> None:
        session = browser.new_browser_cdp_session()
        try:
            processes = session.send("SystemInfo.getProcessInfo")["processInfo"]
            command = session.send("SystemInfo.getInfo")["commandLine"]
        finally:
            session.detach()
        self.id: int = next(p["id"] for p in processes if p["type"] == "browser")
        profile = re.search(r"--user-data-dir=(.*?playwright_[\w-]+)", command)
        self.profile = profile.group(1) if profile else ""

    def kill(self) -> None:
        """End the browser with all its processes, and delete its temporary folders."""
        folders = [self.profile] if self.profile else []
        try:
            # On Linux, Chrome keeps a socket in a second folder.
            folders.append(os.path.dirname(os.readlink(f"{self.profile}/SingletonSocket")))
        except OSError:
            pass
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/PID", str(self.id), "/T", "/F"],
                    capture_output=True, timeout=10,
                )
            else:
                # Playwright gives each browser a process group of its own.
                os.killpg(self.id, signal.SIGKILL)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Could not end browser process %d: %s", self.id, exc)
            return
        time.sleep(0.5)  # until nobody writes there any more
        for folder in folders:
            shutil.rmtree(folder, ignore_errors=True)


def create_context(browser: Browser) -> BrowserContext:
    """Create a browser context with anti-fingerprinting protections.

    Args:
        browser: A launched Browser instance.

    Returns:
        A configured BrowserContext.
    """
    context = browser.new_context(
        viewport={"width": _VIEWPORT_WIDTH, "height": _VIEWPORT_HEIGHT},
        ignore_https_errors=True,
        user_agent=user_agent(browser),
        locale="en-US",
        timezone_id="America/New_York",
    )
    context.add_init_script(init_script(browser))
    return context


def simulate_human_behavior(page: Page) -> None:
    """Perform brief, bounded human-like interaction on the current page.

    Invisible / score-based challenges (reCAPTCHA v3, Cloudflare Turnstile in
    managed mode) grade the session on behavioural signals - mouse movement,
    scrolling, and dwell time. A freshly-automated page with zero interaction
    scores poorly and is more likely to be challenged or blocked. This injects
    a few realistic mouse moves (with sub-steps), a small scroll down and
    partway back up, and short randomised pauses, so the session looks human
    before we evaluate or screenshot the page.

    Best-effort: any failure (e.g. the page navigated away mid-move) is
    swallowed so it never breaks the scan.

    Args:
        page: The Playwright page to interact with.
    """
    try:
        for _ in range(3):
            x = random.randint(100, _VIEWPORT_WIDTH - 100)
            y = random.randint(100, _VIEWPORT_HEIGHT - 100)
            page.mouse.move(x, y, steps=random.randint(5, 15))
            page.wait_for_timeout(random.randint(80, 220))

        page.mouse.wheel(0, random.randint(300, 600))
        page.wait_for_timeout(random.randint(200, 500))
        page.mouse.wheel(0, -random.randint(100, 300))
        page.wait_for_timeout(random.randint(150, 400))
    except Exception as exc:  # noqa: BLE001 - behaviour sim must never break a scan
        logger.debug("Human-behavior simulation skipped: %s", exc)


def is_cloudflare_warning(page: Page) -> bool:
    """Check if the current page is a Cloudflare phishing interstitial.

    Args:
        page: The Playwright page to check.

    Returns:
        True if the page is a Cloudflare phishing/malware block.
    """
    try:
        title = page.evaluate("() => document.title.toLowerCase()")
        if "suspected phishing" in title and "cloudflare" in title:
            return True
        if "suspected malware" in title and "cloudflare" in title:
            return True

        body = page.evaluate(
            "() => document.body ? document.body.innerText.toLowerCase()"
            ".substring(0, 1000) : ''"
        )
        if "suspected phishing" in body and "cloudflare" in body:
            return True
    except Exception:
        pass

    return False


def bypass_cloudflare_warning(page: Page) -> bool:
    """Wait for Turnstile to auto-solve and submit the bypass form.

    Args:
        page: A page showing a Cloudflare phishing interstitial.

    Returns:
        True if the bypass succeeded and the real page loaded.
    """
    # Wait for Turnstile token to be populated
    elapsed = 0
    while elapsed < _TURNSTILE_TIMEOUT_MS:
        try:
            has_token = page.evaluate("""() => {
                const inp = document.querySelector(
                    '[name="cf-turnstile-response"]'
                );
                return inp && inp.value && inp.value.length > 10;
            }""")
            if has_token:
                break
        except Exception:
            pass

        page.wait_for_timeout(_TURNSTILE_POLL_MS)
        elapsed += _TURNSTILE_POLL_MS

    if elapsed >= _TURNSTILE_TIMEOUT_MS:
        logger.debug("Turnstile token did not appear within timeout")
        return False

    # Submit the bypass form
    try:
        page.evaluate("() => document.querySelector('form').submit()")
        page.wait_for_timeout(5000)

        # Check that we actually left the interstitial
        if is_cloudflare_warning(page):
            return False

        return True
    except Exception as exc:
        logger.debug("Form submission failed: %s", exc)
        return False
