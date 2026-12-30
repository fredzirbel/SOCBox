"""Scanner orchestrator for SOC Box."""

from __future__ import annotations

import concurrent.futures
import logging
import threading
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import tldextract
from playwright.sync_api import Browser, Playwright, sync_playwright

from socbox import egress
from socbox.analyzers import ADDRESS_ANALYZERS, VISIT_ANALYZERS
from socbox.analyzers.page_content import PageContentAnalyzer
from socbox.brands import owned_by_brand
from socbox.browser import launch_browser
from socbox.classification import classify
from socbox.detectors import aitm, malware, oauth, phishing
from socbox.indicators import collect, host_of
from socbox.models import (
    AnalyzerResult,
    AnalyzerStatus,
    FeedResult,
    PageFacts,
    ScanReport,
)
from socbox.scoring import Check, feed_weight
from socbox.verdict import decide, outside_evidence
from socbox.visit import EventCallback, Screen, Visit, open_link, screenshots

logger = logging.getLogger(__name__)

# Findings about an address that count as a second sign against a page. A missing mail or DNS
# record can't be one: the page was just shown.
_ADDRESS_SIGNS = frozenset({
    "raw_ip", "typosquat", "at_sign", "foreign_letters", "tld", "hyphens", "deep_subdomain",
    "encoded", "shortener", "new_domain", "young_domain",
})

# The one analyzer that needs no network
_PASSIVE = "URL Lexical Analysis"

# ---------------------------------------------------------------------------
# Thread-local browser pool
# ---------------------------------------------------------------------------
# Each scan executor thread gets its own Playwright + Browser instance.
# Playwright's sync API is greenlet-bound to a single thread, so sharing
# a browser across threads causes segfaults.  Thread-local storage ensures
# each worker has an independent, persistent browser.

_tls = threading.local()
_all_browsers_lock = threading.Lock()
_all_browsers: list[tuple[Playwright, Browser]] = []


def _get_browser(interactive: bool = False) -> tuple[Playwright, Browser]:
    """Return the thread-local Playwright + Browser, creating them if needed.

    Each worker thread in the scan executor pool maintains its own
    persistent browser.  If the cached browser has crashed, it is
    automatically restarted.

    Args:
        interactive: When True, launch the browser on-screen so an operator
            can solve CAPTCHAs manually (human-in-the-loop mode).

    Returns:
        Tuple of (Playwright, Browser).
    """
    pw = getattr(_tls, "pw", None)
    browser = getattr(_tls, "browser", None)

    # Window placement (on-screen or off-screen) is fixed when Chromium starts,
    # so a change of the interactive mode needs a new browser.
    if pw is not None and browser is not None:
        if getattr(_tls, "interactive", False) != interactive:
            logger.info("Interactive mode changed, relaunching browser")
            _close_thread_browser()
            pw = browser = None
        else:
            if browser.is_connected():
                return pw, browser
            logger.warning("Thread-local browser is dead, restarting…")
            _close_thread_browser()
            pw = browser = None

    pw = sync_playwright().start()
    browser = launch_browser(pw.chromium, interactive=interactive)
    _tls.pw = pw
    _tls.browser = browser
    _tls.interactive = interactive

    with _all_browsers_lock:
        _all_browsers.append((pw, browser))

    return pw, browser


def _close_thread_browser() -> None:
    """Close the thread-local browser and stop Playwright.

    Safe to call even if nothing is cached on this thread.
    """
    browser = getattr(_tls, "browser", None)
    pw = getattr(_tls, "pw", None)

    if browser is not None:
        try:
            browser.close()
        except Exception:
            pass
        _tls.browser = None
        with _all_browsers_lock:
            _all_browsers[:] = [entry for entry in _all_browsers if entry[1] is not browser]

    if pw is not None:
        try:
            pw.stop()
        except Exception:
            pass
        _tls.pw = None

    _tls.interactive = False


def shutdown_browser() -> None:
    """Close all browsers across all worker threads on app shutdown."""
    with _all_browsers_lock:
        for pw, browser in _all_browsers:
            try:
                browser.close()
            except Exception:
                pass
            try:
                pw.stop()
            except Exception:
                pass
        _all_browsers.clear()


# ---------------------------------------------------------------------------
# Main scan entry point
# ---------------------------------------------------------------------------

def scan_url(
    url: str,
    config: dict[str, Any],
    passive_only: bool = False,
    screenshot_dir: str = "",
    on_event: EventCallback = None,
    interactive: bool = False,
    human_present: bool = False,
) -> ScanReport:
    """Open the link once, run all checks and produce a ScanReport.

    The checks of the pasted address (name, domain, certificate, feeds) start at
    once in a thread pool, while this thread opens the link in the browser. If
    the link leads to another domain, they run for that one too. Everything else
    reads the recording of the visit.

    Args:
        url: The URL to analyze.
        config: The loaded SOC Box configuration dictionary.
        passive_only: If True, only look at the address itself (no network).
        screenshot_dir: Directory to save screenshots. Empty string disables.
        on_event: Optional callback for streaming events (SSE).
        interactive: If True, run the browser on-screen and pause on an
            unsolvable CAPTCHA so the operator can solve it by hand. CLI /
            local single-scan use.
        human_present: If True, an analyst is watching this scan in the web UI
            and can solve an un-automatable CAPTCHA live via the noVNC takeover.
            Set only for single interactive web scans - never for bulk, agent,
            or async scans, which must not block on a human.

    Returns:
        A completed ScanReport with scores and findings.
    """
    egress.configure(config)

    def emit(event_type: str, data: dict) -> None:
        if on_event is not None:
            try:
                on_event(event_type, data)
            except Exception as exc:
                logger.debug("Event callback failed for %s: %s", event_type, exc)

    def emit_result(result: AnalyzerResult) -> None:
        emit("analyzer", {"result": {**asdict(result), "status": result.status.value}})

    visit = Visit(url, problem="The page was not opened (passive scan).")
    skipped = "Skipped (passive-only mode: network/browser analyzers disabled)"
    if not passive_only and (problem := egress.vpn_problem()):
        # Better no scan than one from the home address.
        passive_only = True
        visit.problem, skipped = problem, "Skipped: the VPN proxy doesn't answer"
    active = [cls for cls in ADDRESS_ANALYZERS if not passive_only or cls.name == _PASSIVE]
    with concurrent.futures.ThreadPoolExecutor(2 * len(ADDRESS_ANALYZERS)) as pool:
        def job(cls: Any, address: str) -> tuple[Any, AnalyzerResult]:
            answer = _run(cls, config, address, config)
            if address == url:
                emit_result(answer[1])
            return answer

        def check(address: str) -> list[concurrent.futures.Future]:
            return [pool.submit(job, cls, address) for cls in active]

        checks = {_domain(url): check(url)}
        if not passive_only:
            try:
                _pw, browser = _get_browser(interactive=interactive)
            except Exception as exc:
                logger.warning("Failed to get browser: %s", exc)
                browser = None
            visit = open_link(
                url, config, browser, screenshot_dir=screenshot_dir, on_event=emit,
                interactive=interactive, human_present=human_present,
            )
            # A tracker or a hacked site often only leads to the page that counts.
            if _domain(visit.landing_url) not in checks:
                checks[_domain(visit.landing_url)] = check(visit.landing_url)
        answers = {domain: [f.result() for f in futures] for domain, futures in checks.items()}

    if len(answers) > 1:
        for domain, pairs in answers.items():
            for analyzer, result in pairs:
                _name_domain(domain, result, getattr(analyzer, "last_feed_results", []))
    results = [_merge([result for _, result in same]) for same in zip(*answers.values())]
    feeds = _merge_feeds([
        feed for pairs in answers.values() for analyzer, _ in pairs
        for feed in getattr(analyzer, "last_feed_results", [])
    ])
    if len(answers) > 1:
        for result in results:
            emit_result(result)
    emit("feed_results", {"feeds": [asdict(f) for f in feeds]})

    pages = [_read_screen(screen, visit, config) for screen in visit.screens]
    for page in pages:
        # The page's own address counts first, then the one that was pasted.
        for domain in (_domain(f"https://{page.host}"), _domain(url)):
            _note_address(page, [result for _, result in answers.get(domain, [])])

    links, file = [], None
    if not passive_only:
        try:
            for cls in VISIT_ANALYZERS:
                analyzer, result = _run(cls, config, visit, pages, config)
                results.append(result)
                emit_result(result)
                links = getattr(analyzer, "links", links)
                file = getattr(analyzer, "file", file)
        finally:
            visit.clean_up()
    if file is not None:
        emit("file_download", {"info": asdict(file)})
    ran = {r.analyzer_name for r in results}
    results += [
        AnalyzerResult(cls.name, AnalyzerStatus.SKIPPED, error_message=skipped)
        for cls in [*ADDRESS_ANALYZERS, *VISIT_ANALYZERS] if cls.name not in ran
    ]

    landing = pages[visit.landing] if pages else PageFacts()
    if any(not page.problem for page in pages[visit.landing + 1:]):
        landing.problem = ""  # the visit got past the check in front of the site
    landing.problem = landing.problem or visit.problem
    if file is not None and file.harmless and not pages:
        landing.problem = ""  # SOC Box saw all that there is: the file
    evidence = [
        # Of the proofs, the first one names the attack.
        *aitm.detect(visit, pages, config),
        *oauth.detect(visit, pages, config),
        *phishing.detect(visit, pages, config),
        *malware.detect(visit, pages, config, file),
    ]
    verdict = decide(
        results, feeds, [*outside_evidence(pages, file), *evidence], file, landing.problem, config,
        _checks(visit, results, feeds, landing, config),
    )
    if pages and visit.problem and verdict.reason != visit.problem:
        verdict.reasons.append(visit.problem)
    # What SOC Box says by itself, as if nobody else knew the page yet. The live test
    # uses it: a page that VirusTotal lists says little about how well SOC Box
    # recognizes new ones.
    own_verdict = decide(
        results, [], evidence, file, landing.problem or landing.blocked_as, config,
    )

    # Name the attack techniques of each screen (ClickFix, encoded command, phishing, ...).
    classifications = list({
        technique.id: technique for page in pages for technique in classify(
            page_text=page.text, scripts=page.scripts, findings=page.findings, file_download=file,
            attacks={e.type for e in evidence},
        )
    }.values())

    emit("score", {
        "overall_score": verdict.score,
        "confidence": verdict.confidence,
        "risk_category": verdict.category.value,
        "recommendation": verdict.reason,
        "attack_type": verdict.attack_type,
        "reasons": verdict.reasons,
    })
    emit("classifications", {"classifications": [asdict(c) for c in classifications]})
    emit("score_breakdown", verdict.breakdown)

    pictures = screenshots(visit)
    return ScanReport(
        url=url,
        overall_score=verdict.score,
        risk_category=verdict.category,
        confidence=verdict.confidence,
        analyzer_results=results,
        feed_results=feeds,
        redirect_chain=visit.redirect_chain,
        path=visit.path,
        recommendation=verdict.reason,
        timestamp=datetime.now(timezone.utc).isoformat(),
        screenshot_path=(
            str(Path(screenshot_dir) / visit.screens[visit.landing].screenshot)
            if visit.screens and visit.screens[visit.landing].screenshot else ""
        ),
        discovered_links=links,
        file_download=file,
        screens=pictures,
        threat_classifications=classifications,
        score_breakdown=verdict.breakdown,
        final_url=visit.landing_url,
        page_text=landing.text,
        verdict_without_feeds=own_verdict.category.value,
        attack_type=verdict.attack_type,
        reasons=verdict.reasons,
        indicators=collect(visit, file, config),
    )


def _domain(url: str) -> str:
    host = host_of(url)
    return tldextract.extract(host).registered_domain or host


def _run(analyzer_cls: Any, config: dict[str, Any], *args: Any) -> tuple[Any, AnalyzerResult]:
    """Run one analyzer. An error in it must not stop the scan."""
    analyzer = analyzer_cls()
    try:
        return analyzer, analyzer.analyze(*args)
    except Exception as exc:
        logger.warning("%s failed: %s", analyzer.name, exc)
        return analyzer, AnalyzerResult(
            analyzer.name, AnalyzerStatus.ERROR, error_message=str(exc),
        )


def _read_screen(screen: Screen, visit: Visit, config: dict[str, Any]) -> PageFacts:
    try:
        return PageContentAnalyzer().read(screen, visit, config)
    except Exception as exc:
        logger.warning("Could not read the page at %s: %s", screen.url, exc)
        return PageFacts(problem="The page could not be read.")


def _name_domain(domain: str, result: AnalyzerResult, feeds: list[FeedResult]) -> None:
    """Say in each finding which domain it is about."""
    for finding in result.findings:
        finding.description += f": {domain}"
    for feed in feeds:
        feed.details += f": {domain}"


def _merge(results: list[AnalyzerResult]) -> AnalyzerResult:
    """Make one result of one analyzer's answers for the pasted and the landing domain."""
    done = [r for r in results if r.status is AnalyzerStatus.COMPLETED] or results
    return replace(done[0], findings=[f for r in done for f in r.findings])


def _merge_feeds(feeds: list[FeedResult]) -> list[FeedResult]:
    """Keep one answer of each feed: the one that weighs the most.

    Without a match, an error comes first. Then nobody knows about one of the domains.
    """
    best: dict[str, FeedResult] = {}
    for feed in feeds:
        known = best.get(feed.feed_name)
        if known is None or _hits(feed) > _hits(known):
            best[feed.feed_name] = feed
    return list(best.values())


def _hits(feed: FeedResult) -> tuple[float, bool, bool]:
    return feed_weight(feed), feed.matched, not feed.answered


def _checks(
    visit: Visit, results: list[AnalyzerResult], feeds: list[FeedResult], landing: PageFacts,
    config: dict[str, Any],
) -> list[Check]:
    """Say what SOC Box could find out. What it couldn't makes Nothing Found less sure."""
    seen = "Saw the page" if visit.screens else "Looked into the file"
    checks = [Check("Did not see the page" if landing.problem else seen, not landing.problem)]
    if visit.screens and not landing.problem:
        walked = visit.screens[visit.landing + 1:] or visit.clipboard or visit.external_apps
        if owned_by_brand(host_of(visit.screens[-1].url), config):
            checks.append(Check("Typed nothing, the site belongs to a known brand", True))
        elif not config.get("interaction", {}).get("enabled", False):
            checks.append(Check("Clicked nothing, the settings say so", False, 10.0))
        elif visit.dead_step:
            checks.append(Check(f"{visit.dead_step}, but nothing happened", False, 10.0))
        else:
            checks.append(Check(
                "Clicked through the page" if walked else "Found nothing to click", True,
            ))
    known = any(
        r.analyzer_name == "WHOIS/DNS Inspection" and r.status is AnalyzerStatus.COMPLETED
        and not any(f.sign == "age_unknown" for f in r.findings) for r in results
    )
    checks.append(Check(f"Age of the domain {'known' if known else 'unknown'}", known, 5.0))
    checks += [
        Check(f"{feed.feed_name} {'answered' if feed.answered else 'did not answer'}",
              feed.answered, 20.0 / len(feeds)) for feed in feeds
    ] or [Check("No threat feed was asked", False, 20.0)]
    return checks


def _note_address(page: PageFacts, results: list[AnalyzerResult]) -> None:
    """Note what makes the address of a page suspicious, for the detectors."""
    for result in results:
        for finding in result.findings:
            text = finding.description
            sentence = text[0].lower() + text[1:]
            if finding.sign == "new_domain":
                page.new_domain = page.new_domain or sentence
            if finding.sign == "new_certificate":
                page.new_certificate = page.new_certificate or sentence
            if finding.sign in _ADDRESS_SIGNS:
                page.address_sign = page.address_sign or sentence
