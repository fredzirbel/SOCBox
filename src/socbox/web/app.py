"""FastAPI web application for SOC Box."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests as http_requests
import uvicorn
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.responses import Response, StreamingResponse

from socbox import egress, store
from socbox.alert import clean_context, read_alert, refang, why_no_link
from socbox.config import get_api_key, load_config
from socbox.enrich import enrich_ips
from socbox.feeds.virustotal import scanned_engine_total
from socbox.indicators import host_of
from socbox.models import RiskCategory, ScanReport
from socbox.netguard import target_block_reason
from socbox.scanner import scan_url, shutdown_browser
from socbox.visit import way_from
from socbox.web import practice, writeup
from socbox.web.auth import (
    SameOriginMiddleware,
    SecurityHeadersMiddleware,
    build_csp,
    init_auth,
    verify_auth_or_exit,
)
from socbox.web.defang import defang as defang_url
from socbox.web.escalation import generate_kql_queries
from socbox.web.osint import generate_osint_links, lookup_link, site_domain

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
_WEB_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _WEB_DIR.parent.parent.parent
if not (_PROJECT_ROOT / "pyproject.toml").exists():
    # Installed as a package, as in the container. Scans saved next to the package
    # would be lost with the next update.
    _PROJECT_ROOT = Path.cwd()
_SCREENSHOT_DIR = _PROJECT_ROOT / "screenshots"

# ---------------------------------------------------------------------------
# Configuration (loaded once at startup)
# ---------------------------------------------------------------------------
_config: dict[str, Any] = load_config()

# ---------------------------------------------------------------------------
# Dedicated scan executor (bounded worker pool)
# ---------------------------------------------------------------------------
# Each worker thread gets its own persistent (headed Chrome) Playwright browser
# via thread-local storage (see scanner._get_browser). This allows concurrent
# scans while respecting Playwright's greenlet-bound API. Concurrency is tunable
# via bulk.max_concurrent but HARD-CAPPED: each parallel scan is a full Chrome,
# so unbounded concurrency exhausts RAM/CPU (OOM, timeouts) rather than going
# faster. See the bulk-concurrency notes in config/default.yaml.
_MAX_CONCURRENT_SCANS = max(
    1, min(8, int(_config.get("bulk", {}).get("max_concurrent", 5) or 5))
)
_scan_executor = ThreadPoolExecutor(
    max_workers=_MAX_CONCURRENT_SCANS, thread_name_prefix="socbox-scan",
)

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """FastAPI lifespan handler for startup/shutdown tasks.

    On shutdown: close all persistent Playwright browsers across worker
    threads and shut down the executor pool.
    """
    yield
    # Shutdown: close all browsers (shutdown_browser is thread-safe now)
    try:
        shutdown_browser()
    except Exception:
        pass
    _scan_executor.shutdown(wait=False)


app = FastAPI(title="SOC Box", version="0.1.0", lifespan=_lifespan)

templates = Jinja2Templates(directory=str(_WEB_DIR / "templates"))

# ---------------------------------------------------------------------------
# Rate limiting (slowapi) - keyed on service token (agent) or client IP
# ---------------------------------------------------------------------------


def _ratelimit_key(request: Request) -> str:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return "tok:" + header[7:].strip()[:24]
    return get_remote_address(request)


def _scan_rate_limit() -> str:
    return f"{_config.get('ratelimit', {}).get('scan_per_minute', 30)}/minute"


limiter = Limiter(key_func=_ratelimit_key)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


def _static_version() -> str:
    """Cache-busting token for static assets.

    Returns the latest mtime of the CSS and JS files, appended to their URLs as
    ``?v=``. It changes whenever those files change (and on each image
    rebuild), so browsers fetch fresh assets instead of serving a stale cached
    stylesheet after a redesign.
    """
    files = (_WEB_DIR / "static").glob("*.*")
    return str(int(max(path.stat().st_mtime for path in files)))


templates.env.globals["static_v"] = _static_version()

# Severity ordering for findings: highest priority first
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sort_by_severity(findings: list) -> list:
    """Sort findings by severity (critical first, info last).

    Args:
        findings: List of Finding dataclass instances or dicts.

    Returns:
        A new list sorted by severity priority.
    """
    def _get_severity(f: Any) -> int:
        sev = f.get("severity", "") if isinstance(f, dict) else getattr(f, "severity", "")
        return _SEVERITY_ORDER.get(sev, 5)

    return sorted(findings, key=_get_severity)


templates.env.filters["sort_by_severity"] = _sort_by_severity
templates.env.filters["defang"] = defang_url
templates.env.filters["defang_indicator"] = writeup.defang_indicator
templates.env.globals["lookup_link"] = lookup_link
templates.env.globals["kind_names"] = writeup.KIND_NAMES


def _filesizeformat(value: int) -> str:
    """Format a byte count as a human-readable file size.

    Args:
        value: Size in bytes.

    Returns:
        Human-readable size string (e.g. '1.5 MB').
    """
    if value < 1024:
        return f"{value} B"
    elif value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    else:
        return f"{value / (1024 * 1024):.1f} MB"


templates.env.filters["filesizeformat"] = _filesizeformat


def _json_script_safe(obj: Any) -> str:
    """Serialize *obj* to JSON safe to embed inside an HTML ``<script>`` block.

    ``json.dumps`` leaves ``<``, ``>``, ``&`` and the U+2028/U+2029 line
    separators intact - any of which can break out of a ``<script>`` context
    (e.g. a scanned page delivering a file whose name contains ``</script>``,
    or classification evidence lifted from attacker-controlled page text).
    Escaping them as ``\\uXXXX`` keeps the JSON valid while preventing the
    markup/JS injection that ``{{ ... | safe }}`` would otherwise allow.
    """
    return (
        json.dumps(obj, default=str)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )


# Serve CSS/JS static assets
app.mount("/static", StaticFiles(directory=str(_WEB_DIR / "static")), name="static")

# Serve screenshot images
_SCREENSHOT_DIR.mkdir(exist_ok=True)
app.mount("/screenshots", StaticFiles(directory=str(_SCREENSHOT_DIR)), name="screenshots")

# Authentication: OIDC SSO for analysts + bearer service tokens for the agent.
# Wires session + enforcement middleware and the /login /auth/callback /logout
# /health routes. Fail-closed validation for a real OIDC deploy runs in main().
init_auth(app, _config)

app.add_middleware(SameOriginMiddleware)

# Security response headers (outermost: applies to every response, incl. auth
# redirects/401s). Added after init_auth so it wraps the auth + session layers.
app.add_middleware(SecurityHeadersMiddleware, csp=build_csp(_config))

# ---------------------------------------------------------------------------
# In-memory scan store with disk-backed cache
# ---------------------------------------------------------------------------
_scans: dict[str, dict[str, Any]] = {}
_bulk_scans: dict[str, dict[str, Any]] = {}
_scans_lock = threading.RLock()
_bulk_scans_lock = threading.RLock()
_ID = re.compile(r"[0-9a-f]{12}")  # of a scan or a bulk session
_CACHE_FILE = _SCREENSHOT_DIR / "scan_cache.json"
_BULK_CACHE_FILE = _SCREENSHOT_DIR / "bulk_cache.json"
_DB_PATH = _SCREENSHOT_DIR / "socbox.db"  # durable scans + dispositions
_CACHE_TTL = 86400  # 24 hours in seconds
_MAX_BULK = 50  # links in one batch
_MAX_BULK_URL = 10_000

logger = logging.getLogger(__name__)


def _serialize_scans() -> list[dict]:
    """Convert the in-memory scan store to JSON-serialisable dicts."""
    with _scans_lock:
        entries = list(_scans.values())
    return [_serialize_scan(entry) for entry in entries]


def _serialize_scan(entry: dict[str, Any]) -> dict[str, Any]:
    """Return a scan entry with all dataclass fields flattened, for the disk."""
    d = {
        "scan_id": entry["scan_id"],
        "domain": entry["domain"],
        "ip": entry["ip"],
        "disposition": entry.get("disposition"),
        "answers": entry.get("answers") or {},
        "alert": entry.get("alert") or {},
        "route": entry.get("route", ""),
        "report": asdict(entry["report"]),
    }
    # Store enum values as strings for JSON
    d["report"]["risk_category"] = entry["report"].risk_category.value
    for ar in d["report"]["analyzer_results"]:
        ar["status"] = ar["status"].value if hasattr(ar["status"], "value") else ar["status"]
    return d


def _deserialize_scans(entries: list[dict]) -> dict[str, dict[str, Any]]:
    """Rebuild the in-memory scan store from cached JSON dicts.

    Args:
        entries: List of serialised scan entry dicts from disk.

    Returns:
        Dict keyed by scan_id with full dataclass objects restored.
    """
    from socbox.models import (
        AnalyzerResult,
        AnalyzerStatus,
        DiscoveredLink,
        FeedResult,
        FileDownloadInfo,
        Finding,
        ThreatClassification,
    )

    # Build reverse lookup for enums
    _rc_map = {e.value: e for e in RiskCategory}
    # Legacy compatibility for cached scans from before the scoring overhaul
    _rc_map["Safe"] = RiskCategory.NOTHING_FOUND
    _rc_map["Suspicious"] = RiskCategory.UNCERTAIN
    _rc_map["Likely Phishing"] = RiskCategory.UNCERTAIN
    _rc_map["Confirmed Phishing"] = RiskCategory.MALICIOUS
    _as_map = {e.value: e for e in AnalyzerStatus}

    scans = {}
    for entry in entries:
        try:
            rd = entry["report"]

            analyzer_results = []
            for ar in rd.get("analyzer_results", []):
                findings = [
                    Finding(f["description"], f["severity"], f.get("sign", ""))
                    for f in ar.get("findings", [])
                ]
                analyzer_results.append(AnalyzerResult(
                    analyzer_name=ar["analyzer_name"],
                    status=_as_map.get(ar["status"], AnalyzerStatus.COMPLETED),
                    findings=findings,
                    error_message=ar.get("error_message", ""),
                ))

            feed_results = [
                FeedResult(
                    feed_name=fr["feed_name"],
                    matched=fr["matched"],
                    details=fr.get("details", ""),
                    raw_response=fr.get("raw_response", {}),
                    display_order=fr.get("display_order", 99),
                    answered=fr.get("answered", True),
                )
                for fr in rd.get("feed_results", [])
            ]

            discovered_links = [
                DiscoveredLink(**dl)
                for dl in rd.get("discovered_links", [])
            ]

            file_download = None
            fd = rd.get("file_download")
            if fd:
                file_download = FileDownloadInfo(**fd)

            classifications = [
                ThreatClassification(**tc) for tc in rd.get("threat_classifications", [])
            ]

            report = ScanReport(
                url=rd["url"],
                overall_score=rd["overall_score"],
                risk_category=_rc_map.get(rd["risk_category"], RiskCategory.COULD_NOT_CHECK),
                confidence=rd.get("confidence", 50.0),
                analyzer_results=analyzer_results,
                feed_results=feed_results,
                redirect_chain=rd.get("redirect_chain", []),
                path=rd["path"] if "path" in rd else _old_path(rd),
                recommendation=rd.get("recommendation", ""),
                timestamp=rd.get("timestamp", ""),
                screenshot_path=rd.get("screenshot_path", ""),
                osint_links=rd.get("osint_links", []),
                resolved_ip=rd.get("resolved_ip", ""),
                discovered_links=discovered_links,
                file_download=file_download,
                screens=rd.get("screens", []),
                threat_classifications=classifications,
                score_breakdown=rd.get("score_breakdown", {}) or {},
                final_url=rd.get("final_url", ""),
                page_text=rd.get("page_text", ""),
                verdict_without_feeds=rd.get("verdict_without_feeds", ""),
                attack_type=rd.get("attack_type", ""),
                reasons=rd.get("reasons", []),
                indicators=rd.get("indicators", []),
            )

            scans[entry["scan_id"]] = {
                "scan_id": entry["scan_id"],
                "report": report,
                "domain": entry.get("domain", ""),
                "ip": entry.get("ip", ""),
                "disposition": entry.get("disposition"),
                "answers": entry.get("answers") or {},
                "alert": entry.get("alert") or {},
                "route": entry.get("route", ""),
            }
        except Exception as exc:
            logger.warning("Skipping corrupt cache entry %s: %s", entry.get("scan_id"), exc)
            continue

    return scans


def _old_path(report: dict[str, Any]) -> list[dict[str, str]]:
    """Return the pages on the way for a report from before SOC Box kept them."""
    return way_from(report["url"], [
        *((hop, "Redirect") for hop in report.get("redirect_chain", [])),
        *((s["url"], s["action"]) for s in report.get("screens", []) if s.get("action")),
    ])


def _prune_expired(scans: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Remove scan entries older than the cache TTL.

    Args:
        scans: The scan store dict.

    Returns:
        A new dict with only non-expired entries.
    """
    now = datetime.now(timezone.utc)
    pruned = {}
    for scan_id, entry in scans.items():
        ts = entry["report"].timestamp
        try:
            scan_time = datetime.fromisoformat(ts)
            if (now - scan_time).total_seconds() < _CACHE_TTL:
                pruned[scan_id] = entry
        except (ValueError, TypeError):
            pruned[scan_id] = entry  # Keep entries with unparseable timestamps
    return pruned


def _load_cache() -> None:
    """Load scan results from the cache file on disk.

    Populates ``_scans`` with entries that are still within the TTL window.
    Silently ignores missing or corrupt cache files.
    """
    global _scans
    try:
        store.init(_DB_PATH)
        entries = store.load_entries()
        # One-time migration: import any legacy JSON cache into SQLite.
        if not entries and _CACHE_FILE.exists():
            entries = json.loads(_CACHE_FILE.read_text(encoding="utf-8"))
            store.save_entries(entries)
        with _scans_lock:
            _scans = _prune_expired(_deserialize_scans(entries))
        logger.info("Loaded %d scan(s) from store.", len(_scans))
    except Exception as exc:
        logger.warning("Failed to load scan store: %s", exc)


def _save_cache() -> None:
    """Persist the current scan store to disk atomically.

    Prunes expired entries first, then writes to a temporary file and
    renames to avoid corruption on crash.
    """
    global _scans
    try:
        with _scans_lock:
            _scans = _prune_expired(_scans)
        store.save_entries(_serialize_scans())
    except Exception as exc:
        logger.warning("Failed to save scan store: %s", exc)


def _run_scan(url: str, alert: dict[str, str]) -> dict[str, Any]:
    """Scan *url* on a worker thread that owns a browser. Return the store entry."""
    report = scan_url(url, _config, screenshot_dir=str(_SCREENSHOT_DIR))
    return _store_report(uuid.uuid4().hex[:12], report, alert)


def _store_report(scan_id: str, report: ScanReport, alert: dict[str, str]) -> dict[str, Any]:
    """Add the lookups that every report needs, keep it, and return its store entry."""
    domain, ip = site_domain(report.url), _resolve_ip(report.url)
    report.resolved_ip = ip
    host = host_of(report.url)
    if ip and ip != host and any(
        row["kind"] in ("domain", "host") and f".{host}".endswith("." + row["value"])
        for row in report.indicators
    ):
        report.indicators.append({
            "kind": "resolved ip", "value": ip,
            "note": f"Address of {host}. Often shared by many sites: "
                    "search for it, but don't block it.",
        })
    report.osint_links = generate_osint_links(
        report.url, domain, ip, redirect_chain=report.redirect_chain,
    )
    entry = {
        "scan_id": scan_id,
        "report": report,
        "domain": domain,
        "ip": ip,
        "alert": alert,
        "route": egress.route(),
    }
    with _scans_lock:
        _scans[scan_id] = entry
    _save_cache()
    return entry


# ---------------------------------------------------------------------------
# Bulk scan session cache
# ---------------------------------------------------------------------------


class _InputError(Exception):
    """The input can't be scanned. The message tells the analyst why."""

    def __init__(self, message: str, **more: Any) -> None:
        super().__init__(message)
        self.more = more


def _clean_bulk(data: dict[str, Any]) -> dict[str, Any]:
    """Check a bulk session that a client sent. Everybody who opens it gets it back."""
    bulk_id, urls, results = data.get("bulk_id"), data.get("urls"), data.get("results")
    if not isinstance(bulk_id, str) or not _ID.fullmatch(bulk_id):
        raise _InputError("bulk_id must be 12 characters from 0-9 and a-f")
    urls = [str(url)[:_MAX_BULK_URL] for url in urls] if isinstance(urls, list) else []
    results = results if isinstance(results, list) else []
    if max(len(urls), len(results)) > _MAX_BULK:
        raise _InputError(f"A batch can have {_MAX_BULK} links")
    try:
        created = datetime.fromisoformat(str(data.get("created")))
    except ValueError:
        created = None
    if created is None or created.tzinfo is None:
        created = datetime.now(timezone.utc)
    return {
        "bulk_id": bulk_id,
        "urls": urls,
        "results": [_clean_bulk_result(result) for result in results],
        "created": created.isoformat(),
    }


def _clean_bulk_result(result: Any) -> dict[str, Any] | None:
    if not isinstance(result, dict):
        return None
    scan_id, category = result.get("scan_id"), result.get("risk_category")
    if scan_id and not (isinstance(scan_id, str) and _ID.fullmatch(scan_id)):
        raise _InputError("scan_id must be 12 characters from 0-9 and a-f")
    confidence = result.get("confidence")
    return {
        "scan_id": scan_id or None,
        "risk_category": category if category in [c.value for c in RiskCategory] else None,
        "confidence": confidence if isinstance(confidence, (int, float)) else None,
        "error": bool(result.get("error")),
    }


def _load_bulk_cache() -> None:
    """Load bulk scan sessions from disk."""
    global _bulk_scans
    if not _BULK_CACHE_FILE.exists():
        return
    try:
        data = json.loads(_BULK_CACHE_FILE.read_text(encoding="utf-8"))
        now = datetime.now(timezone.utc)
        with _bulk_scans_lock:
            for bs in data:
                try:
                    ts = datetime.fromisoformat(bs["created"])
                    if (now - ts).total_seconds() < _CACHE_TTL:
                        _bulk_scans[bs["bulk_id"]] = _clean_bulk(bs)
                except (ValueError, TypeError, KeyError, _InputError):
                    continue
        logger.info("Loaded %d cached bulk session(s) from disk.", len(_bulk_scans))
    except Exception as exc:
        logger.warning("Failed to load bulk cache: %s", exc)


def _save_bulk_cache() -> None:
    """Persist bulk scan sessions to disk atomically."""
    try:
        now = datetime.now(timezone.utc)
        pruned = {}
        with _bulk_scans_lock:
            bulk_items = list(_bulk_scans.items())
        for bid, bs in bulk_items:
            try:
                ts = datetime.fromisoformat(bs["created"])
                if (now - ts).total_seconds() < _CACHE_TTL:
                    pruned[bid] = bs
            except (ValueError, TypeError):
                pruned[bid] = bs
        payload = json.dumps(list(pruned.values()), default=str, ensure_ascii=False)
        fd, tmp_path = tempfile.mkstemp(
            dir=str(_SCREENSHOT_DIR), suffix=".tmp", prefix="bulk_cache_",
        )
        closed = False
        try:
            os.write(fd, payload.encode("utf-8"))
            os.close(fd)
            closed = True
            os.replace(tmp_path, str(_BULK_CACHE_FILE))
        except Exception:
            if not closed:
                os.close(fd)
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise
    except Exception as exc:
        logger.warning("Failed to save bulk cache: %s", exc)


# Hydrate from disk on startup
_load_cache()
_load_bulk_cache()


def _resolve_ip(url: str) -> str:
    """Attempt to resolve the domain in *url* to an IP address.

    Uses the shared DNS utility which falls back to DNS-over-HTTPS
    when the system resolver blocks the domain.

    Args:
        url: The URL whose domain should be resolved.

    Returns:
        The resolved IPv4 address string, or empty string on failure.
    """
    from socbox.dns_util import resolve_hostname

    return resolve_hostname(url)


@app.exception_handler(_InputError)
async def _input_error(request: Request, exc: _InputError) -> JSONResponse:
    # "detail" is what older clients read
    return JSONResponse({"error": str(exc), "detail": str(exc), **exc.more}, status_code=400)


async def _json_body(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except ValueError:
        body = None
    return body if isinstance(body, dict) else {}


def _read_input(text: Any) -> dict[str, Any]:
    """Return the links and the alert fields of a pasted text, ready for JSON."""
    text = text if isinstance(text, str) else ""
    alert = read_alert(text)
    if not alert.links:
        raise _InputError(why_no_link(text, alert))
    links = []
    for link in alert.links:
        names, pasted = alert.unpacked.get(link, ([], link))
        links.append({
            "url": link, "defanged": defang_url(link),
            "pasted": pasted, "unpacked": " and ".join(names),
        })
    return {
        "links": links,
        "alert": alert.context(),
        "left_out": [defang_url(link) for link in alert.left_out],
    }


def _one_link(text: Any, context: Any = None) -> tuple[str, dict[str, str]]:
    """Read the input of any scan: return its one link and what to keep of the alert.

    *context* holds the alert fields if the analyst chose the link from an alert.
    """
    found = _read_input(text)
    if len(found["links"]) > 1:
        raise _InputError(
            f"This text holds {len(found['links'])} links, and a scan opens one. "
            "Choose one, or send all of them to Bulk Scan.", **found,
        )
    link = found["links"][0]
    _enforce_ssrf(link["url"])
    alert = clean_context(context) if context else found["alert"]
    if link["unpacked"]:
        alert.update(unpacked=link["unpacked"], pasted=link["pasted"])
    return link["url"], alert


async def _scan_target(request: Request) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Return the link, the alert fields and the JSON body of an API call."""
    body = await _json_body(request)
    # In a thread, because it looks up the host
    url, alert = await asyncio.to_thread(_one_link, body.get("url"), body.get("alert"))
    return url, alert, body


def _enforce_ssrf(url: str) -> None:
    """Reject a scan whose target resolves to non-public infrastructure.

    Raises _InputError so the scan never starts - covering both the
    requests-based analyzers and the browser.
    """
    egress.configure(_config)  # the lookup takes the VPN too, if one is set
    cfg = _config.get("ssrf", {})
    reason = target_block_reason(
        url,
        block_private=cfg.get("block_private", True),
        allowlist=cfg.get("allowlist", []),
    )
    if reason:
        raise _InputError(f"Blocked: {reason}")


# ---------------------------------------------------------------------------
# SSE streaming infrastructure
# ---------------------------------------------------------------------------
# Maps scan_id -> asyncio.Queue of (event_type, data) tuples for active scans.
_active_streams: dict[str, asyncio.Queue] = {}
# scan_id -> alert fields and route of an active scan, for its live page
_active_inputs: dict[str, dict[str, Any]] = {}

# ---------------------------------------------------------------------------
# Transparent CAPTCHA-solve (noVNC) session tokens
# ---------------------------------------------------------------------------
# A short-lived token is minted when a human-present scan hits a CAPTCHA gate and
# embedded in the view_url, so the live-browser viewer is only reachable while a
# takeover is active. SECURITY: this is a v1 guard only - the noVNC endpoint MUST
# sit behind API auth / SSO (item #6) or a VPN before any network exposure.
_takeover_tokens: dict[str, float] = {}  # token -> expiry (epoch seconds)
_takeover_tokens_lock = threading.Lock()


def _issue_takeover_token(ttl_seconds: float) -> str:
    """Mint a single-use-ish session token valid for *ttl_seconds*."""
    token = secrets.token_urlsafe(24)
    with _takeover_tokens_lock:
        _takeover_tokens[token] = time.time() + ttl_seconds
    return token


def _validate_takeover_token(token: str) -> bool:
    """Return True if *token* is known and unexpired (pruning expired ones)."""
    if not token:
        return False
    now = time.time()
    with _takeover_tokens_lock:
        for t, exp in list(_takeover_tokens.items()):
            if exp < now:
                _takeover_tokens.pop(t, None)
        return token in _takeover_tokens


def _build_view_url(token: str) -> str:
    """Build the noVNC viewer URL for *token* from interactive config."""
    cfg = _config.get("interactive", {})
    base = cfg.get("novnc_public_url") or "http://localhost:6080/vnc.html"
    params = f"autoconnect=true&resize=scale&reconnect=true&token={token}"
    password = cfg.get("vnc_password") or ""
    if password:
        params += f"&password={quote(password)}"
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}{params}"

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    """Render the home page with the URL input form."""
    egress.configure(_config)
    with _scans_lock:
        recent = list(_scans.values())[-10:]
    recent.reverse()
    return templates.TemplateResponse(
        request,
        "index.html",
        {"recent_scans": recent, "route": egress.route()},
    )


@app.post("/scan")
@limiter.limit(_scan_rate_limit)
def scan(request: Request, url: str = Form("")) -> Response:
    """Accept a URL or an alert, run the SOC Box scan, and redirect to results.

    This is a sync handler (not async) so FastAPI runs it in a threadpool.
    The scan itself is dispatched to the dedicated worker pool executor
    where each worker thread has its own persistent Playwright browser.

    Args:
        request: The incoming HTTP request.
        url: The text submitted via form.

    Returns:
        A redirect to the results page for this scan.
    """
    try:
        target, alert = _one_link(url)
    except _InputError as exc:
        return templates.TemplateResponse(
            request, "error.html", {"message": str(exc)}, status_code=400,
        )

    entry = _scan_executor.submit(_run_scan, target, alert).result()  # Block until complete
    return RedirectResponse(url=f"/results/{entry['scan_id']}", status_code=303)


@app.post("/api/scan")
@limiter.limit(_scan_rate_limit)
async def api_scan(request: Request) -> JSONResponse:
    """Start a scan in the background and return the scan_id immediately.

    The client should navigate to /results/{scan_id}?stream=1 and
    connect to /stream/{scan_id} for real-time SSE events.

    Args:
        request: The incoming HTTP request. ``url`` in its JSON body is a link or a
            whole alert, ``alert`` the fields of an alert that the link was chosen from.

    Returns:
        JSON with the scan_id. A text with several links gives an error with a list
        of them in ``links``.
    """
    url, alert, body = await _scan_target(request)

    # An analyst can solve an un-automatable CAPTCHA live only when the
    # feature is enabled AND this is a single interactive web scan (the UI
    # passes human_present). Bulk / agent / async scans omit it and never block.
    human_present = bool(body.get("human_present")) and bool(
        _config.get("interactive", {}).get("enabled", False)
    )
    solve_ttl = _config.get("interactive", {}).get("session_timeout_ms", 180_000) / 1000 + 60

    scan_id = uuid.uuid4().hex[:12]

    # Resolve metadata early (fast, <1s)
    domain = site_domain(url)
    ip = await asyncio.to_thread(_resolve_ip, url)
    osint_links = generate_osint_links(url, domain, ip)

    # Create event queue for this scan
    event_queue: asyncio.Queue = asyncio.Queue()
    _active_streams[scan_id] = event_queue
    _active_inputs[scan_id] = {"alert": alert, "route": egress.route()}

    loop = asyncio.get_event_loop()

    def on_event(event_type: str, data: dict) -> None:
        """Thread-safe callback that puts events on the async queue.

        For a human-present scan, an ``action_required`` (CAPTCHA gate) event is
        enriched with a tokenised noVNC ``view_url`` so the UI can open the live
        solver pointed at the takeover session.
        """
        if event_type == "action_required" and human_present and data["kind"] == "captcha":
            token = _issue_takeover_token(solve_ttl)
            data = {**data, "view_url": _build_view_url(token)}
        loop.call_soon_threadsafe(event_queue.put_nowait, (event_type, data))

    def run_scan() -> None:
        """Run the full scan on the dedicated executor thread."""
        try:
            # Emit metadata + OSINT immediately
            on_event("metadata", {
                "scan_id": scan_id,
                "url": url,
                "domain": domain,
                "ip": ip,
            })
            on_event("osint", {"links": osint_links})

            report = scan_url(
                url=url,
                config=_config,
                passive_only=False,
                screenshot_dir=str(_SCREENSHOT_DIR),
                on_event=on_event,
                human_present=human_present,
            )

            _store_report(scan_id, report, alert)
            # Now with the pages that the link led to
            on_event("osint", {"links": report.osint_links})

        except Exception as exc:
            logger.error("Scan failed for %s: %s", url, exc)
            on_event("error", {"message": str(exc)})
        finally:
            on_event("complete", {})
            # Schedule cleanup of the event queue after 60 seconds
            def forget() -> None:
                _active_streams.pop(scan_id, None)
                _active_inputs.pop(scan_id, None)

            loop.call_soon_threadsafe(loop.call_later, 60, forget)

    _scan_executor.submit(run_scan)

    return JSONResponse({"scan_id": scan_id, "url": url})


@app.get("/stream/{scan_id}")
async def stream(scan_id: str) -> StreamingResponse:
    """SSE endpoint that streams scan events in real time.

    Args:
        scan_id: The unique scan identifier.

    Returns:
        A streaming response with text/event-stream content type.
    """
    event_queue = _active_streams.get(scan_id)

    if event_queue is None:
        # Scan may already be complete
        with _scans_lock:
            in_scans = scan_id in _scans
        if in_scans:
            async def done_stream():
                yield "event: already_complete\ndata: {}\n\n"
            return StreamingResponse(
                done_stream(), media_type="text/event-stream",
                headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
            )

        async def error_stream():
            yield 'event: error\ndata: {"message": "Scan not found"}\n\n'
        return StreamingResponse(
            error_stream(), media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def event_generator():
        while True:
            try:
                event_type, data = await asyncio.wait_for(
                    event_queue.get(), timeout=120,
                )
                yield f"event: {event_type}\ndata: {json.dumps(data, default=str)}\n\n"
                if event_type == "complete":
                    break
            except asyncio.TimeoutError:
                # Send keepalive comment to prevent connection drop
                yield ": keepalive\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/takeover/validate")
async def takeover_validate(request: Request) -> JSONResponse:
    """Validate a noVNC session token.

    Used to gate access to the live-browser viewer (and as the hook a
    websockify token-plugin can call). Returns ``{"valid": bool}``.
    """
    token = request.query_params.get("token", "")
    return JSONResponse({"valid": _validate_takeover_token(token)})


@app.get("/results/{scan_id}", response_class=HTMLResponse)
async def results(request: Request, scan_id: str) -> HTMLResponse:
    """Render the full scan report page.

    Supports two modes:
      - **Streaming** (``?stream=1``): follows the running scan over SSE and
        then goes on to the finished page.
      - **Static** (default): renders the finished scan.

    Args:
        request: The incoming HTTP request.
        scan_id: The unique identifier for a completed scan.

    Returns:
        The rendered results page, or an error page if scan_id is unknown.
    """
    streaming = request.query_params.get("stream") == "1"
    bulk_id = request.query_params.get("bulk", "")
    if not _ID.fullmatch(bulk_id):
        bulk_id = ""

    with _scans_lock:
        entry = _scans.get(scan_id)

    if streaming and _ID.fullmatch(scan_id):
        # Render skeleton - scan is likely still in progress
        return templates.TemplateResponse(
            request,
            "results.html",
            {
                "streaming": True,
                "scan_id": scan_id,
                "bulk_id": bulk_id,
                "alert": (entry or _active_inputs.get(scan_id, {})).get("alert"),
                "route": (entry or _active_inputs.get(scan_id, {})).get("route"),
            },
        )

    if entry is None:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"message": "Scan not found. It may have expired."},
            status_code=404,
        )

    report, answers = entry["report"], entry.get("answers") or {}
    why = writeup.why(report)
    return templates.TemplateResponse(
        request,
        "results.html",
        {
            "streaming": False,
            "bulk_id": bulk_id,
            "breakdown": report.score_breakdown or {},
            "headline": writeup.headline(report),
            "why": why,
            "listed_by": [feed.feed_name for feed in report.feed_results
                          if feed.matched and not any(feed.feed_name in text for text in why)],
            "queries": generate_kql_queries(report, entry.get("alert")),
            "questions": writeup.questions(report),
            "requests": writeup.requests(report),
            **entry,
            "answers": answers,
            **_advice(entry, str(request.base_url)),
        },
    )


@app.post("/api/hash-lookup")
async def hash_lookup(request: Request) -> JSONResponse:
    """Look up a SHA-256 hash on VirusTotal and return the results.

    Accepts JSON body ``{"sha256": "..."}`` and returns VT detection stats.
    Used by the File Download Analysis section when an analyst pastes a hash
    they obtained externally (e.g. from a sandbox or PowerShell).

    Args:
        request: The incoming HTTP request with JSON body.

    Returns:
        JSON with detection counts, VT link, and any errors.
    """
    body = await request.json()
    sha256 = (body.get("sha256") or "").strip().lower()

    if not sha256 or not re.match(r"^[a-f0-9]{64}$", sha256):
        return JSONResponse(
            {"error": "Invalid SHA-256 hash. Must be 64 hex characters."},
            status_code=400,
        )

    vt_key = get_api_key(_config, "virustotal")
    if not vt_key:
        return JSONResponse(
            {"error": "No VirusTotal API key configured."},
            status_code=503,
        )

    vt_link = f"https://www.virustotal.com/gui/file/{sha256}"
    timeout = _config.get("requests", {}).get("timeout", 10)

    try:
        resp = http_requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": vt_key},
            timeout=timeout,
        )
    except http_requests.exceptions.RequestException as exc:
        return JSONResponse(
            {"error": f"VirusTotal request failed: {exc}", "vt_link": vt_link},
            status_code=502,
        )

    if resp.status_code == 404:
        return JSONResponse({
            "found": False,
            "vt_link": vt_link,
            "message": "Hash not found in VirusTotal database.",
        })

    if resp.status_code != 200:
        return JSONResponse(
            {"error": f"VirusTotal returned HTTP {resp.status_code}", "vt_link": vt_link},
            status_code=502,
        )

    data = resp.json()
    stats = data.get("data", {}).get("attributes", {}).get(
        "last_analysis_stats", {},
    )
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    undetected = stats.get("undetected", 0)
    total = scanned_engine_total(stats)

    attrs = data.get("data", {}).get("attributes", {})
    ptc = attrs.get("popular_threat_classification", {})
    threat_label_list = ptc.get("popular_threat_name", [])
    threat_cat_list = ptc.get("popular_threat_category", [])
    popular_threat_label = threat_label_list[0].get("value", "") if threat_label_list else ""
    threat_category = threat_cat_list[0].get("value", "") if threat_cat_list else ""

    return JSONResponse({
        "found": True,
        "sha256": sha256,
        "malicious": malicious,
        "suspicious": suspicious,
        "undetected": undetected,
        "total": total,
        "detections": malicious + suspicious,
        "vt_link": vt_link,
        "popular_threat_label": popular_threat_label,
        "threat_category": threat_category,
    })


# ---------------------------------------------------------------------------
# API: Get scan results as JSON
# ---------------------------------------------------------------------------


def _advice(entry: dict[str, Any], base: str) -> dict[str, Any]:
    """Return what the analyst can do with the result: next steps and the escalation.

    *base* is the address of SOC Box as the client sees it, for links.
    """
    report, alert = entry["report"], entry.get("alert") or {}
    answers = entry.get("answers") or {}
    level, reason = writeup.priority(report, answers)
    text = writeup.escalation(report, alert, answers, entry.get("disposition"), base)
    return {
        "alert": alert,
        "actions": writeup.actions(report),
        "priority": level,
        "priority_reason": reason,
        "escalation": text,
        "ticket_note": text,  # its name in the API until December 2026
    }


def _serialize_report(entry: dict[str, Any], base: str = "") -> dict[str, Any]:
    """Convert a scan store entry to a JSON-safe dict with defanged URLs.

    Shared by the REST API endpoints to avoid duplicating serialisation logic.

    Args:
        entry: A scan store entry dict containing the ScanReport.
        base: The address of SOC Box as the client sees it.

    Returns:
        JSON-serialisable dict with enum values as strings and defanged URLs.
    """
    report = entry["report"]
    report_dict = asdict(report)
    report_dict["risk_category"] = report.risk_category.value
    for ar in report_dict["analyzer_results"]:
        if hasattr(ar["status"], "value"):
            ar["status"] = ar["status"].value

    report_dict["defanged_url"] = defang_url(report.url)
    report_dict["defanged_redirect_chain"] = [
        defang_url(hop) for hop in report.redirect_chain
    ]

    return {
        "scan_id": entry["scan_id"],
        "domain": entry.get("domain", ""),
        "ip": entry.get("ip", ""),
        "alert": entry.get("alert") or {},
        "route": entry.get("route", ""),
        "report": report_dict,
        **_advice(entry, base),
    }


@app.get("/api/results/{scan_id}")
async def api_results(request: Request, scan_id: str) -> JSONResponse:
    """Return completed scan results as structured JSON.

    Intended for SOAR playbooks, automation scripts, and the bulk scan
    "Copy All Reports" feature. Includes defanged URLs for safe sharing.

    Args:
        request: The incoming HTTP request.
        scan_id: The unique scan identifier.

    Returns:
        JSON representation of the ScanReport with defanged URLs.
    """
    with _scans_lock:
        entry = _scans.get(scan_id)
    if entry is None:
        return JSONResponse(
            {"error": "Scan not found", "scan_id": scan_id},
            status_code=404,
        )

    return JSONResponse(_serialize_report(entry, str(request.base_url)))


@app.post("/api/scan/sync")
@limiter.limit(_scan_rate_limit)
async def api_scan_sync(request: Request) -> JSONResponse:
    """Run a synchronous scan and return complete JSON results.

    Blocks until the scan finishes. Intended for SOAR playbooks and
    automation scripts that need a single request/response cycle.

    Callers should set an HTTP timeout of at least 120 seconds since
    scans typically take 30-90 seconds.

    Accepts JSON body: ``{"url": "https://example.com"}``

    Args:
        request: The incoming HTTP request with JSON body.

    Returns:
        JSON with full scan report including defanged URLs.
    """
    url, alert, _ = await _scan_target(request)

    try:
        entry = await asyncio.get_event_loop().run_in_executor(
            _scan_executor, _run_scan, url, alert,
        )
    except Exception as exc:
        return JSONResponse(
            {"error": f"Scan failed: {exc}"},
            status_code=500,
        )

    return JSONResponse(_serialize_report(entry, str(request.base_url)))


# ---------------------------------------------------------------------------
# v1 TAP API - agent/SOAR-callable URL actions (SlashNext replacement)
# ---------------------------------------------------------------------------

# SOC Box machine verdict -> suggested alert disposition (analyst confirms TP/BTP/FP).
_SUGGESTED_DISPOSITION = {
    "Nothing Found": "FP candidate",
    "Could Not Check": "needs review",
    "Uncertain": "needs review",
    "Malicious": "TP candidate",
    "Malicious File Download": "TP candidate",
    "Suspicious File Download": "needs review",
}


def _report_to_tap(entry: dict, scan_id: str, base: str = "") -> dict[str, Any]:
    """Serialize a scan entry into the TAP contract (final_url guaranteed)."""
    report = entry["report"]
    screenshot_filename = Path(report.screenshot_path).name if report.screenshot_path else ""
    final_url = (
        report.final_url
        or (report.redirect_chain[-1] if report.redirect_chain else "")
        or report.url
    )
    verdict = report.risk_category.value
    return {
        "scan_id": scan_id,
        "url": report.url,
        "final_url": final_url,
        "verdict": verdict,
        "suggested_disposition": _SUGGESTED_DISPOSITION.get(verdict, "needs review"),
        "disposition": entry.get("disposition"),
        "score": report.overall_score,
        "confidence": report.confidence,
        "domain": entry.get("domain", ""),
        "resolved_ip": entry.get("ip", ""),
        "screenshot_url": f"/screenshots/{screenshot_filename}" if screenshot_filename else "",
        "text": report.page_text or "",
        "classifications": [asdict(c) for c in report.threat_classifications],
        "recommendation": report.recommendation,
        "attack_type": report.attack_type,
        "reasons": report.reasons,
        "indicators": report.indicators,
        **_advice(entry, base),
    }


async def _v1_resolve(request: Request) -> tuple[str, dict] | tuple[None, None]:
    """Resolve a v1 action to a scan: existing ?scan_id= or a fresh {url} scan."""
    sid = request.query_params.get("scan_id")
    if sid:
        with _scans_lock:
            entry = _scans.get(sid)
        return (sid, entry) if entry else (None, None)
    url, alert, _ = await _scan_target(request)
    entry = await asyncio.get_event_loop().run_in_executor(_scan_executor, _run_scan, url, alert)
    return entry["scan_id"], entry


@app.post("/api/v1/url/scan")
@limiter.limit(_scan_rate_limit)
async def v1_url_scan(request: Request) -> JSONResponse:
    """Full TAP result for a URL: verdict, final_url, text, screenshot, classifications."""
    scan_id, entry = await _v1_resolve(request)
    if not entry:
        return JSONResponse({"error": "URL or scan_id required"}, status_code=400)
    return JSONResponse(_report_to_tap(entry, scan_id, str(request.base_url)))


@app.post("/api/v1/url/text")
async def v1_url_text(request: Request) -> JSONResponse:
    """Get URL Text TAP - visible text of the final landing page."""
    scan_id, entry = await _v1_resolve(request)
    if not entry:
        return JSONResponse({"error": "URL or scan_id required"}, status_code=400)
    tap = _report_to_tap(entry, scan_id, str(request.base_url))
    return JSONResponse({"scan_id": scan_id, "final_url": tap["final_url"], "text": tap["text"]})


@app.post("/api/v1/url/screenshot")
async def v1_url_screenshot(request: Request) -> JSONResponse:
    """Get URL Screenshot TAP - final landing page screenshot (URL annotated)."""
    scan_id, entry = await _v1_resolve(request)
    if not entry:
        return JSONResponse({"error": "URL or scan_id required"}, status_code=400)
    tap = _report_to_tap(entry, scan_id, str(request.base_url))
    return JSONResponse({
        "scan_id": scan_id, "final_url": tap["final_url"], "screenshot_url": tap["screenshot_url"],
    })


@app.post("/api/v1/url/threat-intel")
async def v1_url_threat_intel(request: Request) -> JSONResponse:
    """Get URL Threat Intel TAP - verdict + suggested disposition + final URL."""
    scan_id, entry = await _v1_resolve(request)
    if not entry:
        return JSONResponse({"error": "URL or scan_id required"}, status_code=400)
    tap = _report_to_tap(entry, scan_id, str(request.base_url))
    return JSONResponse({k: tap[k] for k in (
        "scan_id", "final_url", "verdict", "suggested_disposition",
        "score", "confidence", "classifications", "attack_type", "reasons", "indicators",
    )})


_VALID_DISPOSITIONS = {"TP", "BTP", "FP"}


@app.post("/api/v1/scan/{scan_id}/disposition")
async def v1_set_disposition(scan_id: str, request: Request) -> JSONResponse:
    """Record an analyst disposition (TP / Benign TP / FP) for a scan."""
    body = await _json_body(request)
    disp = str(body.get("disposition") or "").upper().strip()
    if disp not in _VALID_DISPOSITIONS:
        return JSONResponse(
            {"error": "disposition must be one of TP, BTP, FP"}, status_code=400,
        )
    analyst = str(body.get("analyst") or "").strip()
    note = str(body.get("note") or "").strip()
    at = datetime.now(timezone.utc).isoformat()
    disp_obj = {"disposition": disp, "by": analyst, "at": at, "note": note}

    with _scans_lock:
        entry = _scans.get(scan_id)
        if entry is not None:
            entry["disposition"] = disp_obj

    persisted = store.set_disposition(scan_id, disp, analyst, note, at)
    if not persisted:
        if entry is None:
            return JSONResponse({"error": "scan_id not found"}, status_code=404)
        # Row not in store yet - persist the scan, then set the disposition.
        store.save_entries(_serialize_scans())
        store.set_disposition(scan_id, disp, analyst, note, at)

    answer = {"scan_id": scan_id, "disposition": disp_obj}
    if entry is not None:
        answer |= _advice(entry, str(request.base_url))
    return JSONResponse(answer)


# ---------------------------------------------------------------------------
# Async scan + completion webhook (for the AI agent / SOAR)
# ---------------------------------------------------------------------------

_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.RLock()


def _post_result(callback: str, payload: dict[str, Any]) -> None:
    """Best-effort POST of a scan result to the caller's address, or else to the admin's."""
    settings = _config.get("notifications", {})
    url = callback or settings.get("webhook_url", "")
    if not url:
        return
    # The admin's address may be an internal one. The caller's is checked again for the
    # connection itself, because its name can lead somewhere else by now.
    send = egress.request if callback else http_requests.request
    try:
        # No redirects: only the address that was checked may get the result.
        send(
            "POST", url, json=payload, timeout=settings.get("webhook_timeout", 10),
            allow_redirects=False,
        )
    except Exception as exc:
        logger.warning("Webhook POST to %s failed: %s", url, exc)


def _run_async_job(job_id: str, url: str, alert: dict[str, str], callback: str) -> None:
    """Run a scan on the executor, persist it, and fire the completion webhook."""
    try:
        entry = _run_scan(url, alert)
        scan_id = entry["scan_id"]
        result = _report_to_tap(entry, scan_id)
        with _jobs_lock:
            _jobs[job_id].update(status="done", scan_id=scan_id, result=result)
        _post_result(callback, {"job_id": job_id, **result})
    except Exception as exc:
        logger.error("Async job %s failed: %s", job_id, exc)
        with _jobs_lock:
            _jobs[job_id].update(status="error", error=str(exc))
        _post_result(callback, {"job_id": job_id, "status": "error", "error": str(exc)})


@app.post("/api/v1/scan/async")
@limiter.limit(_scan_rate_limit)
async def v1_scan_async(request: Request) -> JSONResponse:
    """Queue a scan; returns a job_id. POSTs the result to callback_url on done."""
    url, alert, body = await _scan_target(request)

    # A caller-supplied callback_url is an SSRF vector - SOC Box will POST to it
    # server-side. Validate it against the same guard as scan targets so it
    # can't be pointed at internal services / cloud metadata. The config
    # webhook_url is admin-set and trusted (may legitimately be internal).
    callback = str(body.get("callback_url") or "").strip()
    if callback:
        cfg = _config.get("ssrf", {})
        reason = target_block_reason(
            callback,
            block_private=cfg.get("block_private", True),
            allowlist=cfg.get("allowlist", []),
        )
        if reason:
            return JSONResponse(
                {"error": f"callback_url blocked: {reason}"}, status_code=400,
            )

    job_id = uuid.uuid4().hex[:12]
    with _jobs_lock:
        _jobs[job_id] = {"job_id": job_id, "status": "running", "scan_id": None,
                         "result": None, "error": None}
    asyncio.get_event_loop().run_in_executor(
        _scan_executor, _run_async_job, job_id, url, alert, callback,
    )
    return JSONResponse({"job_id": job_id, "status": "running"})


@app.get("/api/v1/scan/{job_id}")
async def v1_scan_job(request: Request, job_id: str) -> JSONResponse:
    """Poll an async job; also resolves a completed scan_id directly."""
    with _jobs_lock:
        job = _jobs.get(job_id)
    if job:
        return JSONResponse(job)
    with _scans_lock:
        entry = _scans.get(job_id)
    if entry:
        return JSONResponse({
            "job_id": job_id, "status": "done", "scan_id": job_id,
            "result": _report_to_tap(entry, job_id, str(request.base_url)),
        })
    return JSONResponse({"error": "job not found"}, status_code=404)


# ---------------------------------------------------------------------------
# KQL hunting queries of a scan
# ---------------------------------------------------------------------------


@app.get("/api/kql/{scan_id}")
async def api_kql(scan_id: str, user: str | None = None) -> JSONResponse:
    """Return the hunting queries that fit the kind of attack and its indicators.

    Args:
        scan_id: The unique scan identifier.
        user: The affected user instead of the one from the alert, "" for all who clicked.

    Returns:
        JSON with ``kql_queries`` (list of ready-to-paste KQL queries).
    """
    with _scans_lock:
        entry = _scans.get(scan_id)
    if entry is None:
        return JSONResponse(
            {"error": "Scan not found", "scan_id": scan_id},
            status_code=404,
        )
    queries = generate_kql_queries(entry["report"], entry.get("alert"), user and user[:320])
    return JSONResponse({"kql_queries": queries})


@app.post("/api/escalation/{scan_id}")
async def api_escalation(request: Request, scan_id: str) -> JSONResponse:
    """Keep what the analyst knows about a case, and return the escalation with it.

    Args:
        request: The incoming HTTP request. ``answers`` in its JSON body replaces all
            answers that were saved before.
        scan_id: The unique scan identifier.

    Returns:
        JSON with ``escalation``, ``priority`` and ``priority_reason``.
    """
    body = await _json_body(request)
    with _scans_lock:
        entry = _scans.get(scan_id)
        if entry is None:
            return JSONResponse({"error": "Scan not found", "scan_id": scan_id}, status_code=404)
        try:
            entry["answers"] = writeup.read_answers(entry["report"], body.get("answers"))
        except ValueError as exc:
            raise _InputError(str(exc)) from None
    await asyncio.to_thread(store.save_entries, [_serialize_scan(entry)])
    advice = _advice(entry, str(request.base_url))
    return JSONResponse({k: advice[k] for k in ("escalation", "priority", "priority_reason")})


# ---------------------------------------------------------------------------
# Bulk scan page
# ---------------------------------------------------------------------------


@app.get("/bulk", response_class=HTMLResponse)
async def bulk_page(request: Request) -> HTMLResponse:
    """Render the bulk scan page (new or resumed).

    If a ``bulk_id`` query parameter is provided, the page will
    automatically restore the corresponding cached session.

    Args:
        request: The incoming HTTP request.

    Returns:
        The bulk scan HTML page.
    """
    egress.configure(_config)
    bulk_id = request.query_params.get("id", "")
    bulk_data = None
    with _bulk_scans_lock:
        bulk_entry = _bulk_scans.get(bulk_id) if bulk_id else None
    if bulk_entry is not None:
        # Script-safe: injected into a <script> block via |safe (holds scanned URLs).
        bulk_data = _json_script_safe(bulk_entry)

    return templates.TemplateResponse(
        request,
        "bulk.html",
        {
            "bulk_restore": bulk_data or "null",
            "max_concurrent": _MAX_CONCURRENT_SCANS,
            "max_links": _MAX_BULK,
            "route": egress.route(),
        },
    )


@app.post("/api/alert")
async def api_alert(request: Request) -> JSONResponse:
    """List the links and the alert fields of ``{"text": "..."}`` without scanning."""
    body = await _json_body(request)
    return JSONResponse(await asyncio.to_thread(_read_input, body.get("text")))


@app.get("/api/feeds/import")
def api_feeds_import(source: str = "urlhaus", limit: int = 15, tag: str = "") -> JSONResponse:
    """Fetch recent malicious URLs from a threat feed for the Bulk Scan UI.

    Sync def so the blocking HTTP fetch runs in FastAPI's threadpool. Errors
    are returned in the JSON body (HTTP 200) so the UI can surface them.
    """
    from socbox.feeds_import import fetch_openphish, fetch_urlhaus, urlhaus_auth_key

    limit = max(1, min(100, limit))
    try:
        if source == "openphish":
            items = fetch_openphish(limit)
        else:
            items = fetch_urlhaus(
                urlhaus_auth_key(_config), limit=limit, online_only=True,
                tag=(tag or None),
            )
        return JSONResponse({"urls": [it["url"] for it in items], "count": len(items)})
    except Exception as exc:
        return JSONResponse({"error": str(exc)})


@app.post("/api/bulk")
async def api_bulk_save(request: Request) -> JSONResponse:
    """Create or update a bulk scan session.

    Accepts JSON with bulk_id, scan entries, and URLs. Persists to
    the bulk cache so sessions survive container restarts.

    Args:
        request: The incoming HTTP request with JSON body.

    Returns:
        JSON confirmation with the bulk_id.
    """
    body = await _json_body(request)
    session = _clean_bulk({**body, "bulk_id": body.get("bulk_id") or uuid.uuid4().hex[:12]})
    with _bulk_scans_lock:
        _bulk_scans[session["bulk_id"]] = session
    _save_bulk_cache()

    return JSONResponse({"bulk_id": session["bulk_id"]})


@app.get("/api/bulk/{bulk_id}")
async def api_bulk_get(bulk_id: str) -> JSONResponse:
    """Retrieve a cached bulk scan session.

    Args:
        bulk_id: The unique bulk session identifier.

    Returns:
        JSON with the bulk session data, or 404.
    """
    with _bulk_scans_lock:
        bs = _bulk_scans.get(bulk_id)
    if bs is None:
        return JSONResponse(
            {"error": "Bulk session not found", "bulk_id": bulk_id},
            status_code=404,
        )
    return JSONResponse(bs)


# ---------------------------------------------------------------------------
# Analyst tools: IP enrichment
# ---------------------------------------------------------------------------

# Matches IPv4 and (loosely) IPv6 so an analyst can paste a raw alert blob.
_IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"          # IPv4
    r"|\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b",  # IPv6 (loose)
)


def _extract_ips(text: str) -> list[str]:
    """Pull IP-looking tokens from a blob, refanging ``1[.]2[.]3[.]4`` first."""
    return _IP_RE.findall(refang(text or ""))


@app.get("/tools/ip", response_class=HTMLResponse)
async def ip_enrich_page(request: Request) -> HTMLResponse:
    """Render the multi-source IP enrichment tool."""
    return templates.TemplateResponse(request, "ip_enrich.html", {})


@app.post("/api/enrich/ip")
@limiter.limit(_scan_rate_limit)
async def api_enrich_ip(request: Request) -> JSONResponse:
    """Enrich one or many IPs across VT / AbuseIPDB / IPinfo / MaxMind.

    Accepts ``{"ips": [...]}``, ``{"ip": "..."}``, or ``{"text": "<blob>"}``
    (IPs are extracted and refanged from the blob). Returns one result per
    unique IP with live reputation/geo/ASN data and copyable OSINT links.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}

    ips: list[str] = []
    if isinstance(body.get("ips"), list):
        ips = [str(x) for x in body["ips"]]
    elif body.get("ip"):
        ips = [str(body["ip"])]
    elif body.get("text"):
        ips = _extract_ips(str(body["text"]))

    if not ips:
        return JSONResponse({"error": "No IPs provided"}, status_code=400)

    loop = asyncio.get_event_loop()
    results = await loop.run_in_executor(None, enrich_ips, ips, _config)
    return JSONResponse({"count": len(results), "results": results})


# ---------------------------------------------------------------------------
# Analyst tools: KQL generator
# ---------------------------------------------------------------------------

@app.get("/tools/kql", response_class=HTMLResponse)
async def kql_page(request: Request) -> HTMLResponse:
    """Render the standalone KQL (Advanced Hunting) generator."""
    return templates.TemplateResponse(request, "kql.html", {})


@app.post("/api/tools/kql")
async def api_kql_generate(request: Request) -> JSONResponse:
    """Generate Defender/Sentinel KQL from pasted indicators (no scan required).

    Accepts ``{"text": "<indicators>"}``. Returns the classified indicators and
    ready-to-paste queries.
    """
    from socbox.web.kql import generate_from_text

    try:
        body = await request.json()
    except Exception:
        body = {}
    text = str(body.get("text") or "").strip()
    if not text:
        return JSONResponse({"error": "No indicators provided"}, status_code=400)
    return JSONResponse(generate_from_text(text))


# The Practice page and its cases
app.include_router(practice.router)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Start the SOC Box web server."""
    import sys

    # Fail-closed: refuse to start a real server with misconfigured OIDC auth.
    verify_auth_or_exit(_config)

    # Auto-reload is OPT-IN (--reload or SOCBOX_RELOAD=1). It spawns a reloader
    # subprocess, which is wrong for production: SOC Box holds scan/job/stream state
    # and the persistent per-thread browsers in memory, none of which survive a
    # reload. (--no-reload is still accepted as an explicit no-op.)
    import os

    reload_requested = "--reload" in sys.argv or os.getenv(
        "SOCBOX_RELOAD", "").strip().lower() in ("1", "true", "yes")
    is_dev = reload_requested and "--no-reload" not in sys.argv

    host = os.getenv("SOCBOX_HOST", "0.0.0.0")  # nosec B104 - containerized server, bind intended
    port = int(os.getenv("SOCBOX_PORT", "8000"))
    uvicorn.run(
        "socbox.web.app:app",
        host=host,
        port=port,
        reload=is_dev,
    )


if __name__ == "__main__":
    main()
