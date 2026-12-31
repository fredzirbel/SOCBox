"""Authentication for SOC Box.

Analysts log in via **OIDC SSO** (Azure AD / Okta); the AI triage agent / SOAR
authenticates with a **bearer service token**. Every page, ``/api/*``,
``/stream`` (SSE), and ``/screenshots`` requires a valid signed-session cookie
**or** a valid service token.

The SSE-heavy UI is why we accept a session cookie at all - ``EventSource``
can't send an ``Authorization`` header, but the browser sends the cookie
automatically same-origin.

Modes (``auth.mode``):
- ``oidc``     - production SSO (requires discovery_url / client_id / secret /
                 session_secret, supplied via env; the server refuses to start
                 otherwise).
- ``dev``      - INSECURE auto-login for local testing (gated by SOCBOX_AUTH_DEV=1).
- ``disabled`` - no auth (air-gapped use only).

The enforcer is a **pure-ASGI** middleware (not BaseHTTPMiddleware) so it never
buffers responses and stays compatible with the SSE streams.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import secrets
from typing import Any
from urllib.parse import urlparse

from authlib.integrations.starlette_client import OAuth
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse

logger = logging.getLogger(__name__)

# Paths reachable without authentication.
_PUBLIC_EXACT = {"/login", "/logout", "/auth/callback", "/health", "/favicon.ico"}
_API_PREFIXES = ("/api", "/stream", "/screenshots")

_DEV_USER = {"email": "dev@local", "sub": "dev"}
_OIDC_NAME = "socbox_idp"

# Module state, set by init_auth().
_cfg: dict[str, Any] = {}
_oauth: OAuth | None = None


# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

def _auth(cfg: dict[str, Any]) -> dict[str, Any]:
    return cfg.get("auth", {}) or {}


def effective_mode(cfg: dict[str, Any]) -> str:
    return _auth(cfg).get("mode", "oidc")


def _service_tokens(cfg: dict[str, Any]) -> list[str]:
    return list(_auth(cfg).get("service_tokens", []) or [])


def oidc_missing(cfg: dict[str, Any]) -> list[str]:
    """Return the list of required OIDC settings that are absent."""
    oidc = _auth(cfg).get("oidc", {}) or {}
    missing = [k for k in ("discovery_url", "client_id") if not oidc.get(k)]
    if not oidc.get("client_secret"):
        missing.append("oidc.client_secret (SOCBOX_OIDC_CLIENT_SECRET)")
    if not _auth(cfg).get("session_secret"):
        missing.append("session_secret (SOCBOX_SESSION_SECRET)")
    return missing


def _is_public_path(path: str) -> bool:
    return path in _PUBLIC_EXACT or path.startswith("/static/")


def _is_api_path(path: str) -> bool:
    return path.startswith(_API_PREFIXES)


def _valid_bearer(request: Request) -> bool:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    presented = header[7:].strip()
    tokens = _service_tokens(_cfg)
    return bool(presented) and any(secrets.compare_digest(presented, t) for t in tokens)


# ---------------------------------------------------------------------------
# Enforcement middleware (pure ASGI - SSE-safe)
# ---------------------------------------------------------------------------

class AuthMiddleware:
    """Require a session cookie or bearer token on every non-public route."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        mode = effective_mode(_cfg)

        if mode == "disabled" or _is_public_path(path):
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive)

        if mode == "dev":
            # INSECURE local auto-login; SessionMiddleware (outer) persists it.
            request.session["user"] = _DEV_USER
            await self.app(scope, receive, send)
            return

        authed = bool(request.session.get("user")) or _valid_bearer(request)
        if authed:
            await self.app(scope, receive, send)
            return

        if _is_api_path(path):
            response: Any = JSONResponse({"error": "Unauthorized"}, status_code=401)
        else:
            response = RedirectResponse(url="/login", status_code=302)
        await response(scope, receive, send)


class HostMiddleware:
    """Answer only requests for SOC Box's own address.

    A hostile website can point its own name at this computer (DNS rebinding). The
    browser then takes SOC Box for a part of that website and lets it read reports.
    That needs a name, so every IP address is fine.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            hosts = Headers(scope=scope).getlist("host")
            name = _host_name(hosts[0]) if len(hosts) == 1 else ""
            if not _is_own_name(name):
                message = (
                    f'SOC Box doesn\'t answer to the name "{name}". If that is its address in '
                    "your network, add the name to SOCBOX_ALLOWED_HOSTS, or to allowed_hosts "
                    "in config/local.yaml, and start SOC Box again."
                ) if name else "The request needs one valid Host header."
                response: Any = PlainTextResponse(message, 421)
                if _is_api_path(scope["path"]):
                    response = JSONResponse({"error": message, "detail": message}, 421)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _host_name(host: str) -> str:
    """Return the name or address of a Host header without its port, "" if it is broken."""
    match = re.fullmatch(r"(?:\[([0-9a-f:.]+)\]|([^\s:/@\[\]]+))(?::\d*)?", host.strip().lower())
    return (match[1] or match[2]).removesuffix(".") if match else ""


def _is_own_name(name: str) -> bool:
    if not name:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    allowed = _cfg.get("allowed_hosts") or []
    if isinstance(allowed, str):
        allowed = allowed.split(",")
    public = (_auth(_cfg).get("oidc") or {}).get("redirect_url") or ""
    # Only the host counts, also if somebody writes a whole address there.
    own = [str(host).split("//")[-1].split("/")[0] for host in [*allowed, public]]
    return name in {"localhost", *map(_host_name, own)}


class SameOriginMiddleware:
    """Refuse requests that another website makes a visitor's browser send.

    Browsers say where a request comes from, in headers that a page can't change.
    Programs such as a SOAR send neither header and are not affected.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["method"] not in ("GET", "HEAD", "OPTIONS"):
            headers = Headers(scope=scope)
            refusal = None
            if _from_another_site(headers):
                refusal = 403, (
                    "This request comes from another website. Behind a reverse proxy, "
                    "pass on the Host or the X-Forwarded-Host header."
                )
            elif scope["path"].startswith("/api/") and not _is_json(headers):
                refusal = 415, "Send JSON, with the header Content-Type: application/json"
            if refusal:
                status, message = refusal
                response = JSONResponse({"error": message, "detail": message}, status)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _from_another_site(headers: Headers) -> bool:
    site = headers.get("sec-fetch-site", "")
    if site in ("same-origin", "none"):  # "none": the user, not a page
        return False
    origin = headers.get("origin")
    if site == "cross-site" or origin is None:
        return site == "cross-site"
    # The address that the browser used, also if a proxy in front changed the Host.
    own = [headers.get("host", ""), *headers.get("x-forwarded-host", "").split(",")]
    public = (_auth(_cfg).get("oidc") or {}).get("redirect_url") or ""
    own.append(urlparse(public).netloc)
    sender = urlparse(origin)
    default = {"http": ":80", "https": ":443"}.get(sender.scheme, "")
    return sender.netloc.lower().removesuffix(default) not in {
        host.strip().lower().removesuffix(default) for host in own if host.strip()
    }


def _is_json(headers: Headers) -> bool:
    """Is the body JSON? A request without a body has no type."""
    kind = headers.get("content-type", "application/json").split(";")[0].strip().lower()
    return kind == "application/json"


# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

def init_auth(app: Any, config: dict[str, Any]) -> None:
    """Wire session + auth middleware, OIDC client, and the auth routes.

    Safe to call at import time - never raises. Hard fail-closed validation for
    a misconfigured OIDC deployment happens in ``verify_auth_or_exit`` at server
    startup, so the CLI and tests (which only import the app) load cleanly.
    """
    global _cfg, _oauth
    _cfg = config
    mode = effective_mode(config)

    if mode == "oidc" and not oidc_missing(config):
        oidc = _auth(config)["oidc"]
        _oauth = OAuth()
        _oauth.register(
            name=_OIDC_NAME,
            server_metadata_url=oidc["discovery_url"],
            client_id=oidc["client_id"],
            client_secret=oidc["client_secret"],
            client_kwargs={"scope": oidc.get("scopes", "openid email profile")},
        )

    # Session secret: real one for oidc/prod (env), ephemeral for dev/disabled.
    session_secret = _auth(config).get("session_secret") or secrets.token_urlsafe(32)

    # Add INNER first, OUTER last: SessionMiddleware must run before the enforcer
    # so request.session is populated when AuthMiddleware reads it.
    app.add_middleware(AuthMiddleware)
    # Mark the session cookie Secure when served over TLS. Defaults off because
    # an internal/VPN deployment may be plain HTTP; set auth.cookie_secure: true
    # (production behind TLS) so the cookie is never sent over cleartext.
    cookie_secure = bool(_auth(config).get("cookie_secure", False))
    app.add_middleware(
        SessionMiddleware,
        secret_key=session_secret,
        same_site="lax",
        https_only=cookie_secure,
        max_age=8 * 3600,
    )

    _register_routes(app)


def _register_routes(app: Any) -> None:
    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @app.get("/login")
    async def login(request: Request) -> Any:
        if effective_mode(_cfg) != "oidc" or _oauth is None:
            # dev/disabled (or misconfigured oidc) - nothing to redirect to.
            return RedirectResponse(url="/")
        oidc = _auth(_cfg).get("oidc", {})
        redirect_uri = oidc.get("redirect_url") or str(request.url_for("auth_callback"))
        client = _oauth.create_client(_OIDC_NAME)
        return await client.authorize_redirect(request, redirect_uri)

    @app.get("/auth/callback", name="auth_callback")
    async def auth_callback(request: Request) -> Any:
        if _oauth is None:
            return RedirectResponse(url="/")
        client = _oauth.create_client(_OIDC_NAME)
        token = await client.authorize_access_token(request)
        info = token.get("userinfo") or {}
        request.session["user"] = {"email": info.get("email"), "sub": info.get("sub")}
        logger.info("OIDC login: %s", info.get("email"))
        return RedirectResponse(url="/")

    @app.get("/logout")
    async def logout(request: Request) -> RedirectResponse:
        request.session.clear()
        return RedirectResponse(url="/login")


# ---------------------------------------------------------------------------
# Security headers (pure ASGI - SSE-safe)
# ---------------------------------------------------------------------------

def _novnc_origin(config: dict[str, Any]) -> str:
    url = (config.get("interactive", {}) or {}).get("novnc_public_url", "") \
        or "http://localhost:6080/vnc.html"
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else "http://localhost:6080"


def build_csp(config: dict[str, Any]) -> str:
    """Content-Security-Policy.

    Scripts and styles come only from SOC Box's own files, so markup that slips out of a
    scanned page can't run. The live CAPTCHA viewer is the one foreign frame.
    """
    novnc = _novnc_origin(config)
    return "; ".join([
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "font-src 'self'",
        "img-src 'self' data:",
        f"frame-src 'self' {novnc}",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ])


class SecurityHeadersMiddleware:
    """Add security response headers without buffering (SSE-safe)."""

    def __init__(self, app: Any, csp: str = "") -> None:
        self.app = app
        self.csp = csp

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: dict) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("X-Frame-Options", "SAMEORIGIN")
                headers.setdefault("Referrer-Policy", "same-origin")
                if self.csp:
                    headers.setdefault("Content-Security-Policy", self.csp)
            await send(message)

        await self.app(scope, receive, send_wrapper)


def verify_auth_or_exit(config: dict[str, Any]) -> None:
    """Fail-closed startup check. Call from the server entrypoint (main())."""
    import sys

    mode = effective_mode(config)
    if mode == "oidc":
        missing = oidc_missing(config)
        if missing:
            logger.critical(
                "auth.mode=oidc but missing required config: %s - refusing to start. "
                "Set them via env (SOCBOX_OIDC_CLIENT_SECRET, SOCBOX_SESSION_SECRET, …) "
                "or, on your own computer, start it without sign-in: "
                "docker run -p 127.0.0.1:8080:8000 -e SOCBOX_AUTH_DEV=1 ...",
                ", ".join(missing),
            )
            sys.exit(1)
        logger.info("Auth: OIDC SSO enabled.")
    elif mode == "dev":
        logger.warning("⚠ Auth in DEV mode - auto-login enabled. NOT for production.")
    elif mode == "disabled":
        logger.warning("⚠ Auth DISABLED - all endpoints are open (air-gapped use only).")
    else:
        logger.critical("Unknown auth.mode=%r - refusing to start.", mode)
        sys.exit(1)
