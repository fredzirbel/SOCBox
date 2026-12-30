"""Ask a registry when a domain was registered, over RDAP.

RDAP (RFC 9083) replaced WHOIS: it answers in JSON over HTTPS. IANA publishes which
server knows which ending (RFC 9224). Some country endings have no server there.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime
from typing import Any

from socbox import egress

logger = logging.getLogger(__name__)

_SERVER_LIST = "https://data.iana.org/rdap/dns.json"
_TIMEOUT = 5
_DAY = 24 * 3600
_RETRY = 600

_lock = threading.Lock()
_servers: dict[str, str] = {}  # ending -> address of the server
_ask_again = 0.0


class NotRegisteredError(LookupError):
    """The registry says that it doesn't know the domain."""


def registration(domain: str) -> tuple[datetime | None, str] | None:
    """Return when *domain* was registered and by which registrar.

    Returns None if there is no RDAP server for it or it gave no usable answer.
    """
    name = domain.encode("idna").decode().lower()
    server = _server(name.rsplit(".", 1)[-1])
    if not server:
        return None
    try:
        answer = egress.request(
            "GET", f"{server.rstrip('/')}/domain/{name}", timeout=_TIMEOUT,
            headers={"Accept": "application/rdap+json"},
        )
        if answer.status_code == 404:
            raise NotRegisteredError(domain)
        answer.raise_for_status()
        data = answer.json()
        return _date(data), _registrar(data)
    except NotRegisteredError:
        raise
    except Exception as exc:
        logger.info("RDAP lookup of %s failed: %s", domain, exc)
        return None


def _server(ending: str) -> str:
    """Return the server for an ending such as "com". The list is loaded once a day."""
    global _servers, _ask_again
    with _lock:
        if time.monotonic() >= _ask_again:
            try:
                answer = egress.request("GET", _SERVER_LIST, timeout=_TIMEOUT)
                answer.raise_for_status()
                _servers = {
                    name.lower(): url
                    for names, urls in answer.json()["services"]
                    for url in urls[:1] if url.startswith("https://") for name in names
                }
                _ask_again = time.monotonic() + _DAY
            except Exception as exc:
                logger.warning("Could not load the list of RDAP servers: %s", exc)
                _ask_again = time.monotonic() + _RETRY
        return _servers.get(ending, "")


def _date(data: dict[str, Any]) -> datetime | None:
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            return datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
    return None


def _registrar(data: dict[str, Any]) -> str:
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for field in entity.get("vcardArray", ["", []])[1]:
                if field[0] == "fn":
                    return str(field[3])
    return ""
