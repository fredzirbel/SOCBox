"""SQLite store for scans, the analyst's dispositions, and bulk sessions.

Each scan is one row: its serialized entry in ``entry_json``, and next to it the columns
that lists need, so that they don't have to read every entry. The disposition columns
are authoritative: saving a scan again never changes them.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_db_path: Path | None = None

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id          TEXT PRIMARY KEY,
    url              TEXT,
    final_url        TEXT,
    verdict          TEXT,
    score            REAL,
    confidence       REAL,
    created_at       TEXT,
    disposition      TEXT,
    disposition_by   TEXT,
    disposition_at   TEXT,
    disposition_note TEXT,
    entry_json       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bulk_sessions (
    bulk_id      TEXT PRIMARY KEY,
    saved_at     TEXT,
    session_json TEXT NOT NULL
);
"""

# The names that SOC Box gives its pictures: host, date, time and sometimes a word
_PICTURE = re.compile(r"[^/\\]+_\d{8}_\d{6}(_\w+)?\.png")


def init(db_path: str | Path) -> None:
    """Initialise the store and create the schema if needed."""
    global _db_path
    _db_path = Path(db_path)
    _db_path.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.executescript(_SCHEMA)


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    with _lock:
        conn = sqlite3.connect(str(_db_path), timeout=10)
        # One damaged text must not make all the others unreadable.
        conn.text_factory = lambda raw: raw.decode("utf-8", "replace")
        try:
            with conn:
                yield conn
        finally:
            conn.close()


# --- Scans ---------------------------------------------------------------------


def save_entries(entries: list[dict[str, Any]]) -> None:
    """Upsert serialized scan entries. Never overwrites disposition columns."""
    if _db_path is None:
        return
    with _connect() as conn:
        for e in entries:
            rep = e.get("report", {}) or {}
            conn.execute(
                """
                INSERT INTO scans
                    (scan_id, url, final_url, verdict, score, confidence,
                     created_at, entry_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    url=excluded.url, final_url=excluded.final_url,
                    verdict=excluded.verdict, score=excluded.score,
                    confidence=excluded.confidence, entry_json=excluded.entry_json
                """,
                (
                    e.get("scan_id"),
                    rep.get("url", ""),
                    rep.get("final_url", ""),
                    rep.get("risk_category", ""),
                    rep.get("overall_score"),
                    rep.get("confidence"),
                    rep.get("timestamp", ""),
                    json.dumps(e, default=str),
                ),
            )


def load_entry(scan_id: str) -> dict[str, Any] | None:
    """Return one stored scan entry (with disposition merged in), None if there is none."""
    if _db_path is None:
        return None
    with _connect() as conn:
        row = conn.execute(
            "SELECT entry_json, disposition, disposition_by, disposition_at, "
            "disposition_note FROM scans WHERE scan_id=?", (scan_id,),
        ).fetchone()
    entry = _read(row[0]) if row else None
    if entry is not None and row[1]:
        entry["disposition"] = dict(zip(("disposition", "by", "at", "note"), row[1:]))
    return entry


def set_disposition(
    scan_id: str, disposition: str, by: str, note: str, at: str,
) -> bool:
    """Set/replace a scan's analyst disposition. Returns False if scan unknown."""
    if _db_path is None:
        return False
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE scans SET disposition=?, disposition_by=?, disposition_at=?, "
            "disposition_note=? WHERE scan_id=?",
            (disposition, by, at, note, scan_id),
        )
        return cur.rowcount > 0


def recent(limit: int = 10) -> list[dict[str, Any]]:
    """Return the newest scans, newest first, without opening their entries."""
    return _rows(
        "SELECT scan_id, COALESCE(url, '') AS url, verdict, confidence FROM scans "
        "ORDER BY rowid DESC LIMIT ?", limit,
    )


def marked() -> list[dict[str, Any]]:
    """Return the scans that the analyst has marked, newest first, each with its strongest clue."""
    return _rows(
        "SELECT scan_id, COALESCE(url, '') AS url, verdict, score, created_at, disposition, "
        "disposition_note AS note, CASE WHEN json_valid(entry_json) THEN "
        "json_extract(entry_json, '$.report.score_breakdown.clues[0].text') END AS clue "
        "FROM scans WHERE disposition IS NOT NULL ORDER BY rowid DESC",
    )


def _rows(query: str, *values: Any) -> list[dict[str, Any]]:
    if _db_path is None:
        return []
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(query, values)]


def _read(text: Any) -> dict[str, Any] | None:
    """Return the object of a JSON text, None if it is damaged."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


# --- Bulk sessions ---------------------------------------------------------------


def save_bulk(session: dict[str, Any], saved_at: str = "") -> None:
    if _db_path is None:
        return
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO bulk_sessions VALUES (?, ?, ?)",
            (session["bulk_id"], saved_at or datetime.now(timezone.utc).isoformat(),
             json.dumps(session)),
        )


def load_bulk(bulk_id: str) -> dict[str, Any] | None:
    if _db_path is None:
        return None
    with _connect() as conn:
        row = conn.execute(
            "SELECT session_json FROM bulk_sessions WHERE bulk_id=?", (bulk_id,),
        ).fetchone()
    return _read(row[0]) if row else None


def is_empty(table: str) -> bool:
    """Is there nothing in *table* ("scans" or "bulk_sessions")?"""
    with _connect() as conn:
        return conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is None  # nosec B608


# --- Cleaning up -----------------------------------------------------------------


def delete_old(days: float, folder: Path) -> list[str]:
    """Delete everything older than *days*, with its pictures in *folder*.

    Return the ids of the deleted scans. A scan whose date nobody can read stays.
    """
    if _db_path is None:
        return []
    now = datetime.now(timezone.utc)
    with _connect() as conn:
        dates = conn.execute("SELECT scan_id, created_at FROM scans").fetchall()
        sessions = conn.execute("SELECT bulk_id, saved_at FROM bulk_sessions").fetchall()
    limit = now - timedelta(days=days)
    old, undated = _older(dates, limit)
    for scan_id in old:
        for name in _pictures(scan_id):
            _delete_picture(folder, name)
        with _connect() as conn:
            conn.execute("DELETE FROM scans WHERE scan_id=?", (scan_id,))
    with _connect() as conn:
        conn.executemany(
            "DELETE FROM bulk_sessions WHERE bulk_id=?",
            [(bulk_id,) for bulk_id in _older(sessions, limit)[0]],
        )
    # Pictures that no scan has: from the command line, or from a scan that failed halfway.
    # One day more, because a picture is a little older than its scan.
    kept = {name for scan_id in undated for name in _pictures(scan_id)}
    for path in folder.glob("*.png"):
        try:
            if path.name not in kept and path.stat().st_mtime < limit.timestamp() - 86400:
                _delete_picture(folder, path.name)
        except OSError:
            continue
    return old


def _older(dates: list[tuple[str, Any]], limit: datetime) -> tuple[list[str], list[str]]:
    """Return the ids with a date before *limit*, and those without a readable date."""
    old, undated = [], []
    for row_id, text in dates:
        try:
            date = datetime.fromisoformat(text)
            date = date if date.tzinfo else date.replace(tzinfo=timezone.utc)
            if date < limit:
                old.append(row_id)
        except (ValueError, TypeError, OverflowError):
            undated.append(row_id)
    return old, undated


def _pictures(scan_id: str) -> list[str]:
    """Return the file names of a scan's pictures."""
    report = (load_entry(scan_id) or {}).get("report")
    if not isinstance(report, dict):
        return []
    screens = report.get("screens")
    names = [s.get("filename") for s in screens if isinstance(s, dict)] if isinstance(
        screens, list) else []
    # Older scans have only the path of one picture.
    names.append(str(report.get("screenshot_path") or "").replace("\\", "/").split("/")[-1])
    return [name for name in names if isinstance(name, str)]


def _delete_picture(folder: Path, name: str) -> None:
    """Delete a picture that SOC Box took, and nothing else. The name can't hold a path."""
    if not _PICTURE.fullmatch(name):
        return
    try:
        (folder / name).unlink(missing_ok=True)
    except (OSError, ValueError) as exc:
        logger.warning("Could not delete the picture %s: %s", name, exc)
