"""Loopback intake and local cohort reports for opted-in Notari installations."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TypedDict, cast

COHORTS = ("internal", "external", "unclassified")
EVENTS = ("scan", "github_setup", "audit_export")
RETENTION_DAYS = 90
MAX_EVENT_BYTES = 512
_FIELDS = {"schema_version", "installation_id", "cohort", "event"}


class CohortCounts(TypedDict):
    installations: int
    scan: int
    github_setup: int
    audit_export: int


class UsageSummary(TypedDict):
    since: str
    until: str
    cohorts: dict[str, CohortCounts]


@dataclass(frozen=True, slots=True)
class _Event:
    digest: str
    cohort: str
    event: str


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate event field")
    return fields


def _parse_event(raw: bytes) -> _Event:
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(data, dict) or data.keys() != _FIELDS:
        raise ValueError("unexpected event fields")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("invalid event schema")
    claimed_id = data["installation_id"]
    cohort = data["cohort"]
    event = data["event"]
    if not isinstance(claimed_id, str) or len(claimed_id) != 36:
        raise ValueError("invalid installation ID")
    installation_id = uuid.UUID(claimed_id)
    if installation_id.version != 4 or str(installation_id) != claimed_id:
        raise ValueError("invalid installation ID")
    if not isinstance(cohort, str) or cohort not in COHORTS:
        raise ValueError("invalid cohort")
    if not isinstance(event, str) or event not in EVENTS:
        raise ValueError("invalid event")
    return _Event(hashlib.sha256(installation_id.bytes).hexdigest(), cohort, event)


def _utc_today() -> date:
    return datetime.now(UTC).date()


@contextmanager
def _connection(database: Path) -> Iterator[sqlite3.Connection]:
    mode = database.lstat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise PermissionError("The usage database must be a private regular file (mode 0600).")
    with closing(sqlite3.connect(database, timeout=2)) as connection, connection:
        yield connection


def _prune(connection: sqlite3.Connection, today: date) -> None:
    earliest = today - timedelta(days=RETENTION_DAYS - 1)
    connection.execute("DELETE FROM usage_events WHERE day < ?", (earliest.isoformat(),))


def _initialize(database: Path) -> None:
    database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        descriptor = os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(descriptor)
    with _connection(database) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS usage_events (
                day TEXT NOT NULL,
                installation_digest TEXT NOT NULL,
                event TEXT NOT NULL,
                cohort TEXT NOT NULL,
                PRIMARY KEY (day, installation_digest, event)
            )
            """
        )
        _prune(connection, _utc_today())


def _record(database: Path, event: _Event) -> None:
    today = _utc_today()
    with _connection(database) as connection:
        _prune(connection, today)
        connection.execute(
            """
            INSERT INTO usage_events (day, installation_digest, event, cohort)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(day, installation_digest, event) DO UPDATE SET cohort = 'unclassified'
            WHERE usage_events.cohort != excluded.cohort
            """,
            (today.isoformat(), event.digest, event.event, event.cohort),
        )


def summarize(database: Path, days: int) -> UsageSummary:
    """Return unique installations per cohort and action in the UTC reporting window."""
    if not 1 <= days <= RETENTION_DAYS:
        raise ValueError(f"days must be between 1 and {RETENTION_DAYS}")
    today = _utc_today()
    since = (today - timedelta(days=days - 1)).isoformat()
    until = (today + timedelta(days=1)).isoformat()
    cohorts: dict[str, CohortCounts] = {
        cohort: {"installations": 0, "scan": 0, "github_setup": 0, "audit_export": 0}
        for cohort in COHORTS
    }
    if database.exists() or database.is_symlink():
        with _connection(database) as connection:
            _prune(connection, today)
            rows = connection.execute(
                """
                WITH window_events AS (
                    SELECT installation_digest, cohort, event
                    FROM usage_events WHERE day >= ? AND day < ?
                ), installations AS (
                    SELECT installation_digest,
                           CASE WHEN MIN(cohort) = MAX(cohort) THEN MIN(cohort)
                                ELSE 'unclassified' END AS cohort
                    FROM usage_events WHERE day < ? GROUP BY installation_digest
                )
                SELECT installations.cohort,
                       COUNT(DISTINCT installation_digest),
                       COUNT(DISTINCT CASE WHEN event = 'scan' THEN installation_digest END),
                       COUNT(DISTINCT CASE WHEN event = 'github_setup' THEN installation_digest END),
                       COUNT(DISTINCT CASE WHEN event = 'audit_export' THEN installation_digest END)
                FROM window_events JOIN installations USING (installation_digest)
                GROUP BY installations.cohort
                """,
                (since, until, until),
            )
            for cohort, total, scan, setup, audit in rows:
                cohorts[cohort] = {
                    "installations": total,
                    "scan": scan,
                    "github_setup": setup,
                    "audit_export": audit,
                }
    return {"since": since, "until": until, "cohorts": cohorts}


class _Handler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(2)

    def log_message(self, format: str, *args: object) -> None:
        pass

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._respond(code)

    def _respond(self, code: int) -> None:
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_POST(self) -> None:
        if self.path != "/v1/events":
            self._respond(HTTPStatus.NOT_FOUND)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding") or len(lengths) != 1:
            self._respond(HTTPStatus.BAD_REQUEST)
            return
        length = lengths[0]
        if not re.fullmatch(r"[0-9]{1,9}", length):
            self._respond(HTTPStatus.BAD_REQUEST)
            return
        size = int(length)
        if size > MAX_EVENT_BYTES:
            self._respond(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "application/json"
        ):
            self._respond(HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("short event body")
            event = _parse_event(raw)
        except ValueError:
            self._respond(HTTPStatus.BAD_REQUEST)
            return
        try:
            _record(cast("_Server", self.server).database, event)
        except sqlite3.Error:
            self._respond(HTTPStatus.SERVICE_UNAVAILABLE)
            return
        self._respond(HTTPStatus.NO_CONTENT)


class _Server(ThreadingHTTPServer):
    def __init__(self, database: Path, port: int) -> None:
        _initialize(database)
        self.database = database
        super().__init__(("127.0.0.1", port), _Handler)

    def handle_error(self, request: object, client_address: object) -> None:
        # The default handler includes request addresses and exception text.
        pass


def serve(database: Path, port: int) -> None:
    """Run the usage receiver on IPv4 loopback until stopped."""
    with _Server(database, port) as server:
        server.serve_forever()
