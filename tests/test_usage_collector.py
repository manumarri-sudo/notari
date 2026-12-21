from __future__ import annotations

import json
import sqlite3
import stat
import threading
import uuid
from contextlib import closing
from datetime import date, timedelta
from http.client import HTTPConnection

import pytest

from notari import usage_collector as collector


@pytest.fixture
def intake(tmp_path):
    database = tmp_path / "private" / "usage.sqlite3"
    with collector._Server(database, 0) as server:
        worker = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        worker.start()
        try:
            yield database, server.server_port
        finally:
            server.shutdown()
            worker.join(timeout=3)


def _event(installation_id, cohort, event):
    return {
        "schema_version": 1,
        "installation_id": str(installation_id),
        "cohort": cohort,
        "event": event,
    }


def _post(port, event, *, path="/v1/events", content_type="application/json"):
    raw = event if isinstance(event, bytes) else json.dumps(event).encode()
    with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
        client.request("POST", path, body=raw, headers={"Content-Type": content_type})
        response = client.getresponse()
        assert response.read() == b""
        return response.status


def _actual_rows(database):
    with closing(sqlite3.connect(database)) as connection:
        return connection.execute(
            "SELECT day, installation_digest, event, cohort FROM usage_events ORDER BY day, event"
        ).fetchall()


def test_counts_distinct_installations_by_cohort_and_action(intake, monkeypatch):
    database, port = intake
    day = date(2026, 12, 20)
    monkeypatch.setattr(collector, "_utc_today", lambda: day)
    internal, external, unknown = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    for installation, cohort, event in [
        (internal, "internal", "scan"),
        (external, "external", "scan"),
        (external, "external", "scan"),
        (external, "external", "github_setup"),
        (unknown, "unclassified", "audit_export"),
    ]:
        assert _post(port, _event(installation, cohort, event)) == 204
    assert len(_actual_rows(database)) == 4

    day += timedelta(days=1)
    assert _post(port, _event(external, "external", "scan")) == 204
    assert _post(port, _event(external, "external", "audit_export")) == 204

    assert collector.summarize(database, 2) == {
        "since": "2026-12-20",
        "until": "2026-12-22",
        "cohorts": {
            "internal": {"installations": 1, "scan": 1, "github_setup": 0, "audit_export": 0},
            "external": {"installations": 1, "scan": 1, "github_setup": 1, "audit_export": 1},
            "unclassified": {"installations": 1, "scan": 0, "github_setup": 0, "audit_export": 1},
        },
    }
    assert collector.summarize(database, 1)["cohorts"]["external"]["github_setup"] == 0
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    rows = _actual_rows(database)
    assert len(rows) == 6
    assert all(len(row[1]) == 64 for row in rows)
    assert all(
        str(installation).encode() not in database.read_bytes()
        for installation in (internal, external, unknown)
    )


def test_conflicting_cohorts_count_once_as_unclassified(intake, monkeypatch):
    database, port = intake
    day = date(2026, 12, 20)
    monkeypatch.setattr(collector, "_utc_today", lambda: day)
    same_event, across_days = uuid.uuid4(), uuid.uuid4()

    assert _post(port, _event(same_event, "internal", "scan")) == 204
    assert _post(port, _event(same_event, "external", "scan")) == 204
    assert _post(port, _event(across_days, "external", "github_setup")) == 204
    day += timedelta(days=1)
    assert _post(port, _event(across_days, "internal", "audit_export")) == 204

    counts = collector.summarize(database, 2)["cohorts"]
    assert counts["internal"]["installations"] == counts["external"]["installations"] == 0
    assert counts["unclassified"] == {
        "installations": 2,
        "scan": 1,
        "github_setup": 1,
        "audit_export": 1,
    }
    latest = collector.summarize(database, 1)["cohorts"]
    assert latest["unclassified"]["audit_export"] == 1
    assert latest["internal"]["installations"] == 0


def test_retention_prunes_on_write_and_report(intake, monkeypatch):
    database, port = intake
    start = day = date(2026, 9, 22)
    monkeypatch.setattr(collector, "_utc_today", lambda: day)
    first, second = uuid.uuid4(), uuid.uuid4()
    assert _post(port, _event(first, "internal", "scan")) == 204
    day += timedelta(days=1)
    assert _post(port, _event(second, "external", "audit_export")) == 204

    day = start + timedelta(days=90)
    assert _post(port, _event(uuid.uuid4(), "internal", "github_setup")) == 204
    assert [row[0] for row in _actual_rows(database)] == [
        (start + timedelta(days=1)).isoformat(),
        day.isoformat(),
    ]

    day += timedelta(days=1)
    counts = collector.summarize(database, 90)["cohorts"]
    assert counts["external"]["installations"] == 0
    assert [row[0] for row in _actual_rows(database)] == [(day - timedelta(days=1)).isoformat()]


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": "arbitrary request data"},
        {"schema_version": True},
        {"schema_version": 1.0},
        {"installation_id": "anonymous"},
        {"installation_id": str(uuid.UUID(int=0))},
        {"cohort": []},
        {"cohort": "undisclosed"},
        {"event": "install"},
    ],
)
def test_rejects_invalid_payload_fields(intake, changes):
    database, port = intake
    assert _post(port, {**_event(uuid.uuid4(), "external", "scan"), **changes}) == 400
    assert _actual_rows(database) == []


def test_intake_bounds_requests_and_avoids_logging(intake, capsys):
    database, port = intake
    body = _event(uuid.uuid4(), "external", "scan")
    assert _post(port, body, path="/v1/report") == 404
    assert _post(port, body, content_type="text/plain") == 415
    assert _post(port, b" " * (collector.MAX_EVENT_BYTES + 1)) == 413
    assert _post(port, b'{"schema_version": 1, "schema_version": 1}') == 400
    assert _post(port, b"private argument text") == 400
    with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
        client.request("GET", "/v1/report")
        assert client.getresponse().status == 501
    assert capsys.readouterr() == ("", "")
    assert _actual_rows(database) == []


def test_empty_report_does_not_create_database(tmp_path):
    database = tmp_path / "usage.sqlite3"
    assert collector.summarize(database, 1)["cohorts"]["external"]["installations"] == 0
    assert not database.exists()
    with pytest.raises(ValueError, match="days must be between"):
        collector.summarize(database, 91)


def test_collector_refuses_public_file_or_symlink(tmp_path):
    public = tmp_path / "public.sqlite3"
    public.touch(mode=0o644)
    public.chmod(0o644)
    with pytest.raises(PermissionError, match="private regular file"):
        collector.serve(public, 0)
    assert public.read_bytes() == b""

    private = tmp_path / "private.sqlite3"
    private.touch(mode=0o600)
    linked = tmp_path / "linked.sqlite3"
    linked.symlink_to(private)
    with pytest.raises(PermissionError, match="private regular file"):
        collector.summarize(linked, 30)
    assert private.read_bytes() == b""
