"""Exercise usage consent and transport against a local HTTP endpoint."""

from __future__ import annotations

import json
import os
import stat
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from notari import telemetry, usage


@pytest.fixture
def receiver():
    requests = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            self._record()

        def do_GET(self):
            self._record()

        def _record(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            requests.append((self.command, self.path, body))
            if self.path == "/redirect":
                self.send_response(307)
                self.send_header("Location", "/events")
            elif self.path == "/unavailable":
                self.send_response(503)
            else:
                self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            thread.join()


def test_no_state_or_requests_without_separate_usage_consent(tmp_path, monkeypatch, receiver):
    base_url, requests = receiver
    home = tmp_path / "new_home"
    monkeypatch.setenv("NOTARI_HOME", str(home))
    assert usage.load() is None
    assert not usage.record("scan")
    assert not home.exists()

    monkeypatch.setenv("NOTARI_TELEMETRY_PATH", str(home / "legacy.json"))
    monkeypatch.setenv("NOTARI_TELEMETRY_ENDPOINT", f"{base_url}/events")
    telemetry.opt_in()
    assert usage.load() is None
    assert not usage.record("audit_export")
    assert not (home / "usage.json").exists()
    assert requests == []


def test_explicit_config_is_private_and_endpoint_bound(tmp_path, monkeypatch, receiver):
    base_url, requests = receiver
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path))
    first = usage.configure(f"{base_url}/events", "internal")
    assert usage.load() == first
    assert uuid.UUID(first.install_id).version == 4
    assert stat.S_IMODE((tmp_path / "usage.json").stat().st_mode) == 0o600
    assert usage.configure(f"{base_url}/events", "external").install_id == first.install_id
    assert usage.configure(f"{base_url}/somewhere", "unclassified").install_id != first.install_id
    assert requests == []
    usage.disable()
    usage.disable()
    assert usage.load() is None
    assert not usage.record("github_setup")
    assert requests == []


@pytest.mark.parametrize(
    "endpoint",
    [
        "",
        "http://notari.example/events",
        "file:///tmp/events",
        "//notari.example/events",
        "https://someone:secret@notari.example/events",
        "https://notari.example/events?key=secret",
        "https://notari.example/events#fragment",
        "https://notari.example/\nevents",
        "http://localhost:99999/events",
    ],
)
def test_invalid_urls_do_not_create_state(monkeypatch, tmp_path, endpoint):
    home = tmp_path / "new_home"
    monkeypatch.setenv("NOTARI_HOME", str(home))
    with pytest.raises(ValueError):
        usage.configure(endpoint, "external")
    assert not home.exists()


def test_invalid_cohort_does_not_create_state(tmp_path, monkeypatch):
    home = tmp_path / "new_home"
    monkeypatch.setenv("NOTARI_HOME", str(home))
    with pytest.raises(ValueError, match="cohort"):
        usage.configure("https://notari.example/events", "some-company")
    assert not home.exists()


def test_invalid_state_does_not_enable_usage(tmp_path, monkeypatch, receiver):
    base_url, requests = receiver
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path))
    config = usage.configure(f"{base_url}/events", "external")
    path = tmp_path / "usage.json"
    data = json.loads(path.read_text())
    for patch in (
        {"endpoint": "http://notari.example/events"},
        {"cohort": "my-org"},
        {"install_id": config.install_id.upper()},
        {"install_id": "not-a-uuid"},
        {"schema_version": True},
        {"schema_version": 2},
    ):
        path.write_text(json.dumps(data | patch))
        assert usage.load() is None
        assert not usage.record("scan")
    path.write_bytes(b"\xff")
    assert usage.load() is None
    assert not usage.record("scan")
    assert requests == []


def test_linked_config_does_not_enable_usage(tmp_path, monkeypatch, receiver):
    base_url, requests = receiver
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path))
    usage.configure(f"{base_url}/events", "external")
    settings = tmp_path / "usage.json"
    saved = settings.rename(tmp_path / "other.json")
    settings.symlink_to(saved)
    assert usage.load() is None
    assert not usage.record("scan")
    assert requests == []


def test_unresolvable_home_does_not_break_a_completed_action(monkeypatch):
    monkeypatch.setenv("NOTARI_HOME", "~notari-nonexistent-fixture-user/usage")
    assert not usage.record("scan")


def test_hosted_internal_opt_in_requires_credential(monkeypatch):
    monkeypatch.delenv(usage.INTERNAL_TOKEN_ENV, raising=False)
    with pytest.raises(ValueError, match=usage.INTERNAL_TOKEN_ENV):
        usage.configure(usage.MANAGED_ENDPOINT, "internal")
    assert usage.load() is None


def test_internal_credential_only_sent_to_managed_internal_endpoint(monkeypatch):
    token = "x" * 43
    monkeypatch.setenv(usage.INTERNAL_TOKEN_ENV, token)
    requests = []

    class Response:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    class Connection:
        def __init__(self, host, _port, *, timeout):
            self.host = host

        def connect(self):
            pass

        def request(self, _method, _path, *, body, headers):
            requests.append((self.host, headers, json.loads(body)))

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(usage.http.client, "HTTPSConnection", Connection)
    usage.configure(usage.MANAGED_ENDPOINT, "internal")
    assert token not in (Path(os.environ["NOTARI_HOME"]) / "usage.json").read_text()
    assert usage.record("scan")
    monkeypatch.delenv(usage.INTERNAL_TOKEN_ENV)
    assert not usage.record("scan")
    monkeypatch.setenv(usage.INTERNAL_TOKEN_ENV, token)
    usage.configure(usage.MANAGED_ENDPOINT, "external")
    assert usage.record("scan")
    usage.configure("https://collector.example/v1/events", "internal")
    assert usage.record("scan")
    assert [row[1].get("Authorization") for row in requests] == [f"Bearer {token}", None, None]
    assert [row[2]["cohort"] for row in requests] == ["internal", "external", "internal"]
    assert all(token not in json.dumps(row[2]) for row in requests)


def test_record_sends_only_the_allowed_payload_and_ignores_proxy_settings(
    tmp_path, monkeypatch, receiver
):
    base_url, requests = receiver
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path / "private-repo"))
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("no_proxy", "")
    config = usage.configure(f"{base_url}/events", "external")
    assert usage.record("audit_export")
    assert len(requests) == 1
    method, request_path, body = requests[0]
    assert method == "POST"
    assert request_path == "/events"
    assert json.loads(body) == {
        "schema_version": 1,
        "installation_id": config.install_id,
        "cohort": "external",
        "event": "audit_export",
    }


def test_record_does_not_follow_redirects(tmp_path, monkeypatch, receiver):
    base_url, requests = receiver
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path))
    usage.configure(f"{base_url}/redirect", "external")
    assert not usage.record("scan")
    assert [(method, path) for method, path, _body in requests] == [("POST", "/redirect")]


def test_failed_request_returns_false(tmp_path, monkeypatch, receiver):
    base_url, requests = receiver
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path))
    usage.configure(f"{base_url}/unavailable", "internal")
    assert not usage.record("github_setup")
    assert len(requests) == 1

    def timeout(*_args, **_kwargs):
        raise TimeoutError("collector unavailable")

    monkeypatch.setattr(usage.http.client.HTTPConnection, "request", timeout)
    assert not usage.record("github_setup")
    assert len(requests) == 1


def test_stalled_connection_does_not_delay_cli_or_send_later(monkeypatch, receiver):
    base_url, requests = receiver
    entered, resume, finished = (threading.Event() for _ in range(3))
    real_connect = usage.http.client.HTTPConnection.connect
    real_send = usage._send
    usage.configure(f"{base_url}/events", "external")
    monkeypatch.setattr(usage, "_REPORT_WAIT_SECONDS", 0.1)

    def connect(connection):
        entered.set()
        resume.wait(2)
        real_connect(connection)

    def send(*args):
        try:
            return real_send(*args)
        finally:
            finished.set()

    monkeypatch.setattr(usage.http.client.HTTPConnection, "connect", connect)
    monkeypatch.setattr(usage, "_send", send)
    started = time.monotonic()
    try:
        assert usage.record("scan") is False
        assert entered.is_set()
        assert time.monotonic() - started < 1
    finally:
        resume.set()
        assert finished.wait(2)
    assert requests == []


def test_failed_save_preserves_previous_configuration(tmp_path, monkeypatch):
    monkeypatch.setenv("NOTARI_HOME", str(tmp_path))
    previous = usage.configure("https://notari.example/events", "internal")

    def denied(_self, _target):
        raise PermissionError("replacement denied")

    monkeypatch.setattr(Path, "replace", denied)
    with pytest.raises(PermissionError):
        usage.configure("https://notari.example/second", "unclassified")
    assert usage.load() == previous
    assert [path.name for path in tmp_path.iterdir()] == ["usage.json"]
