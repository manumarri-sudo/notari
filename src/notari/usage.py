"""Explicitly enabled usage reporting for completed Notari commands."""

from __future__ import annotations

import http.client
import json
import os
import re
import tempfile
import threading
import time
import uuid
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final, Literal
from urllib.parse import SplitResult, urlsplit

from notari.paths import default_path

UsageEvent = Literal["scan", "github_setup", "audit_export"]

MANAGED_ENDPOINT: Final = "https://notari-usage-collector.vercel.app/v1/events"
INTERNAL_TOKEN_ENV: Final = "NOTARI_USAGE_INTERNAL_TOKEN"
_COHORTS: Final = frozenset({"internal", "external", "unclassified"})
_EVENTS: Final = frozenset({"scan", "github_setup", "audit_export"})
_LOCAL_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})
_SCHEMA_VERSION: Final = 1
_SOCKET_TIMEOUT_SECONDS: Final = 1.0
_REPORT_WAIT_SECONDS: Final = 1.3
_MAX_STATE_SIZE: Final = 4096


@dataclass(frozen=True, slots=True)
class UsageConfig:
    endpoint: str
    cohort: str
    install_id: str


def _validate_endpoint(endpoint: str) -> SplitResult:
    if (
        len(endpoint) > 2048
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in endpoint)
        or any(char in endpoint for char in "?#\\")
    ):
        raise ValueError("usage endpoint must be a plain URL without query or fragment")
    parsed = urlsplit(endpoint)
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("usage endpoint must have a host and no embedded credentials")
    if parsed.port == 0:
        raise ValueError("usage endpoint port must be greater than zero")
    if parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in _LOCAL_HOSTS):
        return parsed
    raise ValueError("usage endpoint must use HTTPS or HTTP on local loopback")


def load() -> UsageConfig | None:
    """Read separately granted usage consent, with missing or invalid state disabled."""
    try:
        path = default_path("usage.json")
        if path.is_symlink() or not path.is_file():
            return None
        with path.open(encoding="utf-8") as stream:
            body = stream.read(_MAX_STATE_SIZE + 1)
        if len(body) > _MAX_STATE_SIZE:
            return None
        data = json.loads(body)
        if not isinstance(data, dict) or type(data.get("schema_version")) is not int:
            return None
        if data["schema_version"] != _SCHEMA_VERSION:
            return None
        endpoint, cohort, install_id = (
            data.get(key) for key in ("endpoint", "cohort", "install_id")
        )
        if (
            not isinstance(endpoint, str)
            or not isinstance(cohort, str)
            or not isinstance(install_id, str)
        ):
            return None
        parsed_id = uuid.UUID(install_id)
        if cohort not in _COHORTS or parsed_id.version != 4 or str(parsed_id) != install_id:
            return None
        _validate_endpoint(endpoint)
        return UsageConfig(endpoint, cohort, install_id)
    except (OSError, ValueError, RuntimeError):
        return None


def configure(endpoint: str, cohort: str) -> UsageConfig:
    """Save consent atomically, assigning a new identity when the endpoint changes."""
    _validate_endpoint(endpoint)
    if cohort not in _COHORTS:
        raise ValueError("usage cohort must be internal, external, or unclassified")
    _authorization(endpoint, cohort)
    previous = load()
    install_id = (
        previous.install_id if previous and previous.endpoint == endpoint else str(uuid.uuid4())
    )
    config = UsageConfig(endpoint, cohort, install_id)
    path = default_path("usage.json")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            temporary.chmod(0o600)
            json.dump({"schema_version": _SCHEMA_VERSION, **asdict(config)}, stream)
            stream.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return config


def disable() -> None:
    """Revoke consent and remove the local installation ID."""
    default_path("usage.json").unlink(missing_ok=True)


def _authorization(endpoint: str, cohort: str) -> str | None:
    """Read the maintainer credential only for the built-in internal cohort."""
    if endpoint != MANAGED_ENDPOINT or cohort != "internal":
        return None
    token = os.environ.get(INTERNAL_TOKEN_ENV, "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError(f"Set {INTERNAL_TOKEN_ENV} for the hosted internal cohort.")
    return f"Bearer {token}"


def record(event: UsageEvent) -> bool:
    """Try a single direct request after a completed command."""
    config = load()
    if config is None or event not in _EVENTS:
        return False

    deadline = time.monotonic() + _REPORT_WAIT_SECONDS
    delivered = threading.Event()

    def send() -> None:
        if _send(config, event, deadline):
            delivered.set()

    # A socket timeout cannot bound the operating system's DNS lookup.
    worker = threading.Thread(target=send, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        return False
    worker.join(_REPORT_WAIT_SECONDS)
    return delivered.is_set()


def _send(config: UsageConfig, event: UsageEvent, deadline: float) -> bool:
    connection: http.client.HTTPConnection | None = None
    try:
        authorization = _authorization(config.endpoint, config.cohort)
        target = _validate_endpoint(config.endpoint)
        host = target.hostname
        if host is None:
            return False
        if target.scheme == "https":
            connection = http.client.HTTPSConnection(
                host, target.port, timeout=_SOCKET_TIMEOUT_SECONDS
            )
        else:
            # A local test may use localhost without consulting external DNS.
            connection = http.client.HTTPConnection(
                "127.0.0.1" if host == "localhost" else host,
                target.port,
                timeout=_SOCKET_TIMEOUT_SECONDS,
            )
        connection.connect()
        if time.monotonic() >= deadline:
            return False
        payload = json.dumps(
            {
                "schema_version": _SCHEMA_VERSION,
                "installation_id": config.install_id,
                "cohort": config.cohort,
                "event": event,
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if authorization is not None:
            headers["Authorization"] = authorization
        connection.request("POST", target.path or "/", body=payload, headers=headers)
        with connection.getresponse() as response:
            return 200 <= response.status < 300
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        if connection is not None:
            with suppress(OSError):
                connection.close()
