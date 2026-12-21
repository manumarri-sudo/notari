"""GitHub.com transport for the owner-operated setup command."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from notari.errors import NotariError

_REMOTE = re.compile(
    r"(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)"
    r"([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_STATUS = re.compile(rb"\(HTTP ([0-9]{3})\)")


class GitHubSetupError(NotariError):
    """GitHub refused a setup step or its result could not be confirmed."""


def git_output(root: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=root, capture_output=True, text=True, timeout=15
        )
    except (OSError, subprocess.TimeoutExpired):
        raise GitHubSetupError("Could not read the local Git repository.") from None
    if result.returncode:
        raise GitHubSetupError("Could not read the local Git repository. Check its origin.")
    return result.stdout.rstrip("\n")


def origin_slug(root: Path) -> str:
    """Require one matching GitHub origin for reads and writes."""
    fetches = git_output(root, "remote", "get-url", "--all", "origin").splitlines()
    pushes = git_output(root, "remote", "get-url", "--push", "--all", "origin").splitlines()
    slugs: list[str] = []
    for urls in (fetches, pushes):
        match = _REMOTE.fullmatch(urls[0]) if len(urls) == 1 else None
        if match is None:
            raise GitHubSetupError("Setup requires one github.com origin for fetch and push.")
        slug = match[1].removesuffix(".git")
        if slug.split("/")[1] in {"", ".", ".."}:
            raise GitHubSetupError("Setup requires a valid GitHub repository name.")
        slugs.append(slug.lower())
    if slugs[0] != slugs[1]:
        raise GitHubSetupError("The origin fetch and push URLs target different repositories.")
    return slugs[0]


def _gh(*args: str, label: str, payload: bytes | None = None, allow_missing: bool = False) -> bytes:
    # Passing keys by stdin keeps their bytes out of process arguments and errors.
    env = {**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"}
    env.pop("DEBUG", None)
    env.pop("GH_DEBUG", None)
    try:
        result = subprocess.run(
            ["gh", *args], input=payload, env=env, capture_output=True, timeout=45
        )
    except FileNotFoundError:
        raise GitHubSetupError("Install GitHub CLI (gh), then run gh auth login.") from None
    except (OSError, subprocess.TimeoutExpired):
        raise GitHubSetupError(
            f"GitHub {label} did not finish. Check the repo and retry."
        ) from None
    if result.returncode:
        match = _STATUS.search(result.stderr)
        code = match[1].decode() if match else None
        if allow_missing and code == "404":
            return b""
        detail = f" (HTTP {code})" if code else ""
        raise GitHubSetupError(
            f"GitHub {label} failed{detail}. Check gh auth status and repository permissions."
        )
    return result.stdout


def api(
    endpoint: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    paginate: bool = False,
    allow_missing: bool = False,
) -> Any:
    args = ["api", "--hostname", "github.com", "--method", method]
    if endpoint.endswith("/actions/policies") or "/actions/policies/" in endpoint:
        args += ["-H", "X-GitHub-Api-Version: 2026-03-10"]
    if payload is not None:
        args += ["--input", "-"]
    if paginate:
        args += ["--paginate", "--slurp"]
    response = _gh(
        *args,
        endpoint,
        # Endpoint suffixes are internal, and the origin was validated separately.
        label=endpoint if endpoint.startswith("repos/") else "setup preflight",
        payload=json.dumps(payload).encode() if payload is not None else None,
        allow_missing=allow_missing,
    )
    try:
        return json.loads(response) if response else None
    except (ValueError, UnicodeError):
        raise GitHubSetupError("GitHub returned an unexpected setup response.") from None


def set_secret(repo: str, name: str, value: bytes) -> None:
    _gh("secret", "set", name, "--repo", f"github.com/{repo}", label=name, payload=value)
