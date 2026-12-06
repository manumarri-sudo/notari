"""Read GitHub merge records, statuses, and Actions artifacts for one repository."""

from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from email.message import Message
from typing import Any
from urllib.parse import urlsplit

from notari.errors import NotariError
from notari.github_review import API_ROOT

API_VERSION = "2022-11-28"
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_BYTES = 5 * 1024 * 1024
MAX_PAGES = 1000
TIMEOUT_SECONDS = 15


class GitHubEvidenceError(NotariError, RuntimeError):
    """GitHub evidence could not be read reliably."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        # Artifact downloads follow a separate, anonymous HTTPS request.
        return None


@dataclass(frozen=True)
class _Response:
    status: int
    headers: Message
    body: bytes = b""


class GitHubEvidence:
    """Read-only GitHub.com client scoped to a single owner/repository."""

    def __init__(self, repository: str, token: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", repository) or repository.split(
            "/", 1
        )[1] in {".", ".."}:
            raise GitHubEvidenceError("expected a GitHub repository in owner/name form")
        if not token or any(character.isspace() for character in token):
            raise GitHubEvidenceError("expected a GitHub token without whitespace")
        self.repository = repository
        self._token = token
        self._api = f"{API_ROOT}/repos/{repository}"
        self._opener = urllib.request.build_opener(_NoRedirect())

    def merged_pulls(self, since: date, until: date) -> Iterator[dict[str, Any]]:
        """Yield PRs whose merge date falls in [since, until) in UTC."""
        if since >= until:
            raise GitHubEvidenceError("the start date must be earlier than the end date")
        start = datetime.combine(since, time.min, UTC)
        end = datetime.combine(until, time.min, UTC)
        # The pulls endpoint has no merge-date filter. Listing all PRs by creation
        # keeps closing or reopening one from shifting rows between pages.
        for pull in self._pages("pulls?state=all&sort=created&direction=asc"):
            if "merged_at" not in pull:
                raise GitHubEvidenceError("GitHub pull request is missing a merge timestamp field")
            if pull["merged_at"] is None:
                continue
            try:
                merged = datetime.fromisoformat(pull["merged_at"])
            except (OverflowError, TypeError, ValueError):
                raise GitHubEvidenceError(
                    "GitHub pull request has an invalid merge timestamp"
                ) from None
            if merged.utcoffset() is None:
                raise GitHubEvidenceError("GitHub pull request merge timestamp has no timezone")
            if start <= merged < end:
                yield pull

    def statuses(self, sha: str) -> Iterator[dict[str, Any]]:
        """Yield commit statuses newest first."""
        if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            raise GitHubEvidenceError("expected a full commit SHA for GitHub statuses")
        yield from self._pages(f"commits/{sha}/statuses")

    def run(self, run_id: int) -> dict[str, Any] | None:
        """Get a workflow run, or return None when GitHub reports it unavailable."""
        path = f"actions/runs/{_positive_id(run_id)}"
        data, _ = self._json(path, allow_not_found=True)
        if data is not None and not isinstance(data, dict):
            raise GitHubEvidenceError("GitHub returned an unexpected workflow run response")
        return data

    def artifacts(self, run_id: int) -> Iterator[dict[str, Any]]:
        """Yield artifacts listed for one workflow run."""
        yield from self._pages(
            f"actions/runs/{_positive_id(run_id)}/artifacts", key="artifacts", allow_not_found=True
        )

    def download(self, artifact_id: int) -> bytes | None:
        """Download an available artifact without sending the GitHub token to storage."""
        path = f"actions/artifacts/{_positive_id(artifact_id)}/zip"
        response = self._get(
            f"{self._api}/{path}",
            label=path,
            authenticated=True,
            expected_errors=(302, 404, 410),
            max_bytes=MAX_ARTIFACT_BYTES,
        )
        if response.status in (404, 410):
            return None
        if response.status == 200:
            return response.body
        location = response.headers.get("Location", "")
        try:
            target = urlsplit(location)
        except ValueError:
            raise GitHubEvidenceError("GitHub returned an invalid artifact download URL") from None
        if (
            target.scheme != "https"
            or not target.hostname
            or target.username is not None
            or target.fragment
        ):
            raise GitHubEvidenceError("GitHub returned an invalid artifact download URL")
        storage = self._get(
            location,
            label=f"storage for artifact {artifact_id}",
            authenticated=False,
            expected_errors=(404, 410),
            max_bytes=MAX_ARTIFACT_BYTES,
        )
        return None if storage.status in (404, 410) else storage.body

    def _pages(
        self, path: str, *, key: str | None = None, allow_not_found: bool = False
    ) -> Iterator[dict[str, Any]]:
        separator = "&" if "?" in path else "?"
        for page in range(1, MAX_PAGES + 1):
            data, headers = self._json(
                f"{path}{separator}per_page=100&page={page}",
                allow_not_found=allow_not_found and page == 1,
            )
            if data is None:
                return
            if key is not None:
                data = data.get(key) if isinstance(data, dict) else None
            if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
                raise GitHubEvidenceError(f"GitHub returned an unexpected list for {path}")
            yield from data
            # Honor pagination without using a response-supplied URL to send credentials.
            if not any(re.search(r';\s*rel="next"', link) for link in headers.get_all("Link", [])):
                return
        raise GitHubEvidenceError(f"GitHub pagination limit reached for {path}")

    def _json(
        self, path: str, *, allow_not_found: bool = False
    ) -> tuple[dict[str, Any] | list[Any] | None, Message]:
        response = self._get(
            f"{self._api}/{path}",
            label=path,
            authenticated=True,
            expected_errors=(404,) if allow_not_found else (),
            max_bytes=MAX_JSON_BYTES,
        )
        if response.status == 404:
            return None, response.headers
        try:
            data = json.loads(response.body)
        except (UnicodeError, ValueError, RecursionError):
            raise GitHubEvidenceError(f"GitHub returned invalid JSON for {path}") from None
        if not isinstance(data, (list, dict)):
            raise GitHubEvidenceError(f"GitHub returned an unexpected JSON response for {path}")
        return data, response.headers

    def _get(
        self,
        url: str,
        *,
        label: str,
        authenticated: bool,
        expected_errors: tuple[int, ...],
        max_bytes: int,
    ) -> _Response:
        headers = (
            {
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
            }
            if authenticated
            else {}
        )
        try:
            request = urllib.request.Request(url, headers=headers)
            with self._opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                if response.status != 200:
                    raise GitHubEvidenceError(f"GitHub returned HTTP {response.status} for {label}")
                body = response.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise GitHubEvidenceError(f"GitHub response exceeds the size limit for {label}")
                return _Response(response.status, response.headers, body)
        except urllib.error.HTTPError as error:
            with error:
                if error.code in expected_errors:
                    return _Response(error.code, error.headers)
                raise GitHubEvidenceError(
                    f"GitHub returned HTTP {error.code} for {label}"
                ) from None
        except (OSError, ValueError, http.client.HTTPException):
            # URL and response details can carry short-lived download credentials.
            raise GitHubEvidenceError(f"GitHub request failed for {label}") from None


def workflow_pr_linkage(run: dict[str, Any], pull: dict[str, Any]) -> str | None:
    """Match the GitHub PR association, or the source commit if GitHub drops it."""
    refs = run.get("pull_requests")
    if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
        raise GitHubEvidenceError("GitHub returned invalid workflow PR associations")
    if refs:
        return "github_pr" if any(ref.get("number") == pull["number"] for ref in refs) else None

    # GitHub can clear pull_requests when the source branch is deleted at merge.
    head = pull["head"]
    branch = head.get("ref")
    source_repo, run_repo = head.get("repo"), run.get("head_repository")
    if not isinstance(source_repo, dict) or not isinstance(run_repo, dict):
        return None
    repo_id = source_repo.get("id")
    if (
        type(repo_id) is int
        and repo_id > 0
        and repo_id == run_repo.get("id")
        and isinstance(branch, str)
        and branch
        and branch == run.get("head_branch")
        and head["sha"] == run.get("head_sha")
    ):
        return "head_commit"
    return None


def _positive_id(value: int) -> int:
    if type(value) is not int or value < 1:
        raise GitHubEvidenceError("expected a positive numeric GitHub ID")
    return value
