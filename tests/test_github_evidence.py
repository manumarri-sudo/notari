from __future__ import annotations

import io
import json
from datetime import date
from email.message import Message
from urllib.error import HTTPError, URLError
from urllib.request import BaseHandler, Request, build_opener

import pytest

from notari import github_evidence as evidence

API = "https://api.github.com/repos/Owner/Repo"
HEAD = "abcd" * 10


class Response(io.BytesIO):
    status = 200

    def __init__(self, body=b"", **headers):
        super().__init__(body)
        self.headers = Message()
        for name, value in headers.items():
            self.headers[name] = value


class FakeOpener:
    def __init__(self):
        self.replies = []
        self.requests = []

    def open(self, request, *, timeout):
        self.requests.append(request)
        assert timeout == evidence.TIMEOUT_SECONDS
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply


def json_response(data, **headers):
    return Response(json.dumps(data).encode(), **headers)


def http_error(code, **headers):
    response = Response(**headers)
    return HTTPError(API, code, "test response", response.headers, response)


@pytest.fixture
def client(monkeypatch):
    opener = FakeOpener()
    monkeypatch.setattr(evidence.urllib.request, "build_opener", lambda handler: opener)
    return evidence.GitHubEvidence("Owner/Repo", "fixture-token"), opener


def test_pulls_paginate_and_use_half_open_utc_window(client):
    github, opener = client
    pulls_url = f"{API}/pulls?state=all&sort=created&direction=asc&per_page=100&page="
    opener.replies = [
        json_response(
            [
                {"number": 1, "merged_at": "2026-12-01T23:59:59Z"},
                {"number": 2, "merged_at": "2026-12-02T00:00:00Z"},
                {"number": 3, "state": "open", "merged_at": None},
            ],
            Link=f'<{pulls_url}2>; rel="next", <{pulls_url}2>; rel="last"',
        ),
        json_response(
            [
                {"number": 4, "merged_at": "2026-12-03T01:59:59+02:00"},
                {"number": 5, "merged_at": "2026-12-03T00:00:00Z"},
            ],
            Link=f'<{pulls_url}1>; rel="prev"',
        ),
    ]
    records = list(github.merged_pulls(date(2026, 12, 2), date(2026, 12, 3)))
    assert [record["number"] for record in records] == [2, 4]
    assert [request.full_url for request in opener.requests] == [f"{pulls_url}1", f"{pulls_url}2"]
    assert all(
        request.get_header("Authorization") == "Bearer fixture-token" for request in opener.requests
    )


def test_missing_merge_timestamp_fails_instead_of_omitting_pr(client):
    github, opener = client
    opener.replies = [json_response([{"number": 1}])]
    with pytest.raises(evidence.GitHubEvidenceError, match="merge timestamp field"):
        list(github.merged_pulls(date(2026, 12, 2), date(2026, 12, 3)))


@pytest.mark.parametrize("timestamp", ["2026-12-02T00:00:00", "2026-12-02T00:00:00+24:00", 3])
def test_malformed_merge_timestamp_fails(client, timestamp):
    github, opener = client
    opener.replies = [json_response([{"number": 1, "merged_at": timestamp}])]
    with pytest.raises(evidence.GitHubEvidenceError, match="merge timestamp"):
        list(github.merged_pulls(date(2026, 12, 2), date(2026, 12, 3)))


def test_statuses_runs_and_artifacts_use_scoped_routes(client):
    github, opener = client
    opener.replies = [
        json_response([{"id": 19}, {"id": 18}]),
        json_response({"id": 2}),
        json_response({"artifacts": [{"id": 3}]}),
    ]
    assert [status["id"] for status in github.statuses(HEAD)] == [19, 18]
    assert github.run(2) == {"id": 2}
    assert list(github.artifacts(2)) == [{"id": 3}]
    assert [request.full_url for request in opener.requests] == [
        f"{API}/commits/{HEAD}/statuses?per_page=100&page=1",
        f"{API}/actions/runs/2",
        f"{API}/actions/runs/2/artifacts?per_page=100&page=1",
    ]


def test_pagination_limit_fails_when_github_has_more_rows(client, monkeypatch):
    github, opener = client
    monkeypatch.setattr(evidence, "MAX_PAGES", 1)
    opener.replies = [json_response([], Link=f'<{API}/commits/{HEAD}/statuses?page=2>; rel="next"')]
    with pytest.raises(evidence.GitHubEvidenceError, match="pagination limit"):
        list(github.statuses(HEAD))


def test_full_page_without_next_link_terminates(client):
    github, opener = client
    opener.replies = [json_response([{"id": status_id} for status_id in range(100)])]
    assert len(list(github.statuses(HEAD))) == 100
    assert len(opener.requests) == 1


@pytest.mark.parametrize("payload", [{}, {"artifacts": {}}, {"artifacts": [2]}, []])
def test_artifacts_reject_unexpected_response_shape(client, payload):
    github, opener = client
    opener.replies = [json_response(payload)]
    with pytest.raises(evidence.GitHubEvidenceError, match="unexpected list"):
        list(github.artifacts(2))


def test_download_uses_anonymous_https_request(client):
    github, opener = client
    storage = "https://artifacts.example.org/download?signature=fixture-storage-signature"
    opener.replies = [http_error(302, Location=storage), Response(b"archive-bytes")]
    assert github.download(7) == b"archive-bytes"
    api_request, storage_request = opener.requests
    assert api_request.full_url == f"{API}/actions/artifacts/7/zip"
    assert api_request.get_header("Authorization") == "Bearer fixture-token"
    assert storage_request.full_url == storage
    assert storage_request.get_header("Authorization") is None


def test_stdlib_opener_exposes_artifact_redirect_without_following_it():
    class NoNetwork(BaseHandler):
        handler_order = 0

        def https_open(self, request):
            pytest.fail("the authenticated opener followed the redirect")

    opener = build_opener(evidence._NoRedirect(), NoNetwork())
    request = Request(f"{API}/actions/artifacts/7/zip")
    location = "https://artifacts.example.org/download"
    response = Response(Location=location)
    with pytest.raises(HTTPError) as captured:
        opener.error("http", request, response, 302, "Found", response.headers)
    with captured.value as error:
        assert error.code == 302
        assert error.headers.get("Location") == location


def test_expired_or_removed_sources_are_distinct_from_api_failure(client):
    github, opener = client
    opener.replies = [http_error(404), http_error(404), http_error(410), http_error(403)]
    assert github.run(2) is None
    assert list(github.artifacts(2)) == []
    assert github.download(7) is None
    with pytest.raises(evidence.GitHubEvidenceError, match="HTTP 403"):
        github.download(8)


def test_download_size_limit_and_sanitized_storage_error(client, monkeypatch):
    github, opener = client
    storage = "https://artifacts.example.org/download?signature=fixture-storage-signature"
    opener.replies = [
        http_error(302, Location=storage),
        Response(b"abcd"),
        http_error(302, Location=storage),
        URLError(storage),
    ]
    monkeypatch.setattr(evidence, "MAX_ARTIFACT_BYTES", 3)
    with pytest.raises(evidence.GitHubEvidenceError, match="size limit"):
        github.download(7)
    with pytest.raises(
        evidence.GitHubEvidenceError, match="request failed for storage"
    ) as captured:
        github.download(8)
    assert "fixture-storage-signature" not in str(captured.value)
    assert captured.value.__suppress_context__
