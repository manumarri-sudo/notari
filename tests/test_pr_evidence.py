import io
import json
import zipfile
from datetime import UTC, date, datetime
from hashlib import sha256

import pytest
from typer.testing import CliRunner

from notari.attest import generate_keypair
from notari.cli import app
from notari.github_evidence import GitHubEvidence, GitHubEvidenceError
from notari.passport import sign_passport, verify_passport
from notari.pr_evidence import DEFAULT_WORKFLOW, export_pack, load_gate_keys

REPO = "example/app"
HEAD = "1" * 40
MERGE = "2" * 40
MAC = "ab" * 32
SINCE, UNTIL = date(2026, 11, 1), date(2026, 12, 1)


def passport_bytes(private, **fields):
    body = {
        "schema": "notari.change-passport/v1.1",
        "mode": "boundary",
        "verdict": "PASS",
        "generated_at": "2026-11-05T10:00:00.600000Z",
        "head_commit": HEAD,
        "trust": {"strict": True},
        "contract": {"repo": REPO, "expires_at": "2026-11-06T10:00:00Z"},
        "audit": {"verification_run_mac": MAC},
        **fields,
    }
    return json.dumps(sign_passport(body, private)).encode()


class FixtureGitHub(GitHubEvidence):
    def __init__(self, private):
        super().__init__(REPO, "fixture-token")
        self.raw = passport_bytes(private)
        self.source = {
            "event": "pull_request_target",
            "path": DEFAULT_WORKFLOW,
            "status": "completed",
            "pull_requests": [{"number": 1}],
            "head_sha": HEAD,
            "head_branch": "topic",
            "head_repository": {"id": 42},
        }
        self.expired = False
        self.digest = None
        self.status_rows = [
            {
                "context": "notari/change-control",
                "target_url": f"https://github.com/{REPO}/actions/runs/100",
                "description": f"PASS [mac:{MAC[:12]}]",
                "created_at": "2026-11-05T10:00:00Z",
            }
        ]
        self.pull_rows = [
            {
                "number": 1,
                "created_at": "2026-11-04T10:00:00Z",
                "merged_at": "2026-11-05T10:00:00Z",
                "merge_commit_sha": MERGE,
                "head": {"sha": HEAD, "ref": "topic", "repo": {"id": 42}},
            }
        ]

    def merged_pulls(self, since, until):
        assert (since, until) == (SINCE, UNTIL)
        yield from self.pull_rows

    def statuses(self, sha):
        assert sha == HEAD
        yield from self.status_rows

    def run(self, run_id):
        assert run_id == 100
        return self.source

    def artifacts(self, run_id):
        assert run_id == 100
        yield {
            "id": 50,
            "name": "notari-change-passport-change-control-1",
            "expired": self.expired,
            "digest": self.digest,
        }

    def download(self, artifact_id):
        assert artifact_id == 50
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as pack:
            pack.writestr("passport.json", self.raw)
        return archive.getvalue()


@pytest.fixture
def github_data():
    private, public = generate_keypair()
    return FixtureGitHub(private), private, public


def test_pack_keeps_original_signed_bytes_and_records_every_merged_pr(tmp_path, github_data):
    github, _, public = github_data
    github.pull_rows.extend([github.pull_rows[0], {**github.pull_rows[0], "number": 2}])
    github.digest = f"sha256:{sha256(github.download(50)).hexdigest()}"
    keys = load_gate_keys([], public)
    output = tmp_path / "pack.zip"
    result = export_pack(github, keys, SINCE, UNTIL, output)
    assert (result["merged"], result["verified"], result["gaps"]) == (2, 1, 1)
    first, second = result["pull_requests"]
    assert first["head_sha"] == HEAD
    assert first["merge_commit_sha"] == MERGE
    assert first["linkage"] == "github_pr"
    assert first["workflow_run"].endswith("/100")
    assert second["gaps"] == ["run_not_matched"]
    with zipfile.ZipFile(output) as pack:
        assert set(pack.namelist()) == {"manifest.json", "README.md", "passports/1/passport.json"}
        assert json.loads(pack.read("manifest.json")) == result
        assert b"Verified passports for 1 of 2" in pack.read("README.md")
        raw = pack.read(first["passport"])
        assert raw == github.raw
        assert sha256(raw).hexdigest() == first["sha256"]
        assert verify_passport(json.loads(raw), keys) == first["gate_key_id"]


@pytest.mark.parametrize(
    "run_fields,verified",
    [
        ({}, True),
        ({"head_sha": MERGE}, False),
        ({"head_branch": "other"}, False),
        ({"head_repository": {"id": 43}}, False),
        ({"head_repository": None}, False),
        ({"pull_requests": [{"number": 2}]}, False),
    ],
)
def test_merged_pr_linkage_when_github_drops_run_association(
    tmp_path, github_data, run_fields, verified
):
    github, _, public = github_data
    github.source.update({"pull_requests": [], **run_fields})
    output = tmp_path / "pack.zip"
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, output)
    row = result["pull_requests"][0]
    if verified:
        assert row["linkage"] == "head_commit"
        with zipfile.ZipFile(output) as pack:
            assert b"(commit match)" in pack.read("README.md")
    else:
        assert row["gaps"] == ["run_not_matched"]


@pytest.mark.parametrize(
    "fields",
    [
        {"head_commit": MERGE},
        {"contract": {"repo": "example/other"}},
        {"generated_at": "2026-11-05T10:00:01Z"},
        {"generated_at": "2026-11-03T10:00:00Z"},
        {"audit": {"verification_run_mac": "bc" * 32}},
        {"trust": {"strict": False}},
        {"mode": "scan"},
    ],
)
def test_rejects_signed_passports_that_do_not_match_the_pr(tmp_path, github_data, fields):
    github, private, public = github_data
    github.raw = passport_bytes(private, **fields)
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, tmp_path / "pack.zip")
    assert result["verified"] == 0
    assert result["pull_requests"][0]["gaps"] == ["invalid_passport"]


def test_expired_artifact_is_a_gap(tmp_path, github_data):
    github, _, public = github_data
    github.expired = True
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, tmp_path / "pack.zip")
    assert result["pull_requests"][0]["gaps"] == ["artifact_unavailable"]


@pytest.mark.parametrize("kind", ["digest", "signature", "duplicate_json_key"])
def test_invalid_artifact_is_never_included(tmp_path, github_data, kind):
    github, _, public = github_data
    if kind == "digest":
        github.digest = f"sha256:{'0' * 64}"
    elif kind == "signature":
        github.raw = github.raw.replace(b'"verdict": "PASS"', b'"verdict": "BLOCK"')
    else:
        github.raw = b'{"verdict": "PASS", ' + github.raw[1:]
    output = tmp_path / "pack.zip"
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, output)
    assert result["pull_requests"][0]["gaps"] == ["invalid_passport"]
    with zipfile.ZipFile(output) as pack:
        assert set(pack.namelist()) == {"README.md", "manifest.json"}


def test_pack_includes_prior_artifact_while_a_rerun_is_in_progress(tmp_path, github_data):
    github, _, public = github_data
    github.source["status"] = "in_progress"
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, tmp_path / "pack.zip")
    assert result["verified"] == 1


def test_empty_time_window_still_exports_coverage_report(tmp_path, github_data):
    github, _, public = github_data
    github.pull_rows.clear()
    output = tmp_path / "pack.zip"
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, output)
    assert (result["merged"], result["verified"], result["gaps"]) == (0, 0, 0)
    with zipfile.ZipFile(output) as pack:
        assert b"No merged PRs in this window" in pack.read("README.md")


@pytest.mark.parametrize(
    "created_at,verified", [("2026-11-05T10:00:01Z", 1), ("2026-11-05T10:00:00Z", 0)]
)
def test_latest_premerge_status_drives_coverage(tmp_path, github_data, created_at, verified):
    github, _, public = github_data
    github.status_rows.insert(
        0, {**github.status_rows[0], "created_at": created_at, "description": "error"}
    )
    result = export_pack(github, load_gate_keys([], public), SINCE, UNTIL, tmp_path / "pack.zip")
    assert result["verified"] == verified
    assert result["gaps"] == 1 - verified


def test_key_rotation_and_signed_block_verdict(tmp_path, github_data):
    github, private, previous = github_data
    _, current = generate_keypair()
    github.raw = passport_bytes(private, verdict="BLOCK")
    output = tmp_path / "pack.zip"
    current_only = export_pack(github, load_gate_keys([], current), SINCE, UNTIL, output)
    assert current_only["verified"] == 0
    both = export_pack(github, load_gate_keys([], f"{current}\n{previous}"), SINCE, UNTIL, output)
    assert both["pull_requests"][0]["verdict"] == "BLOCK"


def test_api_error_preserves_existing_pack(tmp_path, monkeypatch, github_data):
    github, _, public = github_data
    output = tmp_path / "pack.zip"
    output.write_bytes(b"existing pack")

    def unavailable(_id):
        raise GitHubEvidenceError("GitHub API returned HTTP 403")

    monkeypatch.setattr(github, "run", unavailable)
    with pytest.raises(GitHubEvidenceError, match="403"):
        export_pack(github, load_gate_keys([], public), SINCE, UNTIL, output)
    assert output.read_bytes() == b"existing pack"
    assert list(tmp_path.iterdir()) == [output]


@pytest.mark.parametrize("include_today", [False, True])
def test_cli_wires_github_export(tmp_path, monkeypatch, github_data, include_today):
    github, _, public = github_data
    output = tmp_path / "pack.zip"
    events: list[str] = []
    monkeypatch.setattr("notari.usage.record", events.append)
    monkeypatch.setattr("notari.github_evidence.GitHubEvidence", lambda repo, token: github)
    end_args = ["--until", UNTIL.isoformat()]
    if include_today:

        class FixedDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                assert tz is UTC
                return cls(2026, 11, 5, 23, 59, tzinfo=tz)

        monkeypatch.setattr("notari.cli.datetime", FixedDatetime)
        github.pull_rows.append({**github.pull_rows[0], "merged_at": "2026-11-06T00:00:00Z"})
        monkeypatch.setattr(github, "merged_pulls", GitHubEvidence.merged_pulls.__get__(github))
        monkeypatch.setattr(github, "_pages", lambda path: iter(github.pull_rows))
        end_args = ["--include-today"]

    result = CliRunner().invoke(
        app,
        [
            "audit",
            "pr-pack",
            "--repo",
            REPO,
            "--since",
            SINCE.isoformat(),
            *end_args,
            "--output",
            str(output),
        ],
        env={"GH_TOKEN": "fixture-token", "NOTARI_GATE_PUBKEYS": public},
    )
    assert result.exit_code == 0, result.output
    assert "1/1 merged PRs verified, 0 gaps" in result.output
    assert events == ["audit_export"]
    with zipfile.ZipFile(output) as pack:
        manifest = json.loads(pack.read("manifest.json"))
        assert manifest["until"] == ("2026-11-06" if include_today else UNTIL.isoformat())
