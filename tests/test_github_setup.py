"""GitHub setup only provisions its own verified repository and settings."""

from __future__ import annotations

import json
import subprocess

import pytest

from notari import attest, github_setup, github_setup_api
from notari.github_setup import GitHubSetup
from notari.github_setup_api import GitHubSetupError, origin_slug


class FakeGitHub:
    """Represent the GitHub boundary and record write attempts."""

    def __init__(self):
        self.variable = None
        self.secrets = set()
        self.ruleset = None
        self.policy = None
        self.writes = []
        self.allowed_actions = "all"
        self.fail_secret = False

    def call(self, endpoint, *, method="GET", payload=None, **kwargs):
        if endpoint == "apps/github-actions":
            return {"id": 15368, "slug": "github-actions"}
        route = endpoint.removeprefix("repos/acme/test/")
        if route == "actions/permissions":
            return {"enabled": True, "allowed_actions": self.allowed_actions}
        if route == "actions/secrets":
            return [{"secrets": [{"name": name} for name in self.secrets]}]
        if route == "actions/variables/NOTARI_GATE_PUBKEYS":
            return self.variable
        if route == "actions/variables" and method == "POST":
            assert self.variable is None
            self.variable = payload
            self.writes.append(route)
            return payload
        if route == "rulesets?includes_parents=false":
            return [[self.ruleset]] if self.ruleset is not None else [[]]
        if route == "rulesets" and method == "POST":
            assert self.ruleset is None
            self.ruleset = dict(payload, id=42)
            self.writes.append(route)
            return self.ruleset
        if route == "rulesets/42":
            return self.ruleset
        if route == "actions/policies" and method == "GET":
            return [{"policies": [self.policy] if self.policy is not None else []}]
        if route == "actions/policies" and method == "POST":
            assert self.policy is None
            self.policy = dict(payload, id=51, source_type="Repository")
            self.writes.append(route)
            return self.policy
        if route == "actions/policies/51":
            return self.policy
        raise AssertionError(endpoint)

    def set_secret(self, repo, name, value):
        assert repo == "acme/test"
        assert isinstance(value, bytes)
        assert self.variable is not None
        assert name not in self.secrets
        self.secrets.add(name)
        self.writes.append(name)
        if self.fail_secret:
            # The request may have succeeded even though the client timed out.
            self.fail_secret = False
            raise GitHubSetupError("simulated missing acknowledgment")


@pytest.fixture
def github(monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr(github_setup, "api", fake.call)
    monkeypatch.setattr(github_setup, "set_secret", fake.set_secret)
    return fake


@pytest.fixture
def setup(tmp_path):
    return GitHubSetup("acme/test", "main", "a" * 40, False, True, 17, 113, tmp_path / "receipt")


@pytest.fixture
def key_paths(tmp_path):
    private, public = attest.generate_keypair()
    _, approver = attest.generate_keypair()
    paths = [tmp_path / name for name in ("gate.pem", "gate.pub", "approver.pub")]
    for path, value in zip(paths, (private, public, approver), strict=True):
        path.write_text(value, encoding="utf-8")
    return paths


def test_conflicting_push_origin_is_rejected(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/Acme/Test.git"],
        cwd=tmp_path,
        check=True,
    )
    assert origin_slug(tmp_path) == "acme/test"
    subprocess.run(
        ["git", "remote", "set-url", "--push", "origin", "git@github.com:acme/different.git"],
        cwd=tmp_path,
        check=True,
    )
    with pytest.raises(GitHubSetupError, match="different repositories"):
        origin_slug(tmp_path)


def test_sensitive_payload_stays_off_argv_and_out_of_errors(monkeypatch):
    payload = b"test-only-credential-bytes"
    monkeypatch.setenv("GH_DEBUG", "api")

    def run(command, *, input, env, **kwargs):
        assert input == payload
        assert payload.decode() not in command
        assert env["GH_HOST"] == "github.com"
        assert "GH_DEBUG" not in env
        assert command[-1] == "github.com/acme/test"
        return subprocess.CompletedProcess(command, 1, b"", payload + b" (HTTP 422)")

    monkeypatch.setattr(github_setup_api.subprocess, "run", run)
    with pytest.raises(GitHubSetupError, match="HTTP 422") as error:
        github_setup_api.set_secret("acme/test", "NOTARI_GATE_KEY", payload)
    assert payload.decode() not in str(error.value)


def test_initial_preflight_requires_public_opt_in_without_changes(setup, github):
    with pytest.raises(GitHubSetupError, match="--allow-public-workflow"):
        setup.preflight()
    assert not github.writes
    assert not setup.receipt_path.exists()


def test_restricted_actions_fail_before_writes(setup, github):
    github.allowed_actions = "selected"
    with pytest.raises(GitHubSetupError, match="restricts Actions"):
        setup.preflight(allow_public_workflow=True)
    assert not github.writes


def test_existing_secrets_are_rejected_without_a_binding(setup, github, key_paths):
    github.secrets.add("NOTARI_GATE_KEY")
    with pytest.raises(GitHubSetupError, match="Existing Notari GitHub credentials"):
        setup.preflight(allow_public_workflow=True)
    with pytest.raises(GitHubSetupError, match="Existing Notari GitHub credentials"):
        setup.configure_credentials(*key_paths)
    assert not github.writes


def test_gate_pair_mismatch_is_rejected_before_writes(setup, github, key_paths):
    private, _ = attest.generate_keypair()
    key_paths[0].write_text(private, encoding="utf-8")
    with pytest.raises(GitHubSetupError, match="gate keypair does not match"):
        setup.configure_credentials(*key_paths)
    assert not github.writes


def test_setup_retries_without_overwriting_existing_credentials(setup, github, key_paths):
    setup.preflight(allow_public_workflow=True)
    github.fail_secret = True
    with pytest.raises(GitHubSetupError, match="missing acknowledgment"):
        setup.configure_credentials(*key_paths)
    setup.preflight(resume=True, allow_public_workflow=True)
    setup.configure_credentials(*key_paths, resume=True)
    key_paths[0].unlink()
    setup.configure_credentials(*key_paths, resume=True)
    assert github.writes == [
        "actions/variables",
        "NOTARI_APPROVER_PUBKEYS",
        "NOTARI_GATE_KEY",
    ]
    receipt = json.loads(setup.receipt_path.read_text(encoding="utf-8"))
    assert receipt["repo_id"] == 17
    assert receipt["attempted"] == [
        "NOTARI_GATE_PUBKEYS",
        "NOTARI_APPROVER_PUBKEYS",
        "NOTARI_GATE_KEY",
    ]
    assert all("BEGIN" not in value for value in (receipt["gate"], receipt["approver"]))


def test_setup_refuses_unexpected_secret_during_retry(setup, github, key_paths):
    github.fail_secret = True
    with pytest.raises(GitHubSetupError, match="missing acknowledgment"):
        setup.configure_credentials(*key_paths)
    github.secrets.add("NOTARI_GATE_KEY")
    with pytest.raises(GitHubSetupError, match="Existing Notari GitHub credentials"):
        setup.configure_credentials(*key_paths, resume=True)
    assert github.writes == ["actions/variables", "NOTARI_APPROVER_PUBKEYS"]


def test_setup_refuses_gate_secret_removed_during_retry(setup, github, key_paths, monkeypatch):
    setup.configure_credentials(*key_paths)
    key_paths[0].unlink()
    read_state = type(setup)._credential_state

    def remove_after_read(instance, receipt):
        present = read_state(instance, receipt)
        github.secrets.discard("NOTARI_GATE_KEY")
        return present

    monkeypatch.setattr(type(setup), "_credential_state", remove_after_read)
    with pytest.raises(GitHubSetupError, match="gate secret changed"):
        setup.configure_credentials(*key_paths, resume=True)
    assert github.writes.count("NOTARI_GATE_KEY") == 1


def test_public_policy_is_exact_and_does_not_replace_a_changed_policy(setup, github):
    setup.allow_public_workflow()
    setup.allow_public_workflow()
    assert github.writes == ["actions/policies"]
    assert github.policy["conditions"]["workflow_path"]["include"] == [
        ".github/workflows/notari-change-control.yml"
    ]
    assert github.policy["rules"][1]["parameters"]["allowed_actors"] == [
        {"type": "User", "id": 113}
    ]
    github.policy["conditions"]["workflow_path"]["include"].append(".github/workflows/other.yml")
    with pytest.raises(GitHubSetupError, match="Review existing Actions policies"):
        setup.allow_public_workflow()
    assert github.writes == ["actions/policies"]


def test_ruleset_requires_exact_app_and_preserves_existing_rules(setup, github):
    setup.require_check()
    setup.require_check()
    assert github.writes == ["rulesets"]
    assert github.ruleset["bypass_actors"] == []
    assert github.ruleset["conditions"]["ref_name"]["include"] == ["refs/heads/main"]
    rule = next(
        item for item in github.ruleset["rules"] if item["type"] == "required_status_checks"
    )
    assert rule["parameters"]["required_status_checks"] == [
        {"context": "notari/change-control", "integration_id": 15368}
    ]
    rule["parameters"]["required_status_checks"][0]["integration_id"] = 9
    with pytest.raises(GitHubSetupError, match="ruleset differs"):
        setup.require_check()
    assert github.writes == ["rulesets"]
