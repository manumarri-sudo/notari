from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from notari import github_install
from notari.cli import app


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    remote = tmp_path / "remote"
    root = tmp_path / "checkout"
    remote.mkdir()
    root.mkdir()
    git(remote, "init", "-q", "--bare", "-b", "trunk")
    git(root, "init", "-q", "-b", "trunk")
    git(root, "config", "user.name", "Notari test")
    git(root, "config", "user.email", "test@example.invalid")
    git(root, "config", "commit.gpgsign", "false")
    (root / "app.py").write_text("answer = 42\n")
    git(root, "add", "app.py")
    git(root, "commit", "-qm", "initial app")
    git(root, "remote", "add", "origin", str(remote))
    git(root, "push", "-q", "origin", "trunk")
    monkeypatch.chdir(root)

    calls: list[str] = []
    settings = {"protected": False}

    def discover(repo):
        assert repo == root
        return SimpleNamespace(
            repo="fictional/checkout",
            repo_id=10,
            actor_id=20,
            branch="trunk",
            head_sha=git(remote, "rev-parse", "trunk"),
            is_public=True,
            default_protected=settings["protected"],
            preflight=lambda **kwargs: calls.append("preflight"),
            configure_credentials=lambda *args, **kwargs: calls.append("credentials"),
            allow_public_workflow=lambda: calls.append("public policy"),
            require_check=lambda: calls.append("require check"),
        )

    monkeypatch.setattr(github_install.GitHubSetup, "discover", discover)
    return root, remote, calls, settings


def test_setup_installs_only_its_files_on_default_branch(checkout):
    root, remote, calls, _ = checkout
    result = CliRunner().invoke(app, ["setup-github", "--yes", "--allow-public-workflow"])
    assert result.exit_code == 0, result.output
    assert calls == ["preflight", "credentials", "public policy", "require check"]
    assert git(root, "rev-parse", "HEAD") == git(remote, "rev-parse", "trunk")
    assert 'branches: ["trunk"]' in git(remote, "show", f"trunk:{github_install.CHANGE_WORKFLOW}")
    assert "include_today:" in git(remote, "show", f"trunk:{github_install.AUDIT_WORKFLOW}")
    assert set(git(root, "diff", "HEAD^", "--name-only").splitlines()) == set(
        github_install.SETUP_FILES
    )
    assert not (root / ".notari/keys/gate.pem").exists()
    assert (root / ".notari/keys/approver.pem").exists()


def test_protected_setup_waits_for_landed_commit(checkout):
    root, remote, calls, settings = checkout
    previous = git(remote, "rev-parse", "trunk")
    settings["protected"] = True
    command = ["setup-github", "--yes", "--allow-public-workflow"]
    result = CliRunner().invoke(app, command)
    assert result.exit_code == 2
    assert "existing branch rules" in result.output
    assert calls == ["preflight"]
    assert git(remote, "rev-parse", "trunk") == previous
    # Stand in for an approved squash merge, with a different commit but identical setup files.
    git(root, "commit", "--amend", "-qm", "Reviewed setup")
    git(root, "push", "-q", "origin", "trunk")
    result = CliRunner().invoke(app, command)
    assert result.exit_code == 0, result.output
    assert calls == ["preflight", "preflight", "credentials", "public policy", "require check"]


def test_setup_does_not_publish_when_git_filter_changes_workflow(checkout):
    root, remote, calls, _ = checkout
    git(root, "config", "filter.rewrite.clean", "sed s/ubuntu-latest/other-runner/g")
    (root / ".gitattributes").write_text(".github/workflows/*.yml filter=rewrite\n")
    git(root, "add", ".gitattributes")
    git(root, "commit", "-qm", "set a runner filter")
    git(root, "push", "-q", "origin", "trunk")
    previous = git(remote, "rev-parse", "trunk")
    result = CliRunner().invoke(app, ["setup-github", "--yes", "--allow-public-workflow"])
    assert result.exit_code == 2
    assert "while staging" in result.output
    assert calls == ["preflight"]
    assert git(remote, "rev-parse", "trunk") == previous


def test_setup_notices_protection_enabled_during_confirmation(checkout, monkeypatch):
    root, remote, calls, settings = checkout
    previous = git(remote, "rev-parse", "trunk")
    prepare = github_install._prepared_commit

    def prepare_after_new_rule(*args):
        settings["protected"] = True
        return prepare(*args)

    monkeypatch.setattr(github_install, "_prepared_commit", prepare_after_new_rule)
    result = CliRunner().invoke(app, ["setup-github", "--yes", "--allow-public-workflow"])
    assert result.exit_code == 2
    assert "existing branch rules" in result.output
    assert calls == ["preflight"]
    assert git(remote, "rev-parse", "trunk") == previous
