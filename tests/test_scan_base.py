"""Scan a feature branch after it has been pushed to its usual upstream."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from notari import scan
from notari.passport import render_markdown
from notari.verify import Verdict, VerifyError


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def pushed_branch(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "--bare", "-b", "main", str(remote))
    git(tmp_path, "clone", str(remote), str(repo))
    git(repo, "config", "user.name", "t")
    git(repo, "config", "user.email", "t@example.test")
    git(repo, "commit", "--allow-empty", "-m", "base")
    git(repo, "push", "-u", "origin", "main")
    git(repo, "remote", "set-head", "origin", "main")
    git(repo, "switch", "-c", "feature/example")
    (repo / "feature.py").write_text("value = 1\n")
    git(repo, "add", "feature.py")
    git(repo, "commit", "-m", "feature")
    git(repo, "push", "-u", "origin", "feature/example")
    return repo


@pytest.mark.parametrize("local_commit", [False, True])
def test_scans_the_entire_feature_diff(pushed_branch: Path, local_commit: bool) -> None:
    if local_commit:
        (pushed_branch / "another.py").write_text("value = 2\n")
        git(pushed_branch, "add", "another.py")
        git(pushed_branch, "commit", "-m", "also change another file")

    result = scan.scan(root=pushed_branch, env={})
    assert result.verdict is Verdict.PASS
    assert result.base_commit == git(pushed_branch, "rev-parse", "origin/main")
    assert result.head_commit == git(pushed_branch, "rev-parse", "HEAD")
    assert set(result.changed_paths) == (
        {"feature.py", "another.py"} if local_commit else {"feature.py"}
    )
    report = render_markdown(result)
    assert report.index("## Scan scope") < report.index("## Evidence")


def test_keeps_a_different_tracked_branch(pushed_branch: Path) -> None:
    git(pushed_branch, "switch", "-c", "release", "main")
    git(pushed_branch, "commit", "--allow-empty", "-m", "release base")
    git(pushed_branch, "push", "origin", "release")
    git(pushed_branch, "switch", "feature/example")
    git(pushed_branch, "branch", "--set-upstream-to=origin/release")
    assert scan.resolve_base(pushed_branch, None, {}) == git(
        pushed_branch, "rev-parse", "origin/release"
    )
    with pytest.raises(VerifyError, match="nothing to scan"):
        scan.scan(root=pushed_branch, base="HEAD", env={})
