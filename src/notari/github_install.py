"""Install Notari's generated workflows into an existing GitHub clone."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path

from notari.errors import NotariError
from notari.github_setup import GitHubSetup

CHANGE_WORKFLOW = ".github/workflows/notari-change-control.yml"
AUDIT_WORKFLOW = ".github/workflows/notari-audit-pack.yml"
APPROVER_PUBLIC = ".notari/approvers/human.pub"
KEY_DIR = ".notari/keys"
SETUP_FILES = (
    ".gitignore",
    ".notari/perimeter.json",
    ".notari/perimeter.sig",
    APPROVER_PUBLIC,
    CHANGE_WORKFLOW,
    AUDIT_WORKFLOW,
)
GIT_AUTH = ("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")


def _git(root: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=root,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        raise NotariError("A Git operation timed out in the setup checkout.") from None
    if result.returncode:
        raise NotariError(f"git {args[0]} failed in the setup checkout.")
    return result.stdout.rstrip("\n")


def _audit_template() -> str:
    packaged = files("notari").joinpath("audit-pack-workflow.yml")
    if packaged.is_file():
        return packaged.read_text(encoding="utf-8")
    # Editable developer installs have the canonical template in the source tree.
    return (Path(__file__).resolve().parents[2] / "docs/audit-pack-workflow.yml").read_text(
        encoding="utf-8"
    )


def _safe_setup_paths(root: Path) -> None:
    for name in (*SETUP_FILES, KEY_DIR, f"{KEY_DIR}/gate.pem", f"{KEY_DIR}/gate.pub"):
        path = root / name
        for entry in (path, *path.parents):
            if entry == root:
                break
            if entry.is_symlink():
                raise NotariError("A Notari setup path is a symbolic link.")


@contextmanager
def _locked(git_dir: Path) -> Iterator[None]:
    lock = git_dir / "notari-github-setup.lock"
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise NotariError(
            "Another setup holds the Git metadata lock. If it stopped, remove "
            "notari-github-setup.lock from this checkout's Git directory and rerun."
        ) from None
    os.close(fd)
    try:
        yield
    finally:
        lock.unlink()


def _prepared_commit(root: Path, branch: str, initialize: Callable[[], None]) -> str:
    initialize()
    change_path = root / CHANGE_WORKFLOW
    template = change_path.read_text(encoding="utf-8")
    if template.count("    branches: [main]\n") != 1:
        raise NotariError("The generated Notari workflow has an unexpected branch filter.")
    change_path.write_text(
        template.replace("    branches: [main]\n", f"    branches: {json.dumps([branch])}\n"),
        encoding="utf-8",
    )
    (root / AUDIT_WORKFLOW).write_text(_audit_template(), encoding="utf-8")
    expected = {name: _git(root, "hash-object", "--no-filters", name) for name in SETUP_FILES[1:]}
    _git(root, "add", "--", *SETUP_FILES)
    staged = set(_git(root, "diff", "--cached", "--name-only", "-z").strip("\0").split("\0"))
    if not staged.issubset(SETUP_FILES) or not set(SETUP_FILES[1:]).issubset(staged):
        raise NotariError("The staged setup files do not match the generated Notari files.")
    if any(_git(root, "rev-parse", f":{name}") != digest for name, digest in expected.items()):
        raise NotariError("Git changed the generated Notari file contents while staging.")
    _git(root, "commit", "-m", "Set up Notari change control and audit export", "--", *SETUP_FILES)
    if (
        set(_git(root, "diff", "HEAD^", "HEAD", "--name-only", "-z").strip("\0").split("\0"))
        != staged
    ):
        raise NotariError("The setup commit contains unexpected paths. Review it before pushing.")
    if _git(root, "status", "--porcelain", "--untracked-files=all"):
        raise NotariError(
            "The checkout changed during setup. Review the setup commit before pushing."
        )
    if any(_git(root, "rev-parse", f"HEAD:{name}") != digest for name, digest in expected.items()):
        raise NotariError("The committed Notari files do not match their generated contents.")
    return _git(root, "rev-parse", "HEAD")


def _require_prepared_tree(root: Path, receipt: Path, setup: GitHubSetup, head: str) -> None:
    record = json.loads(receipt.read_text(encoding="utf-8"))
    if not isinstance(record, dict):
        raise NotariError("The local Notari setup record is invalid.")
    prepared = record.get("commit")
    if (
        record.get("repo") != setup.repo
        or record.get("repo_id") != setup.repo_id
        or record.get("branch") != setup.branch
        or record.get("actor_id") != setup.actor_id
        or not isinstance(prepared, str)
        or not re.fullmatch(r"[0-9a-f]{40}", prepared)
    ):
        raise NotariError("This GitHub repo or branch differs from the prepared setup.")
    if setup.head_sha == head:
        changed = _git(root, "diff", "--name-only", prepared, head, "--", *SETUP_FILES[1:])
        if not changed:
            return
    elif head == prepared and setup.head_sha == _git(root, "rev-parse", "HEAD^"):
        return
    raise NotariError(
        "The checkout does not match the prepared setup. Land its files through "
        "your normal branch rules, update the default branch here, and rerun."
    )


def _target(setup: GitHubSetup) -> tuple[str, int, str, bool, int]:
    return setup.repo, setup.repo_id, setup.branch, setup.is_public, setup.actor_id


def install(
    root: Path,
    initialize: Callable[[], None],
    confirm: Callable[[GitHubSetup], None],
    *,
    allow_public_workflow: bool,
) -> GitHubSetup:
    """Publish only the prepared setup commit, then apply repository settings."""
    git_dir = Path(_git(root, "rev-parse", "--absolute-git-dir"))
    receipt = git_dir / "notari-github-install.json"
    with _locked(git_dir):
        setup = GitHubSetup.discover(root)
        if _git(root, "status", "--porcelain", "--untracked-files=all"):
            raise NotariError("Setup needs a clean checkout. Commit or stash your work first.")
        if _git(root, "symbolic-ref", "--short", "HEAD") != setup.branch:
            raise NotariError(f"Switch to the GitHub default branch ({setup.branch}) first.")
        _safe_setup_paths(root)
        resume = receipt.is_file()
        setup.preflight(resume=resume, allow_public_workflow=allow_public_workflow)
        head = _git(root, "rev-parse", "HEAD")
        if resume:
            _require_prepared_tree(root, receipt, setup, head)
            confirm(setup)
        else:
            if head != setup.head_sha:
                raise NotariError("Update the default branch to match GitHub before setup.")
            for name in (*SETUP_FILES[1:], KEY_DIR):
                if (root / name).exists():
                    raise NotariError(
                        "This checkout already has Notari setup files. Use the manual guide."
                    )
            # Load the packaged resource before generating keys or changing the tree.
            _audit_template()
            confirm(setup)
            head = _prepared_commit(root, setup.branch, initialize)
            receipt.write_text(
                json.dumps(
                    {
                        "repo": setup.repo,
                        "repo_id": setup.repo_id,
                        "branch": setup.branch,
                        "actor_id": setup.actor_id,
                        "commit": head,
                    }
                ),
                encoding="utf-8",
            )
        before_push = GitHubSetup.discover(root)
        if _target(before_push) != _target(setup) or before_push.head_sha != setup.head_sha:
            raise NotariError(
                "The GitHub target or default branch changed during setup. Review it and rerun."
            )
        if before_push.head_sha != head:
            if before_push.default_protected:
                raise NotariError(
                    "The setup commit is ready locally. Land its files through the "
                    "existing branch rules, update this default branch, and rerun."
                )
            try:
                _git(
                    root,
                    *GIT_AUTH,
                    "push",
                    "--no-follow-tags",
                    "--recurse-submodules=no",
                    "origin",
                    f"{head}:refs/heads/{setup.branch}",
                )
            except NotariError as exc:
                raise NotariError(
                    "GitHub declined the fast-forward setup push. The local setup commit is ready. "
                    "Land its files through your normal branch rules, update this "
                    "default branch, and rerun."
                ) from exc
        current = GitHubSetup.discover(root)
        if _target(current) != _target(setup) or current.head_sha != head:
            raise NotariError(
                "GitHub's default branch does not yet match the prepared setup commit."
            )
        keys = root / KEY_DIR
        for name in ("gate.pem", "approver.pem"):
            _git(root, "check-ignore", "--", f"{KEY_DIR}/{name}")
        current.configure_credentials(
            keys / "gate.pem", keys / "gate.pub", root / APPROVER_PUBLIC, resume=resume
        )
        if current.is_public and allow_public_workflow:
            current.allow_public_workflow()
        current.require_check()
        (keys / "gate.pem").unlink(missing_ok=True)
        return current
