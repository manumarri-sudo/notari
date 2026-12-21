"""`notari scan`: the drop-in check with no contract and no keys.

Pins the product narrowing of 2026-10-26: a pull request diff is scanned for
secrets, gate tamper and sensitive surfaces against a synthetic every-path
contract whose base is the merge-base, the passport says `mode: scan`, and the
scan never reads `.notari/contract.json`.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from notari import passport as passport_mod
from notari import scan as scan_mod
from notari.cli import app
from notari.verify import Verdict, VerifyError

# Built at runtime so this file never holds the contiguous key shape.
_VENDOR = "AKIA" + "IOSFODNN7" + "EXAMPLE"
_OPAQUE = "JBSWY" + "3DPEHPK" + "3PXP"


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
    return out.stdout.strip()


@pytest.fixture
def pr(tmp_path: Path) -> Path:
    """A repo on branch `feature` with one benign commit past `main`."""
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / ".github" / "workflows").mkdir(parents=True)
    _git(r, "init", "-q", "-b", "main")
    _git(r, "config", "user.email", "t@e")
    _git(r, "config", "user.name", "t")
    (r / "src" / "app.py").write_text("x = 1\n")
    (r / ".github" / "workflows" / "ci.yml").write_text("name: ci\n")
    (r / "package-lock.json").write_text("{}\n")
    _git(r, "add", "-A")
    _git(r, "commit", "-qm", "base")
    _git(r, "checkout", "-qb", "feature")
    (r / "src" / "app.py").write_text("x = 1\ny = 2\n")
    _git(r, "add", "-A")
    _git(r, "commit", "-qm", "in-scope change")
    return r


def _commit(repo: Path, rel: str, text: str, *, append: bool = True) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    prev = p.read_text() if append and p.exists() else ""
    p.write_text(prev + text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", f"edit {rel}")


class TestVerdicts:
    def test_benign_change_passes(self, pr: Path) -> None:
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.PASS
        assert result.base_commit == _git(pr, "rev-parse", "main")
        assert result.out_of_scope == ()
        assert any(r.startswith("scan mode:") for r in result.reasons)
        # no boundary-mode wording leaks into a scan passport
        assert "no secrets, no gate tamper, no sensitive surface touched" in result.reasons
        assert not any("provenance" in r or "approved boundary" in r for r in result.reasons)

    def test_workflow_edit_blocks(self, pr: Path) -> None:
        _commit(pr, ".github/workflows/ci.yml", "# tampered\n")
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.BLOCK
        assert ".github/workflows/ci.yml" in result.gate_tamper_hits

    def test_vendor_secret_blocks(self, pr: Path) -> None:
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.BLOCK
        assert result.secret_findings

    def test_candidate_cannot_waive_its_secret(self, pr: Path) -> None:
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        _commit(pr, ".notari/exceptions.json", '[{"type":"secret"}]')
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.BLOCK
        assert result.secret_findings and not result.exceptions_applied

    def test_secret_in_metadata_is_still_scanned(self, pr: Path) -> None:
        _commit(pr, ".notari/fixture.txt", f'KEY = "{_VENDOR}"\n')
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.BLOCK
        assert any(f.path == ".notari/fixture.txt" for f in result.secret_findings)

    def test_incomplete_scan_blocks(self, pr: Path) -> None:
        result = scan_mod.scan(root=pr, base="main", env={"NOTARI_MAX_DIFF_BYTES": "100"})
        assert result.verdict is Verdict.BLOCK
        assert result.scan_dispositions

    def test_loose_secret_shape_reviews(self, pr: Path) -> None:
        _commit(pr, "src/app.py", f'DB_PASSWORD = "{_OPAQUE}"\n')
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.NEEDS_REVIEW

    def test_lockfile_edit_reviews(self, pr: Path) -> None:
        _commit(pr, "package-lock.json", '{"a": 1}\n', append=False)
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.NEEDS_REVIEW
        assert "package-lock.json" in result.sensitive_surfaces.get("lockfiles", ())

    def test_diff_is_measured_from_merge_base(self, pr: Path) -> None:
        """A commit that lands on main after the branch forked is not the
        pull request's change and must not be scanned."""
        _git(pr, "checkout", "-q", "main")
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        _git(pr, "checkout", "-q", "feature")
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.PASS


class TestNoContractNoKeys:
    def test_scan_ignores_a_contract_on_disk(self, pr: Path) -> None:
        """A contract, signed or forged, present or deleted, is not an input."""
        (pr / ".notari").mkdir()
        (pr / ".notari" / "contract.json").write_text(
            json.dumps({"task": "x", "allowed_paths": ["nothing/**"], "base_commit": "deadbeef"})
        )
        result = scan_mod.scan(root=pr, base="main", env={})
        assert result.verdict is Verdict.PASS
        assert result.contract.task_source == scan_mod.SCAN_TASK_SOURCE
        assert result.contract.allowed_paths == ("**",)

    def test_passport_says_scan(self, pr: Path) -> None:
        result = scan_mod.scan(root=pr, base="main", env={})
        passport = passport_mod.build_passport(result)
        assert passport["mode"] == "scan"
        md = passport_mod.render_markdown(result)
        assert "scan mode" in md
        assert "## Scan scope" in md
        assert "approved scope" not in md.lower()
        assert "unrestricted" not in md

    def test_explain_pass_describes_scan_findings(self, pr: Path) -> None:
        from notari.explain import explain_dict, render_text
        from notari.explain_html import render_html
        from notari.teach import fix_prompt

        result = scan_mod.scan(root=pr, base="main", env={})
        passport = passport_mod.build_passport(result)
        explanation = explain_dict(passport)
        assert explanation["task"] == "" and explanation["allowed_paths"] == []
        assert "Human approval" in explanation["does_not_prove"]
        for rendered in (render_text(passport), render_html(passport), fix_prompt(passport)):
            assert "The scan found no issues under its configured checks." in rendered
            assert "approved" not in rendered

    def test_explain_review_sends_reader_back_to_scan(self, pr: Path) -> None:
        from notari.explain import explain_dict, render_text
        from notari.explain_html import render_html

        _commit(pr, "package-lock.json", '{"a": 1}\n', append=False)
        passport = passport_mod.build_passport(scan_mod.scan(root=pr, base="main", env={}))
        for rendered in (render_text(passport), render_html(passport)):
            assert "Approved area" not in rendered
            assert "rerun the scan against the same base" in rendered
        assert explain_dict(passport)["verdict"] == "NEEDS_REVIEW"

    def test_fix_prompt_speaks_scan_not_contract(self, pr: Path) -> None:
        from notari.teach import fix_prompt

        _commit(pr, ".github/workflows/ci.yml", "# tampered\n")
        result = scan_mod.scan(root=pr, base="main", env={})
        prompt = fix_prompt(passport_mod.build_passport(result))
        assert "Mode: scan" in prompt
        assert "Approved scope" not in prompt and "approved task" not in prompt.lower()
        assert "rerun the scan against the same base" in prompt
        assert "do not weaken, bypass, or edit" in prompt
        assert ".github/workflows/ci.yml" in prompt

    def test_boundary_passport_says_boundary(self, pr: Path) -> None:
        from notari import contract as contract_mod
        from notari import verify as verify_mod

        contract, _ = contract_mod.begin("task", allowed_paths=["src/**"], root=pr)
        result = verify_mod.verify(contract=contract, root=pr)
        assert passport_mod.build_passport(result)["mode"] == "boundary"


class TestBaseResolution:
    def test_env_base_sha_is_used(self, pr: Path) -> None:
        sha = _git(pr, "rev-parse", "main")
        result = scan_mod.scan(root=pr, env={"NOTARI_BASE_SHA": sha})
        assert result.base_commit == sha

    def test_explicit_base_beats_env(self, pr: Path) -> None:
        bogus = "0" * 40
        result = scan_mod.scan(root=pr, base="main", env={"NOTARI_BASE_SHA": bogus})
        assert result.base_commit == _git(pr, "rev-parse", "main")

    def test_falls_back_to_main(self, pr: Path) -> None:
        result = scan_mod.scan(root=pr, env={})
        assert result.base_commit == _git(pr, "rev-parse", "main")

    def test_base_equal_to_head_is_an_error_not_a_pass(self, pr: Path) -> None:
        """Third review: `--base HEAD` (or a push run whose fallbacks resolve to
        HEAD) scanned nothing and said PASS on a branch carrying a key."""
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        with pytest.raises(VerifyError, match="nothing to scan"):
            scan_mod.scan(root=pr, base="HEAD", env={})

    def test_swapped_refs_are_an_error(self, pr: Path) -> None:
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        with pytest.raises(VerifyError, match="nothing to scan"):
            scan_mod.scan(root=pr, base="feature", head="main", env={})

    def test_unresolvable_env_base_does_not_fall_through(self, pr: Path) -> None:
        """A bogus NOTARI_BASE_SHA (a shallow checkout, a typo) must not quietly
        scan against main instead; that is a different diff than CI asked for."""
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        with pytest.raises(VerifyError, match="no base ref"):
            scan_mod.scan(root=pr, env={"NOTARI_BASE_SHA": "0" * 40})

    def test_no_base_anywhere_is_an_error_not_a_pass(self, pr: Path) -> None:
        _git(pr, "branch", "-m", "main", "trunk")
        with pytest.raises(VerifyError, match="no base ref"):
            scan_mod.scan(root=pr, env={})

    @pytest.mark.parametrize("ref", ["--output=/tmp/x", "-h"])
    def test_option_shaped_refs_are_rejected(self, pr: Path, ref: str) -> None:
        with pytest.raises(VerifyError, match="looks like an option"):
            scan_mod.scan(root=pr, base=ref, env={})


class TestCli:
    def test_committed_workflow_remediation_clears_the_block(self, pr: Path) -> None:
        rel = ".github/workflows/new.yml"
        _commit(pr, rel, "name: extra workflow\n")
        blocked = scan_mod.scan(root=pr, base="main", env={})
        assert blocked.verdict is Verdict.BLOCK
        fixes = passport_mod.build_passport(blocked)["remediation"]
        suggestion = next(item["self_fix"] for item in fixes if item["where"] == rel)
        command = suggestion.split("`")[1]
        _git(pr, *shlex.split(command)[1:])
        _git(pr, "commit", "-qm", "restore the workflow from the checked base")
        assert scan_mod.scan(root=pr, base="main", env={}).verdict is Verdict.PASS

    @pytest.mark.parametrize("stage", [False, True])
    def test_warns_uncommitted_workflow_is_outside_scan(self, pr: Path, monkeypatch, stage) -> None:
        monkeypatch.chdir(pr)
        change = ".github/workflows/new.yml"
        (pr / change).write_text("name: workflow\n")
        if stage:
            _git(pr, "add", change)
        result = CliRunner().invoke(app, ["scan", "--base", "main", "--no-passport"])
        assert result.exit_code == 0
        assert "Uncommitted changes are not scanned" in result.output

    @pytest.mark.skipif(os.name == "nt", reason="uses POSIX symlinks")
    @pytest.mark.parametrize("directory_link", [False, True])
    def test_passport_does_not_write_through_checkout_links(
        self, pr: Path, monkeypatch, directory_link: bool
    ) -> None:
        monkeypatch.chdir(pr)
        outside = pr.parent / "passport.json"
        outside.write_text("leave alone\n")
        output = pr / ".notari"
        if directory_link:
            output.symlink_to(pr.parent, target_is_directory=True)
        else:
            output.mkdir()
            (output / outside.name).symlink_to(outside)
        _git(pr, "add", ".notari")
        _git(pr, "commit", "-qm", "checkout includes a symlink")
        result = CliRunner().invoke(app, ["scan", "--base", "main"])
        assert outside.read_text() == "leave alone\n"
        assert result.exit_code == (2 if directory_link else 0), result.output
        if not directory_link:
            assert not (output / outside.name).is_symlink()

    def test_pass_exits_zero_and_writes_passport(self, pr: Path, monkeypatch) -> None:
        monkeypatch.chdir(pr)
        out = pr / "out"
        result = CliRunner().invoke(app, ["scan", "--base", "main", "--passport-dir", str(out)])
        assert result.exit_code == 0, result.output
        assert json.loads((out / "passport.json").read_text())["mode"] == "scan"
        assert "PASS" in result.output

    def test_block_exits_one(self, pr: Path, monkeypatch) -> None:
        _commit(pr, ".github/workflows/ci.yml", "# tampered\n")
        monkeypatch.chdir(pr)
        result = CliRunner().invoke(app, ["scan", "--base", "main", "--no-passport"])
        assert result.exit_code == 1
        assert "BLOCK" in result.output

    def test_no_base_exits_two(self, pr: Path, monkeypatch) -> None:
        _git(pr, "branch", "-m", "main", "trunk")
        monkeypatch.chdir(pr)
        monkeypatch.delenv("NOTARI_BASE_SHA", raising=False)
        result = CliRunner().invoke(app, ["scan", "--no-passport"])
        assert result.exit_code == 2
        assert "scan failed" in result.output

    def test_base_head_exits_two_not_green(self, pr: Path, monkeypatch) -> None:
        _commit(pr, "src/app.py", f'KEY = "{_VENDOR}"\n')
        monkeypatch.chdir(pr)
        result = CliRunner().invoke(app, ["scan", "--base", "HEAD", "--no-passport"])
        assert result.exit_code == 2
        assert "nothing to scan" in result.output

    def test_json_output(self, pr: Path, monkeypatch) -> None:
        monkeypatch.chdir(pr)
        events: list[str] = []
        monkeypatch.setattr("notari.usage.record", events.append)
        result = CliRunner().invoke(app, ["scan", "--base", "main", "--no-passport", "--json"])
        assert result.exit_code == 0
        assert json.loads(result.output)["mode"] == "scan"
        assert events == ["scan"]
