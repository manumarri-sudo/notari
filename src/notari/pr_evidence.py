"""Collect historical Change Passports for merged GitHub pull requests."""

from __future__ import annotations

import io
import json
import re
import tempfile
import zipfile
import zlib
from datetime import UTC, date, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from notari import attest, passport
from notari.errors import NotariError
from notari.github_evidence import GitHubEvidence, GitHubEvidenceError, workflow_pr_linkage

DEFAULT_WORKFLOW = ".github/workflows/notari-change-control.yml"
MAX_PASSPORT_BYTES = 2 * 1024 * 1024
GAP_DESCRIPTIONS = {
    "no_signed_status": "No linked signed change-control status on the final PR head",
    "run_unavailable": "Linked workflow run is unavailable",
    "run_not_matched": "Linked run could not be matched to the trusted workflow and PR",
    "artifact_unavailable": "Signed passport artifact is missing, expired or unavailable",
    "invalid_passport": "Available passport failed signature or merge-time identity checks",
}


def load_gate_keys(pems: list[str], configured: str) -> dict[str, Ed25519PublicKey]:
    """Load current and retained historical gate public keys."""
    chunks = re.split(r",|\n\s*\n", configured.strip())
    keys = {}
    for pem in [*pems, *(chunk.strip() for chunk in chunks if chunk.strip())]:
        key = attest.load_public_key(pem)
        keys[attest.key_id(key)] = key
    if not keys:
        raise NotariError("set NOTARI_GATE_PUBKEYS or pass at least one --gate-key")
    return keys


def _timestamp(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return result.astimezone(UTC)


def _unique_json_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("passport.json has duplicate fields")
    return fields


def _read_passport(archive: bytes) -> tuple[bytes, dict[str, Any]]:
    with zipfile.ZipFile(io.BytesIO(archive)) as source:
        files = source.infolist()
        if len(files) != 1 or files[0].filename != "passport.json":
            raise ValueError("expected one passport.json")
        if files[0].file_size > MAX_PASSPORT_BYTES:
            raise ValueError("passport.json exceeds the evidence size limit")
        with source.open(files[0]) as stream:
            raw = stream.read(MAX_PASSPORT_BYTES + 1)
    if len(raw) > MAX_PASSPORT_BYTES:
        raise ValueError("passport.json exceeds the evidence size limit")
    body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_fields)
    if not isinstance(body, dict):
        raise ValueError("passport.json must contain a JSON object")
    return raw, body


def _verify_record(
    archive: bytes,
    keys: dict[str, Ed25519PublicKey],
    row: dict[str, Any],
    created: datetime,
    fingerprint: str,
) -> tuple[bytes, dict[str, str]]:
    raw, body = _read_passport(archive)
    signer = passport.verify_passport(body, keys)
    if signer is None:
        raise ValueError("passport signature failed")
    # Compare the signed run time with the PR lifetime at GitHub's precision.
    generated = _timestamp(body["generated_at"])
    merged = _timestamp(row["merged_at"])
    if (
        body["schema"] != "notari.change-passport/v1.1"
        or body["mode"] != "boundary"
        or body["trust"]["strict"] is not True
        or body["contract"]["repo"].casefold() != row["repository"].casefold()
        or body["head_commit"] != row["head_sha"]
        or body["verdict"] not in {"PASS", "NEEDS_REVIEW", "BLOCK"}
        or not re.fullmatch(r"[0-9a-f]{64}", body["audit"]["verification_run_mac"])
        or not body["audit"]["verification_run_mac"].startswith(fingerprint)
        or not created <= generated.replace(microsecond=0) <= merged
    ):
        raise ValueError("passport does not match this PR evidence")
    return raw, {
        "gate_key_id": signer,
        "verdict": body["verdict"],
        "checked_at": generated.isoformat(),
        "sha256": sha256(raw).hexdigest(),
    }


def _collect_pull(
    github: GitHubEvidence,
    pull: dict[str, Any],
    keys: dict[str, Ed25519PublicKey],
    workflow: str,
    pack: zipfile.ZipFile,
) -> dict[str, Any]:
    try:
        number = pull["number"]
        head = pull["head"]["sha"]
        if type(number) is not int or number < 1 or not re.fullmatch(r"[0-9a-f]{40}", head):
            raise ValueError("invalid PR identity")
        created = _timestamp(pull["created_at"])
        merged = _timestamp(pull["merged_at"])
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise GitHubEvidenceError("GitHub returned an invalid merged PR record") from exc

    repo_url = f"https://github.com/{github.repository}"
    row = {
        "repository": github.repository,
        "number": number,
        "url": f"{repo_url}/pull/{number}",
        "head_sha": head,
        "merged_at": merged.isoformat(),
    }
    merge_commit = pull.get("merge_commit_sha")
    if isinstance(merge_commit, str) and re.fullmatch(r"[0-9a-f]{40}", merge_commit):
        row["merge_commit_sha"] = merge_commit
    run_url = re.compile(rf"{re.escape(repo_url)}/actions/runs/([1-9][0-9]*)", re.I | re.ASCII)
    gap = "no_signed_status"
    # Only the last status posted by merge time can identify the exported run.
    # Falling back could otherwise hide newer missing evidence behind an old PASS.
    for status in github.statuses(head):
        if status.get("context") != "notari/change-control":
            continue
        try:
            posted = _timestamp(status["created_at"])
            link = run_url.fullmatch(status.get("target_url") or "")
            mac = re.search(r"\[mac:([0-9a-f]{12})\]$", status.get("description") or "")
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise GitHubEvidenceError("GitHub returned an invalid change-control status") from exc
        if posted > merged:
            continue
        if posted < created or not link or not mac:
            break
        run_id, fingerprint = int(link[1]), mac[1]
        run = github.run(run_id)
        if run is None:
            gap = "run_unavailable"
            break
        gap = "run_not_matched"
        if run.get("path") != workflow or run.get("event") != "pull_request_target":
            break
        linkage = workflow_pr_linkage(run, pull)
        if not linkage:
            break

        gap = "artifact_unavailable"
        for artifact in github.artifacts(run_id):
            name, expired = artifact.get("name"), artifact.get("expired")
            if not isinstance(name, str) or type(expired) is not bool:
                raise GitHubEvidenceError("GitHub returned invalid workflow artifact metadata")
            if not name.startswith("notari-change-passport-") or expired:
                continue
            artifact_id = artifact.get("id")
            if not isinstance(artifact_id, int):
                raise GitHubEvidenceError("GitHub returned an invalid workflow artifact ID")
            data = github.download(artifact_id)
            if data is None:
                continue
            try:
                digest = artifact.get("digest")
                if digest and digest != f"sha256:{sha256(data).hexdigest()}":
                    raise ValueError("artifact digest does not match GitHub metadata")
                raw, record = _verify_record(data, keys, row, created, fingerprint)
            except (
                AttributeError,
                LookupError,
                OverflowError,
                RecursionError,
                RuntimeError,
                TypeError,
                ValueError,
                zipfile.BadZipFile,
                zlib.error,
            ):
                gap = "invalid_passport"
                continue
            path = f"passports/{number}/passport.json"
            pack.writestr(path, raw)
            return {
                **row,
                **record,
                "coverage": "verified",
                "linkage": linkage,
                "passport": path,
                "workflow_run": f"{repo_url}/actions/runs/{run_id}",
            }
        break
    return {**row, "coverage": "gap", "gaps": [gap]}


def _summary(manifest: dict[str, Any]) -> str:
    lines = [
        "# Notari signed PR evidence",
        "",
        f"Repository `{manifest['repository']}`. Merges from {manifest['since']} UTC up to "
        f"but excluding {manifest['until']} UTC.",
        "",
        f"Verified passports for {manifest['verified']} of {manifest['merged']} merged PRs. "
        f"Evidence gaps for {manifest['gaps']}.",
        "",
        "The ZIP and manifest are unsigned snapshots. Each signature covers its original "
        "passport, including the repository, checked commit and Notari verdict. PR numbers "
        "and merge times come from GitHub. A commit match means GitHub did not "
        "list the PR on that run. "
        "A Notari verdict describes the signed task boundary check. GitHub review decisions "
        "and approvals are outside this export.",
        "",
        "Use `manifest.json` for exact commits, key IDs, and source runs. Obtain trusted "
        "gate public keys from the repository owner before verifying signatures independently.",
        "",
        "| Merged PR | Signed result or evidence gap |",
        "| --- | --- |",
    ]
    for row in manifest["pull_requests"]:
        if row["coverage"] == "verified":
            result = f"[{row['verdict']}]({row['passport']}) ([run]({row['workflow_run']}))"
            if row["linkage"] == "head_commit":
                result += " (commit match)"
        else:
            result = ". ".join(GAP_DESCRIPTIONS[reason] for reason in row["gaps"])
        lines.append(f"| [#{row['number']}]({row['url']}) | {result} |")
    if not manifest["pull_requests"]:
        lines.append("| No merged PRs in this window | |")
    return "\n".join(lines) + "\n"


def export_pack(
    github: GitHubEvidence,
    keys: dict[str, Ed25519PublicKey],
    since: date,
    until: date,
    output: Path,
    workflow: str = DEFAULT_WORKFLOW,
) -> dict[str, Any]:
    """Write one ZIP atomically, leaving an existing export intact on failure."""
    if since >= until:
        raise NotariError("--since must be earlier than --until (UTC dates)")
    if not re.fullmatch(r"\.github/workflows/[\w.-]+\.ya?ml", workflow, re.ASCII):
        raise NotariError("--workflow must be a YAML file inside .github/workflows")

    temp_path = None
    rows = []
    seen = set()
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
            temp_path = Path(stream.name)
            with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as pack:
                for pull in github.merged_pulls(since, until):
                    number = pull.get("number")
                    if type(number) is not int or number < 1:
                        raise GitHubEvidenceError("GitHub returned an invalid merged PR number")
                    if number in seen:
                        continue
                    row = _collect_pull(github, pull, keys, workflow, pack)
                    rows.append(row)
                    seen.add(row["number"])
                rows.sort(key=lambda row: (row["merged_at"], row["number"]))
                verified = sum(row["coverage"] == "verified" for row in rows)
                manifest = {
                    "schema": "notari.github-pr-audit-pack/v1",
                    "repository": github.repository,
                    "workflow": workflow,
                    "since": since.isoformat(),
                    "until": until.isoformat(),
                    "exported_at": datetime.now(UTC).isoformat(),
                    "merged": len(rows),
                    "verified": verified,
                    "gaps": len(rows) - verified,
                    "pull_requests": rows,
                }
                pack.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
                pack.writestr("README.md", _summary(manifest))
        temp_path.replace(output)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return manifest
