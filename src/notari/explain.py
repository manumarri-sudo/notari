"""Deterministic remediation layer over a Change Passport.

Turns passport.json findings into three-part remediation records a
non-technical reader can act on: what's wrong in plain English, a concrete
self-fix (with a literal shell command where one applies), and a paste-ready
instruction for the coding agent. Pure rendering over existing evidence -
no model anywhere, same as the verdict itself.

The `plain` field must never use gate jargon (perimeter, provenance, MAC,
surface); tests enforce this.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any, cast

from notari.secrets import credential_pattern_label, is_credential_path, redact


def redact_passport(value: Any) -> Any:
    """Treat imported passport text as untrusted before rendering it."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_passport(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_passport(item) for key, item in value.items()}
    return value


def load_passport(path: Path) -> dict[str, Any]:
    """Prepare an imported passport without trusting it for credential locations."""
    passport = json.loads(path.read_text())
    if not isinstance(passport, dict):
        raise ValueError("expected a passport object")
    evidence = passport.get("evidence", {})
    if not isinstance(evidence, dict):
        raise ValueError("expected a passport evidence object")
    if evidence.get("secret_findings"):
        evidence["changed_files"] = _git_changed_paths(passport)
    return cast("dict[str, Any]", redact_passport(passport))


def _git_changed_paths(passport: dict[str, Any]) -> list[str]:
    from notari.contract import repo_root
    from notari.verify import VerifyError, git_name_status

    base = passport.get("base_commit")
    head = passport.get("head_commit")
    if not isinstance(base, str) or not isinstance(head, str):
        return []
    if any(not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha) for sha in (base, head)):
        return []
    try:
        inventory, truncated = git_name_status(base, repo_root(), head=head)
    except (VerifyError, OSError):
        return []
    if truncated:
        return []
    return [path for record in inventory for path in record.endpoints]


def _undo(path: str, base: str = "") -> str:
    """Use the measured base when the finding came from committed changes."""
    if re.fullmatch(r"[0-9a-f]{40}", base):
        return (
            "save any local edits to this path first, then run "
            f"`git --literal-pathspecs restore --source={base} --staged --worktree "
            f"-- {shlex.quote(path)}` and commit the result"
        )
    return f"git checkout -- {shlex.quote(path)}"


CLOSER = "Fix these {n} thing(s), commit again, and re-run: notari verify"
REVIEW_CLOSER = "Ask a reviewer to look at the {n} item(s) above, then re-run: notari verify"

# Human-facing label per finding kind, for the one-line severity/volume rollup.
_KIND_LABEL = {
    "secret": "secret",
    "possible_secret": "possible secret",
    "gate_tamper": "gate-tamper edit",
    "forbidden": "forbidden path",
    "out_of_scope": "out-of-scope file",
    "symlink": "symlink",
    "submodule": "submodule move",
    "sensitive": "sensitive surface",
    "scan_incomplete": "unscannable change",
}

_SURFACE_LABELS = {
    "tests",
    "ci",
    "lockfiles",
    "gitconfig",
    "agent_instructions",
    "notari_learning_state",
}


def _rollup(remediations: list[dict[str, str]]) -> str:
    """One scannable line: how many issues, across how many files, by kind."""
    n = len(remediations)
    files = len({r["where"].split(":")[0] for r in remediations if r["where"]})
    counts: dict[str, int] = {}
    for r in remediations:
        label = _KIND_LABEL.get(r["kind"], r["kind"])
        counts[label] = counts.get(label, 0) + 1
    breakdown = ", ".join(
        f"{c} {label}{'s' if c > 1 and not label.endswith('s') else ''}"
        for label, c in counts.items()
    )
    where = f" in {files} file{'s' if files != 1 else ''}" if files else ""
    return f"{n} issue{'s' if n != 1 else ''}{where} ({breakdown})"


PASS_LINE = "✅ You're good, this change is inside what was approved. Nothing to do."
SCAN_PASS_LINE = "✅ PASS. The scan found no issues under its configured checks."

_REVIEW_INTRO = (
    "⚠️  This change needs a human to look at it before it merges, that's a "
    "checkpoint, not a failure. Here's what to look at and why."
)
_BLOCK_INTRO = "⛔ This change can't be merged yet. Here's what's wrong and how to fix each one."

# Honesty footer, Notari checks the boundary, not the code. Stating this in
# every explanation keeps the tool from being mistaken for a correctness or
# security review (integrity discipline: never claim more than we prove).
DOES_NOT_PROVE = (
    "What Notari does not prove: Notari does not check whether the code is "
    "correct, secure, complete, well-tested, or free of a backdoor. It only "
    "checks whether the change stayed inside the human-approved boundary and "
    "the evidence rules (scope, forbidden paths, secrets, opaque changes)."
)
SCAN_DOES_NOT_PROVE = (
    "What Notari does not prove: A scan checks committed changes for findings. "
    "Human approval and code correctness still need review."
)


def build_remediations(passport: dict[str, Any]) -> list[dict[str, str]]:
    """Map passport evidence to remediation records, most severe first.

    De-duplication: a path reported by several checks is reported once under
    the most specific reason (gate-tamper over forbidden over out-of-scope).
    """
    ev = passport.get("evidence", {})
    task = passport.get("contract", {}).get("task", "")
    base = str(passport.get("base_commit") or "")
    out: list[dict[str, str]] = []

    tamper = list(ev.get("gate_tamper_hits", []))
    forbidden = [p for p in ev.get("forbidden_hits", []) if p not in tamper]
    covered = set(tamper) | set(forbidden)

    # Resolve locations from the changed-file inventory, rather than echoing a
    # string supplied in a credential finding. Native passports include both.
    findings = ev.get("secret_findings") or []
    changed_paths = (
        {
            path: path
            for path in ev.get("changed_files", [])
            if isinstance(path, str) and not is_credential_path(path)
        }
        if findings
        else {}
    )
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        raw_path = finding.get("path")
        path = changed_paths.get(raw_path, "") if isinstance(raw_path, str) else ""
        raw_line = finding.get("line")
        line = int(raw_line) if type(raw_line) is int and 0 < raw_line <= 2**31 - 1 else 0
        where = f"{path}:{line}" if path and line else path
        location = f"{path} line {line}" if path and line else path or "the affected code"
        pattern = credential_pattern_label(finding.get("pattern"))
        # A matched vendor key FORMAT is a statement of fact. A keyword-plus-value
        # match is a suspicion, and describing it with the same certainty ("anyone
        # who sees the file can steal it") is an overclaim that also teaches people
        # to ignore the real ones. Older passports have no `confidence` field, so
        # absence is treated as high to avoid silently softening existing evidence.
        low = finding.get("confidence") == "low"
        if low:
            out.append(
                {
                    "kind": "possible_secret",
                    "where": where,
                    "plain": (
                        f"This looks like it might be a password or key ({pattern}) "
                        "written directly in the code. It does not match a known vendor "
                        "key format, so it needs a human to confirm."
                    ),
                    "self_fix": (
                        f"Check {location}. If it is a real "
                        "credential, delete it and load the value from an environment "
                        "variable instead. If it is not, no change is needed."
                    ),
                    "cc_prompt": (
                        f"In {location} something matched the "
                        f"{pattern} shape. Decide whether it is a real credential; "
                        "if it is, remove it and read it from an environment variable "
                        "instead, and make sure the real value is never committed."
                    ),
                }
            )
            continue
        out.append(
            {
                "kind": "secret",
                "where": where,
                "plain": (
                    f"A password or key ({pattern}) is written directly in the "
                    "code, anyone who sees the file can steal it."
                ),
                "self_fix": (
                    f"Remove the credential from {location} and load the value from "
                    "an environment variable instead."
                ),
                "cc_prompt": (
                    f"In {location} there is a hardcoded "
                    f"{pattern}. Remove it and read it from an environment "
                    "variable instead, and make sure the real value is never "
                    "committed anywhere."
                ),
            }
        )

    for p in tamper:
        out.append(
            {
                "kind": "gate_tamper",
                "where": p,
                "plain": (
                    "This change edits Notari's own safety settings, that is "
                    "always blocked, no matter the task."
                ),
                "self_fix": (
                    f"Undo it: {_undo(p, base)}, these files must not change in a normal task."
                ),
                "cc_prompt": (
                    f"Revert {p}; I should not modify Notari's own configuration, "
                    "keys, or workflow files."
                ),
            }
        )

    for p in forbidden:
        out.append(
            {
                "kind": "forbidden",
                "where": p,
                "plain": "The standing repository policy puts this path off-limits.",
                "self_fix": (
                    f"To undo the edit, {_undo(p, base)}. If the task needs this path, "
                    "ask the policy owner to review the standing rule as a separate change."
                ),
                "cc_prompt": (
                    f"Undo my changes to {p}; it's a protected area I wasn't allowed to touch."
                ),
            }
        )

    for p in ev.get("out_of_scope", []):
        if p in covered:
            continue
        out.append(
            {
                "kind": "out_of_scope",
                "where": p,
                "plain": (f'This file has nothing to do with the approved task "{task}".'),
                "self_fix": f"Undo it: {_undo(p, base)}",
                "cc_prompt": (
                    f"Undo my changes to {p}, it was outside the task "
                    f"'{task}'. Keep only changes that belong to that task."
                ),
            }
        )

    for c in ev.get("symlink_changes", []):
        target = c.get("target") or "(unreadable)"
        out.append(
            {
                "kind": "symlink",
                "where": c["path"],
                "plain": (
                    f"A link was added at {c['path']} pointing to {target}. Links "
                    "can quietly redirect an approved location at something "
                    "off-limits, so a human has to confirm this one."
                ),
                "self_fix": (
                    f"If the link isn't needed, undo it: {_undo(c['path'], base)} "
                    "- otherwise confirm the target is intended."
                ),
                "cc_prompt": (
                    f"Explain why {c['path']} is a symlink to {target} and replace "
                    "it with a regular file unless the link is genuinely required."
                ),
            }
        )

    for c in ev.get("submodule_changes", []):
        out.append(
            {
                "kind": "submodule",
                "where": c["path"],
                "plain": (
                    "A sub-project pointer moved; a human needs to check which "
                    "version was pulled in."
                ),
                "self_fix": (
                    "Confirm the new version is intended, or undo the pointer "
                    f"change: {_undo(c['path'], base)}"
                ),
                "cc_prompt": (
                    f"Explain what changed in the submodule at {c['path']} and "
                    "whether the new commit is safe to pull in."
                ),
            }
        )

    for name, paths in ev.get("sensitive_surfaces", {}).items():
        label = name if name in _SURFACE_LABELS else "other"
        for p in paths:
            out.append(
                {
                    "kind": "sensitive",
                    "where": p,
                    "plain": (
                        f"This touches a sensitive area ({label}) that always gets "
                        "a human look before merging, it may be fine, it just "
                        "can't be auto-approved."
                    ),
                    "self_fix": (
                        "If the edit is part of the task, ask a reviewer to look; "
                        f"if it isn't, undo it: {_undo(p, base)}"
                    ),
                    "cc_prompt": (
                        f"Explain why the task required changing {p} so a "
                        "reviewer can approve it quickly."
                    ),
                }
            )

    for d in ev.get("scan_dispositions", []):
        out.append(
            {
                "kind": "scan_incomplete",
                "where": "",
                "plain": (
                    f"The change was too big to fully check, so it can't be auto-approved ({d})."
                ),
                "self_fix": (
                    "Split the change into smaller pull requests, or raise the "
                    "size limit if you trust it."
                ),
                "cc_prompt": "",
            }
        )

    return out


def explain_dict(passport: dict[str, Any]) -> dict[str, Any]:
    """The machine-readable form of `notari explain` (and of the passport block)."""
    remediations = build_remediations(passport)
    verdict = passport.get("verdict", "")
    scan_mode = passport.get("mode") == "scan"
    contract = {} if scan_mode else passport.get("contract", {})
    closer = (REVIEW_CLOSER if verdict == "NEEDS_REVIEW" else CLOSER).format(n=len(remediations))
    if scan_mode:
        if verdict == "PASS":
            closer = SCAN_PASS_LINE
        elif verdict == "NEEDS_REVIEW":
            closer = (
                "Ask a reviewer to look at the findings, then rerun the scan against the same base."
            )
        else:
            closer = (
                "Fix the findings, commit the changes, then rerun the scan against the same base."
            )
    return {
        "verdict": verdict,
        "can_merge": verdict == "PASS",
        "task": contract.get("task", ""),
        "allowed_paths": list(contract.get("allowed_paths", [])),
        "remediations": remediations,
        "rollup": _rollup(remediations) if remediations else "",
        "inspect_first": [r["where"] for r in remediations if r["where"]],
        "closer": closer,
        "does_not_prove": SCAN_DOES_NOT_PROVE if scan_mode else DOES_NOT_PROVE,
    }


# Which finding kinds are hard violations (::error) vs. review flags (::warning).
_ANNOTATION_LEVEL = {
    "secret": "error",
    # A suspicion, not a matched key format, and it does not fail the build on its
    # own, so an ::error:: annotation would misrepresent it.
    "possible_secret": "warning",
    "gate_tamper": "error",
    "forbidden": "error",
    "out_of_scope": "error",
    "symlink": "warning",
    "submodule": "warning",
    "sensitive": "warning",
    "scan_incomplete": "warning",
}


def _ann_escape_data(s: str) -> str:
    """Escape a GitHub workflow-command message body (also neutralizes any
    attacker-controlled `::` in a passport-derived path/message so it can't
    inject a second command)."""
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace("::", "%3A%3A")


def _ann_escape_prop(s: str) -> str:
    """Escape a workflow-command property value (file=, line=). Adds comma and
    colon on top of the message escaping."""
    return _ann_escape_data(s).replace(",", "%2C").replace(":", "%3A")


def render_github_annotations(passport: dict[str, Any]) -> list[str]:
    """GitHub Actions annotation commands, one per finding, so each shows on the
    exact file/line of the PR diff. Hard violations are ::error, review flags are
    ::warning. All fields are escaped, a malicious path cannot inject a command."""
    lines: list[str] = []
    for r in build_remediations(passport):
        level = _ANNOTATION_LEVEL.get(r["kind"], "warning")
        where = r["where"]
        # Only a trailing ":<digits>" is a line number; everything else is the
        # path (so a path that itself contains ':' or newlines is kept whole and
        # escaped, never truncated into an injectable fragment).
        if ":" in where and where.rsplit(":", 1)[1].isdigit():
            path, line = where.rsplit(":", 1)
        else:
            path, line = where, ""
        props = []
        if path:
            props.append(f"file={_ann_escape_prop(path)}")
        if line:
            props.append(f"line={line}")
        props.append(f"title={_ann_escape_prop('Notari: ' + r['kind'].replace('_', ' '))}")
        prop_str = ("," + ",".join(props)) if props else ""
        lines.append(f"::{level}{prop_str}::{_ann_escape_data(r['plain'])}")
    return lines


def render_text(passport: dict[str, Any]) -> str:
    """Human terminal rendering: numbered issues, friendly closer."""
    verdict = passport.get("verdict", "")
    if verdict == "PASS":
        return (SCAN_PASS_LINE if passport.get("mode") == "scan" else PASS_LINE) + "\n"

    d = explain_dict(passport)
    lines = [_BLOCK_INTRO if verdict == "BLOCK" else _REVIEW_INTRO]
    if d["rollup"]:
        lines.append(d["rollup"])
    lines.append("")
    if d["task"]:
        lines.append(f'The approved task was: "{d["task"]}"')
    if d["allowed_paths"]:
        lines.append(f"Approved area: {', '.join(d['allowed_paths'])}")
    lines.append("")

    for n, r in enumerate(d["remediations"], start=1):
        where = f"   Where: {r['where']}" if r["where"] else None
        lines.append(f"── Issue {n}: {r['plain']}")
        if where:
            lines.append(where)
        lines.append(f"   Fix it yourself: {r['self_fix']}")
        if r["cc_prompt"]:
            lines.append("   Or paste this to your coding agent:")
            lines.append(f'     "{r["cc_prompt"]}"')
        lines.append("")

    if d["inspect_first"]:
        lines.append("Reviewer should inspect first: " + ", ".join(d["inspect_first"]))
        lines.append("")
    lines.append(d["closer"])
    lines.append("")
    lines.append(d["does_not_prove"])
    return "\n".join(lines) + "\n"
