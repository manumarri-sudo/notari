"""`notari verify`: compare the diff to the contract and render a verdict.

This is the heart of Change Control. Given a contract (the human-approved task
+ scope + base commit), verify:

  1. generates ``git diff <base_commit> HEAD``,
  2. runs the deterministic policy evaluation over it
     (out-of-scope paths, secret hits on added lines, sensitive surfaces),
  3. subtracts any human exceptions logged in ``.notari/exceptions.json``,
  4. composes a verdict: PASS, NEEDS_REVIEW, or BLOCK,
  5. audit-chains a ``verification.run`` event.

No AI anywhere on this path - every step is a string, glob, or regex operation,
so the verdict is reproducible and explainable line by line.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import logging
import os
import posixpath
import re
import select
import subprocess
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from notari import events as ev
from notari import perimeter as perimeter_mod
from notari import policy
from notari import provenance as provenance_mod
from notari.contract import MAX_STRICT_LIFETIME, Contract, repo_root
from notari.errors import NotariError
from notari.perimeter import GATE_TAMPER_GLOBS, Perimeter, deny_hit
from notari.provenance import ProvenanceResult

if TYPE_CHECKING:
    from notari.audit import AuditLog
    from notari.policy import DiffEvaluation

_log = logging.getLogger(__name__)


class VerifyError(NotariError):
    """Raised when the diff cannot be generated."""


class Verdict(str, enum.Enum):
    PASS = "PASS"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    BLOCK = "BLOCK"

    @property
    def exit_code(self) -> int:
        """BLOCK fails CI (1); PASS / NEEDS_REVIEW succeed (0). NEEDS_REVIEW is
        a soft signal: it surfaces evidence for a human without failing the
        build, matching the architecture's exit-code contract."""
        return 1 if self is Verdict.BLOCK else 0


def exceptions_path(root: Path) -> Path:
    return root / ".notari" / "exceptions.json"


def load_exceptions(root: Path) -> list[dict[str, Any]]:
    """Read logged human exceptions. Tolerant: a missing or malformed file
    yields no exceptions (fail safe - an unreadable waiver file must never
    silently waive findings)."""
    p = exceptions_path(root)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        data = data.get("exceptions", [])
    if not isinstance(data, list):
        return []
    return [e for e in data if isinstance(e, dict)]


def _resolve_link_target(link_path: str, target: str) -> str | None:
    """Repo-relative path a symlink points at, or None when it leaves the tree.

    `target` is the link's blob content, so it is a POSIX path relative to the
    link's own directory (or absolute). None is returned for an empty/unreadable
    target, an absolute target, or one that normalizes above the repo root: those
    leave the reviewed tree entirely, so no repo glob can describe them and they
    stay on the review path rather than blocking.
    """
    target = target.strip()
    if not target or target.startswith("/"):
        return None
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(link_path), target))
    if resolved in (".", "..") or resolved.startswith("../"):
        return None
    return resolved


# Resource ceilings. A candidate can craft an enormous diff or a huge added
# blob to exhaust runner memory / CPU, or to push a real finding past a
# truncation point so the scan looks clean. We bound what we read and record a
# DISPOSITION, so an incomplete scan is never reported as a clean PASS (strict
# BLOCKs; cooperative surfaces a NEEDS_REVIEW warning). All limits are
# env-overridable for large monorepos.
DEFAULT_MAX_DIFF_BYTES = 50 * 1024 * 1024  # 50 MiB of unified diff text
DEFAULT_MAX_FILES = 20_000  # changed-path endpoints
DEFAULT_GIT_TIMEOUT = 300  # seconds per git subprocess


@dataclass(frozen=True)
class ScanLimits:
    """Configurable ceilings on how much candidate content the gate will scan."""

    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES
    max_files: int = DEFAULT_MAX_FILES
    git_timeout: int = DEFAULT_GIT_TIMEOUT

    @classmethod
    def from_env(cls, env: dict[str, str]) -> ScanLimits:
        def _pos_int(name: str, default: int) -> int:
            raw = (env.get(name) or "").strip()
            if not raw:
                return default
            try:
                val = int(raw)
            except ValueError:
                return default
            return val if val > 0 else default

        return cls(
            max_diff_bytes=_pos_int("NOTARI_MAX_DIFF_BYTES", DEFAULT_MAX_DIFF_BYTES),
            max_files=_pos_int("NOTARI_MAX_FILES", DEFAULT_MAX_FILES),
            git_timeout=_pos_int("NOTARI_GIT_TIMEOUT", DEFAULT_GIT_TIMEOUT),
        )


_STDERR_CAP = 8192  # keep only enough stderr to explain a failure


def _git_capture(args: list[str], root: Path, *, timeout: int, max_bytes: int) -> tuple[str, bool]:
    """Run a git command, reading AT MOST ``max_bytes`` of stdout as text.

    Thin decode wrapper over ``_git_capture_bytes``; see it for the streaming +
    timeout guarantees. ``errors="replace"`` keeps text hunks intact when a real
    repo carries undecodable binary bytes."""
    raw, truncated = _git_capture_bytes(args, root, timeout=timeout, max_bytes=max_bytes)
    return raw.decode("utf-8", errors="replace"), truncated


def _git_capture_bytes(
    args: list[str], root: Path, *, timeout: int, max_bytes: int
) -> tuple[bytes, bool]:
    """Run a git command, reading AT MOST ``max_bytes`` of stdout as raw bytes.

    Returns ``(data, truncated)``. Unlike ``subprocess.run(capture_output=True)``
    this streams and stops at the cap, so a candidate-crafted multi-gigabyte diff
    (or file blob) cannot buffer the whole output into memory and OOM the runner.

    The wall-clock ``timeout`` is enforced on every read via ``select`` on the raw
    pipe fds, so it bounds a git process that hangs *between* bytes as well as one
    that streams forever, a blocking ``BufferedReader.read(n)`` would only re-check
    the deadline after a full chunk arrived, and a stalled git never delivers one.
    stdout and stderr are drained together so neither pipe buffer can wedge the
    other. POSIX-only (Actions runners are Linux); ``select`` on pipe fds is the
    supported path there.
    """
    try:
        proc = subprocess.Popen(
            args,
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as e:
        msg = "git not found on PATH"
        raise VerifyError(msg) from e

    assert proc.stdout is not None and proc.stderr is not None
    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    err_total = 0
    total = 0
    truncated = False
    deadline = time.monotonic() + timeout
    open_fds = {out_fd, err_fd}
    try:
        while open_fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                msg = f"git timed out ({timeout}s ceiling)"
                raise VerifyError(msg)
            ready, _, _ = select.select(list(open_fds), [], [], remaining)
            if not ready:  # select itself hit the deadline
                proc.kill()
                msg = f"git timed out ({timeout}s ceiling)"
                raise VerifyError(msg)
            for fd in ready:
                data = os.read(fd, 65536)
                if not data:  # EOF on this pipe
                    open_fds.discard(fd)
                    continue
                if fd == out_fd:
                    if total < max_bytes:
                        chunks.append(data[: max_bytes - total])
                    total += len(data)
                    if total > max_bytes:
                        truncated = True
                        open_fds.discard(out_fd)  # got enough; stop reading stdout
                elif err_total < _STDERR_CAP:
                    err_chunks.append(data[: _STDERR_CAP - err_total])
                    err_total += len(data)
            if truncated and out_fd not in open_fds:
                proc.kill()  # don't wait on the rest of a huge stream
                break
    finally:
        try:
            rc = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait()
        proc.stdout.close()
        proc.stderr.close()
    # A real failure (bad ref, not a repo) must not be mistaken for an empty diff.
    # Deliberate truncation kills the process (rc != 0) on purpose, so only raise
    # when we did NOT truncate.
    if rc not in (0, None) and not truncated:
        detail = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
        msg = f"git command failed (rc={rc}): {detail or args}"
        raise VerifyError(msg)
    return b"".join(chunks), truncated


def git_diff(
    base_commit: str | None,
    root: Path,
    *,
    head: str = "HEAD",
    text: bool = False,
    limits: ScanLimits | None = None,
) -> tuple[str, bool]:
    """Return ``(diff_text, truncated)`` for ``git diff <base_commit> <head>``.

    When no base commit is recorded (a contract created before the first
    commit), diff the empty tree against HEAD so the whole history shows up as
    additions rather than silently producing an empty - and falsely passing -
    diff.

    ``text=True`` adds ``--text``, forcing a textual diff even for files git would
    treat as binary. The secret scan uses this so a ``.gitattributes`` entry like
    ``secret.txt -diff`` (which makes git render the file as ``Binary files …
    differ`` and hide its added lines) cannot suppress secret detection (security
    review H-2).
    """
    lim = limits or ScanLimits()
    flags = ["--no-ext-diff", "--no-textconv"]
    if text:
        flags.append("--text")
    if base_commit:
        args = ["git", "diff", *flags, base_commit, head]
    else:
        # 4b825dc... is git's well-known empty-tree object; diffing against it
        # surfaces every line as an addition.
        args = ["git", "diff", *flags, "4b825dc642cb6eb9a060e54bf8d69288fbee4904", head]
    # errors="replace" (inside _git_capture): real repos contain binary blobs
    # (images, compiled fixtures) whose diff stanzas are not valid UTF-8. Strict
    # decoding would crash the gate on an innocuous binary change; replacement
    # keeps the text hunks intact and turns undecodable bytes into U+FFFD, which
    # the line-oriented parser simply ignores.
    return _git_capture(args, root, timeout=lim.git_timeout, max_bytes=lim.max_diff_bytes)


_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def _resolve_sha(root: Path, ref: str) -> str:
    """Resolve `ref` to a concrete commit SHA once, so the diff, the passport,
    the audit event, and any Status Check all describe the SAME candidate. The
    diff was previously taken against a symbolic ref while the passport recorded
    repository HEAD, which could differ (security review: candidate identity
    mismatch). Falls back to the raw ref string if resolution fails."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return ref
    return out.stdout.strip() or ref


def _is_ancestor(root: Path, base: str, head: str) -> bool:
    """Return True iff `base` is an ancestor of `head` (or base == head).

    Uses ``git merge-base --is-ancestor`` (exit 0 = ancestor, exit 1 = not).
    Any other failure - notably a shallow clone where the merge base is beyond
    the fetched history - raises CalledProcessError, which the caller treats as
    "can't prove non-ancestry" and warns rather than blocking."""
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", base, head],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    raise subprocess.CalledProcessError(
        proc.returncode, proc.args, output=proc.stdout, stderr=proc.stderr
    )


def git_name_status(
    base_commit: str | None,
    root: Path,
    *,
    head: str = "HEAD",
    limits: ScanLimits | None = None,
) -> tuple[list[Any], bool]:
    """Authoritative changed-path inventory via ``git diff --name-status -z``.

    This is the SECURITY source of truth for which paths a candidate touches:
    unlike the textual diff it is NUL-delimited (no C-quoting), and it reports
    binary files, mode-only changes, and BOTH ends of a rename - the exact cases
    a textual-patch parser can drop. Returns ``(records, truncated)``; the same
    byte ceiling + streaming reader that bounds the textual diff bounds this too,
    so an adversarial name-status stream cannot buffer unbounded into memory. A
    truncated record tail is dropped by the tolerant parser; the caller surfaces
    truncation as an incomplete-coverage disposition."""
    lim = limits or ScanLimits()
    base = base_commit or _EMPTY_TREE
    args = ["git", "diff", "--name-status", "-z", "--find-renames", base, head]
    raw, truncated = _git_capture_bytes(
        args, root, timeout=lim.git_timeout, max_bytes=lim.max_diff_bytes
    )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerifyError("the changed-path inventory is not valid UTF-8") from exc
    return policy.parse_name_status(text), truncated


def _glob_match(value: str, pattern: str | None) -> bool:
    """A None/empty pattern matches anything; otherwise reuse the policy path
    matcher so exception globs behave exactly like scope globs."""
    if not pattern:
        return True
    return policy._path_matches(value, pattern)


def _waived_scope(path: str, exceptions: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    for e in exceptions:
        if e.get("type") == "scope" and _glob_match(path, e.get("path")):
            return e
    return None


def _waived_secret(
    finding: policy.SecretFinding, exceptions: Sequence[dict[str, Any]]
) -> dict[str, Any] | None:
    for e in exceptions:
        if e.get("type") != "secret":
            continue
        if not _glob_match(finding.path, e.get("path")):
            continue
        line = e.get("line")
        if line is not None:
            try:
                if int(line) != finding.line:
                    continue
            except (ValueError, TypeError):
                continue
        return e
    return None


def _waived_surface(
    category: str, path: str, exceptions: Sequence[dict[str, Any]]
) -> dict[str, Any] | None:
    for e in exceptions:
        if e.get("type") != "surface":
            continue
        cat = e.get("category")
        if cat and cat != category:
            continue
        if not _glob_match(path, e.get("path")):
            continue
        return e
    return None


@dataclass(frozen=True)
class VerifyResult:
    verdict: Verdict
    contract: Contract
    evaluation: DiffEvaluation
    base_commit: str | None
    head_commit: str | None
    out_of_scope: tuple[str, ...]  # unwaived
    secret_findings: tuple[policy.SecretFinding, ...]  # unwaived
    sensitive_surfaces: dict[str, tuple[str, ...]]  # unwaived
    exceptions_applied: tuple[dict[str, Any], ...]
    reasons: tuple[str, ...]
    audit_mac: str | None = None
    # Trust spine (all optional so the contract-only path is unchanged):
    provenance: ProvenanceResult | None = None  # was the perimeter signed by a human?
    contract_provenance: ProvenanceResult | None = None  # was the contract signed by a human?
    forbidden_hits: tuple[str, ...] = ()  # paths the perimeter forbids outright
    gate_tamper_hits: tuple[str, ...] = ()  # edits to the gate's own trust surfaces
    perimeter_id: str | None = None
    strict: bool = False
    # Authoritative changed-path inventory from `git diff --name-status -z` (both
    # rename endpoints, binary + mode-only included). The passport/audit evidence
    # uses THIS, not the weaker textual parser, so evidence can't under-report a
    # change the enforcement layer acted on (security review M-1).
    inventory_paths: tuple[str, ...] = ()
    # Submodule (gitlink) pointer moves with old/new commit IDs, opaque content
    # that scope/secret scanning cannot reach inside (submodule opacity evidence).
    submodule_changes: tuple[dict[str, str], ...] = ()
    # Symlink (mode 120000) additions/changes with the recorded target: an
    # in-scope link can redirect at a forbidden path while scanners see only
    # the target string. Drives NEEDS_REVIEW, so the passport must carry it
    # (evidence may never under-report what the verdict acted on).
    symlink_changes: tuple[dict[str, str], ...] = ()
    # Scan-coverage dispositions (e.g. oversized-diff, too-many-files). Non-empty
    # means the scanners did not see the whole candidate; strict treats this as a
    # BLOCK, cooperative as NEEDS_REVIEW. Never a silent PASS.
    scan_dispositions: tuple[str, ...] = ()

    @property
    def changed_paths(self) -> tuple[str, ...]:
        # Prefer the authoritative inventory; fall back to the textual evaluation
        # only when no inventory was supplied (direct DiffEvaluation callers).
        return self.inventory_paths or self.evaluation.changed_paths


_HEX_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")


def _is_hex_sha(ref: str) -> bool:
    return bool(_HEX_SHA_RE.match(ref))


_UTF16_LE_BOM = b"\xff\xfe"
_UTF16_BE_BOM = b"\xfe\xff"
_UTF8_BOM = b"\xef\xbb\xbf"
# Must be tested before the UTF-16 BOMs: the UTF-32-LE BOM is a superset of the
# UTF-16-LE one.
_UTF32_LE_BOM = b"\xff\xfe\x00\x00"
_UTF32_BE_BOM = b"\x00\x00\xfe\xff"


def _confidence_of(finding: policy.SecretFinding) -> str:
    """ "low" for review-tier findings, "high" for blocking ones.

    Prefers the confidence recorded on the finding, since an anchored pattern with a
    placeholder-looking value is demoted rather than dropped and that cannot be
    recovered from the pattern name. Falls back to the pattern-name classification for
    findings built before the field existed, which defaults to blocking.
    """
    from notari import secrets as _secrets_mod

    carried = getattr(finding, "confidence", None)
    if carried in ("low", "high"):
        return str(carried)
    return "low" if _secrets_mod.is_low_confidence(finding.pattern_name) else "high"


def _decode_blob(raw: bytes) -> str | None:
    """Text to scan, or None when the blob has no text to scan.

    Three cases, and the ordering matters:

      1. An explicit BOM says the encoding unambiguously, so decode exactly that.
         UTF-32 BOMs are tested FIRST because the UTF-32-LE BOM begins with the
         UTF-16-LE BOM, and checking UTF-16 first shreds a UTF-32 file.
      2. No NUL bytes: ordinary text. UTF-8, falling back to latin-1, which maps
         every byte and so never silently drops content.
      3. NUL bytes and no BOM: BINARY, and None means "there is no text here".

    Case 3 is a deliberate retreat from a previous design that tried to GUESS the
    encoding of BOM-less NUL-bearing blobs by decoding them several ways and
    reconciling the results. That machinery was the source of a clean-PASS defect in
    seven consecutive review rounds, and the measurements said why: of 1,879
    NUL-bearing files in this repository, TWO were genuinely wide-encoded text and
    1,877 were PNGs, wheels and caches, on which it manufactured 867 phantom
    credential matches. Guessing was strictly worse than declining.

    What this gives up is stated in SECURITY-MODEL.md: a credential inside a
    BOM-less UTF-16 file, or embedded in a binary, is not scanned. It is also not
    reported as scanned. Git itself treats such a blob as binary and shows no diff,
    and gitleaks and its peers make the same trade.
    """
    # A BOM is a COMMITMENT. Once one matches, decode that encoding and never fall
    # through to another BOM test or to the binary rule. The previous version let a
    # malformed payload fall past every branch into the NUL check, so appending ONE
    # junk byte to a BOM-bearing UTF-16 file made it read as binary and skip the scan
    # entirely: a bypass strictly broader than the documented limit, and available to
    # anyone who can append a byte.
    #
    # `errors="replace"` rather than a hard failure, because a malformed sequence
    # somewhere in the file must not cost the scan of the valid ASCII around it. The
    # replacement character is not in any credential pattern's alphabet, so a damaged
    # region simply does not match.
    for bom, encoding in (
        (_UTF32_LE_BOM, "utf-32-le"),
        (_UTF32_BE_BOM, "utf-32-be"),
        (_UTF16_LE_BOM, "utf-16-le"),
        (_UTF16_BE_BOM, "utf-16-be"),
        (_UTF8_BOM, "utf-8"),
    ):
        if raw.startswith(bom):
            return raw[len(bom) :].decode(encoding, errors="replace")
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _read_candidate_blob(
    root: Path, candidate_sha: str, path: str, *, limits: ScanLimits
) -> tuple[str | None, bool]:
    """Read a file from the candidate commit's tree, not the worktree.

    Returns ``(text, truncated)``. `text` is None when the blob does not exist at
    that commit OR when it has no text to scan (see `_decode_blob`: a BOM-less
    NUL-bearing blob is binary), and `truncated` says whether the read hit the byte
    ceiling. The read is bounded by the SAME size + timeout ceilings as the diff
    (via ``_git_capture_bytes``): previously this was an unbounded
    ``subprocess.run`` per touched file, so a single multi-gigabyte blob could
    OOM the runner or a hung ``cat-file`` could stall the gate, bypassing the
    50 MiB / timeout limits (security re-review 2026-07-23, N2). A timeout is
    reported as truncated=True (unreadable but flagged incomplete); an absent /
    unreadable blob logs and returns None."""
    try:
        raw, truncated = _git_capture_bytes(
            ["git", "cat-file", "blob", f"{candidate_sha}:{path}"],
            root,
            timeout=limits.git_timeout,
            max_bytes=limits.max_diff_bytes,
        )
    except VerifyError as e:
        if "timed out" in str(e):
            # Flag it incomplete rather than silently skipping the scan.
            return None, True
        _log.warning("blob read failed for %s:%s, %s", candidate_sha[:12], path, e)
        return None, False
    return _decode_blob(raw), truncated


def _base_line_counts(
    root: Path, base_sha: str | None, path: str, *, limits: ScanLimits
) -> Counter[str] | None:
    """Multiset of lines already present in `path` at the base commit, or None.

    Used to keep the blob-level secret scan from BLOCKing a pre-existing credential
    (or a false-positive-shaped line) that this change never touched: an unrelated
    one-line edit must not fail because a secret sits elsewhere in the same file
    (security re-review 2026-07-23, F5). A candidate line counts as introduced only
    once its running occurrence count EXCEEDS the base count, so duplicating a secret
    line (base has one, candidate adds a second identical one) is still caught, where
    a plain set would have swallowed the copy (re-review defect 4). Called only for
    in-place modifications; for an initial commit, a path with no base blob, or a base
    that is binary, the multiset is empty and every candidate line is introduced.
    `git cat-file` reads any `<sha>:<path>` tree blob, so the candidate-blob reader is
    reused against the base here.

    One multiset, because there is now exactly one decoding of a blob. The
    per-decoding version of this function existed only to serve the multi-view
    scanner, and both aggregates it tried (sum, then max) produced a clean-PASS
    defect: summing over-counted the base, and max let a salvage view fabricate
    copies that suppressed genuinely new ones.

    None means the base blob EXISTS but has no readable text, which is different from
    having no base at all: the first says "cannot attribute", the second says
    "everything is new". Collapsing them into an empty Counter made a binary-to-text
    transition treat every candidate line as introduced, so an untouched pre-existing
    credential blocked an unrelated edit.
    """
    if not base_sha or base_sha == _EMPTY_TREE:
        return Counter()
    text, _ = _read_candidate_blob(root, base_sha, path, limits=limits)
    if text is None:
        return None
    return Counter(text.splitlines())


def _replayed_contract_reason(root: Path, contract: Contract, env: dict[str, str]) -> str | None:
    """Return a BLOCK reason when the candidate's contract is OLDER than the one
    already on the pull request's target branch (``NOTARI_BASE_SHA``): an earlier
    signed approval swapped back in (audit t11). Fails closed when the target
    commit is set but cannot be read. Returns None when no target is given or the
    target has no contract yet."""
    target = (env.get("NOTARI_BASE_SHA") or "").strip()
    if not target:
        return None
    if not _is_hex_sha(target):
        return (
            f"NOTARI_BASE_SHA {target!r} is not a commit SHA; cannot rule out a replayed contract"
        )
    timeout = ScanLimits.from_env(env).git_timeout
    try:
        _git_capture(
            ["git", "cat-file", "-e", f"{target}^{{commit}}"], root, timeout=timeout, max_bytes=64
        )
    except VerifyError:
        return (
            f"target branch commit {target[:12]} (NOTARI_BASE_SHA) is not in this "
            "checkout; cannot rule out a replayed contract"
        )
    try:
        entry, entry_truncated = _git_capture(
            ["git", "ls-tree", "--full-tree", target, "--", ".notari/contract.json"],
            root,
            timeout=timeout,
            max_bytes=1_024,
        )
        if not entry and not entry_truncated:
            return None  # the target tree has no contract yet
        if entry_truncated:
            raise VerifyError("target contract tree entry exceeded the read limit")
        raw, raw_truncated = _git_capture(
            ["git", "cat-file", "blob", f"{target}:.notari/contract.json"],
            root,
            timeout=timeout,
            max_bytes=1_000_000,
        )
        if raw_truncated:
            raise VerifyError("target contract exceeded the read limit")
    except VerifyError:
        return "could not read the target branch's contract; cannot rule out a replayed contract"
    try:
        prior = str(json.loads(raw)["created_at"])
        older = datetime.fromisoformat(contract.created_at) < datetime.fromisoformat(prior)
    except (ValueError, KeyError, TypeError):
        return (
            "cannot compare this contract's created_at with the contract on the "
            "target branch; refusing to rule out a replayed contract"
        )
    if older:
        return (
            f"contract created {contract.created_at} is older than the contract "
            f"already on the target branch (created {prior}); an earlier approval "
            "cannot be replayed onto this change"
        )
    return None


def _block_result(
    contract: Contract,
    reason: str,
    *,
    strict: bool = False,
    root: Path | None = None,
    head: str = "HEAD",
) -> VerifyResult:
    """Produce a minimal BLOCK result for early-exit validation failures.

    Resolves head_commit from the repo so the wrapper's candidate-binding check
    doesn't reject the passport with a misleading 'missing head_commit' error."""
    head_commit = _resolve_sha(root, head) if root is not None else None
    empty_eval = policy.DiffEvaluation(
        files=(),
        out_of_scope=(),
        secret_findings=(),
        sensitive_surfaces={},
        allowed_paths=tuple(contract.allowed_paths),
    )
    return VerifyResult(
        verdict=Verdict.BLOCK,
        contract=contract,
        evaluation=empty_eval,
        base_commit=contract.base_commit,
        head_commit=head_commit,
        out_of_scope=(),
        secret_findings=(),
        sensitive_surfaces={},
        exceptions_applied=(),
        reasons=(reason,),
        strict=strict,
    )


def verify(
    *,
    contract: Contract,
    root: Path | None = None,
    head: str = "HEAD",
    audit: AuditLog | None = None,
    session_id: str = "notari-change-control",
    perimeter: Perimeter | None = None,
    strict: bool = False,
    env: dict[str, str] | None = None,
) -> VerifyResult:
    """Run the full verification and return a VerifyResult.

    Generates the diff, evaluates it against the contract scope, subtracts
    logged exceptions, composes the verdict, and (when an audit log is given)
    chains a ``verification.run`` event whose mac is attached to the result so a
    passport can cite the tamper-evident record.

    When a signed ``perimeter`` is supplied this also enforces the standing
    boundary (forbidden paths -> BLOCK, perimeter-chosen review surfaces) and,
    in ``strict`` mode, requires the perimeter's provenance to be a valid
    signature from a trusted approver - otherwise the boundary is unestablished
    and the verdict is BLOCK. Gate-tamper edits (the workflow, the approver keys,
    the perimeter itself) are always a BLOCK, perimeter or not.
    """
    root = repo_root(root)

    # Validate base_commit before passing it to git. The contract is untrusted
    # until its provenance is checked (below), and a crafted base_commit like
    # "--output=/path" could be interpreted as a git option. Resolve to a full
    # hex SHA first; reject anything that doesn't look like one.
    scan_mode = contract.task_source == "scan"
    fail_closed_on_incomplete = strict or scan_mode
    base = contract.base_commit
    if base is not None:
        base = base.strip()
        if not _is_hex_sha(base):
            base = _resolve_sha(root, base)
            if not _is_hex_sha(base):
                if strict:
                    return _block_result(
                        contract,
                        f"contract base_commit {contract.base_commit!r} is not a valid commit SHA",
                        strict=strict,
                        root=root,
                        head=head,
                    )
                _log.warning(
                    "contract base_commit %r did not resolve to a valid SHA; "
                    "falling back to empty-tree diff (entire repo history as additions)",
                    contract.base_commit,
                )
                base = None

    # Early-exit checks: verify contract provenance, repo binding, and expiry
    # BEFORE consuming any contract-controlled fields (base_commit, scope) in
    # expensive git operations. A forged contract should not force git work
    # (security review round 6, M-1).
    _env = env if env is not None else dict(os.environ)
    contract_prov = (
        ProvenanceResult(provenance_mod.ProvenanceStatus.UNSIGNED, None, "scan mode", 0)
        if scan_mode
        else provenance_mod.verify_artifact(
            contract.to_dict(), root / ".notari" / "contract.sig", root, _env, strict=strict
        )
    )
    if strict and not contract_prov.status.is_trustworthy:
        return _block_result(
            contract,
            f"contract provenance not established: {contract_prov.detail}",
            strict=strict,
            root=root,
            head=head,
        )

    expected_repo = (_env.get("NOTARI_REPO_ID") or _env.get("GITHUB_REPOSITORY") or "").strip()
    if strict and contract.repo and contract.repo != expected_repo:
        repo_msg = (
            f"contract is bound to repo {contract.repo!r}, but this is {expected_repo!r}"
            if expected_repo
            else f"contract is bound to repo {contract.repo!r}, but the current repo is unknown (set NOTARI_REPO_ID)"
        )
        return _block_result(contract, repo_msg, strict=strict, root=root, head=head)
    if strict and not contract.repo:
        # Strict must never accept an unbound contract. Two cases both BLOCK:
        #  - env knows the repo but the contract didn't pin it (--repo missing);
        #  - NEITHER side has an identity, so the contract could be replayed
        #    against any repo. The previous code only blocked the first case,
        #    letting the double-missing case proceed unbound (security review:
        #    strict repo binding).
        repo_msg = (
            f"contract has no repository binding; strict requires --repo (expected {expected_repo!r})"
            if expected_repo
            else "contract has no repository binding and the current repo identity is "
            "unknown; strict requires --repo on the contract and NOTARI_REPO_ID / "
            "GITHUB_REPOSITORY in the environment so the contract can't be replayed elsewhere"
        )
        return _block_result(contract, repo_msg, strict=strict, root=root, head=head)

    contract_expired = contract.is_expired()
    contract_expiry_malformed = contract.expiry_is_malformed()
    if strict and contract_expiry_malformed:
        return _block_result(
            contract,
            f"contract expiry is malformed ({contract.expires_at!r}); refusing to treat it as unlimited authorization",
            strict=strict,
            root=root,
            head=head,
        )
    if strict and contract_expired:
        return _block_result(
            contract,
            f"contract expired at {contract.expires_at}; re-approve to authorize",
            strict=strict,
            root=root,
            head=head,
        )
    if strict:
        # An approval must lapse, and not too late: a contract with no expiry, or a
        # very long one, could be replayed onto any later change (audit k02, k01).
        # One minute of slack: `begin` stamps expires_at just after created_at.
        lifetime = contract.lifetime()
        lifetime_msg = None
        if lifetime is None:
            lifetime_msg = (
                "contract has no usable expiry; strict requires `notari begin "
                f"--expires-in N` with N at most {MAX_STRICT_LIFETIME.days} days"
            )
        elif lifetime > MAX_STRICT_LIFETIME + timedelta(minutes=1):
            lifetime_msg = (
                f"contract lifetime of {lifetime.days} days exceeds the "
                f"{MAX_STRICT_LIFETIME.days}-day strict maximum; re-approve with a "
                "shorter --expires-in"
            )
        replay_msg = lifetime_msg or _replayed_contract_reason(root, contract, _env)
        if replay_msg:
            return _block_result(contract, replay_msg, strict=strict, root=root, head=head)

    # Resolve the candidate to ONE concrete SHA and use it for the diff, the
    # inventory, and the recorded head, so evaluated == recorded (security review:
    # candidate identity mismatch).
    candidate_sha = _resolve_sha(root, head)
    if not _is_hex_sha(candidate_sha):
        return _block_result(
            contract,
            f"candidate ref {head!r} did not resolve to a valid commit SHA",
            strict=strict,
            root=root,
            head=head,
        )

    # Defense-in-depth (base ancestry): a human-signed contract whose base_commit
    # equals HEAD (or otherwise sits off the candidate's history) yields an EMPTY
    # diff, so every policy check trivially passes, a false-positive PASS. Even
    # though the contract is signed, a human can make this mistake, so verify the
    # base is actually an ancestor of the candidate, and reject the degenerate
    # base == candidate case outright. We only run this when base is a real commit
    # (not None, not the empty tree), since those legitimately have no ancestry
    # relationship to HEAD.
    base_not_ancestor = False
    reasons_ancestry: tuple[str, ...] = ()
    if base is not None and base != _EMPTY_TREE and base == candidate_sha:
        # base == candidate is the canonical empty-diff trap: nothing to compare,
        # so nothing can be out of scope. Block in strict; warn in cooperative.
        base_not_ancestor = True
        if strict:
            return _block_result(
                contract,
                f"contract base_commit {base[:12]} is not an ancestor of "
                f"candidate {candidate_sha[:12]} (base equals the candidate, so "
                "the diff is empty and every check trivially passes)",
                strict=strict,
                root=root,
                head=head,
            )
        reasons_ancestry = (
            f"warning: base_commit {base[:12]} equals the candidate; the diff is "
            "empty so nothing was actually verified (not enforced; cooperative mode)",
        )
    elif base is not None and base != _EMPTY_TREE:
        try:
            base_not_ancestor = not _is_ancestor(root, base, candidate_sha)
        except subprocess.CalledProcessError as exc:
            # Shallow clone or unreachable merge base: can't prove non-ancestry.
            # Warn (cooperative) but never crash or block on inconclusive data.
            _log.warning(
                "base ancestry check inconclusive for %s..%s, %s",
                base[:12],
                candidate_sha[:12],
                exc,
            )
            reasons_ancestry = (
                f"warning: could not verify base_commit {base[:12]} is an ancestor "
                f"of {candidate_sha[:12]} (shallow clone?)",
            )
        else:
            if base_not_ancestor:
                if strict:
                    return _block_result(
                        contract,
                        f"contract base_commit {base[:12]} is not an ancestor of "
                        f"candidate {candidate_sha[:12]}; the diff does not describe "
                        "work built on the approved base (possible stale or forged base)",
                        strict=strict,
                        root=root,
                        head=head,
                    )
                reasons_ancestry = (
                    f"warning: base_commit {base[:12]} is not an ancestor of "
                    f"candidate {candidate_sha[:12]} (not enforced; cooperative mode)",
                )

    # --text forces a textual diff even for files git would call binary, so a
    # `.gitattributes` `-diff` entry cannot hide a secret-bearing file's added
    # lines from the scanner (security review H-2). Real binaries become text
    # hunks here; the authoritative inventory below, not this diff, drives path
    # policy, so that is only a secret-scan input.
    limits = ScanLimits.from_env(_env)
    scan_dispositions: list[str] = []
    diff_text, diff_truncated = git_diff(base, root, head=candidate_sha, text=True, limits=limits)
    if diff_truncated:
        # The diff exceeded the byte ceiling and was cut off, so the secret scan
        # below did NOT see the whole change. Record it as evidence; the verdict
        # logic downstream refuses to call an incompletely-scanned diff a PASS.
        scan_dispositions.append(
            f"oversized-diff: diff exceeded {limits.max_diff_bytes} bytes and was "
            "truncated; secret scanning did not cover the whole change"
        )
    # INVARIANT: the secret scan inside evaluate_diff runs over this --text diff,
    # not the authoritative inventory. Dropping --text would silently regress secret
    # detection on files marked `-diff` in .gitattributes (test_gitattributes_secret).
    evaluation = policy.evaluate_diff(diff_text, contract.allowed_paths)

    # Authoritative changed-path inventory (NUL-delimited, both rename endpoints,
    # binary + mode-only included). This is the source of truth for every path
    # rule; the textual diff above is kept only for added-line secret scanning.
    # We police the UNION of the two so a path either parser sees is never lost.
    inventory, inventory_truncated = git_name_status(base, root, head=candidate_sha, limits=limits)
    if inventory_truncated:
        scan_dispositions.append(
            f"oversized-inventory: the changed-path list exceeded {limits.max_diff_bytes} "
            "bytes and was truncated; path policy did not see every changed file"
        )
    if len(inventory) > limits.max_files:
        scan_dispositions.append(
            f"too-many-files: {len(inventory)} changed paths exceed the "
            f"{limits.max_files}-file ceiling; path policy may be incomplete"
        )
    raw_changed: set[str] = set()  # every touched path, both ends, incl. .notari/
    policed_changed: set[str] = set()  # scope/surface set: Notari evidence files excluded
    for cp in inventory:
        for p in cp.endpoints:
            raw_changed.add(p)
            if not policy.is_notari_metadata(p):
                policed_changed.add(p)
    # Detect submodule (gitlink) changes: mode 160000 entries are opaque, the
    # candidate scanner can't read their content (they're commit objects, not
    # blobs), so secret scanning and scope enforcement don't reach inside them.
    # We record the OLD/NEW commit IDs the pointer moved between so a reviewer
    # can audit exactly which nested commit was pulled in (submodule opacity
    # evidence). ``git diff --raw -z`` lists only changed entries with both SHAs,
    # NUL-delimited so a path with a tab/newline can't be mis-parsed. The read goes
    # through the same capped reader as the diff, so a candidate with millions of
    # tiny changed paths can't buffer the whole --raw output into the (secret-bearing)
    # job's memory; a truncated or failed scan surfaces as an incomplete-coverage
    # disposition rather than silently dropping the submodule flag (fail closed).
    _ZERO_SHA = "0" * 40
    submodule_paths: list[str] = []
    submodule_changes: list[dict[str, str]] = []
    # Symlink (mode 120000) additions/changes: git stores a symlink as a blob
    # whose CONTENT is the target path, so an in-scope symlink can point AT a
    # forbidden path (e.g. src/checkout/x → ../auth/secret) while the diff only
    # shows an in-scope file with innocuous "content". Scope and secret scanning
    # both see the harmless target string and miss the boundary crossing. We
    # surface every symlink for review (opaque-redirect evidence), mirroring the
    # submodule-opacity treatment; a symlink whose own path is forbidden already
    # BLOCKs via the forbidden-surface check.
    symlink_paths: list[str] = []
    symlink_changes: list[dict[str, str]] = []
    try:
        raw_text, raw_truncated = _git_capture(
            [
                "git",
                "diff",
                "--raw",
                "--no-abbrev",
                "--no-renames",
                "-z",
                base or _EMPTY_TREE,
                candidate_sha,
            ],
            root,
            timeout=limits.git_timeout,
            max_bytes=limits.max_diff_bytes,
        )
    except VerifyError:
        scan_dispositions.append(
            "submodule-scan-inconclusive: could not read the raw diff to detect "
            "gitlink (submodule) pointer changes"
        )
    else:
        if raw_truncated:
            scan_dispositions.append(
                "submodule-scan-truncated: the raw diff exceeded the byte ceiling; "
                "a gitlink change in the truncated tail may be undetected"
            )
        # -z records are NUL-delimited `meta \0 path` pairs (no rename detection is
        # requested, so there is exactly one path per record).
        parts = raw_text.split("\0")
        for i in range(0, len(parts) - 1, 2):
            meta, path = parts[i], parts[i + 1]
            if not meta.startswith(":"):
                continue
            cols = meta[1:].split()
            if len(cols) < 5:
                continue
            oldmode, newmode, oldsha, newsha, status = cols[:5]
            if not path:
                continue
            # Symlink addition/modification: newmode 120000. Record the target
            # (the blob content) so a reviewer sees where the link points.
            if newmode == "120000":
                target = ""
                if newsha != _ZERO_SHA:
                    try:
                        target, _ = _git_capture(
                            ["git", "cat-file", "blob", newsha],
                            root,
                            timeout=limits.git_timeout,
                            max_bytes=limits.max_diff_bytes,
                        )
                    except VerifyError:
                        target = ""
                symlink_changes.append({"path": path, "status": status, "target": target.strip()})
            if "160000" not in (oldmode, newmode):
                continue
            submodule_changes.append(
                {
                    "path": path,
                    "status": status,
                    "old_commit": "" if oldsha == _ZERO_SHA else oldsha,
                    "new_commit": "" if newsha == _ZERO_SHA else newsha,
                }
            )
        submodule_paths = sorted({c["path"] for c in submodule_changes})
        symlink_paths = sorted({c["path"] for c in symlink_changes})

    # Authoritative changed-file list for the evidence layer (both endpoints).
    inventory_paths = tuple(sorted({p for cp in inventory for p in cp.endpoints}))

    # Empty-diff staleness signal: if the base IS a valid ancestor but the diff
    # is empty while the contract claims a non-trivial scope (anything narrower
    # than the catch-all ["**"]), the contract probably describes work that was
    # never produced, a stale base or an accidental no-op. Surface it as a
    # warning so a reviewer notices the PASS isn't backed by any change. A ["**"]
    # scope is intentionally broad and an empty diff under it is unremarkable.
    nontrivial_scope = tuple(contract.allowed_paths) not in ((), ("**",))
    empty_diff_warning: tuple[str, ...] = ()
    if not base_not_ancestor and not inventory_paths and nontrivial_scope:
        empty_diff_warning = (
            "warning: diff is empty but the contract scopes specific paths "
            f"({', '.join(contract.allowed_paths)}); the contract may be stale "
            "or the change was never committed",
        )
    for df in policy.parse_unified_diff(diff_text):
        for p in (df.path, df.old_path):
            if p and p != "/dev/null":  # /dev/null is the add/delete sentinel
                raw_changed.add(p)
                if not policy.is_notari_metadata(p):
                    policed_changed.add(p)

    # Blob-level secret scan: read each touched file from the CANDIDATE COMMIT
    # (not the worktree) and run secret patterns over the decoded content. This
    # catches secrets that the diff-based scanner misses:
    #   - 100% renames (no added lines in the diff), H-4
    #   - BOM-bearing UTF-16 / UTF-32 files (diff --text garbles NUL bytes),
    #     round-6 H-1. Only BOM-bearing: a BOM-less wide encoding is indistinguishable
    #     from binary and is skipped by both channels, documented as limit 8.
    #   - worktree != candidate divergence, round-6 H-2
    # Covers A (added), M (modified), R (renamed), C (copied). D (deleted) is
    # skipped since the file no longer exists in the candidate.
    from notari import secrets as _secrets

    blob_secret_findings: list[policy.SecretFinding] = []
    for cp in inventory:
        if cp.status == "D":
            continue
        dest = cp.path
        text, blob_truncated = _read_candidate_blob(root, candidate_sha, dest, limits=limits)
        if blob_truncated:
            scan_dispositions.append(
                f"oversized-blob: {dest} exceeded {limits.max_diff_bytes} bytes (or the "
                "read timed out) and was truncated; secret scanning did not cover the "
                "whole file"
            )
        if text is None:
            # No text to scan: the blob is absent, or it is binary (NUL bytes and no
            # BOM to say otherwise). Deliberately NOT a scan disposition. A
            # disposition means "incomplete coverage" and fails closed in strict mode,
            # so raising one per binary would block every pull request that adds a
            # logo or a test fixture. The residual, that a credential inside a binary
            # or a BOM-less wide-encoded file is not scanned, is recorded in
            # SECURITY-MODEL.md instead of being paid for on every PR.
            continue
        # For an IN-PLACE modification, only lines this change INTRODUCED can
        # BLOCK: a pre-existing credential on an untouched line is not this
        # contract's diff to answer for and must not fail an unrelated one-line
        # edit (F5 re-review). Adds, renames, and copies bring the whole file
        # content into (or across) scope, so they stay fully scanned - that is
        # what catches a secret in a 100%-rename that has no added diff lines
        # (H-4) or in a brand-new file.
        if cp.status == "M":
            base_counts = _base_line_counts(root, base, dest, limits=limits)
            if base_counts is None:
                # The base blob exists but has no readable text (it was binary, or a
                # BOM-less wide encoding). We cannot tell which candidate lines are
                # NEW, and assuming "all of them" is a false positive with teeth: a
                # file whose base carried one stray NUL, edited only to remove that
                # NUL, made an untouched pre-existing credential read as introduced
                # and BLOCK an unrelated change.
                #
                # So the blob channel sits this file out. The diff channel still runs
                # and still reports what it can attribute to this change, which is
                # exactly the evidence we are missing here.
                _log.info("blob scan skipped for %s: base blob has no readable text", dest)
                continue
        else:
            # Adds, renames and copies bring the whole file into (or across) scope,
            # so every line is introduced by definition.
            base_counts = Counter()
        seen_counts: Counter[str] = Counter()
        for lineno, line in enumerate(text.splitlines(), 1):
            seen_counts[line] += 1
            # Suppress only as many occurrences of a line as the base had; the
            # (N+1)th identical line is newly introduced and must be scanned, so a
            # duplicated secret line cannot hide behind its pre-existing twin.
            if seen_counts[line] <= base_counts.get(line, 0):
                continue
            for hit in _secrets.scan(line):
                blob_secret_findings.append(
                    policy.SecretFinding(
                        path=dest,
                        line=lineno,
                        pattern_name=hit.pattern_name,
                        # Carried, not defaulted: the default "high" turned every
                        # demoted anchored hit found on the blob path back into a
                        # blocking one, so the same credential blocked or reviewed
                        # depending on which channel happened to see it.
                        confidence=hit.confidence,
                    )
                )

    blob_secret_findings.sort(key=lambda f: (f.path, f.line, f.pattern_name))

    # History channel: the added lines of every commit in base..candidate, not only
    # the net diff. A secret committed and removed later in the same change never
    # shows in the net diff but stays in the change's Git history (audit s14).
    # Keep distinct confidence levels for a path and pattern. A review-tier
    # finding in the final diff must not hide a blocking finding in history.
    history_secret_findings: list[policy.SecretFinding] = []
    if base is not None and base != _EMPTY_TREE:
        try:
            history_text, history_truncated = _git_capture(
                [
                    "git",
                    "log",
                    "-p",
                    "--diff-merges=first-parent",
                    "--format=",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--text",
                    "--no-color",
                    "--no-renames",
                    f"{base}..{candidate_sha}",
                ],
                root,
                timeout=limits.git_timeout,
                max_bytes=limits.max_diff_bytes,
            )
        except VerifyError:
            scan_dispositions.append(
                "history-scan-inconclusive: could not read the commits in this change; "
                "secrets in intermediate commits were not checked"
            )
        else:
            if history_truncated:
                scan_dispositions.append(
                    f"oversized-history: the commits in this change exceeded "
                    f"{limits.max_diff_bytes} bytes; secret scanning did not cover every "
                    "intermediate commit"
                )
            reported = {
                (f.path, f.pattern_name, _confidence_of(f))
                for f in (*evaluation.secret_findings, *blob_secret_findings)
            }
            for df in policy.parse_unified_diff(history_text):
                for lineno, line in df.added_lines:
                    for hit in _secrets.scan(line):
                        history_key = (df.path, hit.pattern_name, hit.confidence)
                        if history_key in reported:
                            continue
                        reported.add(history_key)
                        history_secret_findings.append(
                            policy.SecretFinding(
                                path=df.path,
                                line=lineno,
                                pattern_name=hit.pattern_name,
                                confidence=hit.confidence,
                            )
                        )

    # Only cooperative boundary verification honors local exceptions. A PR
    # must never be able to waive its own findings in the drop-in scan.
    exceptions = [] if strict or scan_mode else load_exceptions(root)

    applied: list[dict[str, Any]] = []

    # Scope violations from the authoritative inventory too, so a path the textual
    # parser dropped (e.g. a quoted mode-only change) is still measured against the
    # contract scope. Preserve the parser's order, then append the extras.
    out_of_scope_all: list[str] = list(evaluation.out_of_scope)
    for p in sorted(policed_changed):
        if not policy.path_in_scope(p, contract.allowed_paths) and p not in out_of_scope_all:
            out_of_scope_all.append(p)

    unwaived_scope: list[str] = []
    for p in out_of_scope_all:
        e = _waived_scope(p, exceptions)
        if e is None:
            unwaived_scope.append(p)
        else:
            applied.append(e)

    # Merge diff-based and blob-based secret findings.
    #
    # (path, line, pattern) is NOT an identity: two DIFFERENT credentials of the same
    # pattern can share a line, and set-deduplicating them dropped a real one from the
    # evidence. So the merge COUNTS instead, suppressing a blob finding only as a
    # restatement of a diff-channel sighting at the same line, and only up to the diff
    # channel's own count for that key.
    all_secret_findings = list(evaluation.secret_findings)
    diff_counts: Counter[tuple[str, int, str]] = Counter(
        (f.path, f.line, f.pattern_name) for f in all_secret_findings
    )
    blob_seen: Counter[tuple[str, int, str]] = Counter()
    for f in blob_secret_findings:
        key = (f.path, f.line, f.pattern_name)
        # COUNTED, not set-deduplicated. Two DIFFERENT credentials of the same pattern
        # can share a line, and collapsing them by (path, line, pattern) dropped a
        # real one from the evidence. A blob finding is only suppressed as a restatement
        # of a diff-channel sighting up to the diff channel's own count for that key.
        blob_seen[key] += 1
        if blob_seen[key] > diff_counts.get(key, 0):
            all_secret_findings.append(f)
        elif _confidence_of(f) != "low":
            # Same finding from both channels with DIFFERENT confidence: the blocking
            # reading wins. Keeping whichever channel happened to run first would let
            # one channel's reading downgrade a credential the other read correctly.
            for i, existing in enumerate(all_secret_findings):
                if (existing.path, existing.line, existing.pattern_name) == key:
                    if _confidence_of(existing) == "low":
                        all_secret_findings[i] = dataclasses.replace(existing, confidence="high")
                    break

    all_secret_findings.extend(history_secret_findings)

    unwaived_secrets: list[policy.SecretFinding] = []
    for f in all_secret_findings:
        e = _waived_secret(f, exceptions)
        if e is None:
            unwaived_secrets.append(f)
        else:
            applied.append(e)

    # Combine parser-found surfaces with any from the authoritative inventory the
    # parser missed (e.g. a quoted mode-only edit to a CI file).
    surfaces_all: dict[str, list[str]] = {
        k: list(v) for k, v in evaluation.sensitive_surfaces.items()
    }
    for p in sorted(policed_changed):
        cat = policy.classify_sensitive_surface(p)
        if cat is not None and p not in surfaces_all.setdefault(cat, []):
            surfaces_all[cat].append(p)

    unwaived_surfaces: dict[str, list[str]] = {
        "tests": [],
        "ci": [],
        "lockfiles": [],
        "gitconfig": [],
    }
    for category, paths in surfaces_all.items():
        for p in paths:
            e = _waived_surface(category, p, exceptions)
            if e is None:
                unwaived_surfaces.setdefault(category, []).append(p)
            else:
                applied.append(e)

    # Gate-tamper over EVERY touched path (both rename endpoints, incl. .notari/),
    # so a PR cannot move its own judge out of a protected path to escape the
    # check (security review: rename-out of a gate surface).
    gate_tamper = tuple(
        sorted(p for p in raw_changed if any(deny_hit(p, g) for g in GATE_TAMPER_GLOBS))
    )

    forbidden_hits: tuple[str, ...] = ()
    _boundary_exempted: tuple[str, ...] = ()
    provenance: ProvenanceResult | None = None
    perimeter_id: str | None = None
    review_categories: set[str] | None = None  # None = report every surface (legacy)
    if perimeter is not None:
        perimeter_id = perimeter.perimeter_id
        # Forbidden over every touched path, both endpoints: a rename OUT of a
        # forbidden namespace touches the forbidden source and must BLOCK
        # (security review: rename-out of a forbidden path).
        forbidden_hits = tuple(sorted(p for p in raw_changed if perimeter.forbids(p)))
        review_categories = set(perimeter.review_surfaces)
        provenance = provenance_mod.verify_artifact(
            perimeter.to_dict(), perimeter_mod.signature_path(root), root, env, strict=strict
        )
        # First-run local loop (0.3.2): `begin` captures its base before the
        # boundary commit lands, so on the documented quickstart the perimeter's
        # own files ride inside base..head and tripped gate-tamper, making the
        # happy path BLOCK. This exemption is a cooperative-mode UX fix, NOT a
        # security property: cooperative trusts working-tree approver pubkeys,
        # so the signature guard is agent-satisfiable there and cooperative is
        # advisory by definition (docs/SECURITY-MODEL.md). The degradation is
        # therefore SURFACED as a warning reason below, never silent, matching
        # the codebase invariant that every downgrade leaves a trace. Strict
        # keeps the out-of-band rule unchanged: a PR that (re)introduces even a
        # validly-signed perimeter still BLOCKs there, because replaying an
        # old, broader signed perimeter must never widen scope in CI.
        if not strict and provenance.status.is_trustworthy:
            _boundary_files = {".notari/perimeter.json", ".notari/perimeter.sig"}
            _boundary_exempted = tuple(
                p for p in (*gate_tamper, *forbidden_hits) if p in _boundary_files
            )
            gate_tamper = tuple(p for p in gate_tamper if p not in _boundary_files)
            # The perimeter bakes GATE_TAMPER_GLOBS into its own forbidden list
            # at signing time, so the same two files also surface as forbidden
            # hits; the exemption must cover both surfaces or the first-run
            # verdict stays BLOCK.
            forbidden_hits = tuple(p for p in forbidden_hits if p not in _boundary_files)
        # Enforce the signed perimeter's allow-list (security re-review): the
        # standing perimeter is the OUTER bound. A path is in effective scope only
        # if it is allowed by BOTH the contract and the perimeter, so a contract
        # cannot widen past the boundary a human signed. Empty perimeter allow-list
        # means "anywhere not forbidden". Both rename endpoints are checked. These
        # join the scope violations.
        if perimeter.allowed_paths:
            for p in sorted(policed_changed):
                if not policy.path_in_scope(p, perimeter.allowed_paths) and p not in unwaived_scope:
                    unwaived_scope.append(p)

    # contract_prov was already computed and strict failures early-exited above.
    # The variable is in scope for cooperative-mode warnings and the verdict.

    # Honor the signed perimeter's block_secrets setting: it BLOCKs by default
    # (and always, with no perimeter), but a human who signed block_secrets=false
    # downgrades a secret hit to a review signal rather than a hard fail. The
    # config is signed, so this can only be relaxed by the approver, never the PR.
    #
    # Within that, findings are split by CONFIDENCE. The low-confidence inline
    # shapes (keyword-plus-assignment, CLI password flags) match on a loosely
    # structured value and cannot be made precise enough to hard-block: scanning
    # notari's own sources produced 48 of them with no real credential present.
    # They stay fully visible as review signal, while vendor-format matches and
    # the anchored inline shapes keep blocking. This is the TruffleHog
    # `--fail-verified` / GitHub push-protection posture, not a relaxation of the
    # gate against a credential with a known format.
    # The scanner's per-finding confidence wins over the pattern-name default,
    # because an ANCHORED pattern whose value looks like a placeholder is demoted
    # to review rather than dropped, and that cannot be recovered from the name.
    blocking_secrets = [f for f in unwaived_secrets if _confidence_of(f) != "low"]
    review_secrets = [f for f in unwaived_secrets if _confidence_of(f) == "low"]
    secrets_block = bool(blocking_secrets) and (perimeter is None or perimeter.block_secrets)
    secrets_review = bool(unwaived_secrets) and not secrets_block

    reasons: list[str] = []
    reasons.extend(reasons_ancestry)
    reasons.extend(empty_diff_warning)
    # Surface an unrestricted per-task scope explicitly rather than letting a
    # wide-open contract read as a scoped one (security re-review 2026-07-23,
    # F2). This is a warning, not a block: the scope model deliberately keeps the
    # signed perimeter (not the per-task scope) as the load-bearing boundary, so
    # `--scope '**'` is a legitimate conscious opt-out that still verifies. The
    # detector uses the enforcement matcher, so this now also fires on `**/**`
    # and the other universal spellings a literal check missed.
    if scan_mode:
        reasons.append(
            "scan mode: no contract or boundary; checked secrets, gate tamper and "
            "sensitive surfaces only"
        )
    elif policy.scope_is_unrestricted(contract.allowed_paths):
        reasons.append(
            "warning: contract scope is unrestricted (every path is in scope); "
            "the signed perimeter is the only boundary for this change"
        )
    if blocking_secrets:
        tail = "" if secrets_block else " (perimeter block_secrets=false: review, not block)"
        reasons.append(f"{len(blocking_secrets)} secret(s) detected on added lines{tail}")
    if review_secrets:
        reasons.append(
            f"{len(review_secrets)} possible credential(s) on added lines in a "
            "low-confidence shape (review, not block)"
        )
    if unwaived_scope:
        reasons.append(f"{len(unwaived_scope)} path(s) changed outside the approved scope")
    if forbidden_hits:
        reasons.append(f"{len(forbidden_hits)} path(s) touch a forbidden perimeter surface")
    if gate_tamper:
        reasons.append(
            f"{len(gate_tamper)} edit(s) to Notari's own trust surfaces "
            "(workflow / approver keys / perimeter)"
        )
    if _boundary_exempted:
        names = ", ".join(sorted(set(_boundary_exempted)))
        reasons.append(
            f"warning: perimeter files changed inside this diff ({names}); "
            "signature valid, exempted in cooperative mode only. Verify judged "
            "against the diff's own perimeter; commit the boundary before "
            "`begin` to avoid this."
        )

    if submodule_paths:
        detail = "; ".join(
            f"{c['path']} {c['old_commit'][:12] or '(new)'}→{c['new_commit'][:12] or '(removed)'}"
            for c in submodule_changes
        )
        reasons.append(
            f"{len(submodule_paths)} submodule pointer(s) changed, nested content is opaque "
            f"to scope/secret scanning [{detail}]"
        )

    if symlink_paths:
        detail = "; ".join(
            f"{c['path']} → {c['target'] or '(unreadable)'}" for c in symlink_changes
        )
        reasons.append(
            f"{len(symlink_paths)} symlink(s) added/changed, a link can redirect an "
            f"in-scope path at a forbidden target; scope/secret scanning sees only the "
            f"link text [{detail}]"
        )

    # A symlink whose RESOLVED target lands on a forbidden or gate-tamper surface
    # is the same boundary crossing as renaming a file into that surface, so it
    # BLOCKs rather than only paging a reviewer. NEEDS_REVIEW exits 0 and merges
    # by default, which is precisely the outcome an attacker wants from
    # `src/anything → ../../migrations`. Links that stay inside the boundary (or
    # point somewhere the perimeter does not protect) keep the review treatment.
    # (Security probe 2026-07-22: symlink-into-forbidden graded NEEDS_REVIEW.)
    symlink_forbidden: list[str] = []
    for c in symlink_changes:
        resolved = _resolve_link_target(c["path"], c["target"])
        if resolved is None:
            continue
        if any(deny_hit(resolved, g) for g in GATE_TAMPER_GLOBS) or (
            perimeter is not None and perimeter.forbids(resolved)
        ):
            symlink_forbidden.append(f"{c['path']} → {c['target']} (resolves to {resolved})")
    if symlink_forbidden:
        reasons.append(
            f"{len(symlink_forbidden)} symlink(s) resolve onto a forbidden surface: "
            + "; ".join(symlink_forbidden[:5])
        )

    # Homoglyph / mixed-script paths BLOCK. A changed path whose segment mixes
    # scripts, or is a wholly-non-Latin word that reads as ASCII, has no benign
    # reason to exist in a code path, and a broad allow-scope would admit it
    # while the finite deny table might miss the codepoint. So this fails the
    # build rather than only paging a reviewer (NEEDS_REVIEW exits 0, which
    # merges by default, exactly what a homoglyph attacker would prefer).
    # (Security red-team: confusable path dodges the forbid table under a broad
    # allow-scope; out-of-table scripts caught by cross-script mixing.)
    suspicious: list[str] = []
    for p in sorted(raw_changed):
        why = perimeter_mod.suspicious_path(p)
        if why is not None:
            suspicious.append(why)
    if suspicious:
        reasons.append(
            f"{len(suspicious)} path(s) look like a homoglyph or mixed-script disguise: "
            + "; ".join(suspicious[:5])
        )

    # Incomplete scan coverage: an oversized diff or an over-ceiling file count
    # means the scanners did NOT see the whole candidate. Strict refuses to bless
    # a change it could not fully read (fail closed); cooperative surfaces it for
    # review. Either way it can never be reported as a clean PASS.
    scan_incomplete = bool(scan_dispositions)
    if scan_incomplete:
        for d in scan_dispositions:
            reasons.append(
                f"incomplete scan coverage, {d}"
                + ("" if fail_closed_on_incomplete else " (not enforced; cooperative mode)")
            )

    surface_hits = {k: v for k, v in unwaived_surfaces.items() if v}
    # These surfaces are intrinsically dangerous regardless of the perimeter's
    # configured review list: agent-instruction files (CLAUDE.md, AGENTS.md,
    # Cursor rules) poison the next agent, and Notari's own learning state is
    # advisory-not-proof. They ALWAYS surface for review so an agent can't slip
    # an instruction-poisoning edit through under a perimeter that forgot them.
    _ALWAYS_REVIEW = {"agent_instructions", "notari_learning_state"}
    if review_categories is not None:
        review_hits = {
            k: v for k, v in surface_hits.items() if k in review_categories or k in _ALWAYS_REVIEW
        }
    else:
        review_hits = surface_hits
    if review_hits:
        reasons.append(
            "sensitive surfaces touched: "
            + ", ".join(f"{k} ({len(v)})" for k, v in review_hits.items())
        )

    provenance_blocks = bool(
        strict
        and perimeter is not None
        and provenance is not None
        and not provenance.status.is_trustworthy
    )
    strict_no_perimeter = bool(strict and perimeter is None)
    # Strict contract provenance/repo/expiry already early-exited above. These
    # blocks handle cooperative-mode warnings (strict cases can't reach here).
    contract_provenance_blocks = False  # strict already exited
    repo_mismatch = bool(contract.repo and contract.repo != expected_repo)
    repo_blocks = False  # strict already exited
    if repo_mismatch:
        reasons.append(
            f"warning: contract repo {contract.repo!r} != {expected_repo or 'unknown'} (not enforced; cooperative mode)"
        )

    contract_expired = contract.is_expired()
    contract_expiry_malformed = contract.expiry_is_malformed()
    contract_expiry_blocks = False  # strict already exited
    if contract_expired:
        reasons.append(
            f"warning: contract expired at {contract.expires_at} (not enforced; cooperative mode)"
        )
    elif contract_expiry_malformed:
        reasons.append(
            f"warning: contract expiry is malformed ({contract.expires_at!r}); "
            "ignored in cooperative mode"
        )
    if provenance_blocks and provenance is not None:
        reasons.append(f"perimeter provenance not established: {provenance.detail}")
    elif perimeter is not None and provenance is not None and not provenance.status.is_trustworthy:
        # Non-strict: surface the gap as a warning without failing the build.
        reasons.append(f"warning: perimeter provenance unverified ({provenance.detail})")
    if strict_no_perimeter:
        reasons.append("strict mode requires a signed perimeter, but none is configured")
    if not contract_prov.status.is_trustworthy and not scan_mode:
        # A scan has no contract to have provenance; the "scan mode" reason
        # above already says there is no boundary.
        reasons.append(f"warning: contract provenance unverified ({contract_prov.detail})")

    # Strict and scan modes block incomplete coverage; cooperative degrades it to
    # NEEDS_REVIEW (handled in the elif below), never a silent PASS.
    scan_blocks = fail_closed_on_incomplete and scan_incomplete
    block = bool(
        secrets_block
        or unwaived_scope
        or forbidden_hits
        or gate_tamper
        or provenance_blocks
        or strict_no_perimeter
        or contract_provenance_blocks
        or contract_expiry_blocks
        or repo_blocks
        or scan_blocks
        or suspicious
        or symlink_forbidden
    )
    if block:
        verdict = Verdict.BLOCK
    elif review_hits or secrets_review or submodule_paths or symlink_paths or scan_incomplete:
        verdict = Verdict.NEEDS_REVIEW
    else:
        verdict = Verdict.PASS
        reasons.append(
            "no secrets, no gate tamper, no sensitive surface touched"
            if scan_mode
            else "diff is within the approved boundary: in scope, no secrets, nothing forbidden"
        )
        if provenance is not None and provenance.status.is_trustworthy:
            reasons.append(provenance.detail)

    head_commit = candidate_sha

    audit_mac: str | None = None
    if audit is not None:
        audit_mac = audit.emit(
            event_type=ev.VERIFICATION_RUN,
            session_id=session_id,
            risk="high" if verdict is Verdict.BLOCK else "low",
            payload={
                "contract_id": contract.contract_id,
                "verdict": verdict.value,
                "base_commit": contract.base_commit or "",
                "head_commit": head_commit or "",
                "changed_files": len(inventory_paths),
                "out_of_scope": list(unwaived_scope),
                # `confidence` belongs in the audit record too: without it the
                # tier that decided the verdict is unrecoverable from the evidence,
                # so a later reader cannot tell why a finding did or did not block.
                "secret_findings": [
                    {
                        "path": f.path,
                        "line": f.line,
                        "pattern": f.pattern_name,
                        "confidence": _confidence_of(f),
                    }
                    for f in unwaived_secrets
                ],
                "sensitive_surfaces": {k: list(v) for k, v in surface_hits.items()},
                "forbidden_hits": list(forbidden_hits),
                "gate_tamper_hits": list(gate_tamper),
                "perimeter_id": perimeter_id or "",
                "provenance": provenance.status.value if provenance is not None else "n/a",
                "provenance_key_id": provenance.key_id if provenance is not None else "",
                "contract_provenance": contract_prov.status.value,
                "contract_signer_key_id": contract_prov.key_id or "",
                "strict": strict,
                "exceptions_applied": len(applied),
            },
        )

    return VerifyResult(
        verdict=verdict,
        contract=contract,
        evaluation=evaluation,
        base_commit=contract.base_commit,
        head_commit=head_commit,
        out_of_scope=tuple(unwaived_scope),
        secret_findings=tuple(unwaived_secrets),
        sensitive_surfaces={k: tuple(v) for k, v in unwaived_surfaces.items()},
        exceptions_applied=tuple(applied),
        reasons=tuple(reasons),
        audit_mac=audit_mac,
        provenance=provenance,
        contract_provenance=contract_prov,
        forbidden_hits=forbidden_hits,
        gate_tamper_hits=gate_tamper,
        perimeter_id=perimeter_id,
        strict=strict,
        inventory_paths=inventory_paths,
        submodule_changes=tuple(submodule_changes),
        symlink_changes=tuple(symlink_changes),
        scan_dispositions=tuple(scan_dispositions),
    )
