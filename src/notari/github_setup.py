"""Add the GitHub credentials and branch rule for signed Notari checks."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.parse import quote

from notari import attest
from notari.github_setup_api import GitHubSetupError, api, git_output, origin_slug, set_secret

WORKFLOW_PATH = ".github/workflows/notari-change-control.yml"
CHECK_CONTEXT = "notari/change-control"
_RULESET_NAME = "Notari change control"
_POLICY_NAME = "Notari signed change control"
_GATE_PUB = "NOTARI_GATE_PUBKEYS"
_APPROVER = "NOTARI_APPROVER_PUBKEYS"
_GATE = "NOTARI_GATE_KEY"
_NAMES = {_GATE_PUB, _APPROVER, _GATE}


def _digest(value: bytes) -> str:
    return sha256(value.strip()).hexdigest()


@dataclass(frozen=True)
class GitHubSetup:
    repo: str
    branch: str
    head_sha: str
    default_protected: bool
    is_public: bool
    repo_id: int
    actor_id: int
    receipt_path: Path

    @classmethod
    def discover(cls, root: Path) -> GitHubSetup:
        slug = origin_slug(root)
        repo = api(f"repos/{slug}")
        if repo["full_name"].lower() != slug:
            raise GitHubSetupError("The origin is a redirect. Update it to the current GitHub URL.")
        if repo.get("archived") or repo.get("disabled"):
            raise GitHubSetupError("GitHub setup requires an active repository.")
        if repo.get("permissions", {}).get("admin") is not True:
            raise GitHubSetupError("Use GitHub CLI as an administrator of this repository.")
        branch = repo["default_branch"]
        ref = api(f"repos/{slug}/branches/{quote(branch, safe='')}", allow_missing=True)
        if not ref:
            raise GitHubSetupError("Push an initial commit to the GitHub default branch first.")
        head = ref["commit"]["sha"]
        if ref["name"] != branch or not re.fullmatch(r"[0-9a-f]{40}", head):
            raise GitHubSetupError("GitHub did not return the exact default branch.")
        user = api("user")
        receipt = root / git_output(root, "rev-parse", "--git-path", "notari-github-setup.json")
        return cls(
            repo["full_name"],
            branch,
            head,
            ref["protected"],
            not repo["private"],
            repo["id"],
            user["id"],
            receipt,
        )

    def _api(self, path: str, **kwargs: Any) -> Any:
        return api(f"repos/{self.repo}/{path}", **kwargs)

    def _read_receipt(self) -> dict[str, Any] | None:
        if not self.receipt_path.exists():
            return None
        try:
            receipt: dict[str, Any] = json.loads(self.receipt_path.read_text(encoding="utf-8"))
            if (
                (receipt["repo_id"], receipt["branch"], receipt["actor_id"])
                != (self.repo_id, self.branch, self.actor_id)
                or not isinstance(receipt["attempted"], list)
                or any(name not in _NAMES for name in receipt["attempted"])
                or any(
                    not re.fullmatch(r"[0-9a-f]{64}", receipt[key]) for key in ("gate", "approver")
                )
            ):
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError, UnicodeError):
            raise GitHubSetupError("The local GitHub setup receipt could not be trusted.") from None
        return receipt

    def _write_receipt(self, receipt: dict[str, Any]) -> None:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self.receipt_path.parent,
            prefix=".notari-github-setup-",
            delete=False,
        ) as temporary:
            path = Path(temporary.name)
            try:
                json.dump(receipt, temporary)
                temporary.close()
                path.replace(self.receipt_path)
            finally:
                path.unlink(missing_ok=True)

    def _credential_state(self, receipt: dict[str, Any] | None) -> set[str]:
        secret_names = {
            item["name"]
            for page in self._api("actions/secrets", paginate=True)
            for item in page["secrets"]
        }
        variable = self._api(f"actions/variables/{_GATE_PUB}", allow_missing=True)
        present = secret_names & {_APPROVER, _GATE}
        if variable is not None:
            present.add(_GATE_PUB)
        if present and (
            receipt is None
            or variable is None
            or _digest(variable["value"].encode()) != receipt["gate"]
            or not present.issubset(receipt["attempted"])
        ):
            raise GitHubSetupError(
                "Existing Notari GitHub credentials do not match this setup receipt. "
                "Have the repository owner review them before proceeding."
            )
        return present

    def _ruleset(self) -> dict[str, Any]:
        app = api("apps/github-actions")
        if app["slug"] != "github-actions" or not isinstance(app["id"], int):
            raise GitHubSetupError("GitHub did not identify the GitHub Actions app.")
        return {
            "name": _RULESET_NAME,
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": [f"refs/heads/{self.branch}"], "exclude": []}},
            "bypass_actors": [],
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks_policy": True,
                        "do_not_enforce_on_create": False,
                        "required_status_checks": [
                            {"context": CHECK_CONTEXT, "integration_id": app["id"]}
                        ],
                    },
                },
            ],
        }

    def _existing_ruleset(self, expected: dict[str, Any]) -> bool:
        matches = [
            item["id"]
            for page in self._api("rulesets?includes_parents=false", paginate=True)
            for item in page
            if item["name"] == _RULESET_NAME
        ]
        if not matches:
            return False
        if len(matches) != 1:
            raise GitHubSetupError("More than one Notari ruleset exists. Review GitHub rulesets.")
        actual = self._api(f"rulesets/{matches[0]}")
        self._check_ruleset(actual, expected)
        return True

    @staticmethod
    def _check_ruleset(actual: dict[str, Any], expected: dict[str, Any]) -> None:
        if any(actual.get(key) != expected[key] for key in expected if key != "rules") or {
            rule["type"]: rule.get("parameters", {}) for rule in actual["rules"]
        } != {rule["type"]: rule.get("parameters", {}) for rule in expected["rules"]}:
            raise GitHubSetupError("Existing Notari ruleset differs. Review it in GitHub settings.")

    def _public_policy(self) -> dict[str, Any]:
        return {
            "name": _POLICY_NAME,
            "enforcement": "active",
            "conditions": {"workflow_path": {"include": [WORKFLOW_PATH], "exclude": []}},
            "rules": [
                {
                    "type": "restrict_action_events",
                    "parameters": {"allowed_events": ["pull_request_target"]},
                },
                {
                    "type": "restrict_actions_actors",
                    "parameters": {"allowed_actors": [{"type": "User", "id": self.actor_id}]},
                },
            ],
        }

    def _existing_public_policy(self) -> bool:
        policies = [
            item
            for page in self._api("actions/policies", paginate=True)
            for item in page["policies"]
            if item["enforcement"] == "active"
        ]
        if not policies:
            return False
        if len(policies) != 1 or policies[0]["source_type"] != "Repository":
            raise GitHubSetupError(
                "Review existing Actions policies before enabling this workflow."
            )
        active = self._api(f"actions/policies/{policies[0]['id']}")
        expected = self._public_policy()
        if active["conditions"] != expected["conditions"] or {
            rule["type"]: rule["parameters"] for rule in active["rules"]
        } != {rule["type"]: rule["parameters"] for rule in expected["rules"]}:
            raise GitHubSetupError(
                "Review existing Actions policies before enabling this workflow."
            )
        return True

    def preflight(self, *, resume: bool = False, allow_public_workflow: bool = False) -> None:
        receipt = self._read_receipt()
        if receipt is not None and not resume:
            raise GitHubSetupError(
                "A prior GitHub setup is recorded. Rerun from its original setup clone."
            )
        actions = self._api("actions/permissions")
        if not actions["enabled"]:
            raise GitHubSetupError("Enable GitHub Actions for this repository before setup.")
        if actions.get("allowed_actions") != "all":
            raise GitHubSetupError("This repository restricts Actions. Use the manual setup guide.")
        self._credential_state(receipt)
        self._existing_ruleset(self._ruleset())
        if self.is_public and not self._existing_public_policy() and not allow_public_workflow:
            raise GitHubSetupError(
                "GitHub blocks the signed workflow by default on public repositories. "
                "Use --allow-public-workflow to allow this workflow for your GitHub login."
            )

    def configure_credentials(
        self, gate_private: Path, gate_public: Path, approver_public: Path, *, resume: bool = False
    ) -> None:
        gate_bytes = gate_public.read_bytes()
        approver_bytes = approver_public.read_bytes()
        gate_key = attest.load_public_key(gate_bytes.decode())
        attest.load_public_key(approver_bytes.decode())
        identity = {
            "repo_id": self.repo_id,
            "branch": self.branch,
            "actor_id": self.actor_id,
            "gate": _digest(gate_bytes),
            "approver": _digest(approver_bytes),
        }
        receipt = self._read_receipt()
        if receipt is not None and (
            not resume or any(receipt[key] != value for key, value in identity.items())
        ):
            raise GitHubSetupError("The setup keys do not match the recorded GitHub setup.")
        present = self._credential_state(receipt)
        private_bytes = b""
        if _GATE not in present:
            private_bytes = gate_private.read_bytes()
            private_key = attest.load_private_key(private_bytes.decode())
            if private_key.public_key().public_bytes_raw() != gate_key.public_bytes_raw():
                raise GitHubSetupError("The gate keypair does not match.")
        if receipt is None:
            receipt = {**identity, "attempted": []}
        for name, value in (
            (_GATE_PUB, gate_bytes),
            (_APPROVER, approver_bytes),
            (_GATE, private_bytes),
        ):
            if name in self._credential_state(receipt):
                continue
            if name == _GATE and not value:
                raise GitHubSetupError("The GitHub gate secret changed during setup. Review it.")
            if name not in receipt["attempted"]:
                receipt["attempted"].append(name)
                self._write_receipt(receipt)
            if name == _GATE_PUB:
                self._api(
                    "actions/variables",
                    method="POST",
                    payload={"name": name, "value": value.decode()},
                )
            else:
                set_secret(self.repo, name, value)
        if self._credential_state(receipt) != _NAMES:
            raise GitHubSetupError("GitHub has not confirmed all three Notari credentials. Retry.")

    def allow_public_workflow(self) -> None:
        if self.is_public and not self._existing_public_policy():
            self._api("actions/policies", method="POST", payload=self._public_policy())
            if not self._existing_public_policy():
                raise GitHubSetupError("GitHub did not confirm the scoped Actions policy.")

    def require_check(self) -> None:
        expected = self._ruleset()
        if not self._existing_ruleset(expected):
            created = self._api("rulesets", method="POST", payload=expected)
            self._check_ruleset(self._api(f"rulesets/{created['id']}"), expected)
