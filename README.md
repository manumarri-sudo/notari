<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/manumarri-sudo/notari/main/docs/assets/notari-mark-dark.svg">
  <img src="https://raw.githubusercontent.com/manumarri-sudo/notari/main/docs/assets/notari-mark.svg" alt="Notari logo" width="38">
</picture>

# Notari blocks AI edits to files you didn’t approve

Choose the files your coding agent can change. When you make Notari’s check
required on GitHub, edits outside those files can block the pull request from
merging.

In the [banner demo](https://github.com/manumarri-sudo/notari-signed-pr-demo/pull/1),
the task allowed edits under `src/ui/**`. The pull request also added
`notes/demo.txt`, so Notari blocked it. The same PR passed after the extra
file was removed.

## Quick start

With [uv](https://docs.astral.sh/uv/getting-started/installation/) on macOS or
Linux, run this from a feature branch with a committed change. The command
fetches Notari if needed. Replace `main` with your PR’s target branch if it
differs.

```bash
uvx notari scan --base main --no-passport
```

The unsigned local scan flags secret patterns and changes to sensitive files
in the committed diff. Expect `PASS` when the scan finds nothing to flag.
[See the scan results](#try-the-scan) or
[set up the required GitHub check](https://github.com/manumarri-sudo/notari/blob/main/docs/QUICKSTART.md#set-up-github-in-one-command)
to enforce the approved file scope before merge. Use your tests and code
reviews to check that the change works.

Notari sends no telemetry by default. If you want to share counts of completed
actions, run `uvx notari usage on --cohort external`. See what is shared or how
to turn it off in the [usage reporting guide](https://github.com/manumarri-sudo/notari/blob/main/docs/USAGE-REPORTING.md).

[Watch the 17-second demo](https://manumarri-sudo.github.io/notari/github-pull-request-scope-demo/)
or [try the signed check in a temporary repo](https://manumarri-sudo.github.io/notari/try-notari/)
with no GitHub login.
If you try it on a PR in your own repo, [share your pilot
result](https://github.com/manumarri-sudo/notari/issues/new?template=notari-pilot.yml).

Read the guides to [AI coding agent governance on GitHub](https://manumarri-sudo.github.io/notari/ai-coding-agent-governance/)
and [GitHub change management evidence for SOC 2](https://manumarri-sudo.github.io/notari/soc-2-github-evidence/).

Notari is open-source alpha software for cooperative PR workflows. The
[known limitations](https://github.com/manumarri-sudo/notari#known-limitations)
explain what the scan can miss and what trust the signing environment requires.

[![PyPI](https://img.shields.io/pypi/v/notari.svg)](https://pypi.org/project/notari/)
[![CI](https://github.com/manumarri-sudo/notari/actions/workflows/ci.yml/badge.svg)](https://github.com/manumarri-sudo/notari/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/manumarri-sudo/notari/blob/main/LICENSE)

## Signed change control

Run `notari init` to generate keys, sign an initial perimeter, and write a
workflow. Use `notari guard` to set standing boundaries, then use `notari begin`
to sign a task and its allowed paths. Run `notari verify --strict` to check the
change against the signed task with a trusted approver public key.

Configure a gate signing key to produce a signed Change Passport. To verify the
passport for a specific pull request, run `notari verify-passport` with the
trusted gate public key and `--head-sha` set to the expected PR head. Strict
mode requires the contract to expire within 30 days and, in CI, rejects a
contract older than the one on the target branch.

The [signed quickstart](https://github.com/manumarri-sudo/notari/blob/main/docs/QUICKSTART.md#install)
walks through the key setup and how to make the GitHub check required.
Before an agent edits, give it the task and allowed paths with `notari agent-brief`.
The [Notari change control skill](https://github.com/manumarri-sudo/notari/blob/main/skills/notari-change-control/SKILL.md)
shows an agent how to read the scope, check its changes, and handle a finding.

## Try the scan

The scan flags workflow edits and checks added lines against
26 vendor-format secret patterns. It also flags tests, CI, lockfiles, Git
configuration, and agent instructions for review.
The report shows the merge base and head commits it scanned.

| Result | What it means | Exit |
| --- | --- | --- |
| PASS | The scan found no matching checks to flag. | 0 |
| NEEDS_REVIEW | A change needs inspection, such as a lockfile, test, or low-confidence credential pattern. | 0 |
| BLOCK | The scan found a blocking change or could not complete its coverage. | 1 |
| Error | The command could not produce a verdict. | 2 |

The scan compares commits. Commit the changes you want included. To save the
unsigned JSON and Markdown evidence in `.notari/` and see the findings and
suggested fixes, run both commands through `uvx`.

```bash
uvx notari scan --base main
uvx notari explain
```

If Notari helps you review a PR, [star it on GitHub](https://github.com/manumarri-sudo/notari).
You can share what you tried or where you got stuck in the [issue tracker](https://github.com/manumarri-sudo/notari/issues).

## Add it to GitHub

Copy the [scan workflow](https://github.com/manumarri-sudo/notari/blob/main/docs/scan-workflow.yml) into
`.github/workflows/notari-scan.yml` on your default branch. It fetches the
candidate commit for inspection and posts `notari/scan` to the PR head.
Open **Details** on the status to see the findings in GitHub Actions.
Follow the [GitHub setup in the quickstart](https://github.com/manumarri-sudo/notari/blob/main/docs/QUICKSTART.md#github-actions)
to verify the status and set it as required. Repositories with GitHub Actions
event restrictions may need a workflow-specific policy.

## Export GitHub pull request audit evidence

Use `notari audit pr-pack` to collect signed Change Passports for merged PRs
from one GitHub repository into one ZIP, with a report showing verified coverage
and gaps. If a SOC 2 reviewer samples a code change, the pack can show the
scope Notari checked, the exact commit, and the signed verdict. Pair it with PR
approvals, CI results, and deployment records when the reviewer asks for them.

[Set up the audit pack](https://github.com/manumarri-sudo/notari/blob/main/docs/PR-AUDIT-PACK.md)
or [use the agent skill](https://github.com/manumarri-sudo/notari/blob/main/skills/notari-pr-audit/SKILL.md).

## Local hooks and audit

The optional Claude Code and Cursor hooks inspect supported tool requests
before execution. They can ask for approval or block a request and record the
decision. They are advisory: quoting, aliases, SQL clients (`psql -c "DROP
TABLE ..."`) and downloads onto the hook's own settings file are not caught.
Use `notari doctor` to check your setup, `notari audit show` to inspect
recorded decisions, and `notari audit verify` to check the local audit chain.
The chain key lives in `~/.notari/key`, readable by the user the agent runs
as, so the log is not evidence against that agent.

The [security model](https://github.com/manumarri-sudo/notari/blob/main/docs/SECURITY-MODEL.md)
describes rule coverage, key placement, and local-hook limits. A scan PASS describes the checks applied to
the Git change. Human review remains necessary for the behavior of the code.
Keep private keys separate from an agent's working environment.

## Known limitations

These were confirmed by an external audit (2026-11-10) and are not fixed:

- A commit status can be posted by any workflow with `statuses: write`, so a
  same-repository workflow can overwrite `notari/scan` or
  `notari/change-control`. Require the workflow through an org ruleset.
- A signed contract can be reused by a different PR in the same repository
  until it expires (at most 30 days in strict mode), unless the contract on
  the target branch is newer.
- `notari init` writes the approver private key into `.notari/keys/` in the
  working tree, where an agent running as the same user can read it and sign
  its own contract. Move it off the machine as `notari init` instructs.
- The scan matches 26 regexes. It has no pattern for GitLab, npm or PyPI
  tokens (in a `name = value` line they are rated NEEDS_REVIEW at most), and
  it does not decode split, base64, hex or compressed secrets, or BOM-less
  UTF-16 files.
- CODEOWNERS, Dependabot configuration, `requirements.txt`, `Makefile`, and
  `Dockerfile` fall outside the scan's default file-category checks.
- The gate job installs Notari's dependencies by version range, not by hash,
  while it holds the gate signing key.
- Test files are not a review surface in the default perimeter, so a weakened
  test passes strict mode when it is in scope.

## Releases and security

The package is available on [PyPI](https://pypi.org/project/notari/) through
Trusted Publishing. GitHub builds publish provenance attestations. The
[security policy](https://github.com/manumarri-sudo/notari/blob/main/SECURITY.md)
explains how to report a vulnerability privately,
and the [changelog](https://github.com/manumarri-sudo/notari/blob/main/CHANGELOG.md) records fixes and limitations.

See [contributing](https://github.com/manumarri-sudo/notari/blob/main/CONTRIBUTING.md) for development and
[testing](https://github.com/manumarri-sudo/notari/blob/main/docs/TESTING.md) for verification.
The code is available under the [MIT license](https://github.com/manumarri-sudo/notari/blob/main/LICENSE).
