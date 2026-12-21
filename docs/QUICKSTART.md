# Notari Quickstart

Start with the local scan to see which committed changes Notari flags. The signed
boundary below is optional.

## 0. Try the scan

On macOS or Linux, with [uv installed](https://docs.astral.sh/uv/getting-started/installation/),
run this in a Git repository on a branch with a committed change:

```bash
uvx notari scan --base main --no-passport
```

Replace `main` if your change targets a different branch. If you omit `--base`
on a branch that tracks its own pushed copy, Notari tries the default branch.
The report shows the merge base and head it actually scanned. Staged, unstaged
and untracked files are outside this comparison. PASS and NEEDS_REVIEW exit 0, BLOCK
exits 1, and a scan error exits 2. To save unsigned JSON and Markdown evidence
in `.notari/` and explain the result, use the same `uvx` invocation for both commands.

```bash
uvx notari scan --base main
uvx notari explain
```

A scan PASS means the enabled checks found nothing to flag. Human approval
of a change is a separate decision.

## GitHub Actions

1. Copy [the scan workflow](scan-workflow.yml) into
   `.github/workflows/notari-scan.yml` on the default branch. Adjust its branch
   filter if pull requests target a branch other than `main`.
2. Open a test PR and verify that GitHub posts `notari/scan` on the head commit.
   Open **Details** on that status to see the findings in the Actions run.
   Then make that status required in a ruleset or branch protection.
3. Try a disposable PR that edits a workflow. Expect a BLOCK and confirm
   GitHub refuses the merge while the status is required.

GitHub can restrict the `pull_request_target` event on public repositories.
If policy blocks the event, review your [Actions event policy](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target#default-policy-for-pull_request_target)
and scope any allowance to this workflow. It checks out the trusted base and
fetches the PR commit as Git data. Keep steps that build or execute candidate
code in a separate workflow.

The rest of this guide is the signed boundary: a human states, under a signature
the agent cannot forge, which paths the agent may touch, and CI verifies each PR
against it.

## Set up GitHub in one command

Run this as a GitHub repo admin from a clean clone on the default branch, with
`uv` and GitHub CLI installed and `gh auth login` completed.

```bash
uvx notari setup-github
```

The command previews the policy, asks before publishing, then sets up the
signed check and audit workflows, GitHub credentials and required
`notari/change-control` rule. If the default branch already has protection,
land the prepared setup files through your normal PR process, update the default
branch locally and rerun from the same clone. Use a merge commit if you want
the prepared local commit to fast-forward after the PR merges.

If GitHub's default public-repo policy blocks the workflow, use
`uvx notari setup-github --allow-public-workflow` to add an allowance scoped to
this signed workflow, its event and your GitHub account. Public teams can
configure further trusted actors in GitHub's Actions event policy. For an
existing Notari setup, use the manual instructions below.

Move `.notari/keys/approver.pem` to a trusted location outside the agent's
environment, then sign the task on its branch, commit the contract and open the PR.

```bash
uvx notari begin "Change the welcome banner" \
  --scope "src/ui/banner.txt" --key /path/to/approver.pem \
  --expires-in 7 --repo owner/name
git add .notari/contract.json .notari/contract.sig
git commit -m "Approve the banner task"
```

To omit an inferred standing restriction, use the exact
`--skip-detected-forbid` pattern during setup. The command shows the selected
policy before publishing.

## Install

```bash
pipx install notari      # installs the `notari` command
notari --version
```

## 1. Set up the boundary (about 2 minutes)

`notari init` generates an approver keypair and a gate keypair, signs a
secure-by-default perimeter, writes the **secure** GitHub workflow
(`pull_request_target`, SHA-pinned, PR checked out into a data-only directory),
and gitignores your private keys. It finishes by printing your posture and the
exact steps left to make the boundary real.

Before first setup, `notari init --dry-run` can show the proposed
standing policy without writing files. Check the suggested rules against the
work your team actually approves. If the preview lists `src/billing/**` and you
want signed tasks to cover billing edits, select that exact rule at setup.

```bash
cd your-repo
notari init --dry-run
notari init --skip-detected-forbid "src/billing/**"
```

Run `notari init` on its own to keep the proposed defaults. Repeat
`--skip-detected-forbid` for each exact rule you choose to omit, and add
`--dry-run` to preview that selection before signing. The new signed policy
keeps the other detected rules and the built-in gate protections. Use
narrow, signed task scopes for the billing work itself. On 0.7.0, use
`notari init --forbid <glob>` with the complete set of project paths you want
to forbid at setup.

## 2. Declare what agents may never touch

```bash
notari guard \
  --key .notari/keys/approver.pem \
  --forbid ".github/workflows/**" \
  --forbid "migrations/**" \
  --forbid ".notari/keys/**"
```

Forbidden paths **BLOCK** unconditionally, even a signed contract cannot widen
past them. This is your outer perimeter. (`--key` is the approver private key
`notari init` generated; it re-signs the perimeter so the change is trusted.)
When supplying path flags to `notari guard`, include the complete intended
standing policy. A repository owner can also review the existing perimeter as
a separate policy change and use `notari guard --key` to sign that policy.

## 3. Commit the boundary, THEN sign a scoped task (about 1 minute)

Order matters here, once: `notari begin` freezes the current HEAD as the
contract's *base*, and `notari verify` later judges everything after that
point. Any setup file still uncommitted when you run `begin` (the perimeter,
the `.gitignore` entries the key commands wrote) rides inside the task's diff
and muddies your first verdict, so land the boundary first (`begin` warns you
if you forget):

```bash
git add .gitignore .github/workflows/notari-change-control.yml \
  .notari/perimeter.json .notari/perimeter.sig .notari/approvers/human.pub
git commit -m "notari: signed boundary and workflow"

notari begin "add rate limiting to the API" \
  --scope "src/api/**" \
  --key .notari/keys/approver.pem \
  --expires-in 7 \
  --repo owner/name

git add .notari/contract.json .notari/contract.sig
git commit -m "notari: open task contract"
```

For the GitHub workflow, put these two setup commits on the PR's target branch
before opening the test PR. The example uses `main` as the target.

`--repo` binds the contract to one repository so it cannot be replayed elsewhere, and
it is required for `--strict` to accept the contract, so include it now even though the
local demo below runs in cooperative mode. In CI the repo is filled in automatically
from `$GITHUB_REPOSITORY`.

Pass `--key` so the contract is **signed**: an unsigned contract cannot establish
provenance under `notari verify --strict` (the CI default), so the boundary wouldn't
actually enforce. `--expires-in` takes a number of days; after it lapses,
`notari verify --strict` BLOCKs. Strict mode also BLOCKs a contract with no
`--expires-in` or one longer than 30 days, and, when CI supplies the PR base
(`NOTARI_BASE_SHA`), a contract older than the one already on the target branch.
A signed contract can still be reused by another PR in the same repository until
it expires. In
CI the repo is bound automatically from `$GITHUB_REPOSITORY`; locally pass `--repo
owner/name`. (The contract commit itself lands after the base by design; verify
exempts it because its integrity is protected by the approver signature, which
the agent cannot forge.)

## 4. Watch a good change PASS

```bash
git switch -c notari-demo
mkdir -p src/api
echo "rate_limit = 100" >> src/api/limits.py
git add src/api/limits.py && git commit -m "in-scope change"
notari verify
```

You get a green **PASS**: "diff is within the approved boundary: in scope, no
secrets, nothing forbidden," against the task you signed. The verdict itself is unsigned unless you supply a
separate gate signing key.

> **Local vs. CI, one honest distinction:** the `notari verify` you just ran is
> *cooperative* mode, which is advisory because the trust root sits on this machine
> where the agent could reach it. The enforced boundary is `notari verify --strict`
> running in CI, where the approver public key lives as a repository secret
> (`NOTARI_APPROVER_PUBKEYS`) that a pull request cannot edit. Strict mode ignores the
> committed `.notari/approvers/*.pub` for exactly that reason, so run strict in CI, not
> from the checkout you are demonstrating in.

## 5. Watch a bad change get blocked

```bash
git switch -c notari-demo-blocked
echo "A change outside src/api" > notari-demo-notes.txt
git add notari-demo-notes.txt && git commit -m "out-of-scope change"
notari verify
```

You get a **BLOCK** with a Change Passport that identifies the out-of-scope file.
Keep this commit on its demo branch so you can still open the passing PR from
`notari-demo`.

## 6. Explain the failure and fix it with your agent

```bash
notari explain
notari explain --fix-prompt
```

`notari explain` turns the passport into plain English: per finding, what's wrong,
the exact `git` command to undo it, and what Notari does *not* prove (it checks the
boundary, not whether the code is correct). `--fix-prompt` emits a compact prompt
you paste into Claude Code, Codex, Cursor, or another coding agent, it tells the
agent exactly what to revert, split, or ask approval for, without dumping the full
passport into context. (`--format html` writes a click-to-copy page for a
non-technical reviewer.)

Explain shows a credential finding's file and line when it can match the file
against the local Git diff and the filename is safe to display. If you open a
passport without the corresponding commits, the finding still appears with
general guidance.

## 7. Brief the next agent before it starts

```bash
notari agent-brief
```

`notari agent-brief` renders the approved task, the allowed scope, the forbidden
paths, and the surfaces that trigger human review, compact enough to paste at the
top of an agent session. Handing it over before work starts is cheaper than
explaining a BLOCK afterwards. **This is local by default, no code, diffs,
prompts, or secret values ever leave your machine.**

## 8. Ask what is still missing for a *real* boundary

```bash
notari status
```

Notari is honest here. A key sitting on the same laptop the agent runs on is **not**
a boundary, the agent runs as you and can read it. `notari status` reports:

- 🔴 **unconfigured**: no signed perimeter yet
- 🟡 **cooperative**: honest review automation, but the trust root is still
  reachable by the agent (a local/committed key)
- 🟢 **configured for strict CI**: the local checks found a trusted perimeter,
  an approver key in the environment, and a pinned workflow. Confirm the
  secrets and required status check in GitHub.

Set the gate signing key and the two public keys in GitHub. Run these commands
with GitHub CLI authenticated from a clone of the target repo.

```bash
gh secret set NOTARI_GATE_KEY < .notari/keys/gate.pem
gh secret set NOTARI_APPROVER_PUBKEYS < .notari/keys/approver.pub
gh variable set NOTARI_GATE_PUBKEYS < .notari/keys/gate.pub
```

Keep the approver private key in a trusted location outside the agent's
environment so you can sign future contracts. Keep the gate private key in
GitHub Secrets and remove its local copy after setup. Never stage either key.

Push the two setup commits to the target branch and open a PR from `notari-demo`.
Confirm that GitHub posts a passing `notari/change-control` status on the PR
head, then require that status on the target branch. For the blocked case,
open a separate PR from `notari-demo-blocked` and check that the required status
prevents the merge.

Keep your peer review and application tests required alongside the scope check.
For a task that changes a label, test any behavior the task must preserve, such
as a delivery estimate or a fee. Run those tests in the ordinary application
CI workflow. The signed Notari workflow inspects the candidate as data.

From the passing Actions run, download the artifact named
`notari-change-passport-<job>-<attempt>` and extract `passport.json`. A reviewer
can verify it with the gate public key obtained from the repository owner and
the PR head SHA reported by GitHub.

```bash
notari verify-passport path/to/passport.json --gate-key path/to/trusted-gate.pub \
  --head-sha "$(gh pr view notari-demo --json headRefOid --jq .headRefOid)"
```

## 9. Confirm your environment

```bash
notari doctor
```

Checks the local Python and Notari installation, config, Claude Code hook, audit
key and audit chain. Use `notari status` to check the workflow configuration and
GitHub to confirm which checks are required to merge.

---

**Next:** read [`SECURITY-MODEL.md`](SECURITY-MODEL.md) for the threat model and the
control/data separation, and [`PRODUCT.md`](PRODUCT.md) for what stays free forever
versus what the paid team tiers add.
