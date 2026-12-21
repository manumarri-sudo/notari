# Export GitHub pull request audit evidence

Use `notari audit pr-pack` to export signed GitHub change management evidence for
one repository and a UTC date range. The ZIP contains the original signed Change
Passports for covered merged pull requests, a coverage report and a
machine-readable manifest. Run it on demand or schedule it in GitHub Actions.

## Set up the GitHub workflow

1. Finish the [signed change-control setup](QUICKSTART.md#8-ask-what-is-still-missing-for-a-real-boundary) and
   confirm that a PR has a signed `notari-change-passport-*` Actions artifact
   and a `notari/change-control` status on its head commit.
2. Confirm that the `NOTARI_GATE_PUBKEYS` Actions variable holds the trusted
   gate public keys. Keep earlier keys there if they are still trusted and
   you need to verify passports from before a rotation. Separate public PEM
   blocks with a blank line. The export workflow installs Notari from PyPI.
3. Copy [the workflow](audit-pack-workflow.yml) to
   `.github/workflows/notari-audit-pack.yml` on the default branch. If you
   already have an audit workflow, update it to get the new checkbox. If the
   signed workflow lives at a path other than
   `.github/workflows/notari-change-control.yml`, add `--workflow` with its path
   to the export command in the template.
4. In **Actions → Notari PR audit pack**, choose **Run workflow** on the
   default branch. To include merges from the current UTC day, select
   **Include today's UTC merges** and leave `until` blank. For a custom range,
   the start date includes that day's merges and the end date excludes them.
   The Monday schedule and the default manual run cover the last 30 complete
   UTC days. A blank `since` starts 30 days ago in UTC.
5. From the workflow run, download `notari-pr-audit-pack-<attempt>.zip` under
   **Artifacts**. Keep a copy in your evidence store before the artifact
   expires. [GitHub artifact retention and downloads](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)

The workflow uses GitHub's repository token to read Actions, pull requests and
commit statuses, and needs only the gate public keys to verify the signatures.
[GitHub Actions token permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)

## Export from the CLI

With Notari 0.7.0 or later, set `GH_TOKEN` or `GITHUB_TOKEN`
to a credential scoped to the target repository with read access to Actions,
pull requests and commit statuses. Obtain the trusted gate public keys from the
repository owner. Repeat `--gate-key` for multiple PEM files.

```bash
notari audit pr-pack --repo owner/repo \
  --since 2026-10-01 --until 2026-11-01 \
  --gate-key /path/to/trusted-gate.pub \
  --output notari-pr-audit-pack.zip
```

To include today's UTC merges, use `--include-today` in place of `--until`.
Keep `--since` to set the first day. The manifest records tomorrow's UTC date
as the exclusive end of that export.

## Read the pack

- `README.md` links merged PRs to their original workflow runs and passports,
  and explains coverage gaps.
- `manifest.json` records the repository, date range and each PR's merge time
  and final head commit, along with the merge commit when GitHub provides it.
  A verified entry also includes the signing key ID, a SHA-256 digest of the
  passport and the link to its workflow run. `github_pr` records a GitHub
  association with the PR. `head_commit` records a match on the exact head,
  source branch and source repository when GitHub omits the PR association.
  The manifest and ZIP are unsigned snapshots. Each included passport carries
  its own signature.
- `passports/<PR number>/passport.json` holds the original signed document. The
  signature covers the repository, checked commit and Notari's task-boundary
  verdict. The PR number, merge time and workflow links in the pack come from
  GitHub. The export covers task-boundary checks, and GitHub remains the source
  for review approvals. Passports can contain task descriptions and file paths,
  so share the pack through the same channel you use for repository evidence.
  GitHub Actions artifacts are downloadable by signed-in users with repository
  read access. Use private repositories for audit evidence that contains
  private changes or approvals.

The exporter looks up the last `notari/change-control` status GitHub posted on
the final PR head by merge time, then checks the linked run, passport signature
and fingerprint. A record that cannot be verified appears as an evidence gap,
even when an older passport is available. A missing or expired artifact, a
source identity that cannot be matched, or a signature mismatch can all leave
gaps.

The exporter checks historical signatures for passports generated during the
PR's lifetime to GitHub's second-level timestamp precision. The standalone
`notari verify-passport` command also checks the contract's current expiry and
may reject an expired contract whose historical signature the exporter verified.

## SOC 2 evidence collection for code changes

Use the pack when your reviewer asks what scope was checked and what Notari
reported for a sampled PR. The signed passport records whether the task approval
itself was trusted. Pair the pack with GitHub review records and change tickets
when the request calls for those records.
