---
name: notari-pr-audit
description: Export GitHub pull request audit evidence, collect signed Notari Change Passports for merged PRs, and report coverage gaps for change management reviews.
---

# Export GitHub pull request audit evidence

Use this skill on a GitHub.com repository that has enabled signed Notari change
control. Obtain the repository, inclusive start date, exclusive end date and
trusted gate public keys from the repo owner. Dates use UTC. Use a Notari build
that provides `notari audit pr-pack` and a repository-scoped read credential for
Actions, pull requests and commit statuses.

```bash
notari audit pr-pack --repo owner/repo \
  --since 2026-10-01 --until 2026-11-01 \
  --gate-key /path/to/trusted-gate.pub \
  --output notari-pr-audit-pack.zip
```

Read `manifest.json` in the ZIP and report the counts for merged PRs, verified
passports and gaps. Use the original passports for the signed task boundary
verdicts and GitHub review records for reviewer approvals. Preserve every gap
in the report and keep the ZIP in the team's evidence store.

For scheduled runs, key rotation and evidence interpretation, see the
[GitHub audit evidence guide](https://github.com/manumarri-sudo/notari/blob/main/docs/PR-AUDIT-PACK.md).
