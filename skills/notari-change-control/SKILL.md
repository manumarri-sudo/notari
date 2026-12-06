---
name: notari-change-control
description: Keep AI coding agent changes within the approved task scope on GitHub pull requests. Use when reading a Notari task before editing, previewing a committed diff, or fixing an out-of-scope finding.
---

# Keep changes within the approved task

From the repository root, run `notari agent-brief` before editing. Read the
task, allowed paths, forbidden paths, and changes that require human review.
If the task is missing or needs a file outside the approved scope, ask the human
task owner to confirm or update the approval before touching that file. Keep the
task approval and the rules that enforce it under the owner's control.

When a committed candidate is available, `notari verify --no-open` previews its
diff against the task and writes a local Change Passport. Treat that result as
advisory. For enforcement, use the required GitHub Actions check running
`notari verify --strict` with trusted approver keys outside the pull request's
control.

Run `notari explain` to understand a finding, or `notari explain --fix-prompt`
to brief a coding agent. Use `--passport` to point either command at the report
for the commit under review. Keep the fix inside the approved scope, preserve
unrelated work, and check the new candidate again.

See the [signed quickstart](https://github.com/manumarri-sudo/notari/blob/main/docs/QUICKSTART.md#install)
and [required GitHub check setup](https://github.com/manumarri-sudo/notari/blob/main/docs/QUICKSTART.md#8-ask-what-is-still-missing-for-a-real-boundary).
