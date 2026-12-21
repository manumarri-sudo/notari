# Opt-in usage reporting

Notari can report completed actions if you opt in. Usage sharing starts off,
and the older `notari telemetry` setting does not enable it. These counts
measure activity after installation. PyPI tracks package downloads separately.

## Choose whether to share

If you're trying Notari as an outside user and want to share usage counts, run
this command.

```sh
uvx notari usage on --cohort external
```

Use `uvx notari usage status` to check your choice or `uvx notari usage off` to
stop sharing.

`usage on` saves your choice locally. With sharing enabled, a completed scan or
GitHub setup can send an event. An audit pack export can also send an event if
it contains at least one verified passport. The event includes a randomly
generated installation ID, the declared cohort, the action name, and a schema
version. Repository names, account names, file paths, code, audit pack contents,
and findings stay out of the payload. Delivery is best effort.

`usage on` uses Notari's hosted collector when you omit `--endpoint` and uses
`unclassified` when you leave out `--cohort`. `usage off` removes the local
configuration and stops new reports. The collector's retention policy governs
records it has already received.

## Maintainer and test runs

Set `NOTARI_USAGE_INTERNAL_TOKEN` through your secret manager for the Notari
maintainer profile, then run `uvx notari usage on --cohort internal`. The CLI
sends this credential only to the built-in collector for the internal cohort.
The hosted collector requires it before accepting internal events. Keep the
credential outside source control and test output.

Hosted events use a hash of the installation ID and a UTC day. The collector
keeps the records in private Vercel Blob storage and sets them to expire after
90 days. The project administrator reads aggregate counts through private
storage access.

## Self-host a collector

```sh
notari usage serve --database /path/to/private/usage.sqlite3
notari usage report --database /path/to/private/usage.sqlite3 --days 30
```

The collector listens on loopback only. For remote opt-ins, put it behind an
owner-controlled HTTPS reverse proxy with request rate limits and keep client
addresses and request bodies out of the proxy logs for this route. Participants
can select it with `uvx notari usage on --endpoint <your-collector-url> --cohort external`.
The server accepts events at `/v1/events`, and the report reads the database
locally.

For a local test, use `http://127.0.0.1:8765/v1/events` as the endpoint.

The local collector assigns a UTC day, stores a hash of the installation ID,
and prunes activity older than 90 UTC days when it writes an event or reads a
report. A repeated action on the same installation and day is counted once.
Reports count distinct installations by cohort and action. An installation
seen in conflicting cohorts in the retained history counts as unclassified.
One installation can perform multiple actions, so action columns can overlap.

Outside use is self-reported. A person may have multiple installations, and
the totals cover only installations that opt in.
