# Opt-in usage reporting

Notari can report completed actions to a collector you choose. Usage sharing
starts off, and the older `notari telemetry` setting does not enable it. This
measures use after installation. PyPI download counts come from PyPI's separate
artifact logs.

## Choose whether to share

Use an HTTPS collector you trust. Use `internal` for your own maintainer,
release, and test profiles, `external` for an outside installation that opts
in and declares itself, or the default `unclassified` when the affiliation
is unknown.

```sh
notari usage on --endpoint https://metrics.example.com/v1/events --cohort external
notari usage status
notari usage off
```

Enabling only saves the choice locally. Once enabled, a completed `notari scan`,
a completed `notari setup-github`, or an `audit pr-pack` export with at least one
verified passport can send one event. Notari sends a randomly generated
installation ID, the declared cohort, the action name, and a schema version.
It does not send repository or account names, file paths, code, audit
pack contents, or findings. Delivery is best effort. A collector outage does
not change a check's verdict or an export's result.

`notari usage off` removes the local configuration and stops new reports. The
collector's retention policy governs records it has already received.

## Run a collector and read counts

```sh
notari usage serve --database /path/to/private/usage.sqlite3
notari usage report --database /path/to/private/usage.sqlite3 --days 30
```

The collector listens on loopback only. For remote opt-ins, put it behind an
owner-controlled HTTPS reverse proxy that limits request rates and does not log
client addresses or bodies for this route. Share its `/v1/events` URL with people
who want to participate. The report reads the database locally.

For a local test, use `http://127.0.0.1:8765/v1/events` as the endpoint.

The collector assigns a UTC day, stores a hash of the installation ID, and
prunes activity older than 90 UTC days when writing events or reading a report.
A repeated action on the same installation
and day is counted once. Reports count distinct installations in the requested
window by cohort and action. An ID seen in conflicting cohorts in retained history
counts as unclassified. One installation can perform multiple actions, so the
action columns can overlap.

These are self-reported groups of opted-in installations. A person may have
multiple installations, and profiles with no opt-in are outside the totals.
