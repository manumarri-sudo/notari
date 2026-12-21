# Notari hosted usage collector

This Vercel service accepts opt-in events at `/v1/events`. `/healthz` checks the HTTP
function. Aggregate reports run locally with authenticated storage access.

The collector validates the four public event fields and stores a private object
with a constant body. The path stores the server's UTC day, a hash of the random
installation ID, the action and the cohort. A repeated event targets the same
object. Blobs are scheduled to expire after 90 days, and the report only uses
the last 90 UTC days. An installation that appears in multiple cohorts in that
period is reported as unclassified.

Use a dedicated **private** Vercel Blob store connected to the project through
OIDC in production. The SDK uses `BLOB_STORE_ID` and `VERCEL_OIDC_TOKEN` inside the
function. Set `NOTARI_USAGE_INTERNAL_TOKEN` as a sensitive production environment
variable. The client sends that credential to authenticate the internal cohort.
External and unclassified events are self-reported. Keep the credential out of
source, command arguments, and output.

Run the checks from this directory.

```sh
npm ci
npm test
```

Connect the store to Development as well as Production to read reports with the
linked owner's authenticated Vercel CLI. Keep Preview disconnected.

```sh
report_dir=$(mktemp -d)
vercel env pull "$report_dir/vercel.env" --environment development --yes
node --env-file="$report_dir/vercel.env" report.mjs 1
rm -f "$report_dir/vercel.env"
rmdir "$report_dir"
```

The report prints only aggregate counts. It has no HTTP route and does not download
object contents. The list operation is scoped to the dedicated usage prefix.

[Vercel Blob private storage](https://vercel.com/docs/vercel-blob/private-storage) · [Vercel Blob SDK](https://vercel.com/docs/vercel-blob/using-blob-sdk)
