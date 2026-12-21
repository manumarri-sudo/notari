import { pathToFileURL } from "node:url";
import { list } from "@vercel/blob";
import { cohorts, events, retentionDays, usagePrefix } from "./intake.mjs";

const path = /^usage\/v1\/(\d{4}-\d{2}-\d{2})\/([0-9a-f]{64})\/([^/]+)\/([^/]+)$/;
const utcDayMs = 86_400_000;
const dateString = (ms) => new Date(ms).toISOString().slice(0, 10);

export function summarize(pathnames, days = 30, now = new Date()) {
  if (!Number.isInteger(days) || days < 1 || days > retentionDays) {
    throw new RangeError("days must be an integer from 1 to 90");
  }
  const today = Date.parse(`${now.toISOString().slice(0, 10)}T00:00:00Z`);
  const since = dateString(today - (days - 1) * utcDayMs);
  const until = dateString(today + utcDayMs);
  const retainedFrom = dateString(today - (retentionDays - 1) * utcDayMs);
  const installations = new Map();

  for (const pathname of pathnames) {
    const match = path.exec(pathname);
    if (!match) continue;
    const [, day, digest, event, cohort] = match;
    if (day < retainedFrom || day >= until || !events.includes(event) || !cohorts.includes(cohort)) {
      continue;
    }
    const entry = installations.get(digest) ?? { cohorts: new Set(), events: new Set() };
    entry.cohorts.add(cohort);
    if (day >= since) entry.events.add(event);
    installations.set(digest, entry);
  }

  const counts = Object.fromEntries(cohorts.map((cohort) => [cohort, {
    installations: 0,
    scan: 0,
    github_setup: 0,
    audit_export: 0,
  }]));
  for (const entry of installations.values()) {
    if (entry.events.size === 0) continue;
    const cohort = entry.cohorts.size === 1 ? entry.cohorts.values().next().value : "unclassified";
    counts[cohort].installations++;
    for (const event of entry.events) counts[cohort][event]++;
  }
  return { since, until, cohorts: counts };
}

async function readPrivatePaths() {
  const paths = [];
  let cursor;
  do {
    const page = await list({ prefix: usagePrefix, cursor });
    paths.push(...page.blobs.map((blob) => blob.pathname));
    cursor = page.hasMore ? page.cursor : undefined;
    if (page.hasMore && !cursor) throw new Error("Missing storage pagination cursor.");
  } while (cursor);
  return paths;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const days = Number(process.argv[2] ?? 30);
    if (!Number.isInteger(days) || days < 1 || days > retentionDays) throw new RangeError();
    console.log(JSON.stringify(summarize(await readPrivatePaths(), days), null, 2));
  } catch {
    console.error("Unable to read the private usage report. Check the report window and Blob access.");
    process.exitCode = 1;
  }
}
