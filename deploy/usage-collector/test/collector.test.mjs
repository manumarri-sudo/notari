import assert from "node:assert/strict";
import test from "node:test";

import { createStore } from "../blob-store.mjs";
import { createIntake, reply } from "../intake.mjs";
import { summarize } from "../report.mjs";

const external = {
  schema_version: 1,
  installation_id: "836c6201-393b-4b17-98cc-83af8c7db20e",
  cohort: "external",
  event: "scan",
};
const internal = {
  ...external,
  installation_id: "39c72eaf-7d77-48fd-a255-d89202d05c51",
  cohort: "internal",
  event: "audit_export",
};
const testToken = "fixture-only-maintainer-bearer";
const utc = new Date("2026-12-21T23:59:00-08:00");

function request(body, headers = {}) {
  return new Request("https://usage.example.invalid/v1/events", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    ...(body instanceof ReadableStream ? { body, duplex: "half" } : { body }),
  });
}

test("internal bearer required and cohort outcomes separated", async () => {
  const names = new Set();
  const handle = createIntake({
    store: async (name) => names.add(name),
    internalToken: testToken,
    now: () => utc,
  });
  const denial = await handle(request(JSON.stringify(internal)));
  assert.equal(denial.status, 401);
  assert.equal(names.size, 0);
  assert.equal(await denial.text(), "");
  assert.equal(denial.headers.get("cache-control"), "no-store");
  assert.equal((await handle(request(JSON.stringify(internal), {
    authorization: "Bearer incorrect",
  }))).status, 401);
  assert.equal(names.size, 0);
  assert.equal((await handle(request(JSON.stringify(internal), {
    authorization: `Bearer ${testToken}`,
  }))).status, 204);

  for (let index = 0; index < 2; index++) {
    assert.equal((await handle(request(JSON.stringify(external)))).status, 204);
  }
  assert.equal(names.size, 2);
  // Match Python's sha256(uuid.UUID(value).bytes), not the UUID text.
  const externalDigest = "511b456dbfd0a1863493ec4bcd1a5b4f8f55b050f62712ba752b1af0292981d4";
  assert.ok(names.has(`usage/v1/2026-12-22/${externalDigest}/scan/external`));
  assert.deepEqual(summarize(names, 1, utc).cohorts, {
    internal: { installations: 1, scan: 0, github_setup: 0, audit_export: 1 },
    external: { installations: 1, scan: 1, github_setup: 0, audit_export: 0 },
    unclassified: { installations: 0, scan: 0, github_setup: 0, audit_export: 0 },
  });
});

test("malformed bodies, extra fields, noncanonical IDs and transport get rejected", async () => {
  const handle = createIntake({ store: async () => assert.fail("unexpected persistence") });
  for (const malformed of [
    "",
    "[1]",
    JSON.stringify({ ...external, extra: "test-only-string" }),
    JSON.stringify({ ...external, installation_id: external.installation_id.toUpperCase() }),
    JSON.stringify({ ...external, installation_id: external.installation_id + "\n" }),
    JSON.stringify({ ...external, cohort: ["external"] }),
    JSON.stringify({ ...external, schema_version: true }),
    JSON.stringify({ ...external, schema_version: 2 }),
    JSON.stringify(external).replace('"schema_version":1', '"schema_version":1.0'),
    JSON.stringify(external).replace('"cohort":"external"', '"cohort":"internal","cohort":"external"'),
    JSON.stringify({ ...external, event: "unknown" }),
  ]) {
    assert.equal((await handle(request(malformed))).status, 400);
  }
  const bytes = JSON.stringify(external);
  assert.equal((await handle(request(bytes, { "content-length": "1" }))).status, 400);
  assert.equal((await handle(request(bytes, { "content-length": "513" }))).status, 413);
  assert.equal((await handle(request(bytes, { "content-type": "text/plain" }))).status, 415);
  assert.equal((await handle(request(bytes, { "content-encoding": "gzip" }))).status, 415);
  assert.equal((await handle(new Request("https://usage.example.invalid/v1/events"))).status, 405);
  assert.equal(reply(204).status, 204);
});

test("Streamed bodies are accepted up to 512 bytes", async () => {
  const names = [];
  const handle = createIntake({ store: async (name) => names.push(name) });
  const data = new TextEncoder().encode(JSON.stringify(external) + " ");
  const small = new ReadableStream({
    start(controller) {
      controller.enqueue(data.subarray(0, 30));
      controller.enqueue(data.subarray(30));
      controller.close();
    },
  });
  assert.equal((await handle(request(small))).status, 204);
  const large = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(500));
      controller.enqueue(new Uint8Array(13));
      controller.close();
    },
  });
  assert.equal((await handle(request(large))).status, 413);
  assert.equal(names.length, 1);
});

test("private create-only write expires and duplicate only succeeds if the same key exists", async () => {
  const pathname = "usage/v1/2026-12-22/fixture/scan/external";
  let saved = false;
  let writes = 0;
  const options = {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: false,
    contentType: "text/plain",
    ttlDays: 90,
  };
  const store = createStore({
    write: async (name, body, supplied) => {
      writes++;
      assert.equal(name, pathname);
      assert.equal(body, "1\n");
      assert.deepEqual(supplied, options);
      if (saved) throw new Error("private store refused replacement");
      saved = true;
    },
    lookup: async () => ({ pathname }),
  });
  await store(pathname);
  await store(pathname);
  assert.equal(writes, 2);
  const missing = createStore({
    write: async () => { throw new Error("private store unavailable"); },
    lookup: async () => ({ pathname: "different-key" }),
  });
  await assert.rejects(missing(pathname), /private store unavailable/);
  assert.equal((await createIntake({ store: missing })(request(JSON.stringify(external)))).status, 503);
});

test("report deduplicates actions and treats any retained cohort conflict as unclassified", () => {
  const a = "a".repeat(64);
  const b = "b".repeat(64);
  const c = "c".repeat(64);
  const records = [
    `usage/v1/2026-12-01/${a}/scan/internal`,
    `usage/v1/2026-12-22/${a}/scan/external`,
    `usage/v1/2026-12-22/${a}/scan/external`,
    `usage/v1/2026-12-22/${a}/audit_export/external`,
    `usage/v1/2026-12-22/${b}/github_setup/internal`,
    `usage/v1/2026-09-01/${c}/scan/external`,
    `usage/v1/2026-12-22/${c}/scan/internal`,
    `usage/v1/2026-12-23/${c}/scan/external`,
    `other/v1/2026-12-22/${c}/scan/external`,
  ];
  assert.deepEqual(summarize(records, 1, utc), {
    since: "2026-12-22",
    until: "2026-12-23",
    cohorts: {
      internal: { installations: 2, scan: 1, github_setup: 1, audit_export: 0 },
      external: { installations: 0, scan: 0, github_setup: 0, audit_export: 0 },
      unclassified: { installations: 1, scan: 1, github_setup: 0, audit_export: 1 },
    },
  });
  assert.throws(() => summarize(records, 91, utc), /integer/);
});
