import { createHash, timingSafeEqual } from "node:crypto";

export const cohorts = ["internal", "external", "unclassified"];
export const events = ["scan", "github_setup", "audit_export"];
export const retentionDays = 90;
export const usagePrefix = "usage/v1/";
const fields = ["schema_version", "installation_id", "cohort", "event"];
const uuid4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const mediaType = /^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i;
const maxEventBytes = 512;

export function reply(status) {
  return new Response(null, { status, headers: { "Cache-Control": "no-store" } });
}

async function boundedBody(request) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxEventBytes);
  let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      if (chunk.value.byteLength > maxEventBytes - size) {
        void reader.cancel().catch(() => {});
        return null;
      }
      bytes.set(chunk.value, size);
      size += chunk.value.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, size));
  } finally {
    reader.releaseLock();
  }
}

function decodeEvent(raw) {
  const data = JSON.parse(raw);
  // Valid flat fields and values contain no literal colons. The separator count
  // rejects duplicate keys, which JSON.parse would otherwise silently collapse.
  if (
    data === null ||
    typeof data !== "object" ||
    Array.isArray(data) ||
    Object.keys(data).length !== fields.length ||
    !fields.every((field) => Object.hasOwn(data, field)) ||
    raw.split(":").length !== fields.length + 1 ||
    !/"schema_version"\s*:\s*1\s*[,}]/.test(raw) ||
    data.schema_version !== 1 ||
    typeof data.installation_id !== "string" ||
    data.installation_id.length !== 36 ||
    !uuid4.test(data.installation_id) ||
    !cohorts.includes(data.cohort) ||
    !events.includes(data.event)
  ) {
    return null;
  }
  return data;
}

function sha256(value) {
  return createHash("sha256").update(value).digest();
}

function authorizedInternal(request, token) {
  const authorization = request.headers.get("authorization");
  return Boolean(
    token && authorization &&
    timingSafeEqual(sha256(authorization), sha256(`Bearer ${token}`))
  );
}

export function createIntake({ store, internalToken, now = () => new Date() }) {
  return async function intake(request) {
    if (request.method !== "POST") return reply(405);

    const length = request.headers.get("content-length");
    if (length !== null) {
      if (!/^\d{1,9}$/.test(length)) return reply(400);
      if (Number(length) > maxEventBytes) return reply(413);
    }
    if (!mediaType.test(request.headers.get("content-type") ?? "")) return reply(415);
    const encoding = request.headers.get("content-encoding");
    if (encoding !== null && encoding.toLowerCase() !== "identity") return reply(415);

    let data;
    try {
      const raw = await boundedBody(request);
      if (raw === null) return reply(413);
      if (length !== null && Buffer.byteLength(raw) !== Number(length)) return reply(400);
      data = decodeEvent(raw);
    } catch {
      return reply(400);
    }
    if (!data) return reply(400);
    if (data.cohort === "internal" && !authorizedInternal(request, internalToken)) {
      return reply(401);
    }

    const day = now().toISOString().slice(0, 10);
    const digest = sha256(Buffer.from(data.installation_id.replaceAll("-", ""), "hex")).toString("hex");
    const pathname = `${usagePrefix}${day}/${digest}/${data.event}/${data.cohort}`;
    try {
      await store(pathname);
      return reply(204);
    } catch {
      return reply(503);
    }
  };
}
