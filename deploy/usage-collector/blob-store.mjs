import { head, put } from "@vercel/blob";
import { retentionDays } from "./intake.mjs";

export function createStore({ write = put, lookup = head } = {}) {
  return async function store(pathname) {
    try {
      await write(pathname, "1\n", {
        access: "private",
        addRandomSuffix: false,
        allowOverwrite: false,
        contentType: "text/plain",
        ttlDays: retentionDays,
      });
    } catch (error) {
      // The SDK may report duplicates as a generic Blob error. Confirm that the
      // private key already exists rather than matching provider error text.
      const existing = await lookup(pathname);
      if (existing?.pathname !== pathname) throw error;
    }
  };
}
