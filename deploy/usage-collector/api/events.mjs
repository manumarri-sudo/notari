import { createStore } from "../blob-store.mjs";
import { createIntake } from "../intake.mjs";

export const POST = createIntake({
  store: createStore(),
  internalToken: process.env.NOTARI_USAGE_INTERNAL_TOKEN,
});
