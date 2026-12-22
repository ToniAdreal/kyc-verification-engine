import { KycEngine, Watchlist, SAMPLE_WATCHLIST } from "./index.js";

const watchlist = new Watchlist();
watchlist.load(SAMPLE_WATCHLIST, "sample-v1");

const engine = new KycEngine(watchlist, "demo-webhook-secret");

// ICAO 9303 specimen MRZ (Anna Maria Eriksson). Note: specimen expiry is in
// the past, so the demo pins "now" before expiry to show the happy path.
const now = new Date(Date.UTC(2011, 0, 1));
const outcome = engine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);

console.log("case:", outcome.case.id, "state:", outcome.case.state);
console.log("document valid:", outcome.documentValid);
console.log("screening hits:", outcome.screening.hits.length, "list:", outcome.screening.listVersion);
console.log("risk:", outcome.risk.band, outcome.risk.score, outcome.risk.reasons);
console.log("webhook:", outcome.webhook.payload.event, outcome.webhook.headers["x-kyc-signature"].slice(0, 24) + "…");
console.log("audit chain valid:", engine.audit.verifyChain(), "entries:", engine.audit.all.length);

// Same document applying again: duplicate detection routes it to review.
const again = engine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);
console.log("reapplication:", again.case.id, "state:", again.case.state,
  "signals:", again.duplicates.signals.map((s) => s.code),
  "matched:", again.duplicates.signals.flatMap((s) => s.matchedCaseIds));
