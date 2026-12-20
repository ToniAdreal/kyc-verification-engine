# kyc-verification-engine

A zero-runtime-dependency TypeScript engine for KYC / identity-verification
workflows: document authenticity checks, sanctions & PEP name screening,
weighted risk scoring, a case state machine with manual review and SLA
tracking, a tamper-evident audit trail, and HMAC-signed decision webhooks.

Built for identity-verification, KYC/AML, and payments-compliance
engineering: the same checks a fintech onboarding pipeline runs before an
account is approved.

## Capabilities

- **Document checks** — ICAO 9303 TD3 passport MRZ parsing with all five
  check digits verified (7-3-1 weighting, including the composite digit);
  Chinese resident ID numbers validated with the ISO 7064 MOD 11-2 check
  character, with birth-date and gender extraction; expiry evaluation with
  days-to-expiry.
- **Name screening (AML)** — sanctions/PEP screening over a local, versioned
  watchlist: Unicode normalization, token containment, and Levenshtein
  similarity, so transliteration and word-order variants still hit. Every
  hit carries evidence (matched entry, score, matched tokens, edit
  distance) and the list version used. Lists hot-reload with a new version.
- **Risk scoring** — multi-signal weighted scoring (document validity,
  expiry, screening score, age, declared-vs-document name and DOB
  consistency) producing `low` / `medium` / `high` bands where every point
  is explained by a machine-readable reason code.
- **Case workflow** — `PENDING → DOCUMENT_CHECK → SCREENING → APPROVED /
  MANUAL_REVIEW / REJECTED` state machine; illegal transitions are
  rejected; manual-review queue is oldest-first with SLA breach detection.
- **Audit trail** — append-only, hash-chained audit log covering every
  transition and score; chain verification detects tampering, and replay
  reconstructs a case's final state.
- **Decision webhooks** — HMAC-SHA256 signed `kyc.approved` /
  `kyc.rejected` / `kyc.review_required` payloads with stable idempotency
  keys for safe redelivery and constant-time signature verification.
- **Liveness interface layer** — a challenge-response protocol (random
  non-repeating action sequence; order, per-step timing, freshness, and
  provider-confidence verification) that a real liveness SDK plugs into.

## Quickstart

```bash
npm install
npm test        # 40 behavior tests
npm run demo    # end-to-end verification of the ICAO specimen passport
```

```ts
import { KycEngine, Watchlist, SAMPLE_WATCHLIST } from "kyc-verification-engine";

const watchlist = new Watchlist();
watchlist.load(SAMPLE_WATCHLIST, "sample-v1");
const engine = new KycEngine(watchlist, process.env.WEBHOOK_SECRET!);

const outcome = engine.verify({
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
  mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
});
// outcome.case.state: "APPROVED" | "MANUAL_REVIEW" | "REJECTED"
// outcome.risk: { score, band, reasons[] }
// outcome.webhook: signed payload + headers, ready to POST
```

## Honest boundaries

- The bundled watchlist is **illustrative sample data**, not a real
  sanctions or PEP list. Production screening requires a licensed list feed
  (e.g. OFAC/UN/EU consolidated lists) loaded through `Watchlist.load`.
- The liveness module is the **protocol/interface layer only**. It does no
  face detection or anti-spoofing analysis; biometric verdicts and
  per-action confidences come from the provider SDK behind the interface.
- MRZ check digits prove the printed data is internally consistent, not
  that the physical document is genuine; chip (eMRTD) authentication and
  document-forensics checks are out of scope.
- Risk weights and band thresholds are a transparent, testable starting
  point, not a regulatory policy; tune them against your own labeled data.

## Tests

40 behavior tests cover MRZ/ID check-digit verification and tamper
detection, screening hits/aliases/transliteration, risk-band boundaries,
state-machine legality, review-queue SLA behavior, audit-chain tamper
detection and replay, webhook signing/idempotency, liveness protocol
verdicts, and full engine flows (approve / review / reject).

MIT
