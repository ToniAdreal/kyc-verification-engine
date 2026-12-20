import { describe, expect, it } from "vitest";
import { KycEngine } from "../src/engine.js";
import { createChallenge, verifyLivenessResponse } from "../src/liveness.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";
import { idempotencyKeyFor, signDecisionWebhook, verifyDecisionWebhook } from "../src/webhook.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const NOW = new Date(Date.UTC(2011, 0, 1));

function engine(): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET);
}

describe("decision webhooks", () => {
  it("signs payloads that verify, and rejects tampered bodies", () => {
    const signed = signDecisionWebhook(SECRET, {
      event: "kyc.approved",
      caseId: "case_1",
      decisionVersion: 1,
      occurredAt: NOW.toISOString(),
      riskBand: "low",
      reasonCodes: [],
    });
    expect(verifyDecisionWebhook(SECRET, signed.body, signed.headers["x-kyc-signature"])).toBe(true);
    expect(verifyDecisionWebhook(SECRET, signed.body.replace("low", "high"), signed.signature)).toBe(false);
    expect(verifyDecisionWebhook("wrong-secret", signed.body, signed.signature)).toBe(false);
  });

  it("derives stable idempotency keys per case and decision version", () => {
    expect(idempotencyKeyFor("case_1", 1)).toBe(idempotencyKeyFor("case_1", 1));
    expect(idempotencyKeyFor("case_1", 1)).not.toBe(idempotencyKeyFor("case_1", 2));
  });
});

describe("liveness challenge-response interface", () => {
  it("generates a non-repeating action sequence from the injected RNG", () => {
    const seq = [0.1, 0.5, 0.9];
    let i = 0;
    const ch = createChallenge({ now: 1_000, random: () => seq[i++ % seq.length] });
    expect(ch.actions).toEqual(["blink", "smile", "open_mouth"]);
    expect(ch.expiresAt).toBe(61_000);
  });

  it("accepts an in-order, well-timed, confident response", () => {
    const ch = createChallenge({ now: 1_000, random: () => 0.1 });
    const steps = ch.actions.map((action, i) => ({ action, at: 1_000 + (i + 1) * 1_000, confidence: 0.9 }));
    expect(verifyLivenessResponse(ch, steps)).toEqual({ ok: true, failures: [] });
  });

  it("rejects wrong order, implausible speed, and expired challenges", () => {
    const ch = createChallenge({ now: 1_000, ttlMs: 10_000, random: () => 0.1 });
    const wrong = ch.actions.map((action, i) => ({
      action: i === 0 ? ("nod" as const) : action,
      at: 1_000 + (i + 1) * 1_000,
      confidence: 0.9,
    }));
    expect(verifyLivenessResponse(ch, wrong).failures).toContain("WRONG_ACTION_AT_0");
    const fast = ch.actions.map((action, i) => ({ action, at: 1_000 + (i + 1) * 50, confidence: 0.9 }));
    expect(verifyLivenessResponse(ch, fast).failures).toContain("STEP_TOO_FAST_AT_0");
    const late = ch.actions.map((action, i) => ({ action, at: 20_000 + i * 1_000, confidence: 0.9 }));
    expect(verifyLivenessResponse(ch, late).failures).toContain("CHALLENGE_EXPIRED");
  });

  it("rejects low-confidence steps and step-count mismatches", () => {
    const ch = createChallenge({ now: 1_000, random: () => 0.1 });
    const low = ch.actions.map((action, i) => ({ action, at: 1_000 + (i + 1) * 1_000, confidence: 0.3 }));
    expect(verifyLivenessResponse(ch, low).failures).toContain("LOW_CONFIDENCE_AT_0");
    expect(verifyLivenessResponse(ch, []).failures).toContain("STEP_COUNT_MISMATCH");
  });
});

describe("KycEngine end to end", () => {
  it("auto-approves a clean applicant and emits a verifiable webhook", () => {
    const eng = engine();
    const out = eng.verify(
      { declaredName: "Anna Maria Eriksson", declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: LINE2 },
      NOW,
    );
    expect(out.case.state).toBe("APPROVED");
    expect(out.documentValid).toBe(true);
    expect(out.risk.band).toBe("low");
    expect(out.webhook.payload.event).toBe("kyc.approved");
    expect(verifyDecisionWebhook(SECRET, out.webhook.body, out.webhook.signature)).toBe(true);
    expect(eng.audit.verifyChain()).toBe(true);
    expect(eng.audit.replayState(out.case.id)).toBe("APPROVED");
  });

  it("routes a medium-risk applicant to manual review", () => {
    const eng = engine();
    // DOB mismatch (20) + expiry within 90 days (10) = 30 -> medium.
    const nearExpiry = new Date(Date.UTC(2012, 2, 1));
    const out = eng.verify(
      { declaredName: "Anna Maria Eriksson", declaredDob: "1974-08-13", mrzLine1: LINE1, mrzLine2: LINE2 },
      nearExpiry,
    );
    expect(out.risk.band).toBe("medium");
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.webhook.payload.event).toBe("kyc.review_required");
    expect(eng.cases.reviewQueue().map((c) => c.id)).toContain(out.case.id);
  });

  it("rejects a tampered, expired document as high risk", () => {
    const eng = engine();
    const tampered = "L898902C46" + LINE2.slice(10);
    const out = eng.verify(
      { declaredName: "Anna Maria Eriksson", declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: tampered },
      new Date(Date.UTC(2026, 0, 1)),
    );
    expect(out.documentValid).toBe(false);
    expect(out.risk.band).toBe("high");
    expect(out.case.state).toBe("REJECTED");
    expect(out.webhook.payload.reasonCodes).toContain("DOC_CHECK_FAILED");
    expect(out.webhook.payload.reasonCodes).toContain("DOC_EXPIRED");
  });

  it("rejects a sanctions-listed document name", () => {
    const eng = engine();
    const line1 = "P<UTOPETROV<<VIKTOR<<<<<<<<<<<<<<<<<<<<<<<<<";
    expect(line1.length).toBe(44);
    const out = eng.verify(
      { declaredName: "Viktor Petrov", declaredDob: "1974-08-12", mrzLine1: line1, mrzLine2: LINE2 },
      NOW,
    );
    expect(out.screening.hits[0]?.entryId).toBe("SMP-001");
    expect(out.case.state).toBe("REJECTED");
    expect(out.webhook.payload.reasonCodes).toContain("SCREENING_HIT_HIGH");
  });
});
