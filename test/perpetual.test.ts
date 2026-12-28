import { describe, expect, it } from "vitest";
import { KycEngine } from "../src/engine.js";
import {
  DEFAULT_PERPETUAL_POLICY,
  PerpetualReviewRegistry,
  PerpetualTriggerError,
  resolvePerpetualPolicy,
} from "../src/perpetual.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";
import { verifyDecisionWebhook } from "../src/webhook.js";

const SECRET = "test-secret";
const ANNA = {
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
  mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
};
// Specimen document expires 2012-04-15; approval caps refreshDueAt there.
const NOW = new Date(Date.UTC(2011, 0, 1));
const HOUR = 60 * 60 * 1000;

function engine(perpetualPolicy?: Parameters<typeof resolvePerpetualPolicy>[0]) {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET, { perpetualPolicy });
}

function approveAnna(eng: KycEngine, now = NOW) {
  const out = eng.verify(ANNA, now);
  expect(out.case.state).toBe("APPROVED");
  return out;
}

describe("perpetual policy", () => {
  it("defaults adverse-media/monitoring to full scope and merges partials", () => {
    expect(DEFAULT_PERPETUAL_POLICY["adverse-media-hit"]).toEqual({
      scope: "full",
      severity: "high",
      slaHours: 24,
    });
    expect(DEFAULT_PERPETUAL_POLICY["device-change"].scope).toBe("targeted");
    const merged = resolvePerpetualPolicy({ "device-change": { slaHours: 24 } });
    expect(merged["device-change"]).toEqual({ scope: "targeted", severity: "low", slaHours: 24 });
    expect(merged["monitoring-alert"]).toEqual(DEFAULT_PERPETUAL_POLICY["monitoring-alert"]);
  });

  it("fails closed on unknown types, scopes, severities, and SLA hours", () => {
    expect(() => resolvePerpetualPolicy({ bogus: { slaHours: 1 } } as never)).toThrow(RangeError);
    expect(() =>
      resolvePerpetualPolicy({ "device-change": { scope: "everything" as never } }),
    ).toThrow(/scope/);
    expect(() =>
      resolvePerpetualPolicy({ "device-change": { severity: "urgent" as never } }),
    ).toThrow(/severity/);
    expect(() => resolvePerpetualPolicy({ "device-change": { slaHours: 0 } })).toThrow(/slaHours/);
    expect(() => resolvePerpetualPolicy({ "device-change": { slaHours: Number.NaN } })).toThrow(
      /slaHours/,
    );
    expect(() => engine({ "device-change": { slaHours: -1 } })).toThrow(RangeError);
  });
});

describe("trigger ingestion", () => {
  it("a targeted trigger opens a scoped review on an approved case immediately", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const periodicDue = out.case.refreshDueAt!.toISOString();
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "jurisdiction-change", evidenceRef: "addr-change-7", occurredAt: NOW, eventId: "evt-1" },
      NOW,
    );
    expect(trig.merged).toBe(false);
    expect(trig.caseState).toBe("REVIEW_REQUIRED");
    expect(trig.review.scope).toBe("targeted");
    expect(trig.review.slaDueAt).toBe(new Date(NOW.getTime() + 48 * HOUR).toISOString());
    // Periodic date is untouched; the earlier SLA governs next attention.
    expect(out.case.refreshDueAt!.toISOString()).toBe(periodicDue);
    const status = eng.verificationStatus(out.case.id, NOW);
    expect(status.status).toBe("REVIEW_REQUIRED");
    expect(status.openPerpetualReviewCount).toBe(1);
    expect(status.nextReviewDueAt).toBe(trig.review.slaDueAt);
    expect(trig.webhook!.payload.event).toBe("kyc.perpetual_review_opened");
    expect(trig.webhook!.payload.perpetualTriggerType).toBe("jurisdiction-change");
    expect(trig.webhook!.payload.reasonCodes).toEqual(["PERPETUAL_TRIGGER_JURISDICTION_CHANGE"]);
    expect(
      verifyDecisionWebhook(SECRET, trig.webhook!.body, trig.webhook!.headers["x-kyc-signature"]),
    ).toBe(true);
    const auditTypes = eng.audit.forCase(out.case.id).map((e) => e.type);
    expect(auditTypes).toContain("perpetual_review_opened");
    expect(eng.audit.verifyChain()).toBe(true);
  });

  it("a full-scope trigger demands re-verification (REFRESH_DUE) at once", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "adverse-media-hit", evidenceRef: "media-42", occurredAt: NOW },
      NOW,
    );
    expect(trig.caseState).toBe("REFRESH_DUE");
    expect(trig.review.scope).toBe("full");
    expect(eng.verificationStatus(out.case.id, NOW).status).toBe("STALE");
  });

  it("same-type repeats merge into the open review without extending its SLA", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const first = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "device-change", evidenceRef: "dev-1", occurredAt: NOW, eventId: "e1" },
      NOW,
    );
    const later = new Date(NOW.getTime() + 100 * HOUR);
    const second = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "device-change", evidenceRef: "dev-2", occurredAt: later, eventId: "e2" },
      later,
    );
    expect(second.merged).toBe(true);
    expect(second.review.id).toBe(first.review.id);
    expect(second.review.eventCount).toBe(2);
    expect(second.review.evidenceRefs).toEqual(["dev-1", "dev-2"]);
    expect(second.review.slaDueAt).toBe(first.review.slaDueAt);
    expect(second.webhook).toBeNull();
    expect(eng.perpetualReport(later).openCount).toBe(1);
    expect(eng.perpetualReport(later).mergedEventCount).toBe(1);
  });

  it("a redelivered eventId is a named duplicate, never counted twice", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const event = {
      type: "document-expiring" as const,
      evidenceRef: "doc-9",
      occurredAt: NOW,
      eventId: "evt-dup",
    };
    const first = eng.ingestPerpetualTrigger(out.case.id, event, NOW);
    const again = eng.ingestPerpetualTrigger(out.case.id, event, NOW);
    expect(again.duplicate).toBe(true);
    expect(again.review.id).toBe(first.review.id);
    expect(again.review.eventCount).toBe(1);
    expect(eng.perpetualReport(NOW).duplicateEventCount).toBe(1);
    // Even after disposition + restoration, the redelivery reopens nothing.
    eng.resolvePerpetualReview(first.review.id, { outcome: "cleared", reviewer: "rev-1", reason: "renewed document on file" }, NOW);
    expect(out.case.state).toBe("APPROVED");
    const third = eng.ingestPerpetualTrigger(out.case.id, event, NOW);
    expect(third.duplicate).toBe(true);
    expect(out.case.state).toBe("APPROVED");
  });

  it("different trigger types open separate reviews; full escalates targeted", () => {
    const eng = engine();
    const out = approveAnna(eng);
    eng.ingestPerpetualTrigger(out.case.id, { type: "device-change", evidenceRef: "d1", occurredAt: NOW }, NOW);
    expect(out.case.state).toBe("REVIEW_REQUIRED");
    const full = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "monitoring-alert", evidenceRef: "alert-1", occurredAt: NOW },
      NOW,
    );
    expect(full.caseState).toBe("REFRESH_DUE");
    expect(eng.perpetualReviews.openForCase(out.case.id)).toHaveLength(2);
  });

  it("fails closed on unknown types, malformed events, and unapproved cases", () => {
    const eng = engine();
    const out = approveAnna(eng);
    expect(() =>
      eng.ingestPerpetualTrigger(out.case.id, { type: "vibes" as never, evidenceRef: "x", occurredAt: NOW }, NOW),
    ).toThrowError(expect.objectContaining({ code: "UNKNOWN_TRIGGER_TYPE" }));
    expect(() =>
      eng.ingestPerpetualTrigger(out.case.id, { type: "device-change", evidenceRef: " ", occurredAt: NOW }, NOW),
    ).toThrowError(expect.objectContaining({ code: "INVALID_TRIGGER_EVENT" }));
    expect(() =>
      eng.ingestPerpetualTrigger(
        out.case.id,
        { type: "device-change", evidenceRef: "d", occurredAt: new Date(NOW.getTime() + HOUR) },
        NOW,
      ),
    ).toThrow(/future/);
    expect(eng.perpetualReport(NOW).openCount).toBe(0);
    expect(out.case.state).toBe("APPROVED");

    // A rejected case has no verification to re-review.
    const wl = new Watchlist();
    wl.load([{ id: "X1", name: "Anna Maria Eriksson", category: "sanctions" }], "v1");
    const eng2 = new KycEngine(wl, SECRET);
    const rejected = eng2.verify(ANNA, NOW);
    expect(rejected.case.state).not.toBe("APPROVED");
    expect(() =>
      eng2.ingestPerpetualTrigger(rejected.case.id, { type: "device-change", evidenceRef: "d", occurredAt: NOW }, NOW),
    ).toThrowError(expect.objectContaining({ code: "CASE_NOT_REVIEWABLE" }));
    expect(eng2.perpetualReport(NOW).openCount).toBe(0);
  });
});

describe("disposition", () => {
  it("clearing the only targeted review restores approval with the original window", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const verifiedAt = out.case.verifiedAt!.toISOString();
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "jurisdiction-change", evidenceRef: "addr-1", occurredAt: NOW },
      NOW,
    );
    const done = eng.resolvePerpetualReview(
      trig.review.id,
      { outcome: "cleared", reviewer: "rev-1", reason: "new address verified" },
      new Date(NOW.getTime() + 10 * HOUR),
    );
    expect(done.caseState).toBe("APPROVED");
    expect(done.remainingOpenCount).toBe(0);
    expect(done.refreshStillRequired).toBe(false);
    expect(out.case.verifiedAt!.toISOString()).toBe(verifiedAt);
    expect(done.webhook.payload.event).toBe("kyc.perpetual_review_resolved");
    expect(done.webhook.payload.reasonCodes).toContain("PERPETUAL_REVIEW_CLEARED");
    expect(eng.verificationStatus(out.case.id, NOW).status).toBe("VALID");
    expect(eng.audit.verifyChain()).toBe(true);
  });

  it("clearing after the periodic window ran out goes REFRESH_DUE, not back to valid", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "device-change", evidenceRef: "d1", occurredAt: NOW },
      NOW,
    );
    // Periodic due is capped at document expiry 2012-04-16; clear after it.
    const afterDue = new Date(Date.UTC(2012, 4, 1));
    const done = eng.resolvePerpetualReview(
      trig.review.id,
      { outcome: "cleared", reviewer: "rev-1", reason: "device confirmed" },
      afterDue,
    );
    expect(done.caseState).toBe("REFRESH_DUE");
    expect(done.refreshStillRequired).toBe(true);
  });

  it("clearing a full-scope review never waives the demanded re-verification", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "adverse-media-hit", evidenceRef: "media-1", occurredAt: NOW },
      NOW,
    );
    const done = eng.resolvePerpetualReview(
      trig.review.id,
      { outcome: "cleared", reviewer: "rev-1", reason: "namesake, but re-verify anyway" },
      NOW,
    );
    expect(done.caseState).toBe("REFRESH_DUE");
    expect(done.refreshStillRequired).toBe(true);
  });

  it("escalation routes to manual review; double disposition fails closed", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "document-expiring", evidenceRef: "doc-1", occurredAt: NOW },
      NOW,
    );
    const done = eng.resolvePerpetualReview(
      trig.review.id,
      { outcome: "escalated", reviewer: "rev-2", reason: "no renewed document supplied" },
      NOW,
    );
    expect(done.caseState).toBe("MANUAL_REVIEW");
    expect(() =>
      eng.resolvePerpetualReview(trig.review.id, { outcome: "cleared", reviewer: "rev-2", reason: "x" }, NOW),
    ).toThrowError(expect.objectContaining({ code: "REVIEW_ALREADY_RESOLVED" }));
    expect(() =>
      eng.resolvePerpetualReview("pkyc_999", { outcome: "cleared", reviewer: "r", reason: "x" }, NOW),
    ).toThrowError(expect.objectContaining({ code: "UNKNOWN_REVIEW" }));
    expect(() =>
      eng.resolvePerpetualReview(trig.review.id, { outcome: "cleared", reviewer: " ", reason: "x" }, NOW),
    ).toThrow(PerpetualTriggerError);
  });

  it("one cleared review does not restore while another stays open", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const a = eng.ingestPerpetualTrigger(out.case.id, { type: "device-change", evidenceRef: "d", occurredAt: NOW }, NOW);
    const b = eng.ingestPerpetualTrigger(out.case.id, { type: "jurisdiction-change", evidenceRef: "j", occurredAt: NOW }, NOW);
    const first = eng.resolvePerpetualReview(a.review.id, { outcome: "cleared", reviewer: "r", reason: "ok" }, NOW);
    expect(first.caseState).toBe("REVIEW_REQUIRED");
    expect(first.remainingOpenCount).toBe(1);
    const second = eng.resolvePerpetualReview(b.review.id, { outcome: "cleared", reviewer: "r", reason: "ok" }, NOW);
    expect(second.caseState).toBe("APPROVED");
  });
});

describe("refresh interaction and reporting", () => {
  it("a completed refresh supersedes full-scope reviews but not targeted ones", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const full = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "monitoring-alert", evidenceRef: "alert-1", occurredAt: NOW },
      NOW,
    );
    const targeted = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "device-change", evidenceRef: "d1", occurredAt: NOW },
      NOW,
    );
    const refreshed = eng.refreshCase(out.case.id, ANNA, NOW);
    expect(refreshed.refresh?.renewed).toBe(true);
    expect(eng.perpetualReviews.get(full.review.id).resolution).toBe("superseded_by_refresh");
    expect(eng.perpetualReviews.get(targeted.review.id).status).toBe("open");
    // The targeted question survives renewal and reopens the case.
    expect(out.case.state).toBe("REVIEW_REQUIRED");
    const done = eng.resolvePerpetualReview(
      targeted.review.id,
      { outcome: "cleared", reviewer: "r", reason: "device confirmed" },
      NOW,
    );
    expect(done.caseState).toBe("APPROVED");
  });

  it("report counts open by type/scope and names SLA-overdue reviews", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const media = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "adverse-media-hit", evidenceRef: "m1", occurredAt: NOW },
      NOW,
    );
    eng.ingestPerpetualTrigger(out.case.id, { type: "device-change", evidenceRef: "d1", occurredAt: NOW }, NOW);
    const atSla = new Date(NOW.getTime() + 24 * HOUR);
    // Exactly at the deadline is not yet overdue; one ms past is.
    expect(eng.perpetualReport(atSla).overdueCount).toBe(0);
    const past = eng.perpetualReport(new Date(atSla.getTime() + 1));
    expect(past.openCount).toBe(2);
    expect(past.openByType["adverse-media-hit"]).toBe(1);
    expect(past.openByType["document-expiring"]).toBe(0);
    expect(past.openByScope).toEqual({ targeted: 1, full: 1 });
    expect(past.overdueReviewIds).toEqual([media.review.id]);
    expect(past.meanResolutionHours).toBeNull();
    eng.resolvePerpetualReview(media.review.id, { outcome: "escalated", reviewer: "r", reason: "confirmed" }, new Date(NOW.getTime() + 48 * HOUR));
    const after = eng.perpetualReport(NOW);
    expect(after.resolvedCount).toBe(1);
    expect(after.meanResolutionHours).toBe(48);
  });

  it("nextReviewDueAt takes the earlier of periodic due and perpetual SLA", () => {
    // Device SLA (168h) is far earlier than the document-capped periodic due.
    const eng = engine();
    const out = approveAnna(eng);
    const trig = eng.ingestPerpetualTrigger(
      out.case.id,
      { type: "device-change", evidenceRef: "d1", occurredAt: NOW },
      NOW,
    );
    expect(eng.verificationStatus(out.case.id, NOW).nextReviewDueAt).toBe(trig.review.slaDueAt);
    // With a very long custom SLA, the periodic date governs instead.
    const eng2 = engine({ "device-change": { slaHours: 24 * 365 } });
    const june = new Date(Date.UTC(2011, 5, 1));
    const out2 = approveAnna(eng2, june);
    eng2.ingestPerpetualTrigger(out2.case.id, { type: "device-change", evidenceRef: "d1", occurredAt: june }, june);
    expect(eng2.verificationStatus(out2.case.id, june).nextReviewDueAt).toBe(
      out2.case.refreshDueAt!.toISOString(),
    );
  });

  it("registry works standalone and returns copies, not live records", () => {
    const registry = new PerpetualReviewRegistry();
    const { review } = registry.ingest(
      "case_1",
      { type: "monitoring-alert", evidenceRef: "a1", occurredAt: NOW },
      NOW,
    );
    review.eventCount = 999;
    review.evidenceRefs.push("tampered");
    const stored = registry.get(review.id);
    expect(stored.eventCount).toBe(1);
    expect(stored.evidenceRefs).toEqual(["a1"]);
  });
});
