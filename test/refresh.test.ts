import { describe, expect, it } from "vitest";
import { AuditLog } from "../src/audit.js";
import { CaseStore, IllegalTransitionError } from "../src/case.js";
import { KycEngine } from "../src/engine.js";
import {
  DEFAULT_REFRESH_POLICY,
  StaleVerificationError,
  addMonthsUtc,
  resolveRefreshPolicy,
} from "../src/refresh.js";
import type { RiskBand } from "../src/risk.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";
import { idempotencyKeyFor, verifyDecisionWebhook } from "../src/webhook.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const ANNA = { declaredName: "Anna Maria Eriksson", declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: LINE2 };
const NOW = new Date(Date.UTC(2011, 0, 1)); // specimen document expires 2012-04-15

function engine(refreshPolicy?: { lowMonths: number; mediumMonths: number; highMonths: number }) {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return { eng: new KycEngine(wl, SECRET, { refreshPolicy }), wl };
}

function approveAnna(eng: KycEngine, now = NOW) {
  const out = eng.verify(ANNA, now);
  expect(out.case.state).toBe("APPROVED");
  expect(out.risk.band).toBe("low");
  return out;
}

function businessInput(annaCaseId: string) {
  return {
    companyName: "Eriksson Trading AB",
    registrationNumber: "UTO-2005-00123",
    incorporationDate: "2005-06-01",
    jurisdiction: "UTO",
    directors: [{ name: "Anna Maria Eriksson", kycCaseId: annaCaseId }],
    shareholders: [
      { kind: "person" as const, name: "Anna Maria Eriksson", ownershipPercent: 80, kycCaseId: annaCaseId },
      { kind: "person" as const, name: "Carol Danvers", ownershipPercent: 20 },
    ],
  };
}

describe("refresh policy", () => {
  it("defaults to low 36 / medium 12 / high 6 months and merges partials", () => {
    expect(DEFAULT_REFRESH_POLICY).toEqual({ lowMonths: 36, mediumMonths: 12, highMonths: 6 });
    expect(resolveRefreshPolicy({ lowMonths: 60 })).toEqual({
      lowMonths: 60,
      mediumMonths: 12,
      highMonths: 6,
    });
  });

  it("fails closed on non-positive, fractional, or risk-inverted tiers", () => {
    expect(() => resolveRefreshPolicy({ highMonths: 0 })).toThrow(RangeError);
    expect(() => resolveRefreshPolicy({ mediumMonths: 1.5 })).toThrow(RangeError);
    // Validity must not lengthen as risk rises.
    expect(() => resolveRefreshPolicy({ lowMonths: 6, mediumMonths: 12, highMonths: 3 })).toThrow(
      /must not lengthen/,
    );
    expect(() => engine({ lowMonths: 3, mediumMonths: 6, highMonths: 12 })).toThrow(RangeError);
  });

  it("adds calendar months in UTC with day-of-month clamping", () => {
    expect(addMonthsUtc(new Date(Date.UTC(2020, 0, 31)), 1).toISOString()).toBe("2020-02-29T00:00:00.000Z");
    expect(addMonthsUtc(new Date(Date.UTC(2019, 0, 31)), 1).toISOString()).toBe("2019-02-28T00:00:00.000Z");
    expect(addMonthsUtc(new Date(Date.UTC(2011, 0, 1, 12, 30)), 36).toISOString()).toBe(
      "2014-01-01T12:30:00.000Z",
    );
  });
});

describe("validity windows by risk band", () => {
  it("grants each band its tier on approval (low 36, medium 12, high 6 months)", () => {
    const at = new Date(Date.UTC(2020, 0, 31));
    const expected: Record<RiskBand, string> = {
      low: "2023-01-31T00:00:00.000Z",
      medium: "2021-01-31T00:00:00.000Z",
      high: "2020-07-31T00:00:00.000Z",
    };
    for (const band of ["low", "medium", "high"] as RiskBand[]) {
      const store = new CaseStore(new AuditLog());
      const c = store.create("Band Subject", at);
      store.recordRisk(c.id, { score: band === "low" ? 0 : band === "medium" ? 30 : 70, band, reasons: [] }, at);
      store.transition(c.id, "DOCUMENT_CHECK", { now: at });
      store.transition(c.id, "SCREENING", { now: at });
      if (band !== "low") store.transition(c.id, "MANUAL_REVIEW", { now: at });
      store.transition(c.id, "APPROVED", { now: at });
      const approved = store.get(c.id);
      expect(approved.verifiedAt?.toISOString()).toBe(at.toISOString());
      expect(approved.verifiedRiskBand).toBe(band);
      expect(approved.refreshDueAt?.toISOString()).toBe(expected[band]);
    }
  });

  it("stamps the window on engine approval and on manual-review approval", () => {
    const { eng } = engine();
    const out = approveAnna(eng);
    expect(out.case.verifiedAt?.toISOString()).toBe("2011-01-01T00:00:00.000Z");
    // Low tier would run to 2014-01-01, but the specimen document expires
    // 2012-04-15: validity is capped at the document's valid-through
    // instant (expiry date + 1 day), so re-KYC falls due then.
    expect(out.case.refreshDueAt?.toISOString()).toBe("2012-04-16T00:00:00.000Z");

    // Medium-risk application lands in manual review; a reviewer approval
    // grants the medium tier from the approval instant.
    const { eng: eng2 } = engine(); // fresh index: no duplicate-document signal stacking
    const medium = eng2.verify({ ...ANNA, declaredName: "Zebra Xylophone", declaredDob: "1990-01-01" }, NOW);
    expect(medium.case.state).toBe("MANUAL_REVIEW");
    expect(medium.risk.band).toBe("medium");
    expect(medium.case.refreshDueAt).toBeNull();
    const approvedAt = new Date(Date.UTC(2011, 1, 1));
    eng2.cases.transition(medium.case.id, "APPROVED", { reason: "reviewer approved", now: approvedAt });
    expect(eng2.cases.get(medium.case.id).verifiedRiskBand).toBe("medium");
    expect(eng2.cases.get(medium.case.id).refreshDueAt?.toISOString()).toBe("2012-02-01T00:00:00.000Z");
  });
});

describe("refresh-due scheduling and stale verdicts", () => {
  it("tick before due is a no-op; tick at the exact due instant fires REFRESH_DUE", () => {
    const { eng } = engine();
    const out = approveAnna(eng);
    // Document-capped due instant (specimen expiry 2012-04-15 + 1 day),
    // earlier than the low-risk tier's 2014-01-01.
    const due = new Date(Date.UTC(2012, 3, 16));

    const early = eng.tickRefresh(new Date(due.getTime() - 1));
    expect(early.newlyDueCaseIds).toEqual([]);
    expect(eng.cases.get(out.case.id).state).toBe("APPROVED");

    const tick = eng.tickRefresh(due); // exactly at refreshDueAt
    expect(tick.newlyDueCaseIds).toEqual([out.case.id]);
    expect(eng.cases.get(out.case.id).state).toBe("REFRESH_DUE");
    expect(eng.cases.reviewQueue().map((c) => c.id)).toContain(out.case.id);

    // Signed kyc.refresh_due webhook, idempotency key folds in the due instant.
    expect(tick.webhooks).toHaveLength(1);
    const payload = tick.webhooks[0].payload;
    expect(payload.event).toBe("kyc.refresh_due");
    expect(payload.refreshDueAt).toBe("2012-04-16T00:00:00.000Z");
    expect(payload.idempotencyKey).toBe(
      idempotencyKeyFor(out.case.id, payload.decisionVersion, undefined, "2012-04-16T00:00:00.000Z"),
    );
    expect(verifyDecisionWebhook(SECRET, tick.webhooks[0].body, tick.webhooks[0].headers["x-kyc-signature"])).toBe(true);
    expect(eng.audit.forCase(out.case.id).map((e) => e.type)).toContain("refresh_due");

    // Report at the due instant: due and stale, not yet overdue.
    expect(tick.report.dueCaseCount).toBe(1);
    expect(tick.report.staleCaseCount).toBe(1);
    expect(tick.report.overdueCaseCount).toBe(0);
    const later = eng.refreshReport(new Date(Date.UTC(2012, 3, 17)));
    expect(later.overdueCaseIds).toEqual([out.case.id]);

    // Ticking again never re-fires for a case already due.
    const again = eng.tickRefresh(new Date(Date.UTC(2012, 3, 18)));
    expect(again.newlyDueCaseIds).toEqual([]);
    expect(again.webhooks).toEqual([]);
  });

  it("returns a named STALE verdict at/past due even before the tick, and the gate throws", () => {
    const { eng } = engine();
    const out = approveAnna(eng);
    const due = new Date(Date.UTC(2012, 3, 16)); // document-capped due instant

    expect(eng.verificationStatus(out.case.id, new Date(due.getTime() - 1)).status).toBe("VALID");
    expect(eng.assertVerificationCurrent(out.case.id, NOW).status).toBe("VALID");

    const atDue = eng.verificationStatus(out.case.id, due); // tick has not run
    expect(atDue.status).toBe("STALE");
    expect(atDue.state).toBe("APPROVED");
    expect(atDue.refreshDueAt).toBe("2012-04-16T00:00:00.000Z");

    const past = new Date(Date.UTC(2012, 3, 26));
    expect(eng.verificationStatus(out.case.id, past).overdueMs).toBe(10 * 24 * 60 * 60 * 1000);
    try {
      eng.assertVerificationCurrent(out.case.id, past);
      expect.unreachable("stale verification must throw");
    } catch (err) {
      expect(err).toBeInstanceOf(StaleVerificationError);
      expect((err as StaleVerificationError).code).toBe("STALE_VERIFICATION");
      expect((err as StaleVerificationError).refreshDueAt).toBe("2012-04-16T00:00:00.000Z");
    }

    // Never-approved cases are NOT_VERIFIED, not stale.
    const pending = eng.cases.create("Never Verified", NOW);
    expect(eng.verificationStatus(pending.id, past).status).toBe("NOT_VERIFIED");
    expect(() => eng.assertVerificationCurrent(pending.id, past)).toThrow(/not currently verified/);
  });

  it("forbids direct REFRESH_DUE -> APPROVED renewal without re-verification", () => {
    const { eng } = engine();
    const out = approveAnna(eng);
    eng.tickRefresh(new Date(Date.UTC(2014, 0, 1)));
    expect(() => eng.cases.transition(out.case.id, "APPROVED")).toThrow(IllegalTransitionError);
    // Refresh before due / on the wrong kind is refused by name.
    const { eng: eng2 } = engine();
    const fresh = approveAnna(eng2);
    expect(() => eng2.refreshCase(fresh.case.id, ANNA, NOW)).toThrow(/not REFRESH_DUE/);
    expect(() => eng.refreshBusinessCase(out.case.id, businessInput(out.case.id), NOW)).toThrow(
      /not business|individual case/,
    );
  });
});

describe("refresh re-verification", () => {
  const SHORT = { lowMonths: 12, mediumMonths: 6, highMonths: 3 };

  it("a passing refresh renews validity on the same case, with no self-duplicate signal", () => {
    const { eng } = engine(SHORT);
    const out = approveAnna(eng);
    const due = new Date(Date.UTC(2012, 0, 1));
    expect(out.case.refreshDueAt?.toISOString()).toBe(due.toISOString());
    eng.tickRefresh(due);

    const refreshed = eng.refreshCase(out.case.id, ANNA, due);
    expect(refreshed.case.id).toBe(out.case.id);
    expect(refreshed.case.state).toBe("APPROVED");
    expect(refreshed.duplicates.signals).toEqual([]); // not a duplicate of herself
    expect(refreshed.refresh).toEqual({
      previousBand: "low",
      newBand: "low",
      escalated: false,
      renewed: true,
    });
    expect(refreshed.case.verifiedAt?.toISOString()).toBe(due.toISOString());
    // Renewed low tier would run to 2013-01-01; the document cap
    // (expiry 2012-04-15 + 1 day) governs instead.
    expect(refreshed.case.refreshDueAt?.toISOString()).toBe("2012-04-16T00:00:00.000Z");
    expect(refreshed.webhook.payload.event).toBe("kyc.approved");
    expect(eng.verificationStatus(out.case.id, due).status).toBe("VALID");

    const report = eng.refreshReport(due);
    expect(report.refreshedCaseCount).toBe(1);
    expect(report.escalatedCaseCount).toBe(0);
    expect(report.riskMigrations).toEqual({});
    expect(report.dueCaseCount).toBe(0);
    const types = eng.audit.forCase(out.case.id).map((e) => e.type);
    expect(types).toContain("refresh_started");
    expect(types).toContain("refresh_completed");
    expect(eng.audit.verifyChain()).toBe(true);
    expect(eng.audit.replayState(out.case.id)).toBe("APPROVED");
  });

  it("risk escalation at refresh routes to manual review and leaves the old window stale", () => {
    const { eng } = engine(SHORT);
    const out = approveAnna(eng);
    const due = new Date(Date.UTC(2012, 0, 1));
    eng.tickRefresh(due);

    const refreshed = eng.refreshCase(
      out.case.id,
      { ...ANNA, declaredName: "Zebra Xylophone", declaredDob: "1990-01-01" },
      due,
    );
    expect(refreshed.risk.band).toBe("medium");
    expect(refreshed.case.state).toBe("MANUAL_REVIEW");
    expect(refreshed.refresh).toEqual({
      previousBand: "low",
      newBand: "medium",
      escalated: true,
      renewed: false,
    });
    // Old window untouched: still stale until a reviewer approves.
    expect(refreshed.case.verifiedAt?.toISOString()).toBe(NOW.toISOString());
    expect(refreshed.case.refreshDueAt?.toISOString()).toBe(due.toISOString());
    expect(eng.verificationStatus(out.case.id, due).status).toBe("NOT_VERIFIED");

    const report = eng.refreshReport(due);
    expect(report.refreshedCaseCount).toBe(0);
    expect(report.escalatedCaseCount).toBe(1);
    expect(report.riskMigrations).toEqual({ "low->medium": 1 });

    // Reviewer approval grants the medium tier (6 months) from approval,
    // capped by the document's valid-through instant (2012-04-16).
    const approvedAt = new Date(Date.UTC(2012, 0, 15));
    eng.cases.transition(out.case.id, "APPROVED", { reason: "reviewer approved refresh", now: approvedAt });
    expect(eng.cases.get(out.case.id).verifiedRiskBand).toBe("medium");
    expect(eng.cases.get(out.case.id).refreshDueAt?.toISOString()).toBe("2012-04-16T00:00:00.000Z");
    expect(eng.verificationStatus(out.case.id, approvedAt).status).toBe("VALID");
  });

  it("a high-risk refresh (new screening hit) goes to manual review, never auto-reject", () => {
    const { eng, wl } = engine(SHORT);
    const out = approveAnna(eng);
    const due = new Date(Date.UTC(2012, 0, 1));
    eng.tickRefresh(due);
    // Watchlist hot-reloaded with the customer on it before refresh runs.
    wl.load(
      [...SAMPLE_WATCHLIST, { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" }],
      "sample-v2",
    );
    const refreshed = eng.refreshCase(out.case.id, ANNA, due);
    expect(refreshed.risk.band).toBe("high");
    expect(refreshed.case.state).toBe("MANUAL_REVIEW");
    expect(refreshed.refresh?.escalated).toBe(true);
    expect(eng.refreshReport(due).riskMigrations).toEqual({ "low->high": 1 });
  });
});

describe("KYB refresh and monitoring interaction", () => {
  const SHORT = { lowMonths: 12, mediumMonths: 6, highMonths: 3 };

  it("refreshes a business case once its UBO's individual KYC is current again", () => {
    const { eng } = engine(SHORT);
    const anna = approveAnna(eng);
    const business = eng.verifyBusiness(businessInput(anna.case.id), NOW);
    expect(business.case.state).toBe("APPROVED");
    expect(business.case.kind).toBe("business");

    const due = new Date(Date.UTC(2012, 0, 1));
    const tick = eng.tickRefresh(due);
    expect(tick.newlyDueCaseIds.sort()).toEqual([anna.case.id, business.case.id].sort());
    expect(tick.report.dueCaseCount).toBe(2);

    eng.refreshCase(anna.case.id, ANNA, due);
    const refreshed = eng.refreshBusinessCase(business.case.id, businessInput(anna.case.id), due);
    expect(refreshed.case.state).toBe("APPROVED");
    expect(refreshed.refresh).toEqual({
      previousBand: "low",
      newBand: "low",
      escalated: false,
      renewed: true,
    });
    expect(refreshed.case.refreshDueAt?.toISOString()).toBe("2013-01-01T00:00:00.000Z");
    expect(eng.refreshReport(due).refreshedCaseCount).toBe(2);
  });

  it("a stale UBO blocks business refresh approval (UBO_UNVERIFIED, manual review)", () => {
    const { eng } = engine(SHORT);
    const anna = approveAnna(eng);
    const business = eng.verifyBusiness(businessInput(anna.case.id), NOW);
    const due = new Date(Date.UTC(2012, 0, 1));
    eng.tickRefresh(due);

    // Business refreshed while Anna's own KYC is still REFRESH_DUE.
    const refreshed = eng.refreshBusinessCase(business.case.id, businessInput(anna.case.id), due);
    expect(refreshed.ubos[0].verified).toBe(false);
    expect(refreshed.ubos[0].kycState).toBe("REFRESH_DUE");
    expect(refreshed.risk.reasons.map((r) => r.code)).toContain("UBO_UNVERIFIED");
    expect(refreshed.case.state).toBe("MANUAL_REVIEW");
    expect(refreshed.refresh?.escalated).toBe(true);
  });

  it("a malformed business refresh submission fails closed and leaves the case REFRESH_DUE", () => {
    const { eng } = engine(SHORT);
    const anna = approveAnna(eng);
    const business = eng.verifyBusiness(businessInput(anna.case.id), NOW);
    const due = new Date(Date.UTC(2012, 0, 1));
    eng.tickRefresh(due);
    const bad = businessInput(anna.case.id);
    bad.shareholders = [
      { kind: "person", name: "Anna Maria Eriksson", ownershipPercent: 80, kycCaseId: anna.case.id },
      { kind: "person", name: "Carol Danvers", ownershipPercent: 10 }, // sums to 90
    ];
    expect(() => eng.refreshBusinessCase(business.case.id, bad, due)).toThrow();
    expect(eng.cases.get(business.case.id).state).toBe("REFRESH_DUE");
    expect(eng.audit.forCase(business.case.id).map((e) => e.type)).not.toContain("refresh_started");
  });

  it("a watchlist hit while REFRESH_DUE escalates to REVIEW_REQUIRED; restore preserves the window", () => {
    const { eng } = engine();
    const out = approveAnna(eng);
    const due = new Date(Date.UTC(2012, 3, 16)); // document-capped due instant
    eng.tickRefresh(due);

    const report = eng.updateWatchlistAndRescreen(
      [...SAMPLE_WATCHLIST, { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" }],
      "sample-v2",
      new Date(Date.UTC(2014, 0, 2)),
    );
    expect(report.reopenedCaseCount).toBe(1);
    expect(eng.cases.get(out.case.id).state).toBe("REVIEW_REQUIRED");
    expect(eng.verificationStatus(out.case.id, due).status).toBe("REVIEW_REQUIRED");

    eng.updateWatchlistAndRescreen(SAMPLE_WATCHLIST, "sample-v3", new Date(Date.UTC(2014, 0, 3)));
    eng.confirmRescreenRestore(out.case.id, "reviewer-7", new Date(Date.UTC(2014, 0, 3)));
    const restored = eng.cases.get(out.case.id);
    expect(restored.state).toBe("APPROVED");
    // Restore is not a fresh verification: original window preserved, so
    // the case is immediately stale and the next tick re-fires refresh.
    expect(restored.verifiedAt?.toISOString()).toBe(NOW.toISOString());
    expect(restored.refreshDueAt?.toISOString()).toBe(due.toISOString());
    expect(eng.verificationStatus(out.case.id, new Date(Date.UTC(2014, 0, 3))).status).toBe("STALE");
    expect(eng.tickRefresh(new Date(Date.UTC(2014, 0, 3))).newlyDueCaseIds).toEqual([out.case.id]);
  });
});
