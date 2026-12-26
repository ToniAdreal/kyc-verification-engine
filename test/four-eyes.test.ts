import { describe, expect, it } from "vitest";
import { AuditLog } from "../src/audit.js";
import { CaseStore } from "../src/case.js";
import {
  FourEyesError,
  MakerCheckerReview,
  resolveFourEyesPolicy,
} from "../src/four-eyes.js";
import { KycEngine } from "../src/engine.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";
import type { RiskBand } from "../src/risk.js";

const T0 = new Date(Date.UTC(2026, 0, 1, 0, 0, 0));
const HOUR = 60 * 60 * 1000;

function setup(band: RiskBand | null = "medium", policy = {}) {
  const audit = new AuditLog();
  const cases = new CaseStore(audit);
  const fourEyes = new MakerCheckerReview(cases, audit, policy);
  const c = cases.create("Anna Eriksson", T0);
  cases.transition(c.id, "DOCUMENT_CHECK", { now: T0 });
  cases.transition(c.id, "SCREENING", { now: T0 });
  if (band !== null) {
    cases.recordRisk(c.id, { score: band === "low" ? 5 : band === "medium" ? 40 : 80, band, reasons: [] }, T0);
  }
  cases.transition(c.id, "MANUAL_REVIEW", { now: T0 });
  return { audit, cases, fourEyes, caseId: c.id };
}

describe("maker-checker four-eyes review", () => {
  it("proposes without moving the case, then a second reviewer confirms approval", () => {
    const { audit, cases, fourEyes, caseId } = setup("medium");
    const p = fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED", "documents verified, hit is namesake", T0);
    expect(p.status).toBe("PENDING");
    expect(p.riskBand).toBe("medium");
    expect(cases.get(caseId).state).toBe("MANUAL_REVIEW");
    const confirmed = fourEyes.confirmDecision(caseId, "lead-2", new Date(T0.getTime() + HOUR));
    expect(confirmed.status).toBe("CONFIRMED");
    expect(confirmed.checker).toBe("lead-2");
    const c = cases.get(caseId);
    expect(c.state).toBe("APPROVED");
    expect(c.decisionReason).toContain("proposed by analyst-1");
    expect(c.decisionReason).toContain("confirmed by lead-2");
    expect(c.verifiedAt).not.toBeNull(); // validity window granted on approval
    expect(audit.verifyChain()).toBe(true);
    const types = audit.forCase(caseId).map((e) => e.type);
    expect(types).toContain("four_eyes_proposed");
    expect(types).toContain("four_eyes_confirmed");
  });

  it("enforces segregation of duties, including case/whitespace identity variants", () => {
    const { cases, fourEyes, caseId } = setup("high");
    fourEyes.proposeDecision(caseId, "Reviewer-7", "APPROVED", "looks fine", T0);
    for (const alias of ["Reviewer-7", " reviewer-7 ", "REVIEWER-7"]) {
      expect(() => fourEyes.confirmDecision(caseId, alias, T0)).toThrowError(
        expect.objectContaining({ code: "SEGREGATION_OF_DUTIES" }),
      );
      expect(() => fourEyes.rejectProposal(caseId, alias, "no", T0)).toThrowError(
        expect.objectContaining({ code: "SEGREGATION_OF_DUTIES" }),
      );
    }
    expect(cases.get(caseId).state).toBe("MANUAL_REVIEW");
    expect(fourEyes.pendingProposal(caseId, T0)?.status).toBe("PENDING");
  });

  it("checker can send a proposal back; case stays in review and can be re-proposed", () => {
    const { audit, cases, fourEyes, caseId } = setup("medium");
    fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED", "approve", T0);
    const sent = fourEyes.rejectProposal(caseId, "lead-2", "need source-of-funds evidence", T0);
    expect(sent.status).toBe("REJECTED_BY_CHECKER");
    expect(sent.checkerNote).toBe("need source-of-funds evidence");
    expect(cases.get(caseId).state).toBe("MANUAL_REVIEW");
    const again = fourEyes.proposeDecision(caseId, "analyst-1", "REJECTED", "evidence not provided", T0);
    expect(again.id).not.toBe(sent.id);
    fourEyes.confirmDecision(caseId, "lead-2", T0);
    expect(cases.get(caseId).state).toBe("REJECTED");
    expect(fourEyes.proposalsFor(caseId).map((p) => p.status)).toEqual([
      "REJECTED_BY_CHECKER",
      "CONFIRMED",
    ]);
    expect(audit.forCase(caseId).map((e) => e.type)).toContain("four_eyes_rejected");
  });

  it("only the maker can withdraw, and withdrawal frees the case", () => {
    const { fourEyes, caseId } = setup("medium");
    fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED", "approve", T0);
    expect(() => fourEyes.withdrawProposal(caseId, "lead-2", T0)).toThrowError(
      expect.objectContaining({ code: "NOT_THE_MAKER" }),
    );
    expect(fourEyes.withdrawProposal(caseId, " analyst-1 ", T0).status).toBe("WITHDRAWN");
    expect(fourEyes.pendingProposal(caseId, T0)).toBeNull();
    expect(() => fourEyes.confirmDecision(caseId, "lead-2", T0)).toThrowError(
      expect.objectContaining({ code: "NO_PENDING_PROPOSAL" }),
    );
  });

  it("allows only one live proposal per case", () => {
    const { fourEyes, caseId } = setup("medium");
    fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED", "approve", T0);
    expect(() =>
      fourEyes.proposeDecision(caseId, "analyst-9", "REJECTED", "reject instead", T0),
    ).toThrowError(expect.objectContaining({ code: "PROPOSAL_ALREADY_PENDING" }));
  });

  it("expires proposals at the TTL instant; expired proposals cannot be confirmed", () => {
    const { audit, cases, fourEyes, caseId } = setup("medium", { proposalTtlMs: 2 * HOUR });
    fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED", "approve", T0);
    // One ms before expiry the proposal is still live.
    expect(fourEyes.pendingProposal(caseId, new Date(T0.getTime() + 2 * HOUR - 1))).not.toBeNull();
    const atExpiry = new Date(T0.getTime() + 2 * HOUR);
    expect(() => fourEyes.confirmDecision(caseId, "lead-2", atExpiry)).toThrowError(
      expect.objectContaining({ code: "PROPOSAL_EXPIRED" }),
    );
    expect(cases.get(caseId).state).toBe("MANUAL_REVIEW");
    expect(fourEyes.proposalsFor(caseId)[0].status).toBe("EXPIRED");
    expect(audit.forCase(caseId).map((e) => e.type)).toContain("four_eyes_expired");
    // A fresh proposal is allowed after expiry.
    const fresh = fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED", "re-checked", atExpiry);
    expect(fresh.status).toBe("PENDING");
  });

  it("refuses direct decisions where four eyes are required (medium/high/unknown band)", () => {
    for (const band of ["medium", "high", null] as const) {
      const { cases, fourEyes, caseId } = setup(band);
      expect(fourEyes.requiresFourEyes(caseId, "APPROVED")).toBe(true);
      expect(() =>
        fourEyes.decideDirectly(caseId, "analyst-1", "APPROVED", "solo approve", T0),
      ).toThrowError(expect.objectContaining({ code: "FOUR_EYES_REQUIRED" }));
      expect(cases.get(caseId).state).toBe("MANUAL_REVIEW");
    }
  });

  it("allows direct decisions for low-band cases and audits the reviewer", () => {
    const { audit, cases, fourEyes, caseId } = setup("low");
    expect(fourEyes.requiresFourEyes(caseId)).toBe(false);
    const c = fourEyes.decideDirectly(caseId, "analyst-1", "APPROVED", "low risk, docs clean", T0);
    expect(c.state).toBe("APPROVED");
    expect(c.decisionReason).toContain("manual approved by analyst-1");
    expect(audit.forCase(caseId).map((e) => e.type)).toContain("four_eyes_direct_decision");
    expect(cases.get(caseId).verifiedAt).not.toBeNull();
  });

  it("honours a narrowed policy: only approvals dual-controlled, rejections direct", () => {
    const { cases, fourEyes, caseId } = setup("high", { requiredDecisions: ["APPROVED"] });
    expect(fourEyes.requiresFourEyes(caseId, "APPROVED")).toBe(true);
    expect(fourEyes.requiresFourEyes(caseId, "REJECTED")).toBe(false);
    fourEyes.decideDirectly(caseId, "analyst-1", "REJECTED", "confirmed sanctions hit", T0);
    expect(cases.get(caseId).state).toBe("REJECTED");
  });

  it("empty requiredBands disables four eyes entirely, even for unknown band", () => {
    const { fourEyes, caseId } = setup(null, { requiredBands: [] });
    expect(fourEyes.requiresFourEyes(caseId, "APPROVED")).toBe(false);
    expect(fourEyes.decideDirectly(caseId, "analyst-1", "APPROVED", "policy off", T0).state).toBe(
      "APPROVED",
    );
  });

  it("rejects proposals/decisions for cases not in review", () => {
    const audit = new AuditLog();
    const cases = new CaseStore(audit);
    const fourEyes = new MakerCheckerReview(cases, audit);
    const c = cases.create("Anna Eriksson", T0); // PENDING
    expect(() => fourEyes.proposeDecision(c.id, "a", "APPROVED", "r", T0)).toThrowError(
      expect.objectContaining({ code: "CASE_NOT_IN_REVIEW" }),
    );
    expect(() => fourEyes.decideDirectly(c.id, "a", "APPROVED", "r", T0)).toThrowError(
      expect.objectContaining({ code: "CASE_NOT_IN_REVIEW" }),
    );
  });

  it("fails closed on blank identities, blank reasons, and bad decisions", () => {
    const { fourEyes, caseId } = setup("medium");
    expect(() => fourEyes.proposeDecision(caseId, "  ", "APPROVED", "r", T0)).toThrowError(
      expect.objectContaining({ code: "INVALID_REVIEWER" }),
    );
    expect(() => fourEyes.proposeDecision(caseId, "a", "APPROVED", " ", T0)).toThrowError(
      expect.objectContaining({ code: "MISSING_REASON" }),
    );
    expect(() =>
      fourEyes.proposeDecision(caseId, "a", "MAYBE" as never, "r", T0),
    ).toThrowError(expect.objectContaining({ code: "INVALID_DECISION" }));
    fourEyes.proposeDecision(caseId, "a", "APPROVED", "r", T0);
    expect(() => fourEyes.rejectProposal(caseId, "b", "", T0)).toThrowError(
      expect.objectContaining({ code: "MISSING_REASON" }),
    );
  });

  it("validates policy fail-closed", () => {
    expect(() => resolveFourEyesPolicy({ proposalTtlMs: 0 })).toThrow(FourEyesError);
    expect(() => resolveFourEyesPolicy({ proposalTtlMs: Number.NaN })).toThrow(FourEyesError);
    expect(() => resolveFourEyesPolicy({ requiredBands: ["medium", "medium"] })).toThrow(
      FourEyesError,
    );
    expect(() => resolveFourEyesPolicy({ requiredBands: ["critical" as never] })).toThrow(
      FourEyesError,
    );
    expect(() => resolveFourEyesPolicy({ requiredDecisions: ["MAYBE" as never] })).toThrow(
      FourEyesError,
    );
    expect(resolveFourEyesPolicy().proposalTtlMs).toBe(72 * HOUR);
  });

  it("checker queue is oldest-first and report counts outcomes + confirm latency", () => {
    const audit = new AuditLog();
    const cases = new CaseStore(audit);
    const fourEyes = new MakerCheckerReview(cases, audit, { proposalTtlMs: 10 * HOUR });
    const mk = (name: string) => {
      const c = cases.create(name, T0);
      cases.transition(c.id, "DOCUMENT_CHECK", { now: T0 });
      cases.transition(c.id, "SCREENING", { now: T0 });
      cases.recordRisk(c.id, { score: 40, band: "medium", reasons: [] }, T0);
      cases.transition(c.id, "MANUAL_REVIEW", { now: T0 });
      return c.id;
    };
    const a = mk("A");
    const b = mk("B");
    const d = mk("D");
    fourEyes.proposeDecision(b, "analyst-1", "APPROVED", "r", new Date(T0.getTime() + HOUR));
    fourEyes.proposeDecision(a, "analyst-1", "REJECTED", "r", T0);
    fourEyes.proposeDecision(d, "analyst-1", "APPROVED", "r", T0);
    expect(fourEyes.checkerQueue(T0).map((p) => p.caseId)).toEqual([a, d, b]);
    fourEyes.confirmDecision(a, "lead-2", new Date(T0.getTime() + 2 * HOUR));
    fourEyes.withdrawProposal(d, "analyst-1", T0);
    const report = fourEyes.report(new Date(T0.getTime() + 3 * HOUR));
    expect(report.pendingCount).toBe(1);
    expect(report.pendingCaseIds).toEqual([b]);
    expect(report.confirmedCount).toBe(1);
    expect(report.withdrawnCount).toBe(1);
    expect(report.meanConfirmMs).toBe(2 * HOUR);
    // Past b's expiry the report closes it out as expired.
    const later = fourEyes.report(new Date(T0.getTime() + 12 * HOUR));
    expect(later.pendingCount).toBe(0);
    expect(later.expiredCount).toBe(1);
  });

  it("works on REVIEW_REQUIRED (monitoring-reopened) cases", () => {
    const { cases, fourEyes, caseId } = setup("low");
    fourEyes.decideDirectly(caseId, "analyst-1", "APPROVED", "clean", T0);
    cases.transition(caseId, "REVIEW_REQUIRED", { now: T0, reason: "watchlist hit" });
    // Band is low, but a checker flow is still available when wanted.
    fourEyes.proposeDecision(caseId, "analyst-1", "REJECTED", "hit confirmed", T0);
    fourEyes.confirmDecision(caseId, "lead-2", T0);
    expect(cases.get(caseId).state).toBe("REJECTED");
  });

  it("engine exposes fourEyes sharing the case store and audit chain", () => {
    const wl = new Watchlist();
    wl.load(SAMPLE_WATCHLIST, "sample-v1");
    const engine = new KycEngine(wl, "secret", { fourEyesPolicy: { proposalTtlMs: HOUR } });
    expect(engine.fourEyes.policy.proposalTtlMs).toBe(HOUR);
    const c = engine.cases.create("Anna Eriksson", T0);
    engine.cases.transition(c.id, "DOCUMENT_CHECK", { now: T0 });
    engine.cases.transition(c.id, "SCREENING", { now: T0 });
    engine.cases.recordRisk(c.id, { score: 40, band: "medium", reasons: [] }, T0);
    engine.cases.transition(c.id, "MANUAL_REVIEW", { now: T0 });
    engine.fourEyes.proposeDecision(c.id, "analyst-1", "APPROVED", "verified", T0);
    engine.fourEyes.confirmDecision(c.id, "lead-2", T0);
    expect(engine.cases.get(c.id).state).toBe("APPROVED");
    expect(engine.audit.verifyChain()).toBe(true);
    expect(engine.fourEyes.report(T0).confirmedCount).toBe(1);
  });
});
