import { describe, expect, it } from "vitest";
import { AdverseActionRegistry } from "../src/adverse-action.js";
import { AuditLog } from "../src/audit.js";
import { CaseStore } from "../src/case.js";
import type { RiskAssessment } from "../src/risk.js";
import {
  selectStepUpChallenge,
  StepUpError,
  StepUpRegistry,
  type StepUpVerifier,
} from "../src/step-up.js";

const T0 = new Date("2026-12-30T00:00:00.000Z");
const HOUR = 60 * 60 * 1000;

function mediumCase(
  reasons: RiskAssessment["reasons"],
  verifier: StepUpVerifier = () => false,
  opts: { withNotice?: boolean; maxAttempts?: number; challengeTtlMs?: number } = {},
) {
  const audit = new AuditLog();
  const cases = new CaseStore(audit);
  const c = cases.create("Step Up Subject", T0);
  cases.transition(c.id, "DOCUMENT_CHECK", { now: T0 });
  cases.transition(c.id, "SCREENING", { now: T0 });
  const score = reasons.reduce((s, r) => s + r.points, 0);
  const band = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
  cases.recordRisk(c.id, { score, band, reasons }, T0);
  cases.transition(c.id, "MANUAL_REVIEW", { reason: "medium_band", now: T0 });
  const adverseActions = opts.withNotice
    ? new AdverseActionRegistry({ audit, cases })
    : undefined;
  const registry = new StepUpRegistry({
    cases,
    audit,
    adverseActions,
    verifier,
    policy: { maxAttempts: opts.maxAttempts ?? 3, challengeTtlMs: opts.challengeTtlMs ?? 72 * HOUR },
  });
  return { audit, cases, caseId: c.id, registry, adverseActions };
}

describe("step-up selection", () => {
  it("selects challenge type by signal family with document > liveness > otp priority", () => {
    expect(
      selectStepUpChallenge({
        score: 45,
        band: "medium",
        reasons: [
          { code: "SHARED_DEVICE", points: 20 },
          { code: "NAME_MISMATCH", points: 25 },
        ],
      }),
    ).toMatchObject({ type: "document_recheck", targetReasonCodes: ["NAME_MISMATCH"], targetPoints: 25 });
    expect(
      selectStepUpChallenge({
        score: 50,
        band: "medium",
        reasons: [
          { code: "VELOCITY_HIGH", points: 30 },
          { code: "POSSIBLE_DUPLICATE_PERSON", points: 20 },
        ],
      })?.type,
    ).toBe("liveness_recheck");
    expect(
      selectStepUpChallenge({
        score: 30,
        band: "medium",
        reasons: [{ code: "VELOCITY_HIGH", points: 30 }],
      })?.type,
    ).toBe("otp_channel");
  });

  it("refuses low, high, and non-remediable medium risk by name", () => {
    expect(selectStepUpChallenge({ score: 10, band: "low", reasons: [{ code: "NAME_MISMATCH", points: 10 }] })).toBeNull();
    expect(selectStepUpChallenge({ score: 85, band: "high", reasons: [{ code: "NAME_MISMATCH", points: 25 }, { code: "SCREENING_HIT_HIGH", points: 60 }] })).toBeNull();
    expect(selectStepUpChallenge({ score: 30, band: "medium", reasons: [{ code: "SCREENING_HIT_MEDIUM", points: 30 }] })).toBeNull();
    const { registry, caseId } = mediumCase([{ code: "SCREENING_HIT_MEDIUM", points: 30 }]);
    expect(() => registry.startChallenge(caseId, T0)).toThrowError(
      expect.objectContaining({ code: "STEP_UP_NOT_REQUIRED" }),
    );
  });

  it("allows only one open challenge per case and validates policy fail-closed", () => {
    const { registry, caseId } = mediumCase([{ code: "NAME_MISMATCH", points: 25 }, { code: "DOC_EXPIRING_SOON", points: 10 }]);
    const ch = registry.startChallenge(caseId, T0);
    expect(ch).toMatchObject({ type: "document_recheck", status: "pending", attemptsUsed: 0, maxAttempts: 3 });
    expect(() => registry.startChallenge(caseId, T0)).toThrowError(
      expect.objectContaining({ code: "STEP_UP_ALREADY_OPEN" }),
    );
    expect(
      () =>
        new StepUpRegistry({
          cases: new CaseStore(new AuditLog()),
          verifier: () => true,
          policy: { maxAttempts: 0 },
        }),
    ).toThrowError(StepUpError);
  });
});

describe("step-up attempts and expiry", () => {
  it("exhaustion is named STEP_UP_EXHAUSTED, routes to manual review, issues step_up_failed notice", () => {
    const { registry, cases, caseId, adverseActions } = mediumCase(
      [{ code: "NAME_MISMATCH", points: 25 }, { code: "SCREENING_HIT_MEDIUM", points: 30 }],
      () => false,
      { withNotice: true, maxAttempts: 2 },
    );
    const ch = registry.startChallenge(caseId, T0);
    const first = registry.submitAnswer(ch.id, "wrong-1", new Date(T0.getTime() + HOUR));
    expect(first).toMatchObject({ outcome: "failed_attempt", attemptsRemaining: 1, code: null });
    const second = registry.submitAnswer(ch.id, "wrong-2", new Date(T0.getTime() + 2 * HOUR));
    expect(second).toMatchObject({ outcome: "exhausted", code: "STEP_UP_EXHAUSTED", attemptsRemaining: 0 });
    expect(second.challenge.status).toBe("exhausted");
    expect(cases.get(caseId).state).toBe("MANUAL_REVIEW");
    expect(cases.get(caseId).decisionReason).toBe("step_up_exhausted");
    expect(second.noticeId).not.toBeNull();
    const notices = adverseActions!.noticesForCase(caseId);
    expect(notices).toHaveLength(1);
    expect(notices[0].decision).toBe("step_up_failed");
    expect(notices[0].reasons.map((r) => r.code)).toEqual(["NAME_MISMATCH"]);
    expect(() => registry.submitAnswer(ch.id, "again", new Date(T0.getTime() + 3 * HOUR))).toThrowError(
      expect.objectContaining({ code: "STEP_UP_NOT_PENDING" }),
    );
  });

  it("a pass on the last allowed attempt still passes", () => {
    let calls = 0;
    const { registry, caseId } = mediumCase(
      [{ code: "VELOCITY_HIGH", points: 30 }],
      () => ++calls >= 3,
      { maxAttempts: 3 },
    );
    const ch = registry.startChallenge(caseId, T0);
    registry.submitAnswer(ch.id, "a", T0);
    registry.submitAnswer(ch.id, "b", T0);
    expect(registry.submitAnswer(ch.id, "c", T0).outcome).toBe("passed");
  });

  it("expiry boundary: exactly at expiresAt is already expired; one ms before is accepted", () => {
    const { registry, cases, caseId, adverseActions } = mediumCase(
      [{ code: "NAME_MISMATCH", points: 35 }],
      () => true,
      { withNotice: true, challengeTtlMs: 2 * HOUR },
    );
    const ch = registry.startChallenge(caseId, T0);
    expect(ch.expiresAt).toBe(new Date(T0.getTime() + 2 * HOUR).toISOString());
    expect(() =>
      registry.submitAnswer(ch.id, "late", new Date(T0.getTime() + 2 * HOUR)),
    ).toThrowError(expect.objectContaining({ code: "STEP_UP_EXPIRED" }));
    const expired = registry.getChallenge(ch.id);
    expect(expired.status).toBe("expired");
    expect(expired.noticeId).not.toBeNull();
    expect(adverseActions!.noticesForCase(caseId)[0].decision).toBe("step_up_failed");
    expect(cases.get(caseId).decisionReason).toBe("step_up_expired");

    const fresh = mediumCase([{ code: "NAME_MISMATCH", points: 35 }], () => true, {
      challengeTtlMs: 2 * HOUR,
    });
    const ch2 = fresh.registry.startChallenge(fresh.caseId, T0);
    expect(
      fresh.registry.submitAnswer(ch2.id, "just-in-time", new Date(T0.getTime() + 2 * HOUR - 1)).outcome,
    ).toBe("passed");
  });

  it("sweepExpired expires only pending challenges past their window", () => {
    const { registry, caseId } = mediumCase([{ code: "NAME_MISMATCH", points: 35 }], () => true, {
      challengeTtlMs: HOUR,
    });
    const ch = registry.startChallenge(caseId, T0);
    expect(registry.sweepExpired(new Date(T0.getTime() + HOUR - 1))).toHaveLength(0);
    const swept = registry.sweepExpired(new Date(T0.getTime() + HOUR));
    expect(swept.map((c) => c.id)).toEqual([ch.id]);
    expect(registry.sweepExpired(new Date(T0.getTime() + 2 * HOUR))).toHaveLength(0);
  });

  it("a verifier exception counts as a failed attempt and its message is never audited", () => {
    const { registry, caseId, audit } = mediumCase([{ code: "NAME_MISMATCH", points: 35 }], () => {
      throw new Error("verifier blew up on answer SECRET-ANSWER-42");
    });
    const ch = registry.startChallenge(caseId, T0);
    const result = registry.submitAnswer(ch.id, "SECRET-ANSWER-42", T0);
    expect(result.outcome).toBe("failed_attempt");
    expect(JSON.stringify(audit.all)).not.toContain("SECRET-ANSWER-42");
    expect(JSON.stringify(audit.all)).not.toContain("verifier blew up");
  });
});

describe("step-up pass write-back and audit", () => {
  it("pass removes target points, recomputes band, resumes manual review without auto-approving", () => {
    const { registry, cases, caseId } = mediumCase(
      [
        { code: "NAME_MISMATCH", points: 25 },
        { code: "DOC_EXPIRING_SOON", points: 10 },
        { code: "COUNTRY_RISK_ELEVATED", points: 15 },
      ],
      (input) => input.answer === "correct",
    );
    const ch = registry.startChallenge(caseId, T0);
    const result = registry.submitAnswer(ch.id, "correct", new Date(T0.getTime() + HOUR));
    expect(result.outcome).toBe("passed");
    expect(result.adjustedRisk).toEqual({
      score: 15,
      band: "low",
      reasons: [{ code: "COUNTRY_RISK_ELEVATED", points: 15 }],
    });
    expect(result.challenge).toMatchObject({ pointsReduced: 35, resultingScore: 15, resultingBand: "low" });
    const c = cases.get(caseId);
    expect(c.state).toBe("MANUAL_REVIEW");
    expect(c.risk?.score).toBe(15);
    expect(c.decisionReason).toBe("step_up_passed_resume_review");
  });

  it("audit chain records challenge events but never the submitted answer", () => {
    const { registry, caseId, audit } = mediumCase(
      [{ code: "VELOCITY_HIGH", points: 30 }],
      (input) => input.answer === "731905",
    );
    const ch = registry.startChallenge(caseId, T0);
    registry.submitAnswer(ch.id, "000000", T0);
    registry.submitAnswer(ch.id, "731905", T0);
    const types = audit.forCase(caseId).map((e) => e.type);
    expect(types).toContain("step_up_challenge_started");
    expect(types).toContain("step_up_attempt_failed");
    expect(types).toContain("step_up_passed");
    expect(JSON.stringify(audit.all)).not.toContain("731905");
    expect(audit.verifyChain()).toBe(true);
  });

  it("report counts by type/status and pass rate over terminal challenges", () => {
    const { registry, caseId } = mediumCase([{ code: "NAME_MISMATCH", points: 35 }], () => true);
    expect(registry.report(T0).passRate).toBeNull();
    const ch = registry.startChallenge(caseId, T0);
    registry.submitAnswer(ch.id, "ok", T0);
    const report = registry.report(T0);
    expect(report).toMatchObject({
      totalChallenges: 1,
      byType: { document_recheck: 1, liveness_recheck: 0, otp_channel: 0 },
      byStatus: { pending: 0, passed: 1, exhausted: 0, expired: 0 },
      passRate: 1,
    });
  });
});
