/**
 * Step-up verification orchestration.
 *
 * A medium-band case used to have exactly one path: the manual-review
 * queue. Step-up gives the customer a self-service chance to remediate
 * the signals that put them there, under a bounded challenge:
 *
 * - Selection is risk-triggered and signal-driven. Only medium-band
 *   individual cases qualify: low band needs no additional check, and
 *   high band is never talked down by a self-service challenge. Within
 *   medium, the contributing reason codes pick the challenge type —
 *   document/identity-data defects route to `document_recheck`,
 *   possible-duplicate-person to `liveness_recheck`, and shared-device
 *   / velocity signals to `otp_channel` (channel control). Priority is
 *   document > liveness > otp when several families fire, and the
 *   codes of the chosen family become the challenge's target codes.
 *   A medium case whose points come only from non-remediable signals
 *   (screening hits, adverse media, country risk, ...) gets no
 *   challenge (`STEP_UP_NOT_REQUIRED`) and stays with a reviewer.
 * - The answer check itself is a caller-injected verifier callback.
 *   This repo performs no biometrics, sends no SMS/email codes, and
 *   re-reads no documents; it orchestrates issuance, attempts, expiry,
 *   and write-back around whatever verifier the caller wires in.
 * - Each challenge carries an attempt limit (default 3) and an expiry
 *   instant; the window is `[issuedAt, expiresAt)`, so a submission
 *   exactly at `expiresAt` is already expired (`STEP_UP_EXPIRED`).
 *   A verifier exception counts as a failed attempt (fail-closed:
 *   probing through exceptions still burns attempts). Exhausting the
 *   attempts ends the challenge named `STEP_UP_EXHAUSTED`; both
 *   exhaustion and expiry route the case to `MANUAL_REVIEW` and, when
 *   an adverse-action registry is wired, issue the `step_up_failed`
 *   customer notice (adverse-action.ts) from the target reason codes.
 * - A pass never auto-approves. The target codes' points are removed
 *   from the case risk, score and band are recomputed and recorded,
 *   and the case resumes in `MANUAL_REVIEW` for a reviewer decision
 *   at the reduced score.
 * - Challenge events enter the hash-chained audit log, but the
 *   customer's answer, any verifier detail, and any verifier error
 *   message never do — the chain records that an attempt happened,
 *   not what was submitted.
 *
 * Honest boundary: the challenge-type mapping, attempt limit, and TTL
 * are caller sample policy, and the verifier is caller-supplied; the
 * strength of a step-up is exactly the strength of that verifier.
 */

import type { AdverseActionRegistry } from "./adverse-action.js";
import type { AuditLog } from "./audit.js";
import type { CaseStore } from "./case.js";
import { riskBandForScore, type ReasonCode, type RiskAssessment, type RiskBand } from "./risk.js";

export type StepUpChallengeType = "document_recheck" | "liveness_recheck" | "otp_channel";

export const STEP_UP_CHALLENGE_TYPES: readonly StepUpChallengeType[] = [
  "document_recheck",
  "liveness_recheck",
  "otp_channel",
];

export type StepUpChallengeStatus = "pending" | "passed" | "exhausted" | "expired";

export type StepUpErrorCode =
  | "STEP_UP_INVALID_INPUT"
  | "STEP_UP_NOT_REQUIRED"
  | "STEP_UP_CASE_NOT_ELIGIBLE"
  | "STEP_UP_ALREADY_OPEN"
  | "STEP_UP_NOT_FOUND"
  | "STEP_UP_NOT_PENDING"
  | "STEP_UP_EXPIRED";

export class StepUpError extends Error {
  readonly code: StepUpErrorCode;
  constructor(code: StepUpErrorCode, message: string) {
    super(message);
    this.name = "StepUpError";
    this.code = code;
  }
}

/** Reason-code families each challenge type can remediate. */
export const STEP_UP_TARGET_CODES: Record<StepUpChallengeType, readonly ReasonCode[]> = {
  document_recheck: [
    "DOC_CHECK_FAILED",
    "DOC_EXPIRED",
    "DOC_EXPIRING_SOON",
    "NAME_MISMATCH",
    "DOB_MISMATCH",
    "PROOF_OF_ADDRESS_EXPIRED",
    "PROOF_OF_ADDRESS_NAME_MISMATCH",
    "PROOF_OF_ADDRESS_COUNTRY_MISMATCH",
    "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED",
    "PROOF_OF_ADDRESS_UNVERIFIABLE",
  ],
  liveness_recheck: ["POSSIBLE_DUPLICATE_PERSON"],
  otp_channel: ["SHARED_DEVICE", "DEVICE_VELOCITY_HIGH", "VELOCITY_HIGH"],
};

export interface StepUpSelection {
  type: StepUpChallengeType;
  /** Contributing codes of the chosen family; removed on a pass. */
  targetReasonCodes: ReasonCode[];
  targetPoints: number;
}

/**
 * Pick the challenge for a risk assessment, or null when step-up does
 * not apply (low/high band, or medium with no remediable signal).
 */
export function selectStepUpChallenge(risk: RiskAssessment | null): StepUpSelection | null {
  if (!risk || risk.band !== "medium") return null;
  for (const type of STEP_UP_CHALLENGE_TYPES) {
    const family = new Set(STEP_UP_TARGET_CODES[type]);
    const targets = risk.reasons.filter((r) => family.has(r.code) && r.points > 0);
    if (targets.length > 0) {
      return {
        type,
        targetReasonCodes: targets.map((r) => r.code),
        targetPoints: targets.reduce((s, r) => s + r.points, 0),
      };
    }
  }
  return null;
}

export interface StepUpPolicy {
  version: string;
  maxAttempts: number;
  challengeTtlMs: number;
}

export const DEFAULT_STEP_UP_POLICY: StepUpPolicy = {
  version: "step-up-v1",
  maxAttempts: 3,
  challengeTtlMs: 72 * 60 * 60 * 1000,
};

export function resolveStepUpPolicy(input: Partial<StepUpPolicy> = {}): StepUpPolicy {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new StepUpError("STEP_UP_INVALID_INPUT", "step-up policy must be an object");
  }
  const version = input.version ?? DEFAULT_STEP_UP_POLICY.version;
  if (typeof version !== "string" || version.trim().length === 0 || version.length > 100) {
    throw new StepUpError(
      "STEP_UP_INVALID_INPUT",
      "step-up policy version must be a non-empty string of at most 100 characters",
    );
  }
  const maxAttempts = input.maxAttempts ?? DEFAULT_STEP_UP_POLICY.maxAttempts;
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 10) {
    throw new StepUpError(
      "STEP_UP_INVALID_INPUT",
      `step-up policy maxAttempts must be a whole number in 1..10, got ${maxAttempts}`,
    );
  }
  const challengeTtlMs = input.challengeTtlMs ?? DEFAULT_STEP_UP_POLICY.challengeTtlMs;
  if (!Number.isFinite(challengeTtlMs) || challengeTtlMs <= 0 || challengeTtlMs > 30 * 24 * 60 * 60 * 1000) {
    throw new StepUpError(
      "STEP_UP_INVALID_INPUT",
      `step-up policy challengeTtlMs must be positive and at most 30 days, got ${challengeTtlMs}`,
    );
  }
  return { version: version.trim(), maxAttempts, challengeTtlMs };
}

export interface StepUpChallenge {
  id: string;
  caseId: string;
  type: StepUpChallengeType;
  status: StepUpChallengeStatus;
  targetReasonCodes: ReasonCode[];
  targetPoints: number;
  /** Risk snapshot the challenge was issued against. */
  issuedScore: number;
  issuedBand: RiskBand;
  attemptsUsed: number;
  maxAttempts: number;
  issuedAt: string;
  expiresAt: string;
  policyVersion: string;
  resolvedAt: string | null;
  /** Points removed from case risk on a pass; null until passed. */
  pointsReduced: number | null;
  resultingScore: number | null;
  resultingBand: RiskBand | null;
  /** step_up_failed notice issued on exhaustion/expiry, when wired. */
  noticeId: string | null;
}

/**
 * Caller-injected answer check. Receives the submitted answer (never
 * stored or audited by this registry) and returns pass/fail. Any
 * detail in the result object is dropped unread.
 */
export type StepUpVerifier = (input: {
  challengeId: string;
  caseId: string;
  type: StepUpChallengeType;
  /** 1-based attempt number being checked. */
  attempt: number;
  answer: unknown;
}) => boolean | { passed: boolean };

export interface StepUpSubmitResult {
  challenge: StepUpChallenge;
  outcome: "passed" | "failed_attempt" | "exhausted";
  /** Named `STEP_UP_EXHAUSTED` on exhaustion; null otherwise. */
  code: "STEP_UP_EXHAUSTED" | null;
  attemptsRemaining: number;
  /** Case risk after a pass; null on a failed/exhausted attempt. */
  adjustedRisk: RiskAssessment | null;
  noticeId: string | null;
}

export interface StepUpReport {
  asOf: string;
  policyVersion: string;
  totalChallenges: number;
  byType: Record<StepUpChallengeType, number>;
  byStatus: Record<StepUpChallengeStatus, number>;
  /** Passed / terminal challenges; null when none has resolved. */
  passRate: number | null;
}

export interface StepUpRegistryOptions {
  cases: CaseStore;
  verifier: StepUpVerifier;
  audit?: AuditLog;
  /** When wired, exhaustion/expiry issue the step_up_failed notice. */
  adverseActions?: AdverseActionRegistry;
  policy?: Partial<StepUpPolicy>;
}

function requireValidDate(value: Date, field: string): Date {
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new StepUpError("STEP_UP_INVALID_INPUT", `step-up ${field} must be a valid date`);
  }
  return value;
}

export class StepUpRegistry {
  private policy: StepUpPolicy;
  private challenges: StepUpChallenge[] = [];
  private seq = 0;
  private readonly cases: CaseStore;
  private readonly verifier: StepUpVerifier;
  private readonly audit?: AuditLog;
  private readonly adverseActions?: AdverseActionRegistry;

  constructor(opts: StepUpRegistryOptions) {
    if (!opts?.cases) {
      throw new StepUpError("STEP_UP_INVALID_INPUT", "step-up registry requires a case store");
    }
    if (typeof opts.verifier !== "function") {
      throw new StepUpError(
        "STEP_UP_INVALID_INPUT",
        "step-up registry requires a caller-injected verifier callback",
      );
    }
    this.policy = resolveStepUpPolicy(opts.policy);
    this.cases = opts.cases;
    this.verifier = opts.verifier;
    this.audit = opts.audit;
    this.adverseActions = opts.adverseActions;
  }

  get currentPolicy(): StepUpPolicy {
    return structuredClone(this.policy);
  }

  /**
   * Issue the challenge the case's current risk selects. The case is
   * parked in MANUAL_REVIEW while the challenge is open (SCREENING /
   * REVIEW_REQUIRED transition there; MANUAL_REVIEW stays), so no
   * decision lands mid-challenge. One open challenge per case.
   */
  startChallenge(caseId: string, now = new Date()): StepUpChallenge {
    requireValidDate(now, "issuedAt");
    const c = this.cases.get(caseId);
    if (c.kind !== "individual") {
      throw new StepUpError(
        "STEP_UP_CASE_NOT_ELIGIBLE",
        `case ${caseId} is a ${c.kind} case; step-up applies to individual KYC only`,
      );
    }
    if (c.state !== "SCREENING" && c.state !== "MANUAL_REVIEW" && c.state !== "REVIEW_REQUIRED") {
      throw new StepUpError(
        "STEP_UP_CASE_NOT_ELIGIBLE",
        `case ${caseId} is ${c.state}; step-up requires an undecided case`,
      );
    }
    if (this.challenges.some((ch) => ch.caseId === caseId && ch.status === "pending")) {
      throw new StepUpError(
        "STEP_UP_ALREADY_OPEN",
        `case ${caseId} already has a pending step-up challenge`,
      );
    }
    const selection = selectStepUpChallenge(c.risk);
    if (!selection || !c.risk) {
      throw new StepUpError(
        "STEP_UP_NOT_REQUIRED",
        `case ${caseId} risk (${c.risk ? `${c.risk.band}/${c.risk.score}` : "unscored"}) ` +
          "selects no step-up challenge",
      );
    }
    if (c.state !== "MANUAL_REVIEW") {
      this.cases.transition(caseId, "MANUAL_REVIEW", { reason: "step_up_pending", now });
    }
    const challenge: StepUpChallenge = {
      id: `STEPUP-${++this.seq}`,
      caseId,
      type: selection.type,
      status: "pending",
      targetReasonCodes: selection.targetReasonCodes,
      targetPoints: selection.targetPoints,
      issuedScore: c.risk.score,
      issuedBand: c.risk.band,
      attemptsUsed: 0,
      maxAttempts: this.policy.maxAttempts,
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + this.policy.challengeTtlMs).toISOString(),
      policyVersion: this.policy.version,
      resolvedAt: null,
      pointsReduced: null,
      resultingScore: null,
      resultingBand: null,
      noticeId: null,
    };
    this.challenges.push(challenge);
    this.audit?.append(
      caseId,
      "step_up_challenge_started",
      {
        challengeId: challenge.id,
        type: challenge.type,
        targetReasonCodes: challenge.targetReasonCodes,
        targetPoints: challenge.targetPoints,
        maxAttempts: challenge.maxAttempts,
        expiresAt: challenge.expiresAt,
        policyVersion: challenge.policyVersion,
      },
      now,
    );
    return structuredClone(challenge);
  }

  /**
   * Submit an answer for checking. The answer goes only to the
   * injected verifier; it is never stored or audited. Exactly at
   * `expiresAt` the challenge is already expired: the expiry is
   * recorded (case to MANUAL_REVIEW, step_up_failed notice when
   * wired) and the submission is refused named `STEP_UP_EXPIRED`.
   */
  submitAnswer(challengeId: string, answer: unknown, now = new Date()): StepUpSubmitResult {
    requireValidDate(now, "submittedAt");
    const challenge = this.find(challengeId);
    if (challenge.status !== "pending") {
      throw new StepUpError(
        "STEP_UP_NOT_PENDING",
        `step-up challenge ${challenge.id} is ${challenge.status}; no answer can be submitted`,
      );
    }
    if (now.getTime() >= Date.parse(challenge.expiresAt)) {
      this.expire(challenge, now);
      throw new StepUpError(
        "STEP_UP_EXPIRED",
        `step-up challenge ${challenge.id} expired at ${challenge.expiresAt}`,
      );
    }
    challenge.attemptsUsed += 1;
    let passed = false;
    let verifierError = false;
    try {
      const verdict = this.verifier({
        challengeId: challenge.id,
        caseId: challenge.caseId,
        type: challenge.type,
        attempt: challenge.attemptsUsed,
        answer,
      });
      passed = verdict === true || (typeof verdict === "object" && verdict !== null && verdict.passed === true);
    } catch {
      // Fail-closed: a verifier exception is a failed attempt. The
      // error itself is dropped — it may echo the submitted answer.
      verifierError = true;
      passed = false;
    }
    if (passed) return this.pass(challenge, now);
    if (challenge.attemptsUsed >= challenge.maxAttempts) {
      return this.exhaust(challenge, now, verifierError);
    }
    this.audit?.append(
      challenge.caseId,
      "step_up_attempt_failed",
      {
        challengeId: challenge.id,
        type: challenge.type,
        attemptsUsed: challenge.attemptsUsed,
        maxAttempts: challenge.maxAttempts,
        verifierError,
      },
      now,
    );
    return {
      challenge: structuredClone(challenge),
      outcome: "failed_attempt",
      code: null,
      attemptsRemaining: challenge.maxAttempts - challenge.attemptsUsed,
      adjustedRisk: null,
      noticeId: null,
    };
  }

  /** Expire every pending challenge whose window has run out. */
  sweepExpired(now = new Date()): StepUpChallenge[] {
    requireValidDate(now, "now");
    const expired: StepUpChallenge[] = [];
    for (const challenge of this.challenges) {
      if (challenge.status === "pending" && now.getTime() >= Date.parse(challenge.expiresAt)) {
        this.expire(challenge, now);
        expired.push(structuredClone(challenge));
      }
    }
    return expired;
  }

  getChallenge(challengeId: string): StepUpChallenge {
    return structuredClone(this.find(challengeId));
  }

  challengesForCase(caseId: string): StepUpChallenge[] {
    return this.challenges.filter((ch) => ch.caseId === caseId).map((ch) => structuredClone(ch));
  }

  openChallengeForCase(caseId: string): StepUpChallenge | null {
    const open = this.challenges.find((ch) => ch.caseId === caseId && ch.status === "pending");
    return open ? structuredClone(open) : null;
  }

  report(now = new Date()): StepUpReport {
    requireValidDate(now, "asOf");
    const byType: Record<StepUpChallengeType, number> = {
      document_recheck: 0,
      liveness_recheck: 0,
      otp_channel: 0,
    };
    const byStatus: Record<StepUpChallengeStatus, number> = {
      pending: 0,
      passed: 0,
      exhausted: 0,
      expired: 0,
    };
    for (const ch of this.challenges) {
      byType[ch.type] += 1;
      byStatus[ch.status] += 1;
    }
    const terminal = byStatus.passed + byStatus.exhausted + byStatus.expired;
    return {
      asOf: now.toISOString(),
      policyVersion: this.policy.version,
      totalChallenges: this.challenges.length,
      byType,
      byStatus,
      passRate: terminal === 0 ? null : byStatus.passed / terminal,
    };
  }

  private pass(challenge: StepUpChallenge, now: Date): StepUpSubmitResult {
    const c = this.cases.get(challenge.caseId);
    const targets = new Set(challenge.targetReasonCodes);
    const kept = (c.risk?.reasons ?? []).filter((r) => !targets.has(r.code));
    const removed = (c.risk?.reasons ?? [])
      .filter((r) => targets.has(r.code))
      .reduce((s, r) => s + r.points, 0);
    const score = kept.reduce((s, r) => s + r.points, 0);
    const adjustedRisk: RiskAssessment = { score, band: riskBandForScore(score), reasons: kept };
    this.cases.recordRisk(challenge.caseId, adjustedRisk, now);
    challenge.status = "passed";
    challenge.resolvedAt = now.toISOString();
    challenge.pointsReduced = removed;
    challenge.resultingScore = score;
    challenge.resultingBand = adjustedRisk.band;
    // Resume review at the reduced score; a pass never auto-approves.
    if (c.state !== "MANUAL_REVIEW") {
      this.cases.transition(challenge.caseId, "MANUAL_REVIEW", {
        reason: "step_up_passed_resume_review",
        now,
      });
    } else {
      c.decisionReason = "step_up_passed_resume_review";
      c.enteredReviewAt = now;
    }
    this.audit?.append(
      challenge.caseId,
      "step_up_passed",
      {
        challengeId: challenge.id,
        type: challenge.type,
        attemptsUsed: challenge.attemptsUsed,
        pointsReduced: removed,
        resultingScore: score,
        resultingBand: adjustedRisk.band,
      },
      now,
    );
    return {
      challenge: structuredClone(challenge),
      outcome: "passed",
      code: null,
      attemptsRemaining: challenge.maxAttempts - challenge.attemptsUsed,
      adjustedRisk,
      noticeId: null,
    };
  }

  private exhaust(challenge: StepUpChallenge, now: Date, verifierError: boolean): StepUpSubmitResult {
    challenge.status = "exhausted";
    challenge.resolvedAt = now.toISOString();
    this.routeToManualReview(challenge, now, "step_up_exhausted");
    challenge.noticeId = this.issueFailureNotice(challenge, now);
    this.audit?.append(
      challenge.caseId,
      "step_up_exhausted",
      {
        challengeId: challenge.id,
        type: challenge.type,
        attemptsUsed: challenge.attemptsUsed,
        maxAttempts: challenge.maxAttempts,
        verifierError,
        code: "STEP_UP_EXHAUSTED",
        noticeId: challenge.noticeId,
      },
      now,
    );
    return {
      challenge: structuredClone(challenge),
      outcome: "exhausted",
      code: "STEP_UP_EXHAUSTED",
      attemptsRemaining: 0,
      adjustedRisk: null,
      noticeId: challenge.noticeId,
    };
  }

  private expire(challenge: StepUpChallenge, now: Date): void {
    challenge.status = "expired";
    challenge.resolvedAt = now.toISOString();
    this.routeToManualReview(challenge, now, "step_up_expired");
    challenge.noticeId = this.issueFailureNotice(challenge, now);
    this.audit?.append(
      challenge.caseId,
      "step_up_expired",
      {
        challengeId: challenge.id,
        type: challenge.type,
        attemptsUsed: challenge.attemptsUsed,
        maxAttempts: challenge.maxAttempts,
        expiresAt: challenge.expiresAt,
        noticeId: challenge.noticeId,
      },
      now,
    );
  }

  private routeToManualReview(challenge: StepUpChallenge, now: Date, reason: string): void {
    const c = this.cases.get(challenge.caseId);
    if (c.state !== "MANUAL_REVIEW") {
      this.cases.transition(challenge.caseId, "MANUAL_REVIEW", { reason, now });
    } else {
      c.decisionReason = reason;
      c.enteredReviewAt = now;
    }
  }

  /**
   * Composition with adverse-action.ts (#1927): a failed step-up is
   * the `step_up_failed` decision, noticed from the target codes at
   * their issued points. Without a wired registry no notice is
   * issued and the outcome still names the failure for the caller.
   */
  private issueFailureNotice(challenge: StepUpChallenge, now: Date): string | null {
    if (!this.adverseActions) return null;
    const c = this.cases.get(challenge.caseId);
    const reasons = (c.risk?.reasons ?? []).filter((r) =>
      challenge.targetReasonCodes.includes(r.code),
    );
    const notice = this.adverseActions.issueNotice(
      {
        caseId: challenge.caseId,
        decision: "step_up_failed",
        reasons: reasons.length > 0 ? reasons : challenge.targetReasonCodes.map((code) => ({ code, points: 0 })),
      },
      now,
    );
    return notice.id;
  }

  private find(challengeId: string): StepUpChallenge {
    const challenge = this.challenges.find((ch) => ch.id === challengeId);
    if (!challenge) {
      throw new StepUpError("STEP_UP_NOT_FOUND", `unknown step-up challenge ${challengeId}`);
    }
    return challenge;
  }
}
