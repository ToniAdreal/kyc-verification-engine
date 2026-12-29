/**
 * Maker-checker (four-eyes) review for manual KYC decisions.
 *
 * Segregation of duties is the control a compliance team puts around
 * high-consequence case decisions: the analyst who proposes approving
 * (or rejecting) a case — the maker — cannot be the person who makes
 * that decision take effect — the checker. This module is that control
 * layer over the case state machine:
 *
 *   proposeDecision   maker records a proposed APPROVED / REJECTED
 *                     outcome with a reason; the case does not move.
 *   confirmDecision   a *different* reviewer confirms; only then does
 *                     the case transition, with both identities in the
 *                     decision reason and the hash-chained audit log.
 *   rejectProposal    a different reviewer sends the proposal back;
 *                     the case stays in review for a fresh proposal.
 *   withdrawProposal  the maker retracts their own pending proposal.
 *   decideDirectly    single-reviewer decision, refused (fail closed)
 *                     whenever policy requires four eyes for the case.
 *
 * Policy is risk-tiered: by default medium/high-band cases (and cases
 * with no recorded risk band — unknown risk fails closed) require four
 * eyes, low-band cases may be decided by one reviewer. Proposals
 * expire after a configurable TTL so a stale proposal cannot be
 * confirmed against evidence that has moved on; expiry is evaluated
 * against the caller-supplied clock, like the rest of this engine.
 *
 * Reviewer identities are caller-supplied strings (the engine has no
 * user directory); identity comparison trims whitespace and folds case
 * so "Reviewer-7" cannot check their own proposal as " reviewer-7 ".
 */

import type { AuditLog } from "./audit.js";
import type { CaseState, CaseStore, KycCase } from "./case.js";
import type { RiskBand } from "./risk.js";

export type FourEyesDecision = "APPROVED" | "REJECTED";

export type FourEyesProposalStatus =
  | "PENDING"
  | "CONFIRMED"
  | "REJECTED_BY_CHECKER"
  | "WITHDRAWN"
  | "EXPIRED";

export interface FourEyesPolicy {
  /**
   * Risk bands whose manual decisions require a checker distinct from
   * the maker. Default ["medium", "high"].
   */
  requiredBands: RiskBand[];
  /**
   * Decisions that require four eyes when the band requires it.
   * Default both: approving a risky applicant and rejecting one are
   * both consequential. Narrow to ["APPROVED"] if only approvals are
   * dual-controlled in your operation.
   */
  requiredDecisions: FourEyesDecision[];
  /**
   * How long a proposal stays confirmable, in milliseconds. The expiry
   * instant itself is already expired (confirm strictly before it).
   * Default 72 hours.
   */
  proposalTtlMs: number;
}

export type FourEyesPolicyInput = Partial<FourEyesPolicy>;

export const DEFAULT_FOUR_EYES_POLICY: FourEyesPolicy = {
  requiredBands: ["medium", "high"],
  requiredDecisions: ["APPROVED", "REJECTED"],
  proposalTtlMs: 72 * 60 * 60 * 1000,
};

const RISK_BANDS: readonly RiskBand[] = ["low", "medium", "high"];
const DECISIONS: readonly FourEyesDecision[] = ["APPROVED", "REJECTED"];
/** States a maker may propose a decision from. */
const REVIEW_STATES: readonly CaseState[] = ["MANUAL_REVIEW", "REVIEW_REQUIRED"];

export type FourEyesErrorCode =
  | "INVALID_POLICY"
  | "INVALID_REVIEWER"
  | "INVALID_DECISION"
  | "MISSING_REASON"
  | "CASE_NOT_IN_REVIEW"
  | "PROPOSAL_ALREADY_PENDING"
  | "NO_PENDING_PROPOSAL"
  | "SEGREGATION_OF_DUTIES"
  | "NOT_THE_MAKER"
  | "PROPOSAL_EXPIRED"
  | "FOUR_EYES_REQUIRED"
  | "EDD_EVIDENCE_REQUIRED";

export class FourEyesError extends Error {
  readonly code: FourEyesErrorCode;
  constructor(code: FourEyesErrorCode, message: string) {
    super(message);
    this.name = "FourEyesError";
    this.code = code;
  }
}

/** Resolve + validate a partial policy; anything malformed fails closed. */
export function resolveFourEyesPolicy(input: FourEyesPolicyInput = {}): FourEyesPolicy {
  const requiredBands = input.requiredBands ?? DEFAULT_FOUR_EYES_POLICY.requiredBands;
  const requiredDecisions =
    input.requiredDecisions ?? DEFAULT_FOUR_EYES_POLICY.requiredDecisions;
  const proposalTtlMs = input.proposalTtlMs ?? DEFAULT_FOUR_EYES_POLICY.proposalTtlMs;
  if (
    !Array.isArray(requiredBands) ||
    requiredBands.some((b) => !RISK_BANDS.includes(b)) ||
    new Set(requiredBands).size !== requiredBands.length
  ) {
    throw new FourEyesError(
      "INVALID_POLICY",
      `invalid four-eyes policy: requiredBands must be distinct risk bands, got ${JSON.stringify(requiredBands)}`,
    );
  }
  if (
    !Array.isArray(requiredDecisions) ||
    requiredDecisions.some((d) => !DECISIONS.includes(d)) ||
    new Set(requiredDecisions).size !== requiredDecisions.length
  ) {
    throw new FourEyesError(
      "INVALID_POLICY",
      `invalid four-eyes policy: requiredDecisions must be distinct APPROVED/REJECTED values, got ${JSON.stringify(requiredDecisions)}`,
    );
  }
  if (!Number.isFinite(proposalTtlMs) || proposalTtlMs <= 0) {
    throw new FourEyesError(
      "INVALID_POLICY",
      `invalid four-eyes policy: proposalTtlMs must be a positive number, got ${proposalTtlMs}`,
    );
  }
  return {
    requiredBands: [...requiredBands],
    requiredDecisions: [...requiredDecisions],
    proposalTtlMs,
  };
}

export interface FourEyesProposal {
  id: string;
  caseId: string;
  decision: FourEyesDecision;
  /** Maker identity as supplied (trimmed). */
  maker: string;
  reason: string;
  /** Risk band the case carried when proposed; null when unrecorded. */
  riskBand: RiskBand | null;
  status: FourEyesProposalStatus;
  proposedAt: string;
  expiresAt: string;
  /** Checker identity once confirmed / sent back; null while pending. */
  checker: string | null;
  /** Checker's note when a proposal is sent back. */
  checkerNote: string | null;
  resolvedAt: string | null;
}

export interface FourEyesReport {
  asOf: string;
  /** Proposals currently confirmable (pending and not past expiry). */
  pendingCount: number;
  pendingCaseIds: string[];
  confirmedCount: number;
  rejectedByCheckerCount: number;
  withdrawnCount: number;
  expiredCount: number;
  /** Mean maker->checker latency over confirmed proposals; null if none. */
  meanConfirmMs: number | null;
}

function normalizeReviewer(reviewer: string, role: string): string {
  if (typeof reviewer !== "string" || reviewer.trim() === "") {
    throw new FourEyesError(
      "INVALID_REVIEWER",
      `invalid ${role}: reviewer identity must be a non-empty string`,
    );
  }
  return reviewer.trim();
}

/** Identity key for segregation-of-duties comparison. */
function identityKey(reviewer: string): string {
  return reviewer.trim().toLowerCase();
}

export class MakerCheckerReview {
  readonly policy: FourEyesPolicy;
  private proposals: FourEyesProposal[] = [];
  private counter = 0;

  constructor(
    private readonly cases: CaseStore,
    private readonly audit: AuditLog,
    policy: FourEyesPolicyInput = {},
  ) {
    this.policy = resolveFourEyesPolicy(policy);
  }

  /**
   * Does policy require four eyes for this case (optionally for one
   * specific decision)? A case with no recorded risk band fails
   * closed: unknown risk is treated as requiring a checker whenever
   * any band does.
   */
  requiresFourEyes(caseId: string, decision?: FourEyesDecision): boolean {
    const c = this.cases.get(caseId);
    if (decision !== undefined && !this.policy.requiredDecisions.includes(decision)) {
      return false;
    }
    if (this.policy.requiredBands.length === 0) return false;
    const band = c.risk?.band ?? null;
    if (band === null) return true;
    return this.policy.requiredBands.includes(band);
  }

  /**
   * Maker proposes a decision. The case must be awaiting review
   * (MANUAL_REVIEW / REVIEW_REQUIRED) and carry no other live
   * proposal — one pending proposal per case, so checkers never face
   * two competing outcomes. An expired predecessor is closed out as
   * EXPIRED (audited) and does not block a fresh proposal.
   */
  proposeDecision(
    caseId: string,
    maker: string,
    decision: FourEyesDecision,
    reason: string,
    now = new Date(),
  ): FourEyesProposal {
    const makerId = normalizeReviewer(maker, "maker");
    if (!DECISIONS.includes(decision)) {
      throw new FourEyesError(
        "INVALID_DECISION",
        `invalid decision ${JSON.stringify(decision)}: expected APPROVED or REJECTED`,
      );
    }
    if (typeof reason !== "string" || reason.trim() === "") {
      throw new FourEyesError(
        "MISSING_REASON",
        "a maker-checker proposal requires a reason the checker can evaluate",
      );
    }
    const c = this.cases.get(caseId);
    this.assertInReview(c, "propose a decision for");
    const live = this.liveProposal(caseId, now);
    if (live) {
      throw new FourEyesError(
        "PROPOSAL_ALREADY_PENDING",
        `case ${caseId} already has pending proposal ${live.id} (${live.decision} by ${live.maker}); confirm, reject, or withdraw it first`,
      );
    }
    const proposal: FourEyesProposal = {
      id: `proposal_${++this.counter}`,
      caseId,
      decision,
      maker: makerId,
      reason: reason.trim(),
      riskBand: c.risk?.band ?? null,
      status: "PENDING",
      proposedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + this.policy.proposalTtlMs).toISOString(),
      checker: null,
      checkerNote: null,
      resolvedAt: null,
    };
    this.proposals.push(proposal);
    this.audit.append(
      caseId,
      "four_eyes_proposed",
      {
        proposalId: proposal.id,
        decision,
        maker: makerId,
        reason: proposal.reason,
        riskBand: proposal.riskBand,
        expiresAt: proposal.expiresAt,
      },
      now,
    );
    return proposal;
  }

  /**
   * Checker confirms the pending proposal: the case transitions to the
   * proposed decision. The checker must differ from the maker
   * (segregation of duties) and the proposal must not have expired.
   * Both identities land in the case decision reason and audit chain.
   */
  confirmDecision(caseId: string, checker: string, now = new Date()): FourEyesProposal {
    const checkerId = normalizeReviewer(checker, "checker");
    const proposal = this.pendingOrThrow(caseId, now);
    this.assertCheckerDiffers(proposal, checkerId);
    const c = this.cases.get(caseId);
    this.assertInReview(c, "confirm a decision for");
    this.assertEddGate(c, proposal.decision);
    proposal.status = "CONFIRMED";
    proposal.checker = checkerId;
    proposal.resolvedAt = now.toISOString();
    this.audit.append(
      caseId,
      "four_eyes_confirmed",
      {
        proposalId: proposal.id,
        decision: proposal.decision,
        maker: proposal.maker,
        checker: checkerId,
      },
      now,
    );
    this.cases.transition(caseId, proposal.decision, {
      reason: `four-eyes ${proposal.decision.toLowerCase()}: proposed by ${proposal.maker}, confirmed by ${checkerId} — ${proposal.reason}`,
      now,
    });
    return proposal;
  }

  /**
   * Checker sends the proposal back with a note. The case stays in
   * review; the maker (or anyone) may propose again. Same segregation
   * rule: the maker cannot reject their own proposal through the
   * checker path — that is what withdrawProposal is for.
   */
  rejectProposal(
    caseId: string,
    checker: string,
    note: string,
    now = new Date(),
  ): FourEyesProposal {
    const checkerId = normalizeReviewer(checker, "checker");
    if (typeof note !== "string" || note.trim() === "") {
      throw new FourEyesError(
        "MISSING_REASON",
        "sending a proposal back requires a checker note for the maker",
      );
    }
    const proposal = this.pendingOrThrow(caseId, now);
    this.assertCheckerDiffers(proposal, checkerId);
    proposal.status = "REJECTED_BY_CHECKER";
    proposal.checker = checkerId;
    proposal.checkerNote = note.trim();
    proposal.resolvedAt = now.toISOString();
    this.audit.append(
      caseId,
      "four_eyes_rejected",
      {
        proposalId: proposal.id,
        decision: proposal.decision,
        maker: proposal.maker,
        checker: checkerId,
        note: proposal.checkerNote,
      },
      now,
    );
    return proposal;
  }

  /** Maker retracts their own pending proposal. */
  withdrawProposal(caseId: string, maker: string, now = new Date()): FourEyesProposal {
    const makerId = normalizeReviewer(maker, "maker");
    const proposal = this.pendingOrThrow(caseId, now);
    if (identityKey(proposal.maker) !== identityKey(makerId)) {
      throw new FourEyesError(
        "NOT_THE_MAKER",
        `proposal ${proposal.id} was made by ${proposal.maker}; only the maker can withdraw it`,
      );
    }
    proposal.status = "WITHDRAWN";
    proposal.resolvedAt = now.toISOString();
    this.audit.append(
      caseId,
      "four_eyes_withdrawn",
      { proposalId: proposal.id, decision: proposal.decision, maker: proposal.maker },
      now,
    );
    return proposal;
  }

  /**
   * Single-reviewer decision for cases policy does not dual-control.
   * Refused with FOUR_EYES_REQUIRED when the case's band (or unknown
   * band) requires a checker for this decision — the gate that makes
   * maker-checker a control rather than a suggestion.
   */
  decideDirectly(
    caseId: string,
    reviewer: string,
    decision: FourEyesDecision,
    reason: string,
    now = new Date(),
  ): KycCase {
    const reviewerId = normalizeReviewer(reviewer, "reviewer");
    if (!DECISIONS.includes(decision)) {
      throw new FourEyesError(
        "INVALID_DECISION",
        `invalid decision ${JSON.stringify(decision)}: expected APPROVED or REJECTED`,
      );
    }
    if (typeof reason !== "string" || reason.trim() === "") {
      throw new FourEyesError("MISSING_REASON", "a manual decision requires a reason");
    }
    const c = this.cases.get(caseId);
    this.assertInReview(c, "decide");
    this.assertEddGate(c, decision);
    if (this.requiresFourEyes(caseId, decision)) {
      throw new FourEyesError(
        "FOUR_EYES_REQUIRED",
        `case ${caseId} (risk band ${c.risk?.band ?? "unknown"}) requires maker-checker review for ${decision}; propose the decision and have a second reviewer confirm it`,
      );
    }
    const live = this.liveProposal(caseId, now);
    if (live) {
      throw new FourEyesError(
        "PROPOSAL_ALREADY_PENDING",
        `case ${caseId} has pending proposal ${live.id}; resolve it before deciding directly`,
      );
    }
    this.audit.append(
      caseId,
      "four_eyes_direct_decision",
      { decision, reviewer: reviewerId, reason: reason.trim(), riskBand: c.risk?.band ?? null },
      now,
    );
    return this.cases.transition(caseId, decision, {
      reason: `manual ${decision.toLowerCase()} by ${reviewerId} — ${reason.trim()}`,
      now,
    });
  }

  /**
   * EDD gate composition: maker-checker approval never overrides a
   * blocked enhanced-due-diligence gate. Rejection stays available;
   * approval waits for submitEddEvidence to satisfy the gate.
   */
  private assertEddGate(c: KycCase, decision: FourEyesDecision): void {
    if (decision === "APPROVED" && c.cdd?.approvalBlocked) {
      throw new FourEyesError(
        "EDD_EVIDENCE_REQUIRED",
        `case ${c.id} is enhanced CDD with EDD evidence missing (${c.cdd.missingEvidence.join(", ")}); approval is blocked until the EDD gate is satisfied`,
      );
    }
  }

  /** The case's live (pending, unexpired) proposal, or null. */
  pendingProposal(caseId: string, now = new Date()): FourEyesProposal | null {
    this.cases.get(caseId);
    return this.liveProposal(caseId, now);
  }

  /** Full proposal history for a case, oldest first. */
  proposalsFor(caseId: string): FourEyesProposal[] {
    this.cases.get(caseId);
    return this.proposals.filter((p) => p.caseId === caseId);
  }

  /** Checker work queue: live proposals across cases, oldest first. */
  checkerQueue(now = new Date()): FourEyesProposal[] {
    return this.proposals
      .filter((p) => p.status === "PENDING" && now.getTime() < Date.parse(p.expiresAt))
      .sort((a, b) => Date.parse(a.proposedAt) - Date.parse(b.proposedAt));
  }

  report(now = new Date()): FourEyesReport {
    // Close out anything past expiry so counts reflect reality at `now`.
    for (const p of this.proposals) this.expireIfDue(p, now);
    const by = (status: FourEyesProposalStatus) =>
      this.proposals.filter((p) => p.status === status);
    const confirmed = by("CONFIRMED");
    const pending = by("PENDING");
    return {
      asOf: now.toISOString(),
      pendingCount: pending.length,
      pendingCaseIds: pending.map((p) => p.caseId),
      confirmedCount: confirmed.length,
      rejectedByCheckerCount: by("REJECTED_BY_CHECKER").length,
      withdrawnCount: by("WITHDRAWN").length,
      expiredCount: by("EXPIRED").length,
      meanConfirmMs:
        confirmed.length === 0
          ? null
          : confirmed.reduce(
              (sum, p) => sum + (Date.parse(p.resolvedAt!) - Date.parse(p.proposedAt)),
              0,
            ) / confirmed.length,
    };
  }

  private assertInReview(c: KycCase, verb: string): void {
    if (!REVIEW_STATES.includes(c.state)) {
      throw new FourEyesError(
        "CASE_NOT_IN_REVIEW",
        `cannot ${verb} case ${c.id} in state ${c.state}; maker-checker applies to MANUAL_REVIEW / REVIEW_REQUIRED cases`,
      );
    }
  }

  private assertCheckerDiffers(proposal: FourEyesProposal, checkerId: string): void {
    if (identityKey(proposal.maker) === identityKey(checkerId)) {
      throw new FourEyesError(
        "SEGREGATION_OF_DUTIES",
        `segregation of duties: ${checkerId} proposed ${proposal.decision} for case ${proposal.caseId} and cannot check their own proposal; a second reviewer is required`,
      );
    }
  }

  /** Mark a pending proposal EXPIRED (audited) once its TTL has run out. */
  private expireIfDue(p: FourEyesProposal, now: Date): boolean {
    if (p.status !== "PENDING" || now.getTime() < Date.parse(p.expiresAt)) return false;
    p.status = "EXPIRED";
    p.resolvedAt = now.toISOString();
    this.audit.append(
      p.caseId,
      "four_eyes_expired",
      { proposalId: p.id, decision: p.decision, maker: p.maker, expiresAt: p.expiresAt },
      now,
    );
    return true;
  }

  private liveProposal(caseId: string, now: Date): FourEyesProposal | null {
    const pending = this.proposals.find((p) => p.caseId === caseId && p.status === "PENDING");
    if (!pending) return null;
    return this.expireIfDue(pending, now) ? null : pending;
  }

  private pendingOrThrow(caseId: string, now: Date): FourEyesProposal {
    this.cases.get(caseId);
    const raw = this.proposals.find((p) => p.caseId === caseId && p.status === "PENDING");
    if (!raw) {
      throw new FourEyesError(
        "NO_PENDING_PROPOSAL",
        `case ${caseId} has no pending maker-checker proposal`,
      );
    }
    if (this.expireIfDue(raw, now)) {
      throw new FourEyesError(
        "PROPOSAL_EXPIRED",
        `proposal ${raw.id} for case ${caseId} expired at ${raw.expiresAt}; the maker must propose again against current evidence`,
      );
    }
    return raw;
  }
}
