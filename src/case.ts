/**
 * KYC case state machine with a manual-review queue and SLA tracking.
 * Illegal transitions are rejected loudly; every transition is written to
 * the hash-chained audit log.
 */

import { AuditLog } from "./audit.js";
import type { RiskAssessment } from "./risk.js";

export type CaseState =
  | "PENDING"
  | "DOCUMENT_CHECK"
  | "SCREENING"
  | "MANUAL_REVIEW"
  | "APPROVED"
  | "REJECTED";

const TRANSITIONS: Record<CaseState, CaseState[]> = {
  PENDING: ["DOCUMENT_CHECK"],
  DOCUMENT_CHECK: ["SCREENING", "REJECTED"],
  SCREENING: ["APPROVED", "MANUAL_REVIEW", "REJECTED"],
  MANUAL_REVIEW: ["APPROVED", "REJECTED"],
  APPROVED: [],
  REJECTED: [],
};

export class IllegalTransitionError extends Error {
  constructor(from: CaseState, to: CaseState) {
    super(`illegal case transition ${from} -> ${to}`);
    this.name = "IllegalTransitionError";
  }
}

export interface KycCase {
  id: string;
  applicantName: string;
  state: CaseState;
  createdAt: Date;
  enteredReviewAt: Date | null;
  risk: RiskAssessment | null;
  decisionReason: string | null;
}

export class CaseStore {
  private cases = new Map<string, KycCase>();
  private counter = 0;

  constructor(
    private readonly audit: AuditLog,
    private readonly reviewSlaMs = 24 * 60 * 60 * 1000,
  ) {}

  create(applicantName: string, now = new Date()): KycCase {
    const id = `case_${++this.counter}`;
    const c: KycCase = {
      id,
      applicantName,
      state: "PENDING",
      createdAt: now,
      enteredReviewAt: null,
      risk: null,
      decisionReason: null,
    };
    this.cases.set(id, c);
    this.audit.append(id, "transition", { from: null, to: "PENDING" }, now);
    return c;
  }

  get(id: string): KycCase {
    const c = this.cases.get(id);
    if (!c) throw new Error(`unknown case ${id}`);
    return c;
  }

  transition(id: string, to: CaseState, opts: { reason?: string; now?: Date } = {}): KycCase {
    const c = this.get(id);
    if (!TRANSITIONS[c.state].includes(to)) throw new IllegalTransitionError(c.state, to);
    const from = c.state;
    c.state = to;
    const now = opts.now ?? new Date();
    if (to === "MANUAL_REVIEW") c.enteredReviewAt = now;
    if (to === "APPROVED" || to === "REJECTED") c.decisionReason = opts.reason ?? null;
    this.audit.append(id, "transition", { from, to, reason: opts.reason ?? null }, now);
    return c;
  }

  recordRisk(id: string, risk: RiskAssessment, now = new Date()): void {
    const c = this.get(id);
    c.risk = risk;
    this.audit.append(id, "risk_scored", { score: risk.score, band: risk.band, reasons: risk.reasons.map((r) => r.code) }, now);
  }

  /** Manual-review queue, oldest first. */
  reviewQueue(): KycCase[] {
    return [...this.cases.values()]
      .filter((c) => c.state === "MANUAL_REVIEW")
      .sort((a, b) => (a.enteredReviewAt?.getTime() ?? 0) - (b.enteredReviewAt?.getTime() ?? 0));
  }

  isSlaBreached(id: string, now = new Date()): boolean {
    const c = this.get(id);
    if (c.state !== "MANUAL_REVIEW" || !c.enteredReviewAt) return false;
    return now.getTime() - c.enteredReviewAt.getTime() > this.reviewSlaMs;
  }

  slaBreaches(now = new Date()): KycCase[] {
    return this.reviewQueue().filter((c) => this.isSlaBreached(c.id, now));
  }
}
