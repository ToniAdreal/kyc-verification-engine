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
  /** Approved case reopened by ongoing-monitoring re-screening. */
  | "REVIEW_REQUIRED"
  | "APPROVED"
  | "REJECTED";

const TRANSITIONS: Record<CaseState, CaseState[]> = {
  PENDING: ["DOCUMENT_CHECK"],
  DOCUMENT_CHECK: ["SCREENING", "REJECTED"],
  SCREENING: ["APPROVED", "MANUAL_REVIEW", "REJECTED"],
  MANUAL_REVIEW: ["APPROVED", "REJECTED"],
  // APPROVED is terminal for the onboarding flow, but ongoing monitoring
  // may reopen it when a watchlist update produces a new hit. Clearing
  // that hit never auto-restores: REVIEW_REQUIRED -> APPROVED requires
  // an explicit reviewer confirmation (see KycEngine).
  APPROVED: ["REVIEW_REQUIRED"],
  REVIEW_REQUIRED: ["APPROVED", "REJECTED", "MANUAL_REVIEW"],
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
  /** Document name as screened; the ongoing-monitoring re-screen key. */
  screenedName: string | null;
  /** Watchlist entry ids that hit at the last screening / re-screen. */
  screeningHitEntryIds: string[];
  screeningListVersion: string | null;
  /**
   * Hit ids cleared by a watchlist update while this case sat in
   * REVIEW_REQUIRED with no remaining hits. Non-empty means a reviewer
   * may confirm restoration to APPROVED; it never happens automatically.
   */
  clearedHitEntryIds: string[];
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
      screenedName: null,
      screeningHitEntryIds: [],
      screeningListVersion: null,
      clearedHitEntryIds: [],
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
    if (to === "MANUAL_REVIEW" || to === "REVIEW_REQUIRED") c.enteredReviewAt = now;
    if (to === "APPROVED" || to === "REJECTED") c.decisionReason = opts.reason ?? null;
    this.audit.append(id, "transition", { from, to, reason: opts.reason ?? null }, now);
    return c;
  }

  /** Record the screening surface ongoing monitoring re-screens against. */
  recordScreening(
    id: string,
    data: {
      screenedName: string;
      hitEntryIds: readonly string[];
      listVersion: string;
      clearedHitEntryIds?: readonly string[];
    },
  ): void {
    const c = this.get(id);
    c.screenedName = data.screenedName;
    c.screeningHitEntryIds = [...data.hitEntryIds];
    c.screeningListVersion = data.listVersion;
    if (data.clearedHitEntryIds !== undefined) {
      c.clearedHitEntryIds = [...data.clearedHitEntryIds];
    }
  }

  all(): KycCase[] {
    return [...this.cases.values()];
  }

  recordRisk(id: string, risk: RiskAssessment, now = new Date()): void {
    const c = this.get(id);
    c.risk = risk;
    this.audit.append(id, "risk_scored", { score: risk.score, band: risk.band, reasons: risk.reasons.map((r) => r.code) }, now);
  }

  /** Manual-review queue (incl. monitoring-reopened cases), oldest first. */
  reviewQueue(): KycCase[] {
    return [...this.cases.values()]
      .filter((c) => c.state === "MANUAL_REVIEW" || c.state === "REVIEW_REQUIRED")
      .sort((a, b) => (a.enteredReviewAt?.getTime() ?? 0) - (b.enteredReviewAt?.getTime() ?? 0));
  }

  isSlaBreached(id: string, now = new Date()): boolean {
    const c = this.get(id);
    if ((c.state !== "MANUAL_REVIEW" && c.state !== "REVIEW_REQUIRED") || !c.enteredReviewAt) return false;
    return now.getTime() - c.enteredReviewAt.getTime() > this.reviewSlaMs;
  }

  slaBreaches(now = new Date()): KycCase[] {
    return this.reviewQueue().filter((c) => this.isSlaBreached(c.id, now));
  }
}
