/**
 * Dormant-account reactivation re-KYC.
 *
 * A long-inactive account that suddenly transacts is a classic AML and
 * account-takeover pattern: the credentials may have changed hands while
 * nobody was watching, and the KYC facts on file are stale by
 * construction. This registry is the gate between "dormant" and
 * "transacting again":
 *
 * - Dormancy is judged on customer-initiated activity only (login,
 *   outbound transfer, profile update). Inbound credits, interest,
 *   fees, and statements are named non-qualifying: money arriving does
 *   not prove the customer still controls the account, so it never
 *   resets the clock. An account is dormant when inactivity reaches
 *   the configured threshold exactly (`>=`, boundary included).
 * - The first login or outbound attempt on a dormant account opens a
 *   reactivation review requiring refresh KYC and a full re-screening
 *   (plus document renewal / step-up when the identity document has
 *   expired in the meantime). Opening the review also yields a
 *   `dormant-reactivation` perpetual-KYC trigger event the caller can
 *   ingest into `PerpetualReviewRegistry`, so the event-driven review
 *   queue sees it too.
 * - Outbound money is blocked while the review is pending
 *   (`REACTIVATION_REVIEW_PENDING`). Limits are staged, not binary:
 *   zero outbound until re-screening clears, then a small staged
 *   daily limit while refresh KYC completes, then the account's
 *   standard daily limit once every requirement passes. The upgrade
 *   to the standard limit is written to the audit chain. A screening
 *   hit escalates the review and keeps outbound at zero — staged
 *   limits are never granted on a hit.
 * - Reviews carry a disposition SLA; overdue pending reviews are
 *   named in the report instead of silently aging.
 *
 * Honest boundary: the dormancy threshold, SLA, and staged limits are
 * caller-configurable sample policy, not any regulator's definition of
 * a dormant account. Refresh KYC and re-screening themselves are
 * performed by the caller's existing flows (refresh.ts / screening.ts);
 * this module records their outcomes and enforces the gate. State is
 * in-memory, like the other registries in this package.
 */

import { createHash, randomUUID } from "node:crypto";
import type { AuditLog } from "./audit.js";
import type { PerpetualTriggerEvent } from "./perpetual.js";

export type DormantActivityType =
  | "login"
  | "outbound_transfer"
  | "profile_update"
  | "inbound_credit"
  | "interest"
  | "fee"
  | "statement";

/** Activity that proves the customer still controls the account. */
export const QUALIFYING_ACTIVITY_TYPES: readonly DormantActivityType[] = [
  "login",
  "outbound_transfer",
  "profile_update",
];

/** Activity that never resets the dormancy clock. */
export const NON_QUALIFYING_ACTIVITY_TYPES: readonly DormantActivityType[] = [
  "inbound_credit",
  "interest",
  "fee",
  "statement",
];

export type ReactivationRequirement =
  | "refresh_kyc"
  | "full_rescreening"
  | "document_renewal";

export type RequirementState = "pending" | "passed" | "failed" | "hit";

export type DormantAccountStatus =
  | "active"
  | "dormant"
  | "reactivation_pending"
  | "reactivation_escalated";

export type LimitStage = "standard" | "blocked" | "staged";

export interface DormantPolicy {
  /** Inactivity at or beyond this many days makes an account dormant. */
  dormancyThresholdDays?: number;
  /** Hours from review opening to disposition before it is overdue. */
  reviewSlaHours?: number;
  /**
   * Daily outbound limit granted after re-screening clears but before
   * refresh KYC completes. Zero outbound is allowed before that.
   */
  stagedDailyOutboundLimit?: number;
}

export interface ResolvedDormantPolicy {
  dormancyThresholdDays: number;
  reviewSlaHours: number;
  stagedDailyOutboundLimit: number;
}

export const DEFAULT_DORMANT_POLICY: ResolvedDormantPolicy = {
  dormancyThresholdDays: 365,
  reviewSlaHours: 72,
  stagedDailyOutboundLimit: 500,
};

export type DormantErrorCode =
  | "DORMANT_INVALID_POLICY"
  | "DORMANT_INVALID_ACCOUNT"
  | "DORMANT_ACCOUNT_NOT_FOUND"
  | "DORMANT_DUPLICATE_ACCOUNT"
  | "DORMANT_INVALID_ACTIVITY"
  | "DORMANT_NOT_DORMANT"
  | "DORMANT_NO_OPEN_REVIEW"
  | "DORMANT_REQUIREMENT_NOT_REQUIRED"
  | "DORMANT_INVALID_AMOUNT";

export class DormantError extends Error {
  readonly code: DormantErrorCode;
  constructor(code: DormantErrorCode, message: string) {
    super(message);
    this.name = "DormantError";
    this.code = code;
  }
}

/** Merge a partial policy over the defaults, fail-closed on bad values. */
export function resolveDormantPolicy(partial: DormantPolicy = {}): ResolvedDormantPolicy {
  const policy: ResolvedDormantPolicy = { ...DEFAULT_DORMANT_POLICY, ...partial };
  if (
    !Number.isFinite(policy.dormancyThresholdDays) ||
    policy.dormancyThresholdDays <= 0 ||
    policy.dormancyThresholdDays > 3650
  ) {
    throw new DormantError(
      "DORMANT_INVALID_POLICY",
      `dormancyThresholdDays must be in (0, 3650], got ${policy.dormancyThresholdDays}`,
    );
  }
  if (
    !Number.isFinite(policy.reviewSlaHours) ||
    policy.reviewSlaHours <= 0 ||
    policy.reviewSlaHours > 24 * 366
  ) {
    throw new DormantError(
      "DORMANT_INVALID_POLICY",
      `reviewSlaHours must be in (0, ${24 * 366}], got ${policy.reviewSlaHours}`,
    );
  }
  if (!Number.isFinite(policy.stagedDailyOutboundLimit) || policy.stagedDailyOutboundLimit < 0) {
    throw new DormantError(
      "DORMANT_INVALID_POLICY",
      `stagedDailyOutboundLimit must be >= 0, got ${policy.stagedDailyOutboundLimit}`,
    );
  }
  return policy;
}

export interface DormantAccountInput {
  accountId: string;
  /** Last customer-initiated activity before registration. */
  lastQualifyingActivityAt: Date | string;
  /** Identity-document expiry, when known; drives document renewal. */
  documentExpiresAt?: Date | string;
  /** The account's normal daily outbound limit once fully active. */
  standardDailyOutboundLimit: number;
}

export interface ReactivationReview {
  reviewId: string;
  accountId: string;
  openedAt: string;
  dueAt: string;
  trigger: "login" | "outbound_attempt";
  requirements: Record<ReactivationRequirement, RequirementState | "not_required">;
  escalated: boolean;
  /** True when the identity document had expired at opening (step-up). */
  documentExpired: boolean;
  completedAt?: string;
}

export interface DormantAssessment {
  accountId: string;
  status: DormantAccountStatus;
  /** Whole days since last qualifying activity (floor). */
  inactiveDays: number;
  lastQualifyingActivityAt: string;
  /** Instant the account became (or becomes) dormant. */
  dormantSince: string;
  limitStage: LimitStage;
  /** Daily outbound limit in force right now. */
  dailyOutboundLimit: number;
  openReview?: ReactivationReview;
  reasonCodes: string[];
}

export interface OutboundAuthorization {
  accountId: string;
  decision: "allow" | "block";
  amount: number;
  limitStage: LimitStage;
  dailyOutboundLimit: number;
  /** Outbound already authorized on this UTC day, after this call. */
  usedToday: number;
  reasonCodes: string[];
  /** Present when this attempt opened (or hit) a reactivation review. */
  review?: ReactivationReview;
}

export interface DormantReport {
  accounts: number;
  byStatus: Record<DormantAccountStatus, number>;
  openReviews: number;
  overdueReviews: number;
  escalatedReviews: number;
  reactivated: number;
  blockedOutboundAttempts: number;
}

interface AccountRecord {
  accountId: string;
  lastQualifyingActivityAt: Date;
  documentExpiresAt?: Date;
  standardDailyOutboundLimit: number;
  review?: ReactivationReview;
  reactivatedCount: number;
  usageByDay: Map<string, number>;
}

const DAY_MS = 24 * 60 * 60 * 1000;

function parseDate(value: Date | string, field: string): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new DormantError("DORMANT_INVALID_ACCOUNT", `${field} is not a valid date: ${value}`);
  }
  return date;
}

function hashAccount(accountId: string): string {
  return createHash("sha256").update(accountId).digest("hex").slice(0, 16);
}

export class DormantAccountRegistry {
  private readonly policy: ResolvedDormantPolicy;
  private readonly audit?: AuditLog;
  private readonly accounts = new Map<string, AccountRecord>();
  private blockedOutboundAttempts = 0;

  constructor(options: { policy?: DormantPolicy; audit?: AuditLog } = {}) {
    this.policy = resolveDormantPolicy(options.policy ?? {});
    this.audit = options.audit;
  }

  registerAccount(input: DormantAccountInput, now = new Date()): DormantAssessment {
    if (!input.accountId || typeof input.accountId !== "string") {
      throw new DormantError("DORMANT_INVALID_ACCOUNT", "accountId is required");
    }
    if (this.accounts.has(input.accountId)) {
      throw new DormantError(
        "DORMANT_DUPLICATE_ACCOUNT",
        `account already registered: ${input.accountId}`,
      );
    }
    if (
      !Number.isFinite(input.standardDailyOutboundLimit) ||
      input.standardDailyOutboundLimit < 0
    ) {
      throw new DormantError(
        "DORMANT_INVALID_ACCOUNT",
        `standardDailyOutboundLimit must be >= 0, got ${input.standardDailyOutboundLimit}`,
      );
    }
    const last = parseDate(input.lastQualifyingActivityAt, "lastQualifyingActivityAt");
    if (last.getTime() > now.getTime()) {
      throw new DormantError(
        "DORMANT_INVALID_ACCOUNT",
        "lastQualifyingActivityAt must not be in the future",
      );
    }
    const record: AccountRecord = {
      accountId: input.accountId,
      lastQualifyingActivityAt: last,
      documentExpiresAt:
        input.documentExpiresAt === undefined
          ? undefined
          : parseDate(input.documentExpiresAt, "documentExpiresAt"),
      standardDailyOutboundLimit: input.standardDailyOutboundLimit,
      reactivatedCount: 0,
      usageByDay: new Map(),
    };
    this.accounts.set(input.accountId, record);
    return this.assess(input.accountId, now);
  }

  private record(accountId: string): AccountRecord {
    const record = this.accounts.get(accountId);
    if (!record) {
      throw new DormantError("DORMANT_ACCOUNT_NOT_FOUND", `unknown account: ${accountId}`);
    }
    return record;
  }

  private isDormant(record: AccountRecord, now: Date): boolean {
    return (
      now.getTime() - record.lastQualifyingActivityAt.getTime() >=
      this.policy.dormancyThresholdDays * DAY_MS
    );
  }

  private limitStage(record: AccountRecord, now: Date): LimitStage {
    if (record.review && !record.review.completedAt) {
      return record.review.requirements.full_rescreening === "passed" &&
        !record.review.escalated
        ? "staged"
        : "blocked";
    }
    return this.isDormant(record, now) ? "blocked" : "standard";
  }

  private dailyLimit(record: AccountRecord, now: Date): number {
    const stage = this.limitStage(record, now);
    if (stage === "standard") return record.standardDailyOutboundLimit;
    if (stage === "staged") {
      return Math.min(this.policy.stagedDailyOutboundLimit, record.standardDailyOutboundLimit);
    }
    return 0;
  }

  assess(accountId: string, now = new Date()): DormantAssessment {
    const record = this.record(accountId);
    const inactiveMs = now.getTime() - record.lastQualifyingActivityAt.getTime();
    const openReview =
      record.review && !record.review.completedAt ? record.review : undefined;
    const status: DormantAccountStatus = openReview
      ? openReview.escalated
        ? "reactivation_escalated"
        : "reactivation_pending"
      : this.isDormant(record, now)
        ? "dormant"
        : "active";
    const reasonCodes: string[] = [];
    if (status === "dormant") reasonCodes.push("ACCOUNT_DORMANT");
    if (openReview) reasonCodes.push("REACTIVATION_REVIEW_PENDING");
    if (openReview?.escalated) reasonCodes.push("REACTIVATION_SCREENING_HIT");
    if (openReview && now.getTime() >= new Date(openReview.dueAt).getTime()) {
      reasonCodes.push("REACTIVATION_REVIEW_OVERDUE");
    }
    return {
      accountId,
      status,
      inactiveDays: Math.floor(inactiveMs / DAY_MS),
      lastQualifyingActivityAt: record.lastQualifyingActivityAt.toISOString(),
      dormantSince: new Date(
        record.lastQualifyingActivityAt.getTime() +
          this.policy.dormancyThresholdDays * DAY_MS,
      ).toISOString(),
      limitStage: this.limitStage(record, now),
      dailyOutboundLimit: this.dailyLimit(record, now),
      openReview,
      reasonCodes,
    };
  }

  /**
   * Record account activity. Qualifying activity on an active account
   * resets the dormancy clock; non-qualifying activity never does.
   * Activity during a pending reactivation review does not clear the
   * review — only completed requirements do.
   */
  recordActivity(
    accountId: string,
    type: DormantActivityType,
    at = new Date(),
  ): DormantAssessment {
    const record = this.record(accountId);
    if (
      !QUALIFYING_ACTIVITY_TYPES.includes(type) &&
      !NON_QUALIFYING_ACTIVITY_TYPES.includes(type)
    ) {
      throw new DormantError("DORMANT_INVALID_ACTIVITY", `unknown activity type: ${type}`);
    }
    if (at.getTime() < record.lastQualifyingActivityAt.getTime()) {
      throw new DormantError(
        "DORMANT_INVALID_ACTIVITY",
        "activity must not predate the last qualifying activity",
      );
    }
    const reviewOpen = record.review && !record.review.completedAt;
    if (QUALIFYING_ACTIVITY_TYPES.includes(type) && !reviewOpen && !this.isDormant(record, at)) {
      record.lastQualifyingActivityAt = at;
    }
    return this.assess(accountId, at);
  }

  /**
   * Open (or return the already-open) reactivation review for a dormant
   * account. Returns the review plus a perpetual-KYC trigger event for
   * the caller's event-driven review queue.
   */
  beginReactivation(
    accountId: string,
    trigger: "login" | "outbound_attempt",
    now = new Date(),
  ): { review: ReactivationReview; perpetualTrigger: PerpetualTriggerEvent; alreadyOpen: boolean } {
    const record = this.record(accountId);
    const perpetualTrigger: PerpetualTriggerEvent = {
      type: "dormant-reactivation",
      evidenceRef: `dormant:${hashAccount(accountId)}`,
      occurredAt: now,
      detail: `Dormant account reactivation via ${trigger}; refresh KYC and full re-screening required`,
    };
    if (record.review && !record.review.completedAt) {
      return { review: record.review, perpetualTrigger, alreadyOpen: true };
    }
    if (!this.isDormant(record, now)) {
      throw new DormantError(
        "DORMANT_NOT_DORMANT",
        `account ${accountId} is not dormant; no reactivation review required`,
      );
    }
    const documentExpired =
      record.documentExpiresAt !== undefined &&
      record.documentExpiresAt.getTime() <= now.getTime();
    const review: ReactivationReview = {
      reviewId: `react_${randomUUID()}`,
      accountId,
      openedAt: now.toISOString(),
      dueAt: new Date(now.getTime() + this.policy.reviewSlaHours * 60 * 60 * 1000).toISOString(),
      trigger,
      requirements: {
        refresh_kyc: "pending",
        full_rescreening: "pending",
        document_renewal: documentExpired ? "pending" : "not_required",
      },
      escalated: false,
      documentExpired,
    };
    record.review = review;
    this.audit?.append(
      accountId,
      "dormant_reactivation_opened",
      {
        accountHash: hashAccount(accountId),
        reviewId: review.reviewId,
        trigger,
        documentExpired,
        inactiveDays: Math.floor(
          (now.getTime() - record.lastQualifyingActivityAt.getTime()) / DAY_MS,
        ),
      },
      now,
    );
    return { review, perpetualTrigger, alreadyOpen: false };
  }

  /**
   * Authorize an outbound amount against the limit stage in force.
   * A dormant account's first outbound attempt opens the reactivation
   * review and is blocked; allowed amounts consume the UTC-day limit.
   */
  authorizeOutbound(accountId: string, amount: number, now = new Date()): OutboundAuthorization {
    const record = this.record(accountId);
    if (!Number.isFinite(amount) || amount <= 0) {
      throw new DormantError(
        "DORMANT_INVALID_AMOUNT",
        `amount must be a positive finite number, got ${amount}`,
      );
    }
    let review: ReactivationReview | undefined;
    if (this.isDormant(record, now) && !(record.review && !record.review.completedAt)) {
      review = this.beginReactivation(accountId, "outbound_attempt", now).review;
    } else if (record.review && !record.review.completedAt) {
      review = record.review;
    }
    const stage = this.limitStage(record, now);
    const limit = this.dailyLimit(record, now);
    const day = now.toISOString().slice(0, 10);
    const used = record.usageByDay.get(day) ?? 0;
    const base = {
      accountId,
      amount,
      limitStage: stage,
      dailyOutboundLimit: limit,
      review,
    };
    if (stage === "blocked") {
      this.blockedOutboundAttempts += 1;
      return {
        ...base,
        decision: "block",
        usedToday: used,
        reasonCodes: [
          review?.escalated
            ? "REACTIVATION_SCREENING_HIT"
            : "REACTIVATION_REVIEW_PENDING",
        ],
      };
    }
    if (used + amount > limit) {
      this.blockedOutboundAttempts += 1;
      return {
        ...base,
        decision: "block",
        usedToday: used,
        reasonCodes: [stage === "staged" ? "STAGED_LIMIT_EXCEEDED" : "DAILY_LIMIT_EXCEEDED"],
      };
    }
    record.usageByDay.set(day, used + amount);
    if (stage === "standard") record.lastQualifyingActivityAt = now;
    return { ...base, decision: "allow", usedToday: used + amount, reasonCodes: [] };
  }

  /**
   * Record a requirement outcome from the caller's refresh / screening
   * flows. A screening `hit` escalates and keeps outbound blocked; when
   * every required requirement has passed the account reactivates, the
   * dormancy clock resets, and the limit upgrade enters the audit chain.
   */
  completeRequirement(
    accountId: string,
    requirement: ReactivationRequirement,
    outcome: "passed" | "failed" | "hit",
    now = new Date(),
  ): DormantAssessment {
    const record = this.record(accountId);
    const review = record.review;
    if (!review || review.completedAt) {
      throw new DormantError(
        "DORMANT_NO_OPEN_REVIEW",
        `account ${accountId} has no open reactivation review`,
      );
    }
    if (review.requirements[requirement] === "not_required") {
      throw new DormantError(
        "DORMANT_REQUIREMENT_NOT_REQUIRED",
        `requirement ${requirement} is not required for this review`,
      );
    }
    if (outcome === "hit" && requirement !== "full_rescreening") {
      throw new DormantError(
        "DORMANT_INVALID_ACTIVITY",
        "only full_rescreening can report a hit",
      );
    }
    review.requirements[requirement] = outcome;
    if (outcome === "hit") review.escalated = true;
    if (outcome === "passed" && requirement === "full_rescreening") {
      // A later clear re-screening de-escalates an earlier hit.
      review.escalated = false;
    }
    this.audit?.append(
      accountId,
      "dormant_reactivation_requirement",
      {
        accountHash: hashAccount(accountId),
        reviewId: review.reviewId,
        requirement,
        outcome,
      },
      now,
    );
    const required = (
      Object.entries(review.requirements) as [ReactivationRequirement, RequirementState | "not_required"][]
    ).filter(([, state]) => state !== "not_required");
    if (required.every(([, state]) => state === "passed")) {
      review.completedAt = now.toISOString();
      record.lastQualifyingActivityAt = now;
      record.reactivatedCount += 1;
      this.audit?.append(
        accountId,
        "dormant_reactivated",
        {
          accountHash: hashAccount(accountId),
          reviewId: review.reviewId,
          limitStageBefore: "staged",
          limitStageAfter: "standard",
          dailyOutboundLimit: record.standardDailyOutboundLimit,
        },
        now,
      );
    }
    return this.assess(accountId, now);
  }

  report(now = new Date()): DormantReport {
    const byStatus: Record<DormantAccountStatus, number> = {
      active: 0,
      dormant: 0,
      reactivation_pending: 0,
      reactivation_escalated: 0,
    };
    let openReviews = 0;
    let overdueReviews = 0;
    let escalatedReviews = 0;
    let reactivated = 0;
    for (const record of this.accounts.values()) {
      byStatus[this.assess(record.accountId, now).status] += 1;
      reactivated += record.reactivatedCount;
      if (record.review && !record.review.completedAt) {
        openReviews += 1;
        if (record.review.escalated) escalatedReviews += 1;
        if (now.getTime() >= new Date(record.review.dueAt).getTime()) overdueReviews += 1;
      }
    }
    return {
      accounts: this.accounts.size,
      byStatus,
      openReviews,
      overdueReviews,
      escalatedReviews,
      reactivated,
      blockedOutboundAttempts: this.blockedOutboundAttempts,
    };
  }
}
