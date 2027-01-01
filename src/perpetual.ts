/**
 * Perpetual KYC: event-driven review triggers.
 *
 * Periodic re-KYC (refresh.ts) only re-examines a customer when the
 * risk-tiered validity window runs out. Material changes in between —
 * a document about to expire, a fresh adverse-media hit, a move to a
 * higher-risk jurisdiction, a transaction-monitoring alert, a device
 * change — should open a scoped re-review immediately, not wait for
 * the periodic date. This registry is that trigger surface:
 *
 *  - Trigger events are caller-injected (type, evidence reference,
 *    occurrence instant, optional idempotency event id). Unknown
 *    trigger types and malformed events fail closed.
 *  - A policy table maps each trigger type to a review scope
 *    (targeted single-issue check vs full re-verification), a
 *    severity, and a disposition SLA in hours. Defaults are sample
 *    policy; callers inject their own per type.
 *  - Repeat events of the same type merge into the still-open review
 *    for that case (counted, evidence appended) instead of opening
 *    duplicate reviews, and merging never extends the original SLA
 *    deadline. A redelivered event id is a named duplicate and is
 *    not counted twice.
 *  - Opening, merging, and disposition are written to the
 *    hash-chained audit log when one is supplied; the engine layer
 *    moves the case and signs the webhook.
 *
 * Honest boundary: events are injected by the caller — there is no
 * external data-source subscription (no media feed, registry, or
 * device-intelligence stream) behind this module, and the registry
 * is in-memory like the duplicate/device indexes.
 */

import type { AuditLog } from "./audit.js";

export type PerpetualTriggerType =
  | "document-expiring"
  | "adverse-media-hit"
  | "jurisdiction-change"
  | "monitoring-alert"
  | "device-change"
  | "dormant-reactivation";

export const PERPETUAL_TRIGGER_TYPES: readonly PerpetualTriggerType[] = [
  "document-expiring",
  "adverse-media-hit",
  "jurisdiction-change",
  "monitoring-alert",
  "device-change",
  "dormant-reactivation",
];

/** Targeted = single-issue reviewer check; full = re-run verification. */
export type PerpetualReviewScope = "targeted" | "full";

export type PerpetualSeverity = "low" | "medium" | "high" | "critical";

export interface PerpetualTriggerPolicy {
  scope: PerpetualReviewScope;
  severity: PerpetualSeverity;
  /** Hours from opening to disposition before the review is overdue. */
  slaHours: number;
}

export type PerpetualPolicy = Record<PerpetualTriggerType, PerpetualTriggerPolicy>;

export type PerpetualPolicyInput = Partial<
  Record<PerpetualTriggerType, Partial<PerpetualTriggerPolicy>>
>;

/** Sample policy: adverse media and monitoring alerts re-verify fully. */
export const DEFAULT_PERPETUAL_POLICY: PerpetualPolicy = {
  "document-expiring": { scope: "targeted", severity: "medium", slaHours: 72 },
  "adverse-media-hit": { scope: "full", severity: "high", slaHours: 24 },
  "jurisdiction-change": { scope: "targeted", severity: "medium", slaHours: 48 },
  "monitoring-alert": { scope: "full", severity: "high", slaHours: 24 },
  "device-change": { scope: "targeted", severity: "low", slaHours: 168 },
  "dormant-reactivation": { scope: "full", severity: "high", slaHours: 72 },
};

const SCOPES: readonly string[] = ["targeted", "full"];
const SEVERITIES: readonly string[] = ["low", "medium", "high", "critical"];

/**
 * Merge a partial policy over the defaults, fail-closed: unknown
 * trigger types, unknown scopes/severities, and non-positive or
 * non-finite SLA hours are rejected, never silently defaulted.
 */
export function resolvePerpetualPolicy(partial: PerpetualPolicyInput = {}): PerpetualPolicy {
  for (const key of Object.keys(partial)) {
    if (!PERPETUAL_TRIGGER_TYPES.includes(key as PerpetualTriggerType)) {
      throw new RangeError(`unknown perpetual-KYC trigger type in policy: ${key}`);
    }
  }
  const policy = {} as PerpetualPolicy;
  for (const type of PERPETUAL_TRIGGER_TYPES) {
    const merged: PerpetualTriggerPolicy = { ...DEFAULT_PERPETUAL_POLICY[type], ...partial[type] };
    if (!SCOPES.includes(merged.scope)) {
      throw new RangeError(`perpetual policy ${type}.scope must be targeted|full, got ${merged.scope}`);
    }
    if (!SEVERITIES.includes(merged.severity)) {
      throw new RangeError(
        `perpetual policy ${type}.severity must be low|medium|high|critical, got ${merged.severity}`,
      );
    }
    if (!Number.isFinite(merged.slaHours) || merged.slaHours <= 0 || merged.slaHours > 24 * 366) {
      throw new RangeError(
        `perpetual policy ${type}.slaHours must be in (0, ${24 * 366}], got ${merged.slaHours}`,
      );
    }
    policy[type] = merged;
  }
  return policy;
}

export interface PerpetualTriggerEvent {
  type: PerpetualTriggerType;
  /** Opaque pointer to the caller's evidence (alert id, feed item, ...). */
  evidenceRef: string;
  /** When the material change happened; must not be in the future. */
  occurredAt: Date | string;
  /**
   * Caller idempotency id for this event delivery. A redelivery with
   * the same id for the same case is a named duplicate, not a second
   * merged event.
   */
  eventId?: string;
  /** Optional free-text context, length-capped, stored on the review. */
  detail?: string;
}

export type PerpetualResolutionOutcome = "cleared" | "escalated" | "superseded_by_refresh";

export interface PerpetualReview {
  id: string;
  caseId: string;
  triggerType: PerpetualTriggerType;
  scope: PerpetualReviewScope;
  severity: PerpetualSeverity;
  status: "open" | "resolved";
  /** Events folded into this review, first event included. */
  eventCount: number;
  evidenceRefs: string[];
  eventIds: string[];
  details: string[];
  firstOccurredAt: string;
  lastOccurredAt: string;
  openedAt: string;
  /** Disposition deadline: openedAt + policy SLA; merges never move it. */
  slaDueAt: string;
  resolvedAt: string | null;
  resolvedBy: string | null;
  resolution: PerpetualResolutionOutcome | null;
  resolutionReason: string | null;
}

export interface PerpetualIngestResult {
  review: PerpetualReview;
  /** True when the event folded into an already-open same-type review. */
  merged: boolean;
  /** True when this exact eventId was already delivered for the case. */
  duplicate: boolean;
}

export interface PerpetualReport {
  asOf: string;
  openCount: number;
  resolvedCount: number;
  /** Open reviews per trigger type (all types present, zero-filled). */
  openByType: Record<PerpetualTriggerType, number>;
  openByScope: Record<PerpetualReviewScope, number>;
  /** Open reviews past their SLA deadline at `now` (strictly past). */
  overdueCount: number;
  overdueReviewIds: string[];
  /** Lifetime events merged into an open review (duplicates excluded). */
  mergedEventCount: number;
  /** Lifetime redelivered event ids refused as duplicates. */
  duplicateEventCount: number;
  /** Mean hours from opening to disposition; null when none resolved. */
  meanResolutionHours: number | null;
}

export type PerpetualErrorCode =
  | "UNKNOWN_TRIGGER_TYPE"
  | "INVALID_TRIGGER_EVENT"
  | "UNKNOWN_REVIEW"
  | "REVIEW_ALREADY_RESOLVED"
  | "CASE_NOT_REVIEWABLE";

export class PerpetualTriggerError extends Error {
  constructor(
    readonly code: PerpetualErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "PerpetualTriggerError";
  }
}

const HOUR_MS = 60 * 60 * 1000;

function copyReview(r: PerpetualReview): PerpetualReview {
  return { ...r, evidenceRefs: [...r.evidenceRefs], eventIds: [...r.eventIds], details: [...r.details] };
}

function requireNonEmpty(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > maxLength) {
    throw new PerpetualTriggerError(
      "INVALID_TRIGGER_EVENT",
      `${field} must be a non-empty string of at most ${maxLength} characters`,
    );
  }
  return value;
}

export class PerpetualReviewRegistry {
  readonly policy: PerpetualPolicy;
  private reviews: PerpetualReview[] = [];
  private seq = 0;
  private mergedEventCount = 0;
  private duplicateEventCount = 0;
  private readonly audit?: AuditLog;

  constructor(opts: { policy?: PerpetualPolicyInput; audit?: AuditLog } = {}) {
    this.policy = resolvePerpetualPolicy(opts.policy);
    this.audit = opts.audit;
  }

  /** The review a redelivered eventId already belongs to, if any. */
  findByEventId(caseId: string, eventId: string): PerpetualReview | null {
    const found = this.reviews.find((r) => r.caseId === caseId && r.eventIds.includes(eventId));
    return found ? copyReview(found) : null;
  }

  get(reviewId: string): PerpetualReview {
    const found = this.reviews.find((r) => r.id === reviewId);
    if (!found) {
      throw new PerpetualTriggerError("UNKNOWN_REVIEW", `unknown perpetual review ${reviewId}`);
    }
    return copyReview(found);
  }

  openForCase(caseId: string): PerpetualReview[] {
    return this.reviews.filter((r) => r.caseId === caseId && r.status === "open").map(copyReview);
  }

  /**
   * Register one material-change event for a case. Opens a scoped
   * review, merges into the open same-type review, or names a
   * redelivered eventId as a duplicate. Malformed events and
   * unknown trigger types fail closed before anything is recorded.
   */
  ingest(caseId: string, event: PerpetualTriggerEvent, now = new Date()): PerpetualIngestResult {
    if (!event || typeof event !== "object") {
      throw new PerpetualTriggerError("INVALID_TRIGGER_EVENT", "trigger event must be an object");
    }
    if (!PERPETUAL_TRIGGER_TYPES.includes(event.type)) {
      throw new PerpetualTriggerError(
        "UNKNOWN_TRIGGER_TYPE",
        `unknown perpetual-KYC trigger type: ${String(event.type)}`,
      );
    }
    const evidenceRef = requireNonEmpty(event.evidenceRef, "evidenceRef", 256);
    const eventId =
      event.eventId === undefined ? undefined : requireNonEmpty(event.eventId, "eventId", 128);
    const detail =
      event.detail === undefined ? undefined : requireNonEmpty(event.detail, "detail", 512);
    const occurredAt = event.occurredAt instanceof Date ? event.occurredAt : new Date(event.occurredAt);
    if (Number.isNaN(occurredAt.getTime())) {
      throw new PerpetualTriggerError("INVALID_TRIGGER_EVENT", "occurredAt must be a valid date");
    }
    if (occurredAt.getTime() > now.getTime()) {
      throw new PerpetualTriggerError(
        "INVALID_TRIGGER_EVENT",
        `occurredAt ${occurredAt.toISOString()} is in the future relative to ${now.toISOString()}`,
      );
    }

    if (eventId !== undefined) {
      const prior = this.reviews.find((r) => r.caseId === caseId && r.eventIds.includes(eventId));
      if (prior) {
        this.duplicateEventCount++;
        this.audit?.append(
          caseId,
          "perpetual_trigger_duplicate",
          { reviewId: prior.id, triggerType: prior.triggerType, eventId },
          now,
        );
        return { review: copyReview(prior), merged: false, duplicate: true };
      }
    }

    const open = this.reviews.find(
      (r) => r.caseId === caseId && r.status === "open" && r.triggerType === event.type,
    );
    if (open) {
      open.eventCount++;
      open.evidenceRefs.push(evidenceRef);
      if (eventId !== undefined) open.eventIds.push(eventId);
      if (detail !== undefined) open.details.push(detail);
      if (occurredAt.getTime() > Date.parse(open.lastOccurredAt)) {
        open.lastOccurredAt = occurredAt.toISOString();
      }
      if (occurredAt.getTime() < Date.parse(open.firstOccurredAt)) {
        open.firstOccurredAt = occurredAt.toISOString();
      }
      this.mergedEventCount++;
      this.audit?.append(
        caseId,
        "perpetual_trigger_merged",
        {
          reviewId: open.id,
          triggerType: open.triggerType,
          scope: open.scope,
          evidenceRef,
          eventId: eventId ?? null,
          eventCount: open.eventCount,
          slaDueAt: open.slaDueAt,
        },
        now,
      );
      return { review: copyReview(open), merged: true, duplicate: false };
    }

    const policy = this.policy[event.type];
    const review: PerpetualReview = {
      id: `pkyc_${++this.seq}`,
      caseId,
      triggerType: event.type,
      scope: policy.scope,
      severity: policy.severity,
      status: "open",
      eventCount: 1,
      evidenceRefs: [evidenceRef],
      eventIds: eventId !== undefined ? [eventId] : [],
      details: detail !== undefined ? [detail] : [],
      firstOccurredAt: occurredAt.toISOString(),
      lastOccurredAt: occurredAt.toISOString(),
      openedAt: now.toISOString(),
      slaDueAt: new Date(now.getTime() + policy.slaHours * HOUR_MS).toISOString(),
      resolvedAt: null,
      resolvedBy: null,
      resolution: null,
      resolutionReason: null,
    };
    this.reviews.push(review);
    this.audit?.append(
      caseId,
      "perpetual_review_opened",
      {
        reviewId: review.id,
        triggerType: review.triggerType,
        scope: review.scope,
        severity: review.severity,
        evidenceRef,
        eventId: eventId ?? null,
        occurredAt: occurredAt.toISOString(),
        slaDueAt: review.slaDueAt,
      },
      now,
    );
    return { review: copyReview(review), merged: false, duplicate: false };
  }

  /**
   * Record a reviewer disposition. Resolving an unknown or already
   * resolved review fails closed; reviewer and reason are required
   * so the audit chain always names who decided and why.
   */
  resolve(
    reviewId: string,
    input: { outcome: "cleared" | "escalated"; reviewer: string; reason: string },
    now = new Date(),
  ): PerpetualReview {
    const review = this.reviews.find((r) => r.id === reviewId);
    if (!review) {
      throw new PerpetualTriggerError("UNKNOWN_REVIEW", `unknown perpetual review ${reviewId}`);
    }
    if (review.status !== "open") {
      throw new PerpetualTriggerError(
        "REVIEW_ALREADY_RESOLVED",
        `perpetual review ${reviewId} was already resolved (${review.resolution}) at ${review.resolvedAt}`,
      );
    }
    if (input.outcome !== "cleared" && input.outcome !== "escalated") {
      throw new PerpetualTriggerError(
        "INVALID_TRIGGER_EVENT",
        `resolution outcome must be cleared|escalated, got ${String(input.outcome)}`,
      );
    }
    const reviewer = requireNonEmpty(input.reviewer, "reviewer", 128);
    const reason = requireNonEmpty(input.reason, "reason", 512);
    review.status = "resolved";
    review.resolvedAt = now.toISOString();
    review.resolvedBy = reviewer;
    review.resolution = input.outcome;
    review.resolutionReason = reason;
    this.audit?.append(
      review.caseId,
      "perpetual_review_resolved",
      {
        reviewId: review.id,
        triggerType: review.triggerType,
        scope: review.scope,
        outcome: input.outcome,
        reviewer,
        reason,
        eventCount: review.eventCount,
        slaDueAt: review.slaDueAt,
        slaBreached: now.getTime() > Date.parse(review.slaDueAt),
      },
      now,
    );
    return copyReview(review);
  }

  /**
   * Close open full-scope reviews because a completed re-verification
   * superseded them (the refresh the trigger demanded has happened).
   * Targeted reviews stay open: a refresh does not answer a
   * single-issue question it never asked.
   */
  closeSupersededByRefresh(caseId: string, now = new Date()): PerpetualReview[] {
    const closed: PerpetualReview[] = [];
    for (const review of this.reviews) {
      if (review.caseId !== caseId || review.status !== "open" || review.scope !== "full") continue;
      review.status = "resolved";
      review.resolvedAt = now.toISOString();
      review.resolvedBy = null;
      review.resolution = "superseded_by_refresh";
      review.resolutionReason = "full re-verification completed";
      this.audit?.append(
        caseId,
        "perpetual_review_resolved",
        {
          reviewId: review.id,
          triggerType: review.triggerType,
          scope: review.scope,
          outcome: "superseded_by_refresh",
          reviewer: null,
          eventCount: review.eventCount,
          slaDueAt: review.slaDueAt,
          slaBreached: now.getTime() > Date.parse(review.slaDueAt),
        },
        now,
      );
      closed.push(copyReview(review));
    }
    return closed;
  }

  report(now = new Date()): PerpetualReport {
    const open = this.reviews.filter((r) => r.status === "open");
    const resolved = this.reviews.filter((r) => r.status === "resolved");
    const openByType = Object.fromEntries(
      PERPETUAL_TRIGGER_TYPES.map((t) => [t, open.filter((r) => r.triggerType === t).length]),
    ) as Record<PerpetualTriggerType, number>;
    const overdue = open.filter((r) => now.getTime() > Date.parse(r.slaDueAt));
    return {
      asOf: now.toISOString(),
      openCount: open.length,
      resolvedCount: resolved.length,
      openByType,
      openByScope: {
        targeted: open.filter((r) => r.scope === "targeted").length,
        full: open.filter((r) => r.scope === "full").length,
      },
      overdueCount: overdue.length,
      overdueReviewIds: overdue.map((r) => r.id),
      mergedEventCount: this.mergedEventCount,
      duplicateEventCount: this.duplicateEventCount,
      meanResolutionHours:
        resolved.length === 0
          ? null
          : resolved.reduce(
              (sum, r) => sum + (Date.parse(r.resolvedAt!) - Date.parse(r.openedAt)) / HOUR_MS,
              0,
            ) / resolved.length,
    };
  }
}
