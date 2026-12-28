/**
 * Periodic re-KYC (CDD refresh): risk-tiered verification validity.
 *
 * A verification is not valid forever. Each approved case carries a
 * verifiedAt / refreshDueAt pair derived from the risk band it was
 * approved at — higher risk, shorter validity — and the engine's
 * tick(now) moves cases whose validity has run out to REFRESH_DUE.
 * Past the due instant a verification is stale: dependent parties
 * querying it get a named STALE verdict (or a thrown
 * StaleVerificationError from the asserting gate), never a silent
 * "still valid". Refresh re-runs the full verification flow on the
 * same case; a pass renews validity at the new band's tier, a risk
 * escalation routes to manual review instead of auto-approving.
 *
 * Honest boundary: scheduling is a caller-advanced logical clock
 * (tick), not a real timer/cron, and the default month tiers are a
 * sample policy, not a regulatory prescription.
 */

import type { CaseState } from "./case.js";
import type { RiskBand } from "./risk.js";

/** Validity window per risk band, in calendar months. */
export interface RefreshPolicy {
  lowMonths: number;
  mediumMonths: number;
  highMonths: number;
}

/** Sample risk-based tiers: low 3 years, medium 1 year, high 6 months. */
export const DEFAULT_REFRESH_POLICY: RefreshPolicy = {
  lowMonths: 36,
  mediumMonths: 12,
  highMonths: 6,
};

/**
 * Merge a partial policy over the defaults and validate it fail-closed:
 * every tier a positive integer number of months, and validity must not
 * lengthen as risk rises (high <= medium <= low).
 */
export function resolveRefreshPolicy(partial: Partial<RefreshPolicy> = {}): RefreshPolicy {
  const policy: RefreshPolicy = { ...DEFAULT_REFRESH_POLICY, ...partial };
  for (const key of ["lowMonths", "mediumMonths", "highMonths"] as const) {
    if (!Number.isInteger(policy[key]) || policy[key] < 1) {
      throw new RangeError(`refresh policy ${key} must be a positive integer number of months`);
    }
  }
  if (!(policy.highMonths <= policy.mediumMonths && policy.mediumMonths <= policy.lowMonths)) {
    throw new RangeError(
      "refresh policy validity must not lengthen as risk rises (high <= medium <= low)",
    );
  }
  return policy;
}

export function validityMonthsFor(band: RiskBand, policy: RefreshPolicy): number {
  return band === "low" ? policy.lowMonths : band === "medium" ? policy.mediumMonths : policy.highMonths;
}

/**
 * Add calendar months in UTC, clamping the day-of-month to the target
 * month's last day (Jan 31 + 1 month = Feb 28/29, never Mar 3).
 * Time-of-day is preserved.
 */
export function addMonthsUtc(date: Date, months: number): Date {
  const year = date.getUTCFullYear();
  const month = date.getUTCMonth() + months;
  const targetYear = year + Math.floor(month / 12);
  const targetMonth = ((month % 12) + 12) % 12;
  const lastDay = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
  return new Date(
    Date.UTC(
      targetYear,
      targetMonth,
      Math.min(date.getUTCDate(), lastDay),
      date.getUTCHours(),
      date.getUTCMinutes(),
      date.getUTCSeconds(),
      date.getUTCMilliseconds(),
    ),
  );
}

/** Refresh-due instant for a verification approved at `verifiedAt` in `band`. */
export function refreshDueAtFor(verifiedAt: Date, band: RiskBand, policy: RefreshPolicy): Date {
  return addMonthsUtc(verifiedAt, validityMonthsFor(band, policy));
}

export type VerificationStatusCode = "VALID" | "STALE" | "REVIEW_REQUIRED" | "NOT_VERIFIED";

/** Named verdict a dependent party gets when asking "is this KYC current?" */
export interface VerificationStatus {
  caseId: string;
  status: VerificationStatusCode;
  state: CaseState;
  /** Band the current validity window was granted at; null if never approved. */
  riskBand: RiskBand | null;
  verifiedAt: string | null;
  refreshDueAt: string | null;
  /** Milliseconds past refreshDueAt at query time; 0 when not past due. */
  overdueMs: number;
  /** Open perpetual-KYC (event-driven) reviews on this case. */
  openPerpetualReviewCount: number;
  /** Earliest disposition deadline among open perpetual reviews. */
  earliestPerpetualSlaDueAt: string | null;
  /**
   * The next instant by which this case needs attention: the earlier
   * of the periodic refresh-due instant and the earliest open
   * perpetual-review SLA deadline; null when neither exists.
   */
  nextReviewDueAt: string | null;
}

/** Thrown by the asserting gate when a verification is past its validity. */
export class StaleVerificationError extends Error {
  readonly code = "STALE_VERIFICATION" as const;
  constructor(
    readonly caseId: string,
    readonly refreshDueAt: string | null,
  ) {
    super(
      `case ${caseId} verification is stale (refresh was due at ${refreshDueAt ?? "unknown"}); re-KYC refresh required`,
    );
    this.name = "StaleVerificationError";
  }
}

/** Rank for escalation comparison: low < medium < high. */
export function riskBandRank(band: RiskBand): number {
  return band === "low" ? 0 : band === "medium" ? 1 : 2;
}
