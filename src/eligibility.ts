/**
 * Document-expiry and age-gate eligibility: the two hard onboarding gates
 * that sit underneath risk scoring.
 *
 * Semantics pinned here (all calendar arithmetic in UTC):
 * - A document is valid *through* its printed expiry date inclusive; it
 *   is expired from the following UTC day. `documentValidThrough` is the
 *   exclusive instant that validity ends (expiry date + 1 day, 00:00 UTC).
 * - Age is completed years at `now`; reaching the minimum age exactly on
 *   the birthday passes. A 29 February date of birth reaches a new age on
 *   1 March in non-leap years (the `ageInYears` convention).
 * - The minimum age is jurisdiction-configurable. An unknown jurisdiction
 *   fails closed to the configured default and is named in the verdict
 *   (`UNKNOWN_JURISDICTION_DEFAULT_APPLIED`) instead of silently passing
 *   at some assumed threshold.
 * - An expiring-soon document (within the configured warning window,
 *   boundary inclusive) is still eligible; the warning feeds risk
 *   scoring. An expired document or an underage applicant is not.
 * - Re-KYC linkage: a verification validity window never outlives the
 *   document it was granted on — `capRefreshDueAt` caps the risk-tiered
 *   refresh-due instant at `documentValidThrough` when that is earlier.
 *
 * Honest boundary: this is MRZ/text-level date validation, not document
 * authenticity or age-estimation. It proves the printed dates satisfy
 * the configured policy, not that the physical document is genuine.
 */

import { ageInYears } from "./idcard.js";
import { expandMrzDate, type ParsedMrz } from "./mrz.js";

export interface AgeGatePolicy {
  /** Minimum age when no jurisdiction override applies. */
  defaultMinimumAgeYears: number;
  /** Per-jurisdiction minimum-age overrides, keyed by jurisdiction code. */
  jurisdictionMinimumAgeYears: Record<string, number>;
  /** Warning window: expiry within this many days (inclusive) warns. */
  expiringSoonDays: number;
}

export type AgeGatePolicyInput = Partial<
  Omit<AgeGatePolicy, "jurisdictionMinimumAgeYears">
> & {
  jurisdictionMinimumAgeYears?: Record<string, number>;
};

/** Sample policy: 18 by default, 90-day expiry warning. Not a prescription. */
export const DEFAULT_AGE_GATE_POLICY: AgeGatePolicy = {
  defaultMinimumAgeYears: 18,
  jurisdictionMinimumAgeYears: {},
  expiringSoonDays: 90,
};

function checkAgeYears(value: number, label: string): void {
  if (!Number.isInteger(value) || value < 0 || value > 130) {
    throw new RangeError(`${label} must be an integer age in years between 0 and 130`);
  }
}

export function normalizeJurisdiction(jurisdiction: string): string {
  return jurisdiction.trim().toUpperCase();
}

/**
 * Merge a partial policy over the defaults and validate it fail-closed:
 * ages are integer years in [0, 130], the warning window is a
 * non-negative integer number of days, jurisdiction keys are non-empty
 * after normalization and do not collide once normalized.
 */
export function resolveAgeGatePolicy(input: AgeGatePolicyInput = {}): AgeGatePolicy {
  const policy: AgeGatePolicy = {
    defaultMinimumAgeYears:
      input.defaultMinimumAgeYears ?? DEFAULT_AGE_GATE_POLICY.defaultMinimumAgeYears,
    jurisdictionMinimumAgeYears: {},
    expiringSoonDays: input.expiringSoonDays ?? DEFAULT_AGE_GATE_POLICY.expiringSoonDays,
  };
  checkAgeYears(policy.defaultMinimumAgeYears, "age-gate policy defaultMinimumAgeYears");
  if (
    !Number.isInteger(policy.expiringSoonDays) ||
    policy.expiringSoonDays < 0 ||
    policy.expiringSoonDays > 3650
  ) {
    throw new RangeError(
      "age-gate policy expiringSoonDays must be an integer number of days between 0 and 3650",
    );
  }
  for (const [rawKey, value] of Object.entries(input.jurisdictionMinimumAgeYears ?? {})) {
    const key = normalizeJurisdiction(rawKey);
    if (key.length === 0) {
      throw new RangeError("age-gate policy jurisdiction keys must be non-empty");
    }
    if (key in policy.jurisdictionMinimumAgeYears) {
      throw new RangeError(
        `age-gate policy jurisdiction ${key} is declared more than once after normalization`,
      );
    }
    checkAgeYears(value, `age-gate policy jurisdictionMinimumAgeYears[${key}]`);
    policy.jurisdictionMinimumAgeYears[key] = value;
  }
  return policy;
}

export type EligibilityReasonCode =
  | "DOCUMENT_EXPIRED"
  | "DOCUMENT_EXPIRING_SOON"
  | "UNDERAGE"
  | "DATE_OF_BIRTH_IN_FUTURE"
  | "UNKNOWN_JURISDICTION_DEFAULT_APPLIED";

export type DocumentExpiryStatus = "valid" | "expiring_soon" | "expired";

export interface DocumentEligibility {
  /** False when the document is expired or the applicant is underage. */
  eligible: boolean;
  /** Completed years of age at evaluation time (negative if DOB is future). */
  ageYears: number;
  minimumAgeYears: number;
  /** Normalized jurisdiction as supplied; null when none was supplied. */
  jurisdiction: string | null;
  /** Where the minimum age came from. */
  minimumAgeSource: "jurisdiction" | "default" | "unknown_jurisdiction_default";
  ageGate: "pass" | "underage";
  documentStatus: DocumentExpiryStatus;
  /** Calendar days from today (UTC) to the expiry date; negative = expired. */
  daysToExpiry: number;
  dateOfBirth: string; // YYYY-MM-DD
  documentExpiryDate: string; // YYYY-MM-DD, valid through this date inclusive
  /** Exclusive instant document validity ends: expiry date + 1 day 00:00 UTC. */
  documentValidThrough: string; // ISO instant
  reasonCodes: EligibilityReasonCode[];
}

const DAY_MS = 86_400_000;

function utcCalendarDate(date: Date, label: string): Date {
  if (Number.isNaN(date.getTime())) throw new RangeError(`${label} must be a valid date`);
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
}

function parseCalendarDate(value: Date | string, label: string): Date {
  if (value instanceof Date) return utcCalendarDate(value, label);
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) throw new RangeError(`${label} must be a YYYY-MM-DD date`);
  const date = new Date(Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
  if (date.toISOString().slice(0, 10) !== value) {
    throw new RangeError(`${label} must be a real calendar date`);
  }
  return date;
}

export interface EligibilityInput {
  dateOfBirth: Date | string;
  documentExpiryDate: Date | string;
  /** Jurisdiction whose minimum-age rule applies; omit for the default. */
  jurisdiction?: string;
  now?: Date;
  policy?: AgeGatePolicyInput;
}

/** Evaluate the expiry and age gates for one document/applicant pair. */
export function evaluateDocumentEligibility(input: EligibilityInput): DocumentEligibility {
  const policy = resolveAgeGatePolicy(input.policy);
  const now = input.now ?? new Date();
  if (Number.isNaN(now.getTime())) throw new RangeError("now must be a valid date");
  const today = utcCalendarDate(now, "now");
  const dob = parseCalendarDate(input.dateOfBirth, "dateOfBirth");
  const expiry = parseCalendarDate(input.documentExpiryDate, "documentExpiryDate");

  const jurisdiction =
    input.jurisdiction === undefined ? null : normalizeJurisdiction(input.jurisdiction);
  let minimumAgeYears = policy.defaultMinimumAgeYears;
  let minimumAgeSource: DocumentEligibility["minimumAgeSource"] = "default";
  const reasonCodes: EligibilityReasonCode[] = [];
  if (jurisdiction !== null) {
    if (jurisdiction in policy.jurisdictionMinimumAgeYears) {
      minimumAgeYears = policy.jurisdictionMinimumAgeYears[jurisdiction];
      minimumAgeSource = "jurisdiction";
    } else {
      // Fail closed: an unconfigured jurisdiction gets the default gate,
      // named in the verdict rather than silently assumed.
      minimumAgeSource = "unknown_jurisdiction_default";
      reasonCodes.push("UNKNOWN_JURISDICTION_DEFAULT_APPLIED");
    }
  }

  const dobInFuture = dob.getTime() > today.getTime();
  const ageYears = ageInYears(dob, today);
  const ageGate = !dobInFuture && ageYears >= minimumAgeYears ? "pass" : "underage";
  if (dobInFuture) reasonCodes.push("DATE_OF_BIRTH_IN_FUTURE");
  if (ageGate === "underage") reasonCodes.push("UNDERAGE");

  const daysToExpiry = Math.round((expiry.getTime() - today.getTime()) / DAY_MS);
  const documentStatus: DocumentExpiryStatus =
    daysToExpiry < 0 ? "expired" : daysToExpiry <= policy.expiringSoonDays ? "expiring_soon" : "valid";
  if (documentStatus === "expired") reasonCodes.push("DOCUMENT_EXPIRED");
  else if (documentStatus === "expiring_soon") reasonCodes.push("DOCUMENT_EXPIRING_SOON");

  return {
    eligible: ageGate === "pass" && documentStatus !== "expired",
    ageYears,
    minimumAgeYears,
    jurisdiction,
    minimumAgeSource,
    ageGate,
    documentStatus,
    daysToExpiry,
    dateOfBirth: dob.toISOString().slice(0, 10),
    documentExpiryDate: expiry.toISOString().slice(0, 10),
    documentValidThrough: new Date(expiry.getTime() + DAY_MS).toISOString(),
    reasonCodes,
  };
}

function expandCheckedMrzDate(yymmdd: string, kind: "birth" | "expiry", now: Date): Date {
  if (!/^\d{6}$/.test(yymmdd)) {
    throw new RangeError(`MRZ ${kind} date must be six digits (YYMMDD)`);
  }
  const date = expandMrzDate(yymmdd, kind, now);
  const roundTrip =
    String(date.getUTCFullYear() % 100).padStart(2, "0") +
    String(date.getUTCMonth() + 1).padStart(2, "0") +
    String(date.getUTCDate()).padStart(2, "0");
  if (roundTrip !== yymmdd) {
    // e.g. 30 February silently rolls into March in Date arithmetic;
    // a printed date that is not a real calendar date fails closed.
    throw new RangeError(`MRZ ${kind} date ${yymmdd} is not a real calendar date`);
  }
  return date;
}

/**
 * Evaluate eligibility straight from a parsed TD3 MRZ. The age gate is
 * the rule of the market the account is opened in, not of the document's
 * issuing state, so `jurisdiction` is caller-supplied; omit it for the
 * policy default.
 */
export function evaluateMrzEligibility(
  mrz: Pick<ParsedMrz, "dateOfBirth" | "expiryDate">,
  opts: { now?: Date; policy?: AgeGatePolicyInput; jurisdiction?: string } = {},
): DocumentEligibility {
  const now = opts.now ?? new Date();
  return evaluateDocumentEligibility({
    dateOfBirth: expandCheckedMrzDate(mrz.dateOfBirth, "birth", now),
    documentExpiryDate: expandCheckedMrzDate(mrz.expiryDate, "expiry", now),
    jurisdiction: opts.jurisdiction,
    now,
    policy: opts.policy,
  });
}

/**
 * Cap a risk-tiered refresh-due instant at the document's validity end:
 * when the document expires before the tier runs out, the document date
 * governs and re-KYC falls due then, not at the later tier instant.
 */
export function capRefreshDueAt(
  refreshDueAt: Date,
  documentValidThrough: Date | string | null,
): { refreshDueAt: Date; cappedByDocument: boolean } {
  if (documentValidThrough === null) return { refreshDueAt, cappedByDocument: false };
  const cap =
    documentValidThrough instanceof Date
      ? documentValidThrough
      : new Date(documentValidThrough);
  if (Number.isNaN(cap.getTime())) {
    throw new RangeError("documentValidThrough must be a valid date");
  }
  return cap.getTime() < refreshDueAt.getTime()
    ? { refreshDueAt: cap, cappedByDocument: true }
    : { refreshDueAt, cappedByDocument: false };
}
