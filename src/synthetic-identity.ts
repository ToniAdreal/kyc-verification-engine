/**
 * Synthetic-identity signal consistency screening.
 *
 * A synthetic identity is assembled from parts: a real document number
 * or identifier paired with an invented name and date of birth, then
 * aged just enough to open accounts. No single field looks wrong in
 * isolation — the tell is cross-field inconsistency between the
 * declared identity, the document, and caller-supplied bureau-style
 * history signals. This monitor scores those inconsistencies and
 * names every one it finds:
 *
 * - Date-of-birth plausibility: a future date of birth is
 *   `DOB_IN_FUTURE`; an age beyond the plausible maximum (default
 *   110 completed years, exact boundary passes) is `AGE_IMPLAUSIBLE`.
 * - Document issuance: a document issued in the future is
 *   `DOCUMENT_ISSUED_IN_FUTURE`; a document issued before the holder
 *   reached the minimum issuance age (default 16, issued exactly on
 *   that birthday passes) is `DOB_ISSUANCE_MISMATCH` — the classic
 *   real-document-number-with-invented-birthdate shape. An expiry on
 *   or before the issue date is `DOCUMENT_DATE_INCONSISTENT`.
 * - Name consistency: declared name against document name, compared
 *   after Unicode/diacritic/case normalization with token order
 *   ignored. Similarity below the threshold (default 80%, exact
 *   boundary passes) is `NAME_DOCUMENT_MISMATCH`.
 * - History depth: a bureau-style credit file younger than the
 *   minimum (default 24 months, exact boundary passes) — or an
 *   explicitly reported absence of any file — is
 *   `THIN_FILE_IDENTITY`. Shallow address history (default under 12
 *   months), shallow phone history (default under 6 months), and a
 *   young email domain (default under 90 days) are named likewise.
 *
 * Signals the caller does not supply are listed in `missingSignals`
 * rather than silently treated as clean history. Flags carry pinned
 * points and stack in a fixed order, then caller-supplied duplicate
 * and shared-device signal codes merge in their pinned order
 * regardless of input order, so the same facts always produce the
 * same score and reason-code sequence. At or beyond the step-up
 * threshold (default 30) account opening is held for step-up/manual
 * verification; at or beyond the block threshold (default 60)
 * opening is blocked pending a named reviewer disposition (release
 * with a reason, or confirm synthetic, which keeps the block).
 * Re-assessing an application on the same facts is idempotent;
 * different facts fail closed, as do malformed signals. Audit
 * entries carry only the hashed application id, decision, score, and
 * reason codes — never names or dates of birth.
 *
 * Honest boundary: every history signal is a caller-supplied sample
 * field. This module queries no credit bureau, identity database, or
 * document registry, and the thresholds are sample policy, not a
 * validated fraud model. A flag is a reason to verify harder, not a
 * finding that an identity is synthetic. State is in-memory, like
 * the other registries.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";
import type { DuplicateSignalCode } from "./duplicates.js";
import type { DeviceSignalCode } from "./device.js";

export type SyntheticExternalSignalCode = DuplicateSignalCode | DeviceSignalCode;

export interface SyntheticIdentityInput {
  applicationId: string;
  declaredName: string;
  documentName: string;
  /** ISO calendar date, YYYY-MM-DD. */
  dateOfBirth: string;
  /** ISO calendar date the document was issued, when known. */
  documentIssuedOn?: string;
  /** ISO calendar date the document expires, when known. */
  documentExpiresOn?: string;
  /**
   * Age of the caller's bureau-style credit file in whole months.
   * `null` means the caller looked and found no file at all;
   * omitted means the signal was not supplied.
   */
  creditFileAgeMonths?: number | null;
  addressHistoryMonths?: number;
  phoneHistoryMonths?: number;
  emailDomainAgeDays?: number;
  /** Duplicate / shared-device signal codes already fired. */
  externalSignals?: readonly SyntheticExternalSignalCode[];
}

export interface SyntheticIdentityPolicy {
  /** Document issued before this age flags DOB_ISSUANCE_MISMATCH. */
  minIssuanceAgeYears?: number;
  /** Completed age beyond this flags AGE_IMPLAUSIBLE. */
  maxPlausibleAgeYears?: number;
  /** Name similarity below this (bps) flags NAME_DOCUMENT_MISMATCH. */
  nameSimilarityThresholdBps?: number;
  /** Credit file younger than this (months) flags THIN_FILE_IDENTITY. */
  minCreditFileAgeMonths?: number;
  /** Address history shorter than this (months) flags. */
  minAddressHistoryMonths?: number;
  /** Phone history shorter than this (months) flags. */
  minPhoneHistoryMonths?: number;
  /** Email domain younger than this (days) flags. */
  minEmailDomainAgeDays?: number;
  /** Score at/above this holds opening for step-up verification. */
  stepUpScoreThreshold?: number;
  /** Score at/above this blocks opening pending disposition. */
  blockScoreThreshold?: number;
}

export interface ResolvedSyntheticIdentityPolicy {
  minIssuanceAgeYears: number;
  maxPlausibleAgeYears: number;
  nameSimilarityThresholdBps: number;
  minCreditFileAgeMonths: number;
  minAddressHistoryMonths: number;
  minPhoneHistoryMonths: number;
  minEmailDomainAgeDays: number;
  stepUpScoreThreshold: number;
  blockScoreThreshold: number;
}

export const DEFAULT_SYNTHETIC_IDENTITY_POLICY: ResolvedSyntheticIdentityPolicy = {
  minIssuanceAgeYears: 16,
  maxPlausibleAgeYears: 110,
  nameSimilarityThresholdBps: 8000,
  minCreditFileAgeMonths: 24,
  minAddressHistoryMonths: 12,
  minPhoneHistoryMonths: 6,
  minEmailDomainAgeDays: 90,
  stepUpScoreThreshold: 30,
  blockScoreThreshold: 60,
};

export const SYNTHETIC_SCORE_CAP = 100;

/** Pinned flag points, in scoring order. */
export const SYNTHETIC_FLAG_POINTS = {
  DOB_IN_FUTURE: 40,
  AGE_IMPLAUSIBLE: 40,
  DOCUMENT_ISSUED_IN_FUTURE: 30,
  DOB_ISSUANCE_MISMATCH: 30,
  DOCUMENT_DATE_INCONSISTENT: 25,
  NAME_DOCUMENT_MISMATCH: 25,
  THIN_FILE_IDENTITY: 20,
  ADDRESS_HISTORY_SHALLOW: 15,
  PHONE_HISTORY_SHALLOW: 10,
  EMAIL_DOMAIN_YOUNG: 10,
} as const;

export type SyntheticFlagCode = keyof typeof SYNTHETIC_FLAG_POINTS;

/** Pinned points for merged duplicate/device signals, in order. */
export const SYNTHETIC_EXTERNAL_SIGNAL_POINTS: Readonly<
  Record<SyntheticExternalSignalCode, number>
> = {
  DUPLICATE_DOCUMENT: 35,
  POSSIBLE_DUPLICATE_PERSON: 20,
  VELOCITY_HIGH: 20,
  SHARED_DEVICE: 20,
  SHARED_DEVICE_REJECTED_IDENTITY: 40,
  DEVICE_VELOCITY_HIGH: 25,
  DEVICE_FINGERPRINT_UNVERIFIABLE: 10,
};

const EXTERNAL_SIGNAL_ORDER: readonly SyntheticExternalSignalCode[] = [
  "DUPLICATE_DOCUMENT",
  "POSSIBLE_DUPLICATE_PERSON",
  "VELOCITY_HIGH",
  "SHARED_DEVICE",
  "SHARED_DEVICE_REJECTED_IDENTITY",
  "DEVICE_VELOCITY_HIGH",
  "DEVICE_FINGERPRINT_UNVERIFIABLE",
];

export type SyntheticDecision = "allow" | "step_up_required" | "block_opening";
export type SyntheticDisposition = "none" | "released_by_reviewer" | "confirmed_synthetic";

export interface SyntheticFlag {
  code: SyntheticFlagCode;
  points: number;
  detail: Record<string, number | string | boolean>;
}

export interface SyntheticIdentityAssessment {
  applicationId: string;
  decision: SyntheticDecision;
  disposition: SyntheticDisposition;
  /** Total score, capped at SYNTHETIC_SCORE_CAP. */
  score: number;
  scoreBreakdown: {
    consistencyPoints: number;
    externalSignalPoints: number;
    rawScore: number;
  };
  flags: SyntheticFlag[];
  /** Flag codes in scoring order, then merged external signal codes. */
  reasonCodes: string[];
  /** Optional signals the caller did not supply, in pinned order. */
  missingSignals: string[];
  /** Completed years of age at assessment; negative if DOB is future. */
  ageYears: number;
  /** Declared-vs-document name similarity in bps (rounded). */
  nameSimilarityBps: number;
}

export interface AccountOpeningAuthorization {
  applicationId: string;
  decision: "allow" | "hold_for_step_up" | "block";
  reasonCodes: string[];
}

export interface SyntheticIdentityReport {
  applications: number;
  byDecision: Record<SyntheticDecision, number>;
  byFlag: Partial<Record<SyntheticFlagCode, number>>;
  released: number;
  confirmedSynthetic: number;
}

export type SyntheticIdentityErrorCode =
  | "SYNTHETIC_INVALID_POLICY"
  | "SYNTHETIC_INVALID_RECORD"
  | "SYNTHETIC_NOT_FOUND"
  | "SYNTHETIC_CONFLICT"
  | "SYNTHETIC_INVALID_DISPOSITION";

export class SyntheticIdentityError extends Error {
  readonly code: SyntheticIdentityErrorCode;
  constructor(code: SyntheticIdentityErrorCode, message: string) {
    super(message);
    this.name = "SyntheticIdentityError";
    this.code = code;
  }
}

export function resolveSyntheticIdentityPolicy(
  partial: SyntheticIdentityPolicy = {},
): ResolvedSyntheticIdentityPolicy {
  const policy: ResolvedSyntheticIdentityPolicy = {
    ...DEFAULT_SYNTHETIC_IDENTITY_POLICY,
    ...partial,
  };
  const bad = (field: string, value: unknown, rule: string): never => {
    throw new SyntheticIdentityError(
      "SYNTHETIC_INVALID_POLICY",
      `${field} must be ${rule}, got ${value}`,
    );
  };
  const intIn = (field: keyof ResolvedSyntheticIdentityPolicy, lo: number, hi: number) => {
    if (!Number.isInteger(policy[field]) || policy[field] < lo || policy[field] > hi) {
      bad(field, policy[field], `an integer in [${lo}, ${hi}]`);
    }
  };
  intIn("minIssuanceAgeYears", 0, 30);
  intIn("maxPlausibleAgeYears", 50, 150);
  intIn("nameSimilarityThresholdBps", 1, 10000);
  intIn("minCreditFileAgeMonths", 0, 600);
  intIn("minAddressHistoryMonths", 0, 600);
  intIn("minPhoneHistoryMonths", 0, 600);
  intIn("minEmailDomainAgeDays", 0, 36500);
  if (
    !Number.isFinite(policy.stepUpScoreThreshold) ||
    policy.stepUpScoreThreshold <= 0 ||
    policy.stepUpScoreThreshold > SYNTHETIC_SCORE_CAP
  ) {
    bad("stepUpScoreThreshold", policy.stepUpScoreThreshold, `in (0, ${SYNTHETIC_SCORE_CAP}]`);
  }
  if (
    !Number.isFinite(policy.blockScoreThreshold) ||
    policy.blockScoreThreshold <= policy.stepUpScoreThreshold ||
    policy.blockScoreThreshold > SYNTHETIC_SCORE_CAP
  ) {
    bad(
      "blockScoreThreshold",
      policy.blockScoreThreshold,
      `in (stepUpScoreThreshold, ${SYNTHETIC_SCORE_CAP}]`,
    );
  }
  return policy;
}

interface ApplicationRecord {
  fingerprint: string;
  assessment: Omit<SyntheticIdentityAssessment, "disposition">;
  disposition: SyntheticDisposition;
}

function hashId(id: string): string {
  return createHash("sha256").update(id).digest("hex").slice(0, 16);
}

interface CalendarDate {
  year: number;
  month: number; // 1-12
  day: number; // 1-31
}

function parseCalendarDate(value: unknown): CalendarDate | null {
  if (typeof value !== "string") return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return null;
  const date = { year: +match[1], month: +match[2], day: +match[3] };
  const probe = new Date(Date.UTC(date.year, date.month - 1, date.day));
  if (
    probe.getUTCFullYear() !== date.year ||
    probe.getUTCMonth() !== date.month - 1 ||
    probe.getUTCDate() !== date.day
  ) {
    return null;
  }
  return date;
}

function compareDates(a: CalendarDate, b: CalendarDate): number {
  return a.year - b.year || a.month - b.month || a.day - b.day;
}

/** The date `years` after `date`; 29 Feb clamps to 28 Feb in non-leap years. */
function addYears(date: CalendarDate, years: number): CalendarDate {
  const year = date.year + years;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const day = date.month === 2 && date.day === 29 && !leap ? 28 : date.day;
  return { year, month: date.month, day };
}

/** Completed years from `from` to `to`; negative when `to` precedes `from`. */
function completedYears(from: CalendarDate, to: CalendarDate): number {
  let years = to.year - from.year;
  if (compareDates(addYears(from, years), to) > 0) years -= 1;
  return years;
}

/** Lowercase, strip diacritics/punctuation, sort tokens, join. */
function normalizeName(name: string): string {
  return name
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()
    .split(" ")
    .filter((token) => token !== "")
    .sort()
    .join("");
}

function editDistance(a: string, b: string): number {
  const rows = a.length + 1;
  const cols = b.length + 1;
  let prev = Array.from({ length: cols }, (_, j) => j);
  for (let i = 1; i < rows; i += 1) {
    const curr = [i];
    for (let j = 1; j < cols; j += 1) {
      curr[j] = Math.min(
        prev[j] + 1,
        curr[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    prev = curr;
  }
  return prev[cols - 1];
}

export class SyntheticIdentityMonitor {
  private readonly policy: ResolvedSyntheticIdentityPolicy;
  private readonly audit?: AuditLog;
  private readonly applications = new Map<string, ApplicationRecord>();

  constructor(options: { policy?: SyntheticIdentityPolicy; audit?: AuditLog } = {}) {
    this.policy = resolveSyntheticIdentityPolicy(options.policy ?? {});
    this.audit = options.audit;
  }

  assess(input: SyntheticIdentityInput, now = new Date()): SyntheticIdentityAssessment {
    this.validateInput(input);
    const fingerprint = createHash("sha256")
      .update(
        JSON.stringify({
          dn: input.declaredName,
          doc: input.documentName,
          dob: input.dateOfBirth,
          iss: input.documentIssuedOn ?? null,
          exp: input.documentExpiresOn ?? null,
          cf: input.creditFileAgeMonths === undefined ? "missing" : input.creditFileAgeMonths,
          ah: input.addressHistoryMonths ?? null,
          ph: input.phoneHistoryMonths ?? null,
          em: input.emailDomainAgeDays ?? null,
          x: [...new Set(input.externalSignals ?? [])].sort(),
        }),
      )
      .digest("hex");
    const existing = this.applications.get(input.applicationId);
    if (existing) {
      if (existing.fingerprint === fingerprint) {
        return { ...existing.assessment, disposition: existing.disposition };
      }
      throw new SyntheticIdentityError(
        "SYNTHETIC_CONFLICT",
        `application ${input.applicationId} already assessed on different facts`,
      );
    }

    const today: CalendarDate = {
      year: now.getUTCFullYear(),
      month: now.getUTCMonth() + 1,
      day: now.getUTCDate(),
    };
    const dob = parseCalendarDate(input.dateOfBirth) as CalendarDate;
    const issuedOn =
      input.documentIssuedOn === undefined
        ? null
        : (parseCalendarDate(input.documentIssuedOn) as CalendarDate);
    const expiresOn =
      input.documentExpiresOn === undefined
        ? null
        : (parseCalendarDate(input.documentExpiresOn) as CalendarDate);

    const flags: SyntheticFlag[] = [];
    const add = (code: SyntheticFlagCode, detail: SyntheticFlag["detail"]) =>
      flags.push({ code, points: SYNTHETIC_FLAG_POINTS[code], detail });

    const ageYears = completedYears(dob, today);
    if (compareDates(dob, today) > 0) {
      add("DOB_IN_FUTURE", { ageYears });
    } else if (ageYears > this.policy.maxPlausibleAgeYears) {
      add("AGE_IMPLAUSIBLE", { ageYears, maxPlausibleAgeYears: this.policy.maxPlausibleAgeYears });
    }
    if (issuedOn && compareDates(issuedOn, today) > 0) {
      add("DOCUMENT_ISSUED_IN_FUTURE", {});
    }
    if (issuedOn && compareDates(issuedOn, addYears(dob, this.policy.minIssuanceAgeYears)) < 0) {
      add("DOB_ISSUANCE_MISMATCH", {
        ageAtIssuanceYears: completedYears(dob, issuedOn),
        minIssuanceAgeYears: this.policy.minIssuanceAgeYears,
      });
    }
    if (issuedOn && expiresOn && compareDates(expiresOn, issuedOn) <= 0) {
      add("DOCUMENT_DATE_INCONSISTENT", {});
    }

    const declared = normalizeName(input.declaredName);
    const document = normalizeName(input.documentName);
    const maxLen = Math.max(declared.length, document.length);
    const nameSimilarityBps =
      maxLen === 0
        ? 10000
        : Math.round(((maxLen - editDistance(declared, document)) * 10000) / maxLen);
    if (nameSimilarityBps < this.policy.nameSimilarityThresholdBps) {
      add("NAME_DOCUMENT_MISMATCH", {
        nameSimilarityBps,
        nameSimilarityThresholdBps: this.policy.nameSimilarityThresholdBps,
      });
    }

    if (input.creditFileAgeMonths === null) {
      add("THIN_FILE_IDENTITY", { noFile: true, ageYears });
    } else if (
      input.creditFileAgeMonths !== undefined &&
      input.creditFileAgeMonths < this.policy.minCreditFileAgeMonths
    ) {
      add("THIN_FILE_IDENTITY", {
        creditFileAgeMonths: input.creditFileAgeMonths,
        minCreditFileAgeMonths: this.policy.minCreditFileAgeMonths,
        ageYears,
      });
    }
    if (
      input.addressHistoryMonths !== undefined &&
      input.addressHistoryMonths < this.policy.minAddressHistoryMonths
    ) {
      add("ADDRESS_HISTORY_SHALLOW", {
        addressHistoryMonths: input.addressHistoryMonths,
        minAddressHistoryMonths: this.policy.minAddressHistoryMonths,
      });
    }
    if (
      input.phoneHistoryMonths !== undefined &&
      input.phoneHistoryMonths < this.policy.minPhoneHistoryMonths
    ) {
      add("PHONE_HISTORY_SHALLOW", {
        phoneHistoryMonths: input.phoneHistoryMonths,
        minPhoneHistoryMonths: this.policy.minPhoneHistoryMonths,
      });
    }
    if (
      input.emailDomainAgeDays !== undefined &&
      input.emailDomainAgeDays < this.policy.minEmailDomainAgeDays
    ) {
      add("EMAIL_DOMAIN_YOUNG", {
        emailDomainAgeDays: input.emailDomainAgeDays,
        minEmailDomainAgeDays: this.policy.minEmailDomainAgeDays,
      });
    }

    const missingSignals: string[] = [];
    if (input.documentIssuedOn === undefined) missingSignals.push("documentIssuedOn");
    if (input.documentExpiresOn === undefined) missingSignals.push("documentExpiresOn");
    if (input.creditFileAgeMonths === undefined) missingSignals.push("creditFileAgeMonths");
    if (input.addressHistoryMonths === undefined) missingSignals.push("addressHistoryMonths");
    if (input.phoneHistoryMonths === undefined) missingSignals.push("phoneHistoryMonths");
    if (input.emailDomainAgeDays === undefined) missingSignals.push("emailDomainAgeDays");

    const consistencyPoints = flags.reduce((sum, f) => sum + f.points, 0);
    const signals = EXTERNAL_SIGNAL_ORDER.filter((code) =>
      (input.externalSignals ?? []).includes(code),
    );
    const externalSignalPoints = signals.reduce(
      (sum, code) => sum + SYNTHETIC_EXTERNAL_SIGNAL_POINTS[code],
      0,
    );
    const rawScore = consistencyPoints + externalSignalPoints;
    const score = Math.min(rawScore, SYNTHETIC_SCORE_CAP);
    const decision: SyntheticDecision =
      score >= this.policy.blockScoreThreshold
        ? "block_opening"
        : score >= this.policy.stepUpScoreThreshold
          ? "step_up_required"
          : "allow";
    const reasonCodes = [...flags.map((f) => f.code), ...signals];

    const assessment: Omit<SyntheticIdentityAssessment, "disposition"> = {
      applicationId: input.applicationId,
      decision,
      score,
      scoreBreakdown: { consistencyPoints, externalSignalPoints, rawScore },
      flags,
      reasonCodes,
      missingSignals,
      ageYears,
      nameSimilarityBps,
    };
    this.applications.set(input.applicationId, {
      fingerprint,
      assessment,
      disposition: "none",
    });
    this.audit?.append(
      hashId(input.applicationId),
      "synthetic_identity_assessed",
      { decision, score, reasonCodes, missingSignals },
      now,
    );
    return { ...assessment, disposition: "none" };
  }

  authorizeOpening(applicationId: string): AccountOpeningAuthorization {
    const record = this.mustFind(applicationId);
    if (record.disposition === "released_by_reviewer") {
      return { applicationId, decision: "allow", reasonCodes: ["MANUAL_RELEASE"] };
    }
    if (record.disposition === "confirmed_synthetic") {
      return {
        applicationId,
        decision: "block",
        reasonCodes: ["CONFIRMED_SYNTHETIC", ...record.assessment.reasonCodes],
      };
    }
    const { decision, reasonCodes } = record.assessment;
    return {
      applicationId,
      decision:
        decision === "allow" ? "allow" : decision === "step_up_required" ? "hold_for_step_up" : "block",
      reasonCodes,
    };
  }

  dispose(
    applicationId: string,
    disposition: {
      action: "release" | "confirm_synthetic";
      reviewerId: string;
      reason: string;
    },
    now = new Date(),
  ): SyntheticIdentityAssessment {
    const record = this.mustFind(applicationId);
    if (
      !disposition ||
      (disposition.action !== "release" && disposition.action !== "confirm_synthetic") ||
      typeof disposition.reviewerId !== "string" ||
      disposition.reviewerId.trim() === "" ||
      typeof disposition.reason !== "string" ||
      disposition.reason.trim() === ""
    ) {
      throw new SyntheticIdentityError(
        "SYNTHETIC_INVALID_DISPOSITION",
        "disposition requires action release|confirm_synthetic, a reviewerId, and a reason",
      );
    }
    if (record.disposition !== "none") {
      throw new SyntheticIdentityError(
        "SYNTHETIC_INVALID_DISPOSITION",
        `application ${applicationId} already disposed as ${record.disposition}`,
      );
    }
    if (record.assessment.decision === "allow") {
      throw new SyntheticIdentityError(
        "SYNTHETIC_INVALID_DISPOSITION",
        `application ${applicationId} was allowed; there is no hold to dispose`,
      );
    }
    record.disposition =
      disposition.action === "release" ? "released_by_reviewer" : "confirmed_synthetic";
    this.audit?.append(
      hashId(applicationId),
      "synthetic_identity_disposed",
      {
        disposition: record.disposition,
        reviewerIdHash: hashId(disposition.reviewerId),
      },
      now,
    );
    return { ...record.assessment, disposition: record.disposition };
  }

  report(): SyntheticIdentityReport {
    const byDecision: Record<SyntheticDecision, number> = {
      allow: 0,
      step_up_required: 0,
      block_opening: 0,
    };
    const byFlag: Partial<Record<SyntheticFlagCode, number>> = {};
    let released = 0;
    let confirmedSynthetic = 0;
    for (const record of this.applications.values()) {
      byDecision[record.assessment.decision] += 1;
      for (const flag of record.assessment.flags) {
        byFlag[flag.code] = (byFlag[flag.code] ?? 0) + 1;
      }
      if (record.disposition === "released_by_reviewer") released += 1;
      if (record.disposition === "confirmed_synthetic") confirmedSynthetic += 1;
    }
    return {
      applications: this.applications.size,
      byDecision,
      byFlag,
      released,
      confirmedSynthetic,
    };
  }

  private mustFind(applicationId: string): ApplicationRecord {
    const record = this.applications.get(applicationId);
    if (!record) {
      throw new SyntheticIdentityError(
        "SYNTHETIC_NOT_FOUND",
        `unknown application ${applicationId}`,
      );
    }
    return record;
  }

  private validateInput(input: SyntheticIdentityInput): void {
    const bad = (message: string): never => {
      throw new SyntheticIdentityError("SYNTHETIC_INVALID_RECORD", message);
    };
    if (!input || typeof input !== "object") bad("application record must be an object");
    for (const field of ["applicationId", "declaredName", "documentName"] as const) {
      if (typeof input[field] !== "string" || input[field].trim() === "") {
        bad(`${field} must be a non-empty string`);
      }
    }
    if (normalizeName(input.declaredName) === "" || normalizeName(input.documentName) === "") {
      bad("declaredName and documentName must contain letters or digits");
    }
    if (!parseCalendarDate(input.dateOfBirth)) {
      bad("dateOfBirth must be a real calendar date in YYYY-MM-DD form");
    }
    for (const field of ["documentIssuedOn", "documentExpiresOn"] as const) {
      if (input[field] !== undefined && !parseCalendarDate(input[field])) {
        bad(`${field} must be a real calendar date in YYYY-MM-DD form`);
      }
    }
    if (
      input.creditFileAgeMonths !== undefined &&
      input.creditFileAgeMonths !== null &&
      (!Number.isInteger(input.creditFileAgeMonths) || input.creditFileAgeMonths < 0)
    ) {
      bad("creditFileAgeMonths must be null or a non-negative integer");
    }
    for (const field of [
      "addressHistoryMonths",
      "phoneHistoryMonths",
      "emailDomainAgeDays",
    ] as const) {
      if (
        input[field] !== undefined &&
        (!Number.isInteger(input[field]) || (input[field] as number) < 0)
      ) {
        bad(`${field} must be a non-negative integer`);
      }
    }
    for (const signal of input.externalSignals ?? []) {
      if (!EXTERNAL_SIGNAL_ORDER.includes(signal)) {
        bad(`unknown external signal: ${signal}`);
      }
    }
  }
}
