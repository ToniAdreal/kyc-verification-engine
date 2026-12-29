/**
 * Consent capture, purpose gating, and withdrawal handling.
 *
 * Retention/erasure (retention.ts) governs how long records are kept;
 * this registry governs the front half of the privacy story: whether
 * processing for a given purpose may happen at all.
 *
 * - Every processing purpose needs a lawful-basis record for the
 *   person before it runs. A purpose whose basis is `consent` needs
 *   an active consent capture; a purpose whose basis is
 *   `legal_obligation` (the AML duties: identity verification,
 *   screening, transaction monitoring in the sample policy) needs a
 *   notice-acknowledgement record naming that basis. With no record
 *   the gate fails closed with `CONSENT_REQUIRED` — screening and
 *   monitoring entry points call `requirePurpose` and never run
 *   unrecorded.
 * - Captures pin the privacy-notice version, channel, evidence
 *   reference, and capture instant. When the operator bumps a
 *   purpose's current notice version, older captures are named
 *   `stale`: consent-basis processing stops until recapture, while
 *   legal-obligation processing continues with `recaptureRequired`
 *   flagged (the duty does not pause for a notice refresh).
 * - Consent-basis captures may carry a validity window; at the exact
 *   expiry instant the consent is over (`CONSENT_EXPIRED`).
 * - Withdrawal stops optional (consent-basis) purposes immediately
 *   and names the legal-obligation purposes that continue, with the
 *   basis on the receipt. Withdrawal deletes nothing: the capture
 *   history stays, and existing records remain governed by the
 *   retention schedule, exactly as an erasure refusal inside the
 *   AML window does.
 * - The person key is stored only as a SHA-256 hash; raw keys never
 *   enter records, reports, or the audit chain. Capture, withdrawal,
 *   gate denials (via `requirePurpose`), and policy updates are
 *   appended to the hash-chained audit log when one is supplied.
 *
 * Honest boundary: which purposes are consent-basis versus
 * legal-obligation, the notice versions, and validity windows are
 * caller-injected sample policy, not legal advice. The registry is
 * in-memory; it records and gates, it does not send notices or reach
 * into the systems that actually process the data.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";

export type ConsentPurpose =
  | "identity_verification"
  | "screening"
  | "transaction_monitoring"
  | "marketing";

export const CONSENT_PURPOSES: readonly ConsentPurpose[] = [
  "identity_verification",
  "screening",
  "transaction_monitoring",
  "marketing",
];

export type LawfulBasis = "consent" | "legal_obligation";

export type ConsentChannel = "web" | "mobile" | "branch" | "api" | "paper";

export const CONSENT_CHANNELS: readonly ConsentChannel[] = [
  "web",
  "mobile",
  "branch",
  "api",
  "paper",
];

export interface ConsentPurposePolicy {
  lawfulBasis: LawfulBasis;
  /** Current privacy-notice version for this purpose. */
  noticeVersion: string;
  /** Consent validity in whole days; null = no expiry. */
  validityDays: number | null;
}

export interface ConsentPolicy {
  version: string;
  purposes: Record<ConsentPurpose, ConsentPurposePolicy>;
}

export interface ConsentPolicyInput {
  version?: string;
  purposes?: Partial<
    Record<ConsentPurpose, Partial<ConsentPurposePolicy>>
  >;
}

/**
 * Sample policy only: the AML purposes run on legal obligation,
 * marketing on consent with a one-year validity. Not legal advice.
 */
export const DEFAULT_CONSENT_POLICY: ConsentPolicy = {
  version: "sample-v1",
  purposes: {
    identity_verification: {
      lawfulBasis: "legal_obligation",
      noticeVersion: "privacy-2026-01",
      validityDays: null,
    },
    screening: {
      lawfulBasis: "legal_obligation",
      noticeVersion: "privacy-2026-01",
      validityDays: null,
    },
    transaction_monitoring: {
      lawfulBasis: "legal_obligation",
      noticeVersion: "privacy-2026-01",
      validityDays: null,
    },
    marketing: {
      lawfulBasis: "consent",
      noticeVersion: "privacy-2026-01",
      validityDays: 365,
    },
  },
};

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_VALIDITY_DAYS = 36500;

/**
 * Validate a caller-supplied policy fail-closed over a base policy:
 * unknown purposes, unknown lawful bases, blank notice versions, and
 * non-positive validity windows are operator errors and throw.
 */
export function resolveConsentPolicy(
  input: ConsentPolicyInput = {},
  base: ConsentPolicy = DEFAULT_CONSENT_POLICY,
): ConsentPolicy {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("consent policy must be an object");
  }
  const version =
    input.version === undefined ? base.version : String(input.version).trim();
  if (version.length === 0 || version.length > 128) {
    throw new RangeError("consent policy version must be 1-128 characters");
  }
  const purposesInput = input.purposes ?? {};
  if (typeof purposesInput !== "object" || Array.isArray(purposesInput)) {
    throw new RangeError("consent policy purposes must be an object");
  }
  for (const key of Object.keys(purposesInput)) {
    if (!CONSENT_PURPOSES.includes(key as ConsentPurpose)) {
      throw new RangeError(`unknown consent purpose: ${key}`);
    }
  }
  const purposes = {} as Record<ConsentPurpose, ConsentPurposePolicy>;
  for (const purpose of CONSENT_PURPOSES) {
    const merged: ConsentPurposePolicy = {
      ...base.purposes[purpose],
      ...(purposesInput[purpose] ?? {}),
    };
    if (merged.lawfulBasis !== "consent" && merged.lawfulBasis !== "legal_obligation") {
      throw new RangeError(
        `consent lawfulBasis for ${purpose} must be consent or legal_obligation`,
      );
    }
    if (
      typeof merged.noticeVersion !== "string" ||
      merged.noticeVersion.trim().length === 0 ||
      merged.noticeVersion.trim().length > 128
    ) {
      throw new RangeError(
        `consent noticeVersion for ${purpose} must be 1-128 characters`,
      );
    }
    merged.noticeVersion = merged.noticeVersion.trim();
    if (
      merged.validityDays !== null &&
      (typeof merged.validityDays !== "number" ||
        !Number.isInteger(merged.validityDays) ||
        merged.validityDays <= 0 ||
        merged.validityDays > MAX_VALIDITY_DAYS)
    ) {
      throw new RangeError(
        `consent validityDays for ${purpose} must be null or whole days in 1..${MAX_VALIDITY_DAYS}`,
      );
    }
    purposes[purpose] = merged;
  }
  return { version, purposes };
}

export type ConsentErrorCode =
  | "CONSENT_REQUIRED"
  | "CONSENT_WITHDRAWN"
  | "CONSENT_STALE"
  | "CONSENT_EXPIRED"
  | "CONSENT_INVALID_RECORD";

export class ConsentError extends Error {
  readonly code: ConsentErrorCode;
  constructor(code: ConsentErrorCode, message: string) {
    super(message);
    this.name = "ConsentError";
    this.code = code;
  }
}

export interface ConsentRecord {
  id: string;
  /** SHA-256 of the person key; the raw key is never stored. */
  personKeyHash: string;
  purpose: ConsentPurpose;
  lawfulBasis: LawfulBasis;
  noticeVersion: string;
  channel: ConsentChannel;
  evidenceRef: string;
  caseId: string | null;
  capturedAt: string;
  /** Validity window is [capturedAt, expiresAt); null = no expiry. */
  expiresAt: string | null;
  withdrawnAt: string | null;
  withdrawalChannel: ConsentChannel | null;
  /** Set when a newer capture for the same person+purpose replaces it. */
  supersededAt: string | null;
}

export type ConsentGateReason = Exclude<ConsentErrorCode, "CONSENT_INVALID_RECORD">;

export interface ConsentGateVerdict {
  allowed: boolean;
  purpose: ConsentPurpose;
  lawfulBasis: LawfulBasis;
  personKeyHash: string;
  /** Null when allowed; the named denial otherwise. */
  reasonCode: ConsentGateReason | null;
  recordId: string | null;
  noticeVersion: string | null;
  currentNoticeVersion: string;
  /** Capture predates the current notice version. */
  stale: boolean;
  expired: boolean;
  expiresAt: string | null;
  /** True when processing may continue but a fresh capture is due. */
  recaptureRequired: boolean;
}

export interface ConsentWithdrawalReceipt {
  personKeyHash: string;
  withdrawnAt: string;
  /** Consent-basis purposes stopped by this withdrawal. */
  stoppedPurposes: ConsentPurpose[];
  /** Legal-obligation purposes that continue despite withdrawal. */
  continuingPurposes: {
    purpose: ConsentPurpose;
    lawfulBasis: "legal_obligation";
    notice: string;
  }[];
  alreadyWithdrawnPurposes: ConsentPurpose[];
  noRecordPurposes: ConsentPurpose[];
  /** Withdrawal deletes nothing; retention governs existing records. */
  recordsRetained: true;
  retentionNote: string;
}

export interface ConsentPurposeCounts {
  active: number;
  withdrawn: number;
  stale: number;
  expired: number;
  total: number;
}

export interface ConsentReport {
  asOf: string;
  policyVersion: string;
  /** Latest record per person+purpose, bucketed withdrawn > stale > expired > active. */
  byPurpose: Record<ConsentPurpose, ConsentPurposeCounts>;
  /** Latest records by captured notice version. */
  byNoticeVersion: Record<string, number>;
  activeCount: number;
  withdrawnCount: number;
  staleCount: number;
  expiredCount: number;
  latestCount: number;
  /** All captures ever recorded, including superseded history. */
  totalCaptures: number;
}

export interface ConsentRegistryOptions {
  policy?: ConsentPolicyInput;
  audit?: AuditLog;
}

function requireText(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new ConsentError(
      "CONSENT_INVALID_RECORD",
      `consent ${field} must be a non-empty string`,
    );
  }
  return value.trim();
}

function requirePurpose(value: unknown): ConsentPurpose {
  if (!CONSENT_PURPOSES.includes(value as ConsentPurpose)) {
    throw new ConsentError(
      "CONSENT_INVALID_RECORD",
      `unknown consent purpose: ${String(value)}`,
    );
  }
  return value as ConsentPurpose;
}

function requireChannel(value: unknown): ConsentChannel {
  if (!CONSENT_CHANNELS.includes(value as ConsentChannel)) {
    throw new ConsentError(
      "CONSENT_INVALID_RECORD",
      `unknown consent channel: ${String(value)}`,
    );
  }
  return value as ConsentChannel;
}

export function hashConsentPersonKey(personKey: string): string {
  return createHash("sha256").update(`consent-person:${personKey}`).digest("hex");
}

export class ConsentRegistry {
  private policy: ConsentPolicy;
  private records: ConsentRecord[] = [];
  private seq = 0;
  private readonly audit?: AuditLog;

  constructor(opts: ConsentRegistryOptions = {}) {
    this.policy = resolveConsentPolicy(opts.policy);
    this.audit = opts.audit;
  }

  get currentPolicy(): ConsentPolicy {
    return structuredClone(this.policy);
  }

  /**
   * Replace the policy (e.g. a notice-version bump). Existing
   * captures keep their pinned version and become stale by
   * comparison; nothing is rewritten.
   */
  updatePolicy(input: ConsentPolicyInput, now = new Date()): ConsentPolicy {
    this.policy = resolveConsentPolicy(input, this.policy);
    this.audit?.append(
      "consent-policy",
      "consent_policy_updated",
      { policyVersion: this.policy.version, purposes: this.policy.purposes },
      now,
    );
    return this.currentPolicy;
  }

  /**
   * Record a consent capture (or legal-obligation notice
   * acknowledgement) for one purpose. Capturing against a
   * non-current notice version is refused by name; a fresh capture
   * supersedes the previous record for the same person+purpose,
   * which stays in history.
   */
  capture(
    input: {
      personKey: string;
      purpose: ConsentPurpose;
      noticeVersion?: string;
      channel: ConsentChannel;
      evidenceRef: string;
      caseId?: string;
    },
    now = new Date(),
  ): ConsentRecord {
    const personKey = requireText(input?.personKey, "personKey");
    const purpose = requirePurpose(input?.purpose);
    const channel = requireChannel(input?.channel);
    const evidenceRef = requireText(input?.evidenceRef, "evidenceRef");
    const purposePolicy = this.policy.purposes[purpose];
    const noticeVersion =
      input.noticeVersion === undefined
        ? purposePolicy.noticeVersion
        : requireText(input.noticeVersion, "noticeVersion");
    if (noticeVersion !== purposePolicy.noticeVersion) {
      throw new ConsentError(
        "CONSENT_STALE",
        `consent capture for ${purpose} against notice ${noticeVersion} refused; current notice is ${purposePolicy.noticeVersion}`,
      );
    }
    const personKeyHash = hashConsentPersonKey(personKey);
    const previous = this.latest(personKeyHash, purpose);
    if (previous && previous.supersededAt === null) {
      previous.supersededAt = now.toISOString();
    }
    const record: ConsentRecord = {
      id: `CONSENT-${++this.seq}`,
      personKeyHash,
      purpose,
      lawfulBasis: purposePolicy.lawfulBasis,
      noticeVersion,
      channel,
      evidenceRef,
      caseId: input.caseId === undefined ? null : requireText(input.caseId, "caseId"),
      capturedAt: now.toISOString(),
      expiresAt:
        purposePolicy.validityDays === null
          ? null
          : new Date(now.getTime() + purposePolicy.validityDays * DAY_MS).toISOString(),
      withdrawnAt: null,
      withdrawalChannel: null,
      supersededAt: null,
    };
    this.records.push(record);
    this.audit?.append(
      record.caseId ?? `consent:${personKeyHash.slice(0, 16)}`,
      "consent_captured",
      {
        recordId: record.id,
        personKeyHash,
        purpose,
        lawfulBasis: record.lawfulBasis,
        noticeVersion,
        channel,
        evidenceRef,
        expiresAt: record.expiresAt,
        policyVersion: this.policy.version,
      },
      now,
    );
    return { ...record };
  }

  /**
   * Purpose gate verdict. Consent-basis purposes need an active,
   * current-notice, unexpired capture; legal-obligation purposes
   * need a record and then continue through withdrawal, staleness,
   * and expiry with recapture flagged. No record fails closed for
   * every purpose. Read-only: audits nothing.
   */
  checkPurpose(
    personKey: string,
    purpose: ConsentPurpose,
    now = new Date(),
  ): ConsentGateVerdict {
    const checkedPurpose = requirePurpose(purpose);
    const personKeyHash = hashConsentPersonKey(requireText(personKey, "personKey"));
    const purposePolicy = this.policy.purposes[checkedPurpose];
    const record = this.latest(personKeyHash, checkedPurpose);
    const base: ConsentGateVerdict = {
      allowed: false,
      purpose: checkedPurpose,
      lawfulBasis: purposePolicy.lawfulBasis,
      personKeyHash,
      reasonCode: "CONSENT_REQUIRED",
      recordId: record?.id ?? null,
      noticeVersion: record?.noticeVersion ?? null,
      currentNoticeVersion: purposePolicy.noticeVersion,
      stale: record !== null && record.noticeVersion !== purposePolicy.noticeVersion,
      expired:
        record !== null &&
        record.expiresAt !== null &&
        now.getTime() >= Date.parse(record.expiresAt),
      expiresAt: record?.expiresAt ?? null,
      recaptureRequired: false,
    };
    if (record === null) return base;
    if (purposePolicy.lawfulBasis === "legal_obligation") {
      return {
        ...base,
        allowed: true,
        reasonCode: null,
        recaptureRequired: base.stale || base.expired,
      };
    }
    if (record.withdrawnAt !== null) {
      return { ...base, reasonCode: "CONSENT_WITHDRAWN", recaptureRequired: true };
    }
    if (base.stale) {
      return { ...base, reasonCode: "CONSENT_STALE", recaptureRequired: true };
    }
    if (base.expired) {
      return { ...base, reasonCode: "CONSENT_EXPIRED", recaptureRequired: true };
    }
    return { ...base, allowed: true, reasonCode: null };
  }

  /**
   * Gate for processing entry points (screening, monitoring, ...):
   * returns the verdict when allowed, audits the denial and throws
   * a named ConsentError when not.
   */
  requirePurpose(
    personKey: string,
    purpose: ConsentPurpose,
    now = new Date(),
  ): ConsentGateVerdict {
    const verdict = this.checkPurpose(personKey, purpose, now);
    if (!verdict.allowed) {
      this.audit?.append(
        `consent:${verdict.personKeyHash.slice(0, 16)}`,
        "consent_gate_denied",
        {
          personKeyHash: verdict.personKeyHash,
          purpose: verdict.purpose,
          lawfulBasis: verdict.lawfulBasis,
          reasonCode: verdict.reasonCode,
          recordId: verdict.recordId,
          noticeVersion: verdict.noticeVersion,
          currentNoticeVersion: verdict.currentNoticeVersion,
        },
        now,
      );
      throw new ConsentError(
        verdict.reasonCode ?? "CONSENT_REQUIRED",
        `processing for ${verdict.purpose} blocked: ${verdict.reasonCode} (lawfulBasis=${verdict.lawfulBasis})`,
      );
    }
    return verdict;
  }

  /**
   * Withdraw consent for the given purposes (default: all).
   * Consent-basis purposes stop; legal-obligation purposes continue
   * and are named on the receipt with their basis. Nothing is
   * deleted — capture history and existing records stay under the
   * retention schedule.
   */
  withdraw(
    personKey: string,
    input: { purposes?: ConsentPurpose[]; channel: ConsentChannel; caseId?: string },
    now = new Date(),
  ): ConsentWithdrawalReceipt {
    const personKeyHash = hashConsentPersonKey(requireText(personKey, "personKey"));
    const channel = requireChannel(input?.channel);
    const purposes =
      input.purposes === undefined
        ? [...CONSENT_PURPOSES]
        : [...new Set(input.purposes.map(requirePurpose))];
    if (purposes.length === 0) {
      throw new ConsentError(
        "CONSENT_INVALID_RECORD",
        "consent withdrawal must name at least one purpose",
      );
    }
    const receipt: ConsentWithdrawalReceipt = {
      personKeyHash,
      withdrawnAt: now.toISOString(),
      stoppedPurposes: [],
      continuingPurposes: [],
      alreadyWithdrawnPurposes: [],
      noRecordPurposes: [],
      recordsRetained: true,
      retentionNote:
        "Withdrawal stops optional processing only; existing records are retained under the data-retention schedule and are not deleted by withdrawal.",
    };
    for (const purpose of purposes) {
      const record = this.latest(personKeyHash, purpose);
      if (record === null) {
        receipt.noRecordPurposes.push(purpose);
        continue;
      }
      if (this.policy.purposes[purpose].lawfulBasis === "legal_obligation") {
        receipt.continuingPurposes.push({
          purpose,
          lawfulBasis: "legal_obligation",
          notice: `${purpose} continues under lawfulBasis=legal_obligation; withdrawal does not stop AML obligations.`,
        });
        continue;
      }
      if (record.withdrawnAt !== null) {
        receipt.alreadyWithdrawnPurposes.push(purpose);
        continue;
      }
      record.withdrawnAt = now.toISOString();
      record.withdrawalChannel = channel;
      receipt.stoppedPurposes.push(purpose);
    }
    this.audit?.append(
      input.caseId === undefined
        ? `consent:${personKeyHash.slice(0, 16)}`
        : requireText(input.caseId, "caseId"),
      "consent_withdrawn",
      {
        personKeyHash,
        channel,
        stoppedPurposes: receipt.stoppedPurposes,
        continuingPurposes: receipt.continuingPurposes.map((c) => c.purpose),
        alreadyWithdrawnPurposes: receipt.alreadyWithdrawnPurposes,
        noRecordPurposes: receipt.noRecordPurposes,
        recordsRetained: true,
      },
      now,
    );
    return receipt;
  }

  /** Full capture history for a person, oldest first. */
  recordsFor(personKey: string): ConsentRecord[] {
    const personKeyHash = hashConsentPersonKey(requireText(personKey, "personKey"));
    return this.records
      .filter((r) => r.personKeyHash === personKeyHash)
      .map((r) => ({ ...r }));
  }

  /**
   * Counts over the latest record per person+purpose, bucketed
   * withdrawn > stale > expired > active, plus latest counts by
   * captured notice version. Read-only.
   */
  consentReport(now = new Date()): ConsentReport {
    const byPurpose = {} as Record<ConsentPurpose, ConsentPurposeCounts>;
    for (const purpose of CONSENT_PURPOSES) {
      byPurpose[purpose] = { active: 0, withdrawn: 0, stale: 0, expired: 0, total: 0 };
    }
    const byNoticeVersion: Record<string, number> = {};
    const latestRecords = this.records.filter((r) => r.supersededAt === null);
    for (const record of latestRecords) {
      const counts = byPurpose[record.purpose];
      counts.total++;
      byNoticeVersion[record.noticeVersion] =
        (byNoticeVersion[record.noticeVersion] ?? 0) + 1;
      const stale =
        record.noticeVersion !== this.policy.purposes[record.purpose].noticeVersion;
      const expired =
        record.expiresAt !== null && now.getTime() >= Date.parse(record.expiresAt);
      if (record.withdrawnAt !== null) counts.withdrawn++;
      else if (stale) counts.stale++;
      else if (expired) counts.expired++;
      else counts.active++;
    }
    const sum = (key: keyof ConsentPurposeCounts) =>
      CONSENT_PURPOSES.reduce((acc, p) => acc + byPurpose[p][key], 0);
    return {
      asOf: now.toISOString(),
      policyVersion: this.policy.version,
      byPurpose,
      byNoticeVersion,
      activeCount: sum("active"),
      withdrawnCount: sum("withdrawn"),
      staleCount: sum("stale"),
      expiredCount: sum("expired"),
      latestCount: latestRecords.length,
      totalCaptures: this.records.length,
    };
  }

  private latest(personKeyHash: string, purpose: ConsentPurpose): ConsentRecord | null {
    for (let i = this.records.length - 1; i >= 0; i--) {
      const record = this.records[i];
      if (
        record.personKeyHash === personKeyHash &&
        record.purpose === purpose &&
        record.supersededAt === null
      ) {
        return record;
      }
    }
    return null;
  }
}
