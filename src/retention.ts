/**
 * Data-retention schedules, legal hold, and erasure handling.
 *
 * KYC records sit under two opposing duties: privacy law gives the
 * subject an erasure right, while AML law obliges the operator to
 * keep identity materials, screening results, the audit chain, and
 * transaction-monitoring records for a statutory window after the
 * relationship ends. This registry makes that conflict explicit and
 * mechanical instead of leaving it to ad-hoc deletion:
 *
 * - Each record class carries its own retention period from a
 *   caller-injected, versioned schedule. The retention window is
 *   [anchor, anchor + period): at the exact expiry instant the
 *   window is over and the record becomes deletable.
 * - `dispositionReport(now)` lists expired records that may be
 *   deleted, and names expired records a legal hold freezes as
 *   non-deletable (`LEGAL_HOLD_ACTIVE`) instead of silently
 *   including or dropping them.
 * - An erasure request inside the window is refused with the named
 *   reason `AML_RETENTION_ACTIVE` plus the expiry date the subject
 *   can be told; a legal hold refuses with `LEGAL_HOLD_ACTIVE` at
 *   any date. Outside the window (and with no hold) erasure
 *   executes: every PII field is zeroed, the erased field names are
 *   listed, and a hash tombstone remains so the record's existence
 *   and prior content commitment stay provable without the PII.
 * - Registration, hold placement/release, erasure refusal, and
 *   erasure itself are appended to the hash-chained audit log when
 *   one is supplied. Audit payloads carry field *names* and hashes,
 *   never PII values, and erasure never rewrites audit history, so
 *   the chain still verifies after a record is erased.
 *
 * Honest boundary: the registry is in-memory and only governs
 * records the caller registers with it; it does not reach into
 * other stores, backups, or the case store. The sample periods are
 * illustrative policy, not legal advice — the operator's counsel
 * owns the real schedule, and the anchor (relationship end, record
 * creation, ...) is the caller's choice per record.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";

export type RetentionRecordClass =
  | "identity_materials"
  | "screening_results"
  | "audit_chain"
  | "transaction_monitoring";

export const RETENTION_RECORD_CLASSES: readonly RetentionRecordClass[] = [
  "identity_materials",
  "screening_results",
  "audit_chain",
  "transaction_monitoring",
];

export interface RetentionSchedule {
  /** Operator version string recorded with every record and verdict. */
  version: string;
  /** Retention period per record class, in whole days. */
  periodsDays: Record<RetentionRecordClass, number>;
}

export interface RetentionScheduleInput {
  version?: string;
  periodsDays?: Partial<Record<RetentionRecordClass, number>>;
}

/**
 * Sample policy only (roughly five years for identity / screening /
 * monitoring records, seven for the audit chain). Not legal advice.
 */
export const DEFAULT_RETENTION_SCHEDULE: RetentionSchedule = {
  version: "sample-v1",
  periodsDays: {
    identity_materials: 1825,
    screening_results: 1825,
    audit_chain: 2555,
    transaction_monitoring: 1825,
  },
};

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_PERIOD_DAYS = 36500;

/**
 * Validate a caller-supplied schedule fail-closed: unknown record
 * classes, non-integer or non-positive periods, and blank versions
 * are operator errors and throw, rather than silently retaining
 * forever or deleting early. Omitted classes keep sample defaults.
 */
export function resolveRetentionSchedule(
  input: RetentionScheduleInput = {},
): RetentionSchedule {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("retention schedule must be an object");
  }
  const version =
    input.version === undefined
      ? DEFAULT_RETENTION_SCHEDULE.version
      : String(input.version).trim();
  if (version.length === 0 || version.length > 128) {
    throw new RangeError("retention schedule version must be 1-128 characters");
  }
  const periods = input.periodsDays ?? {};
  if (typeof periods !== "object" || Array.isArray(periods)) {
    throw new RangeError("retention schedule periodsDays must be an object");
  }
  for (const key of Object.keys(periods)) {
    if (!RETENTION_RECORD_CLASSES.includes(key as RetentionRecordClass)) {
      throw new RangeError(`unknown retention record class: ${key}`);
    }
  }
  const periodsDays = { ...DEFAULT_RETENTION_SCHEDULE.periodsDays };
  for (const recordClass of RETENTION_RECORD_CLASSES) {
    const value = periods[recordClass];
    if (value === undefined) continue;
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value <= 0 ||
      value > MAX_PERIOD_DAYS
    ) {
      throw new RangeError(
        `retention period for ${recordClass} must be a whole number of days in 1..${MAX_PERIOD_DAYS}`,
      );
    }
    periodsDays[recordClass] = value;
  }
  return { version, periodsDays };
}

export type RetentionErrorCode =
  | "RETENTION_RECORD_NOT_FOUND"
  | "RETENTION_RECORD_EXISTS"
  | "RETENTION_INVALID_RECORD"
  | "LEGAL_HOLD_ALREADY_ACTIVE"
  | "LEGAL_HOLD_NOT_ACTIVE";

export class RetentionError extends Error {
  readonly code: RetentionErrorCode;
  constructor(code: RetentionErrorCode, message: string) {
    super(message);
    this.name = "RetentionError";
    this.code = code;
  }
}

export interface LegalHold {
  holdId: string;
  reason: string;
  placedBy: string;
  placedAt: string;
}

/**
 * What remains after erasure: identity of the record, the schedule
 * that governed it, the erased field names, and a SHA-256 commitment
 * to the pre-erasure content. Contains no PII values. The hash is a
 * commitment, not anonymization — treat the tombstone as
 * pseudonymous data.
 */
export interface ErasureTombstone {
  recordId: string;
  caseId: string;
  recordClass: RetentionRecordClass;
  scheduleVersion: string;
  retentionExpiresAt: string;
  erasedAt: string;
  erasedFieldNames: string[];
  contentHash: string;
}

export interface RetainedRecord {
  id: string;
  caseId: string;
  recordClass: RetentionRecordClass;
  scheduleVersion: string;
  retentionPeriodDays: number;
  /** Instant the retention clock started (caller's anchor choice). */
  retentionAnchorAt: string;
  /** Window is [anchor, expiresAt); deletable at this instant. */
  retentionExpiresAt: string;
  /** PII fields as registered; every value is "" after erasure. */
  pii: Record<string, string>;
  piiFieldNames: string[];
  legalHold: LegalHold | null;
  erasedAt: string | null;
  tombstone: ErasureTombstone | null;
}

export interface DispositionEntry {
  recordId: string;
  caseId: string;
  recordClass: RetentionRecordClass;
  retentionExpiresAt: string;
}

export interface RetentionDispositionReport {
  asOf: string;
  scheduleVersion: string;
  /** Expired, unheld, unerased records that may now be deleted. */
  deletable: DispositionEntry[];
  /** Expired but frozen by legal hold: named, never deletable. */
  heldExpired: (DispositionEntry & {
    nonDeletableReason: "LEGAL_HOLD_ACTIVE";
    legalHold: LegalHold;
  })[];
  /** Unexpired, unerased records still inside their window. */
  retainedCount: number;
  erasedCount: number;
  totalCount: number;
}

export type ErasureRefusalReason = "AML_RETENTION_ACTIVE" | "LEGAL_HOLD_ACTIVE";

export type ErasureOutcome =
  | {
      status: "REFUSED";
      reasonCode: ErasureRefusalReason;
      recordId: string;
      recordClass: RetentionRecordClass;
      scheduleVersion: string;
      /** Date the retention window ends (tellable to the subject). */
      retentionExpiresAt: string;
      legalHold: LegalHold | null;
    }
  | {
      status: "ERASED";
      recordId: string;
      recordClass: RetentionRecordClass;
      erasedAt: string;
      /** Named list of the PII fields that were zeroed. */
      erasedFieldNames: string[];
      tombstone: ErasureTombstone;
    }
  | {
      status: "ALREADY_ERASED";
      recordId: string;
      recordClass: RetentionRecordClass;
      erasedAt: string;
      erasedFieldNames: string[];
      tombstone: ErasureTombstone;
    };

export interface RetentionRegistryOptions {
  /** Caller-injected schedule; partial merges over sample defaults. */
  schedule?: RetentionScheduleInput;
  /** When supplied, retention/hold/erasure events enter the chain. */
  audit?: AuditLog;
}

interface StoredRecord extends RetainedRecord {
  contentHash: string;
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
}

function requireText(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new RetentionError(
      "RETENTION_INVALID_RECORD",
      `retention ${field} must be a non-empty string`,
    );
  }
  return value.trim();
}

function parseInstant(value: Date | string, field: string): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new RetentionError(
      "RETENTION_INVALID_RECORD",
      `retention ${field} must be a valid date`,
    );
  }
  return date;
}

export class DataRetentionRegistry {
  readonly schedule: RetentionSchedule;
  private records = new Map<string, StoredRecord>();
  private holdSeq = 0;
  private readonly audit?: AuditLog;

  constructor(opts: RetentionRegistryOptions = {}) {
    this.schedule = resolveRetentionSchedule(opts.schedule);
    this.audit = opts.audit;
  }

  /**
   * Register one record under its class schedule. The anchor starts
   * the clock; expiry is anchor + period, pinned at registration so
   * a later schedule change cannot move an existing record's date.
   * PII values are stored only here — the audit event names the
   * fields, never their values.
   */
  registerRecord(
    input: {
      id: string;
      caseId: string;
      recordClass: RetentionRecordClass;
      retentionAnchorAt: Date | string;
      pii?: Record<string, string>;
    },
    now = new Date(),
  ): RetainedRecord {
    const id = requireText(input?.id, "record id");
    const caseId = requireText(input?.caseId, "caseId");
    if (!RETENTION_RECORD_CLASSES.includes(input?.recordClass)) {
      throw new RetentionError(
        "RETENTION_INVALID_RECORD",
        `unknown retention record class: ${String(input?.recordClass)}`,
      );
    }
    if (this.records.has(id)) {
      throw new RetentionError(
        "RETENTION_RECORD_EXISTS",
        `retention record ${id} is already registered`,
      );
    }
    const anchor = parseInstant(input.retentionAnchorAt, "retentionAnchorAt");
    const piiInput = input.pii ?? {};
    if (typeof piiInput !== "object" || Array.isArray(piiInput)) {
      throw new RetentionError(
        "RETENTION_INVALID_RECORD",
        "retention pii must be an object of string fields",
      );
    }
    const pii: Record<string, string> = {};
    for (const [field, value] of Object.entries(piiInput)) {
      if (field.trim().length === 0 || typeof value !== "string") {
        throw new RetentionError(
          "RETENTION_INVALID_RECORD",
          `retention pii field ${JSON.stringify(field)} must have a string value`,
        );
      }
      pii[field] = value;
    }
    const retentionPeriodDays = this.schedule.periodsDays[input.recordClass];
    const retentionExpiresAt = new Date(
      anchor.getTime() + retentionPeriodDays * DAY_MS,
    ).toISOString();
    const record: StoredRecord = {
      id,
      caseId,
      recordClass: input.recordClass,
      scheduleVersion: this.schedule.version,
      retentionPeriodDays,
      retentionAnchorAt: anchor.toISOString(),
      retentionExpiresAt,
      pii,
      piiFieldNames: Object.keys(pii).sort(),
      legalHold: null,
      erasedAt: null,
      tombstone: null,
      contentHash: createHash("sha256")
        .update(
          canonical({
            id,
            caseId,
            recordClass: input.recordClass,
            retentionAnchorAt: anchor.toISOString(),
            retentionExpiresAt,
            pii,
          }),
        )
        .digest("hex"),
    };
    this.records.set(id, record);
    this.audit?.append(
      caseId,
      "retention_record_registered",
      {
        recordId: id,
        recordClass: record.recordClass,
        scheduleVersion: record.scheduleVersion,
        retentionPeriodDays,
        retentionAnchorAt: record.retentionAnchorAt,
        retentionExpiresAt,
        piiFieldNames: record.piiFieldNames,
      },
      now,
    );
    return this.snapshot(record);
  }

  getRecord(recordId: string): RetainedRecord {
    return this.snapshot(this.mustFind(recordId));
  }

  /**
   * Freeze a record under legal hold: disposition and erasure both
   * refuse it by name until the hold is released, even after the
   * retention window ends.
   */
  placeLegalHold(
    recordId: string,
    input: { reason: string; placedBy: string },
    now = new Date(),
  ): RetainedRecord {
    const record = this.mustFind(recordId);
    if (record.erasedAt !== null) {
      throw new RetentionError(
        "RETENTION_INVALID_RECORD",
        `retention record ${recordId} is already erased; nothing left to hold`,
      );
    }
    if (record.legalHold !== null) {
      throw new RetentionError(
        "LEGAL_HOLD_ALREADY_ACTIVE",
        `retention record ${recordId} already has legal hold ${record.legalHold.holdId}`,
      );
    }
    record.legalHold = {
      holdId: `HOLD-${++this.holdSeq}`,
      reason: requireText(input?.reason, "legal hold reason"),
      placedBy: requireText(input?.placedBy, "legal hold placedBy"),
      placedAt: now.toISOString(),
    };
    this.audit?.append(
      record.caseId,
      "legal_hold_placed",
      { recordId, recordClass: record.recordClass, ...record.legalHold },
      now,
    );
    return this.snapshot(record);
  }

  releaseLegalHold(
    recordId: string,
    input: { releasedBy: string },
    now = new Date(),
  ): RetainedRecord {
    const record = this.mustFind(recordId);
    if (record.legalHold === null) {
      throw new RetentionError(
        "LEGAL_HOLD_NOT_ACTIVE",
        `retention record ${recordId} has no active legal hold`,
      );
    }
    const released = record.legalHold;
    record.legalHold = null;
    this.audit?.append(
      record.caseId,
      "legal_hold_released",
      {
        recordId,
        recordClass: record.recordClass,
        holdId: released.holdId,
        releasedBy: requireText(input?.releasedBy, "legal hold releasedBy"),
      },
      now,
    );
    return this.snapshot(record);
  }

  /**
   * Expiry disposition at `now`: expired unheld records are the
   * deletable list; expired held records are named non-deletable
   * with their hold. Read-only — running the report audits nothing.
   */
  dispositionReport(now = new Date()): RetentionDispositionReport {
    const deletable: DispositionEntry[] = [];
    const heldExpired: RetentionDispositionReport["heldExpired"] = [];
    let retainedCount = 0;
    let erasedCount = 0;
    const ordered = [...this.records.values()].sort(
      (a, b) =>
        a.retentionExpiresAt.localeCompare(b.retentionExpiresAt) ||
        a.id.localeCompare(b.id),
    );
    for (const record of ordered) {
      if (record.erasedAt !== null) {
        erasedCount++;
        continue;
      }
      const entry: DispositionEntry = {
        recordId: record.id,
        caseId: record.caseId,
        recordClass: record.recordClass,
        retentionExpiresAt: record.retentionExpiresAt,
      };
      if (now.getTime() < Date.parse(record.retentionExpiresAt)) {
        retainedCount++;
      } else if (record.legalHold !== null) {
        heldExpired.push({
          ...entry,
          nonDeletableReason: "LEGAL_HOLD_ACTIVE",
          legalHold: { ...record.legalHold },
        });
      } else {
        deletable.push(entry);
      }
    }
    return {
      asOf: now.toISOString(),
      scheduleVersion: this.schedule.version,
      deletable,
      heldExpired,
      retainedCount,
      erasedCount,
      totalCount: this.records.size,
    };
  }

  /**
   * Handle a subject erasure request for one record. Inside the
   * retention window the AML duty wins and the refusal names
   * `AML_RETENTION_ACTIVE` with the expiry date; a legal hold
   * refuses at any date. Outside the window erasure executes:
   * PII fields are zeroed and only the hash tombstone remains.
   * A repeat request returns the original tombstone unchanged.
   */
  requestErasure(
    recordId: string,
    input: { requestedBy: string },
    now = new Date(),
  ): ErasureOutcome {
    const record = this.mustFind(recordId);
    const requestedBy = requireText(input?.requestedBy, "erasure requestedBy");
    if (record.erasedAt !== null && record.tombstone !== null) {
      return {
        status: "ALREADY_ERASED",
        recordId: record.id,
        recordClass: record.recordClass,
        erasedAt: record.erasedAt,
        erasedFieldNames: [...record.tombstone.erasedFieldNames],
        tombstone: { ...record.tombstone },
      };
    }
    const insideWindow = now.getTime() < Date.parse(record.retentionExpiresAt);
    if (record.legalHold !== null || insideWindow) {
      const reasonCode: ErasureRefusalReason =
        record.legalHold !== null ? "LEGAL_HOLD_ACTIVE" : "AML_RETENTION_ACTIVE";
      this.audit?.append(
        record.caseId,
        "erasure_refused",
        {
          recordId: record.id,
          recordClass: record.recordClass,
          reasonCode,
          retentionExpiresAt: record.retentionExpiresAt,
          scheduleVersion: record.scheduleVersion,
          requestedBy,
          ...(record.legalHold ? { holdId: record.legalHold.holdId } : {}),
        },
        now,
      );
      return {
        status: "REFUSED",
        reasonCode,
        recordId: record.id,
        recordClass: record.recordClass,
        scheduleVersion: record.scheduleVersion,
        retentionExpiresAt: record.retentionExpiresAt,
        legalHold: record.legalHold ? { ...record.legalHold } : null,
      };
    }
    const erasedFieldNames = [...record.piiFieldNames];
    for (const field of erasedFieldNames) record.pii[field] = "";
    record.erasedAt = now.toISOString();
    record.tombstone = {
      recordId: record.id,
      caseId: record.caseId,
      recordClass: record.recordClass,
      scheduleVersion: record.scheduleVersion,
      retentionExpiresAt: record.retentionExpiresAt,
      erasedAt: record.erasedAt,
      erasedFieldNames,
      contentHash: record.contentHash,
    };
    this.audit?.append(
      record.caseId,
      "record_erased",
      {
        recordId: record.id,
        recordClass: record.recordClass,
        requestedBy,
        erasedFieldNames,
        tombstone: record.tombstone,
      },
      now,
    );
    return {
      status: "ERASED",
      recordId: record.id,
      recordClass: record.recordClass,
      erasedAt: record.erasedAt,
      erasedFieldNames,
      tombstone: { ...record.tombstone },
    };
  }

  private mustFind(recordId: string): StoredRecord {
    const record = this.records.get(recordId);
    if (!record) {
      throw new RetentionError(
        "RETENTION_RECORD_NOT_FOUND",
        `retention record ${recordId} is not registered`,
      );
    }
    return record;
  }

  private snapshot(record: StoredRecord): RetainedRecord {
    const { contentHash: _hash, ...rest } = record;
    return {
      ...rest,
      pii: { ...record.pii },
      piiFieldNames: [...record.piiFieldNames],
      legalHold: record.legalHold ? { ...record.legalHold } : null,
      tombstone: record.tombstone
        ? {
            ...record.tombstone,
            erasedFieldNames: [...record.tombstone.erasedFieldNames],
          }
        : null,
    };
  }
}
