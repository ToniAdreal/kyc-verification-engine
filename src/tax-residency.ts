/**
 * FATCA/CRS tax-residency self-certification.
 *
 * Identity, address, and source-of-funds checks do not answer the
 * onboarding question tax reporting turns on: where is this person
 * tax-resident, and does the account itself contradict the answer?
 * This module makes the self-certification the unit of record:
 *
 * - A declaration lists every claimed tax-residency jurisdiction
 *   (ISO 3166-1 alpha-2). Each entry carries either a TIN or a named
 *   no-TIN reason code — never neither, never both — plus the form
 *   version and the signing instant. Malformed declarations
 *   (duplicate jurisdiction, blank version, future signing instant,
 *   TIN failing the sample format rule) fail closed at submission.
 * - Caller-supplied account indicia (residence/mailing address,
 *   phone jurisdiction, birthplace, standing instruction, power of
 *   attorney, hold-mail/care-of) are checked against the declaration.
 *   An indicium pointing at an undeclared jurisdiction is a named
 *   `TAX_INDICIA_CONFLICT` and routes the record to cure; it is
 *   never silently accepted and never silently added to the
 *   declaration. Cure is explicit: documentary evidence or a
 *   reasonable explanation recorded by a named reviewer, or a fresh
 *   self-certification that declares the jurisdiction.
 * - Reportable jurisdictions are recomputed, not stored as truth:
 *   declared jurisdictions plus jurisdictions with uncured indicia
 *   conflicts, minus the operator's home jurisdiction, intersected
 *   with the caller's reportable list when one is configured. A
 *   conflicted jurisdiction therefore stays reportable until cured,
 *   which is the conservative direction.
 * - A change in circumstances (new address/phone/birthplace record,
 *   residency gained or lost, ...) marks the standing declaration
 *   stale: status flips to `recertification_required` and stays
 *   there until a new self-certification is submitted. The old
 *   declaration is superseded, never edited in place.
 * - Records enter the hash-chained audit log by jurisdiction and
 *   reason code only — TIN values are never audited. When a
 *   retention registry is wired in, each certification registers an
 *   `identity_materials` record, so erasure inside the AML window
 *   is refused by name (`AML_RETENTION_ACTIVE`) and only executed
 *   outside it, wiping the stored TINs. When a consent registry is
 *   wired in, submission is gated on the `identity_verification`
 *   purpose, fail-closed.
 *
 * Honest boundary: TIN format validation is a sample shape rule
 * (alphanumeric, bounded length), not any jurisdiction's official
 * TIN algorithm, and the no-TIN reason codes are sample labels, not
 * CRS/FATCA form text. Indicia and their jurisdictions are supplied
 * by the caller — this module maps no phone dialing codes and reads
 * no address itself. Nothing here files or transmits a report to
 * any tax authority; "reportable" is a computed list for the
 * operator's own reporting pipeline.
 */

import type { AuditLog } from "./audit.js";
import type { ConsentRegistry } from "./consent.js";
import type {
  DataRetentionRegistry,
  ErasureOutcome,
} from "./retention.js";

export type TaxNoTinReason =
  | "jurisdiction_does_not_issue_tin"
  | "tin_not_required_to_disclose"
  | "unable_to_obtain_tin";

export const TAX_NO_TIN_REASONS: readonly TaxNoTinReason[] = [
  "jurisdiction_does_not_issue_tin",
  "tin_not_required_to_disclose",
  "unable_to_obtain_tin",
];

export type TaxIndiciaType =
  | "residence_address"
  | "mailing_address"
  | "phone"
  | "birthplace"
  | "standing_instruction"
  | "power_of_attorney"
  | "hold_mail_care_of";

export const TAX_INDICIA_TYPES: readonly TaxIndiciaType[] = [
  "residence_address",
  "mailing_address",
  "phone",
  "birthplace",
  "standing_instruction",
  "power_of_attorney",
  "hold_mail_care_of",
];

export type TaxChangeType =
  | "address_changed"
  | "phone_changed"
  | "residency_gained"
  | "residency_lost"
  | "citizenship_changed"
  | "other_material_change";

export const TAX_CHANGE_TYPES: readonly TaxChangeType[] = [
  "address_changed",
  "phone_changed",
  "residency_gained",
  "residency_lost",
  "citizenship_changed",
  "other_material_change",
];

export type TaxCureMethod = "documentary_evidence" | "reasonable_explanation";

export const TAX_CURE_METHODS: readonly TaxCureMethod[] = [
  "documentary_evidence",
  "reasonable_explanation",
];

export type TaxResidencyStatus =
  | "certified"
  | "cure_required"
  | "recertification_required"
  | "erased";

export type TaxResidencyErrorCode =
  | "TAX_INVALID_DECLARATION"
  | "TAX_INVALID_INDICIA"
  | "TAX_INVALID_POLICY"
  | "TAX_RECORD_NOT_FOUND"
  | "TAX_NO_OPEN_CONFLICT"
  | "TAX_INVALID_CURE"
  | "TAX_INVALID_CHANGE"
  | "TAX_ERASURE_NOT_CONFIGURED";

export class TaxResidencyError extends Error {
  readonly code: TaxResidencyErrorCode;
  constructor(code: TaxResidencyErrorCode, message: string) {
    super(message);
    this.name = "TaxResidencyError";
    this.code = code;
  }
}

export interface TaxResidencyPolicy {
  /** Operator version string recorded with every assessment. */
  version: string;
  /**
   * The operator's own jurisdiction; excluded from the reportable
   * list (reporting is about residencies elsewhere). Null = none.
   */
  homeJurisdiction: string | null;
  /**
   * Jurisdictions the operator reports to. Null = every non-home
   * declared/conflicted jurisdiction is reportable.
   */
  reportableJurisdictions: readonly string[] | null;
  /** Days from submission to cure an indicia conflict. */
  cureDeadlineDays: number;
}

export interface TaxResidencyPolicyInput {
  version?: string;
  homeJurisdiction?: string | null;
  reportableJurisdictions?: readonly string[] | null;
  cureDeadlineDays?: number;
}

export const DEFAULT_TAX_RESIDENCY_POLICY: TaxResidencyPolicy = {
  version: "sample-v1",
  homeJurisdiction: null,
  reportableJurisdictions: null,
  cureDeadlineDays: 90,
};

const DAY_MS = 24 * 60 * 60 * 1000;
const JURISDICTION_RE = /^[A-Z]{2}$/;
/** Sample TIN shape only: 4-20 alphanumerics after separator removal. */
const TIN_RE = /^[A-Z0-9]{4,20}$/;

function normalizeJurisdiction(
  value: unknown,
  code: TaxResidencyErrorCode,
  field: string,
): string {
  if (typeof value !== "string") {
    throw new TaxResidencyError(code, `${field} must be an ISO alpha-2 string`);
  }
  const normalized = value.trim().toUpperCase();
  if (!JURISDICTION_RE.test(normalized)) {
    throw new TaxResidencyError(
      code,
      `${field} must be an ISO 3166-1 alpha-2 code, got ${JSON.stringify(value)}`,
    );
  }
  return normalized;
}

function requireText(
  value: unknown,
  code: TaxResidencyErrorCode,
  field: string,
): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new TaxResidencyError(code, `${field} must be a non-empty string`);
  }
  return value.trim();
}

function parseInstant(
  value: Date | string,
  code: TaxResidencyErrorCode,
  field: string,
): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new TaxResidencyError(code, `${field} must be a valid date`);
  }
  return date;
}

/** Sample TIN shape check; not any jurisdiction's official algorithm. */
export function isSampleTinShape(tin: unknown): boolean {
  if (typeof tin !== "string") return false;
  return TIN_RE.test(tin.replace(/[\s-]/g, "").toUpperCase());
}

export function resolveTaxResidencyPolicy(
  input: TaxResidencyPolicyInput = {},
): TaxResidencyPolicy {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new TaxResidencyError("TAX_INVALID_POLICY", "policy must be an object");
  }
  const version =
    input.version === undefined
      ? DEFAULT_TAX_RESIDENCY_POLICY.version
      : requireText(input.version, "TAX_INVALID_POLICY", "policy version");
  const homeJurisdiction =
    input.homeJurisdiction === undefined || input.homeJurisdiction === null
      ? null
      : normalizeJurisdiction(
          input.homeJurisdiction,
          "TAX_INVALID_POLICY",
          "homeJurisdiction",
        );
  let reportableJurisdictions: readonly string[] | null = null;
  if (
    input.reportableJurisdictions !== undefined &&
    input.reportableJurisdictions !== null
  ) {
    if (!Array.isArray(input.reportableJurisdictions)) {
      throw new TaxResidencyError(
        "TAX_INVALID_POLICY",
        "reportableJurisdictions must be an array of alpha-2 codes",
      );
    }
    const seen = new Set<string>();
    for (const entry of input.reportableJurisdictions) {
      const code = normalizeJurisdiction(
        entry,
        "TAX_INVALID_POLICY",
        "reportableJurisdictions entry",
      );
      if (seen.has(code)) {
        throw new TaxResidencyError(
          "TAX_INVALID_POLICY",
          `duplicate reportable jurisdiction ${code}`,
        );
      }
      seen.add(code);
    }
    reportableJurisdictions = [...seen].sort();
  }
  const cureDeadlineDays =
    input.cureDeadlineDays ?? DEFAULT_TAX_RESIDENCY_POLICY.cureDeadlineDays;
  if (
    !Number.isInteger(cureDeadlineDays) ||
    cureDeadlineDays <= 0 ||
    cureDeadlineDays > 3650
  ) {
    throw new TaxResidencyError(
      "TAX_INVALID_POLICY",
      "cureDeadlineDays must be a positive whole number of days",
    );
  }
  return { version, homeJurisdiction, reportableJurisdictions, cureDeadlineDays };
}

export interface TaxResidencyDeclarationEntry {
  jurisdiction: string;
  /** Taxpayer identification number; mutually exclusive with noTinReason. */
  tin?: string;
  /** Named reason no TIN is supplied; mutually exclusive with tin. */
  noTinReason?: TaxNoTinReason;
  /** Required when noTinReason is `unable_to_obtain_tin`. */
  noTinExplanation?: string;
}

export interface TaxIndicium {
  type: TaxIndiciaType;
  /** Jurisdiction the indicium points at, as determined by the caller. */
  jurisdiction: string;
}

export interface TaxSelfCertificationInput {
  personId: string;
  /** Self-certification form version the person signed. */
  formVersion: string;
  signedAt: Date | string;
  residencies: readonly TaxResidencyDeclarationEntry[];
  /** Account indicia snapshot checked against the declaration. */
  indicia?: readonly TaxIndicium[];
}

export interface TaxIndiciaConflict {
  code: "TAX_INDICIA_CONFLICT";
  jurisdiction: string;
  indiciaTypes: TaxIndiciaType[];
}

export interface TaxCureRecord {
  jurisdiction: string;
  method: TaxCureMethod;
  reviewer: string;
  reason: string;
  curedAt: string;
  /** Indicia types the cure dispositioned. */
  indiciaTypes: TaxIndiciaType[];
}

export interface TaxChangeRecord {
  type: TaxChangeType;
  jurisdiction: string | null;
  occurredAt: string;
  recordedAt: string;
}

export interface TaxResidencyAssessment {
  personId: string;
  status: TaxResidencyStatus;
  policyVersion: string;
  formVersion: string;
  signedAt: string;
  /** Declared jurisdictions, sorted. */
  declaredJurisdictions: string[];
  /** Jurisdictions declared with a named no-TIN reason, sorted. */
  noTinJurisdictions: string[];
  /** Open (uncured) indicia conflicts, by jurisdiction. */
  conflicts: TaxIndiciaConflict[];
  /** Cures recorded against the standing declaration. */
  cures: TaxCureRecord[];
  /**
   * Recomputed reportable list: declared plus uncured-conflict
   * jurisdictions, minus home, intersected with the configured
   * reportable list when present. Sorted.
   */
  reportableJurisdictions: string[];
  /** Cure deadline while conflicts are open; null otherwise. */
  cureDueAt: string | null;
  /** True when conflicts are open and `now` is at/past cureDueAt. */
  cureOverdue: boolean;
  /** Change-in-circumstances records since the standing declaration. */
  changes: TaxChangeRecord[];
  /** How many declarations this person has superseded. */
  supersededCount: number;
  reasonCodes: string[];
}

export interface TaxResidencyReport {
  asOf: string;
  policyVersion: string;
  total: number;
  byStatus: Record<TaxResidencyStatus, number>;
  /** Persons with open conflicts past their cure deadline, sorted. */
  cureOverduePersonIds: string[];
  /** Reportable-jurisdiction headcount across standing records. */
  reportableCounts: Record<string, number>;
}

export interface TaxResidencyRegistryOptions {
  policy?: TaxResidencyPolicyInput;
  audit?: AuditLog;
  /** When wired, certifications register for retention/erasure. */
  retention?: DataRetentionRegistry;
  /** When wired, submission requires the identity_verification purpose. */
  consent?: ConsentRegistry;
}

interface StoredDeclaration {
  formVersion: string;
  signedAt: Date;
  entries: Map<string, { tin: string | null; noTinReason: TaxNoTinReason | null }>;
  indicia: TaxIndicium[];
  cures: TaxCureRecord[];
  changes: TaxChangeRecord[];
  recertificationRequired: boolean;
  erased: boolean;
  supersededCount: number;
  retentionRecordId: string | null;
}

export class TaxResidencyRegistry {
  readonly policy: TaxResidencyPolicy;
  private records = new Map<string, StoredDeclaration>();
  private readonly audit?: AuditLog;
  private readonly retention?: DataRetentionRegistry;
  private readonly consent?: ConsentRegistry;

  constructor(opts: TaxResidencyRegistryOptions = {}) {
    this.policy = resolveTaxResidencyPolicy(opts.policy);
    this.audit = opts.audit;
    this.retention = opts.retention;
    this.consent = opts.consent;
  }

  /**
   * Record a signed self-certification and check it against the
   * indicia snapshot. A resubmission supersedes the standing
   * declaration wholesale (cures and changes reset with it); a
   * conflicted jurisdiction declared this time is cured by the
   * declaration itself. Returns the recomputed assessment — a
   * conflicted submission succeeds as a record but lands in
   * `cure_required`, never in `certified`.
   */
  submitSelfCertification(
    input: TaxSelfCertificationInput,
    now = new Date(),
  ): TaxResidencyAssessment {
    const personId = requireText(
      input?.personId,
      "TAX_INVALID_DECLARATION",
      "personId",
    );
    const formVersion = requireText(
      input?.formVersion,
      "TAX_INVALID_DECLARATION",
      "formVersion",
    );
    const signedAt = parseInstant(
      input?.signedAt,
      "TAX_INVALID_DECLARATION",
      "signedAt",
    );
    if (signedAt.getTime() > now.getTime()) {
      throw new TaxResidencyError(
        "TAX_INVALID_DECLARATION",
        "signedAt must not be in the future",
      );
    }
    if (!Array.isArray(input?.residencies) || input.residencies.length === 0) {
      throw new TaxResidencyError(
        "TAX_INVALID_DECLARATION",
        "residencies must declare at least one jurisdiction",
      );
    }
    const entries: StoredDeclaration["entries"] = new Map();
    for (const entry of input.residencies) {
      const jurisdiction = normalizeJurisdiction(
        entry?.jurisdiction,
        "TAX_INVALID_DECLARATION",
        "residency jurisdiction",
      );
      if (entries.has(jurisdiction)) {
        throw new TaxResidencyError(
          "TAX_INVALID_DECLARATION",
          `duplicate residency jurisdiction ${jurisdiction}`,
        );
      }
      const hasTin = entry.tin !== undefined && entry.tin !== null;
      const hasReason =
        entry.noTinReason !== undefined && entry.noTinReason !== null;
      if (hasTin === hasReason) {
        throw new TaxResidencyError(
          "TAX_INVALID_DECLARATION",
          `residency ${jurisdiction} must carry exactly one of tin / noTinReason`,
        );
      }
      if (hasTin) {
        if (!isSampleTinShape(entry.tin)) {
          throw new TaxResidencyError(
            "TAX_INVALID_DECLARATION",
            `tin for ${jurisdiction} fails the sample TIN format rule`,
          );
        }
        entries.set(jurisdiction, {
          tin: (entry.tin as string).replace(/[\s-]/g, "").toUpperCase(),
          noTinReason: null,
        });
      } else {
        if (!TAX_NO_TIN_REASONS.includes(entry.noTinReason as TaxNoTinReason)) {
          throw new TaxResidencyError(
            "TAX_INVALID_DECLARATION",
            `unknown noTinReason for ${jurisdiction}: ${String(entry.noTinReason)}`,
          );
        }
        if (entry.noTinReason === "unable_to_obtain_tin") {
          requireText(
            entry.noTinExplanation,
            "TAX_INVALID_DECLARATION",
            `noTinExplanation for ${jurisdiction}`,
          );
        }
        entries.set(jurisdiction, {
          tin: null,
          noTinReason: entry.noTinReason as TaxNoTinReason,
        });
      }
    }
    const indicia = this.validateIndicia(input.indicia ?? []);

    // Consent gate runs before anything is recorded, fail-closed.
    this.consent?.requirePurpose(personId, "identity_verification", now);

    const previous = this.records.get(personId);
    const record: StoredDeclaration = {
      formVersion,
      signedAt,
      entries,
      indicia,
      cures: [],
      changes: [],
      recertificationRequired: false,
      erased: false,
      supersededCount: previous ? previous.supersededCount + 1 : 0,
      retentionRecordId: previous?.retentionRecordId ?? null,
    };
    if (this.retention && record.retentionRecordId === null) {
      const retentionRecordId = `tax-residency:${personId}`;
      this.retention.registerRecord(
        {
          id: retentionRecordId,
          caseId: personId,
          recordClass: "identity_materials",
          retentionAnchorAt: signedAt,
          pii: { taxResidencyDeclaration: [...entries.keys()].sort().join(",") },
        },
        now,
      );
      record.retentionRecordId = retentionRecordId;
    }
    this.records.set(personId, record);

    const assessment = this.assess(personId, now);
    this.audit?.append(
      personId,
      "tax_self_certification_submitted",
      {
        formVersion,
        signedAt: signedAt.toISOString(),
        policyVersion: this.policy.version,
        declaredJurisdictions: assessment.declaredJurisdictions,
        noTinJurisdictions: assessment.noTinJurisdictions,
        conflictJurisdictions: assessment.conflicts.map((c) => c.jurisdiction),
        reportableJurisdictions: assessment.reportableJurisdictions,
        status: assessment.status,
        supersededCount: record.supersededCount,
      },
      now,
    );
    return assessment;
  }

  /** Current assessment for a person; unknown persons fail closed. */
  assess(personId: string, now = new Date()): TaxResidencyAssessment {
    const id = requireText(personId, "TAX_RECORD_NOT_FOUND", "personId");
    const record = this.records.get(id);
    if (!record) {
      throw new TaxResidencyError(
        "TAX_RECORD_NOT_FOUND",
        `no tax-residency record for ${id}`,
      );
    }
    const declared = [...record.entries.keys()].sort();
    const noTin = declared.filter(
      (j) => record.entries.get(j)?.noTinReason !== null,
    );
    const curedJurisdictions = new Set(record.cures.map((c) => c.jurisdiction));
    const conflictMap = new Map<string, TaxIndiciaType[]>();
    if (!record.erased) {
      for (const indicium of record.indicia) {
        if (record.entries.has(indicium.jurisdiction)) continue;
        if (curedJurisdictions.has(indicium.jurisdiction)) continue;
        const types = conflictMap.get(indicium.jurisdiction) ?? [];
        if (!types.includes(indicium.type)) types.push(indicium.type);
        conflictMap.set(indicium.jurisdiction, types);
      }
    }
    const conflicts: TaxIndiciaConflict[] = [...conflictMap.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([jurisdiction, indiciaTypes]) => ({
        code: "TAX_INDICIA_CONFLICT" as const,
        jurisdiction,
        indiciaTypes: [...indiciaTypes].sort(),
      }));

    const reportable = new Set<string>([
      ...declared,
      ...conflicts.map((c) => c.jurisdiction),
    ]);
    if (this.policy.homeJurisdiction) {
      reportable.delete(this.policy.homeJurisdiction);
    }
    const reportableJurisdictions = [...reportable]
      .filter(
        (j) =>
          this.policy.reportableJurisdictions === null ||
          this.policy.reportableJurisdictions.includes(j),
      )
      .sort();

    const cureDueAt =
      conflicts.length > 0
        ? new Date(
            record.signedAt.getTime() + this.policy.cureDeadlineDays * DAY_MS,
          )
        : null;
    const cureOverdue =
      cureDueAt !== null && now.getTime() >= cureDueAt.getTime();

    const status: TaxResidencyStatus = record.erased
      ? "erased"
      : record.recertificationRequired
        ? "recertification_required"
        : conflicts.length > 0
          ? "cure_required"
          : "certified";

    const reasonCodes: string[] = [];
    if (conflicts.length > 0) reasonCodes.push("TAX_INDICIA_CONFLICT");
    if (cureOverdue) reasonCodes.push("TAX_CURE_OVERDUE");
    if (record.recertificationRequired) {
      reasonCodes.push("TAX_CHANGE_IN_CIRCUMSTANCES");
    }
    if (noTin.length > 0) reasonCodes.push("TAX_NO_TIN_DECLARED");

    return {
      personId: id,
      status,
      policyVersion: this.policy.version,
      formVersion: record.formVersion,
      signedAt: record.signedAt.toISOString(),
      declaredJurisdictions: record.erased ? [] : declared,
      noTinJurisdictions: record.erased ? [] : noTin,
      conflicts,
      cures: record.cures.map((c) => ({ ...c, indiciaTypes: [...c.indiciaTypes] })),
      reportableJurisdictions: record.erased ? [] : reportableJurisdictions,
      cureDueAt: cureDueAt?.toISOString() ?? null,
      cureOverdue,
      changes: record.changes.map((c) => ({ ...c })),
      supersededCount: record.supersededCount,
      reasonCodes,
    };
  }

  /**
   * Cure every open conflict for one jurisdiction with documentary
   * evidence or a reasonable explanation, recorded by a named
   * reviewer. Curing a jurisdiction with no open conflict is
   * refused by name — a cure is a disposition of a real conflict,
   * not a pre-emptive waiver.
   */
  cureConflict(
    personId: string,
    input: {
      jurisdiction: string;
      method: TaxCureMethod;
      reviewer: string;
      reason: string;
    },
    now = new Date(),
  ): TaxResidencyAssessment {
    const id = requireText(personId, "TAX_RECORD_NOT_FOUND", "personId");
    const record = this.records.get(id);
    if (!record || record.erased) {
      throw new TaxResidencyError(
        "TAX_RECORD_NOT_FOUND",
        `no standing tax-residency record for ${id}`,
      );
    }
    const jurisdiction = normalizeJurisdiction(
      input?.jurisdiction,
      "TAX_INVALID_CURE",
      "cure jurisdiction",
    );
    if (!TAX_CURE_METHODS.includes(input?.method)) {
      throw new TaxResidencyError(
        "TAX_INVALID_CURE",
        `unknown cure method: ${String(input?.method)}`,
      );
    }
    const reviewer = requireText(input?.reviewer, "TAX_INVALID_CURE", "reviewer");
    const reason = requireText(input?.reason, "TAX_INVALID_CURE", "reason");
    const open = this.assess(id, now).conflicts.find(
      (c) => c.jurisdiction === jurisdiction,
    );
    if (!open) {
      throw new TaxResidencyError(
        "TAX_NO_OPEN_CONFLICT",
        `no open TAX_INDICIA_CONFLICT for ${jurisdiction}`,
      );
    }
    record.cures.push({
      jurisdiction,
      method: input.method,
      reviewer,
      reason,
      curedAt: now.toISOString(),
      indiciaTypes: [...open.indiciaTypes],
    });
    const assessment = this.assess(id, now);
    this.audit?.append(
      id,
      "tax_indicia_conflict_cured",
      {
        jurisdiction,
        method: input.method,
        reviewer,
        indiciaTypes: open.indiciaTypes,
        status: assessment.status,
        reportableJurisdictions: assessment.reportableJurisdictions,
      },
      now,
    );
    return assessment;
  }

  /**
   * Record a change in circumstances. The standing declaration is
   * stale from this moment: status flips to
   * `recertification_required` until a fresh self-certification
   * supersedes it. The change itself never edits the declaration.
   */
  recordChangeInCircumstances(
    personId: string,
    input: {
      type: TaxChangeType;
      jurisdiction?: string;
      occurredAt: Date | string;
    },
    now = new Date(),
  ): TaxResidencyAssessment {
    const id = requireText(personId, "TAX_RECORD_NOT_FOUND", "personId");
    const record = this.records.get(id);
    if (!record || record.erased) {
      throw new TaxResidencyError(
        "TAX_RECORD_NOT_FOUND",
        `no standing tax-residency record for ${id}`,
      );
    }
    if (!TAX_CHANGE_TYPES.includes(input?.type)) {
      throw new TaxResidencyError(
        "TAX_INVALID_CHANGE",
        `unknown change type: ${String(input?.type)}`,
      );
    }
    const occurredAt = parseInstant(
      input?.occurredAt,
      "TAX_INVALID_CHANGE",
      "occurredAt",
    );
    if (occurredAt.getTime() > now.getTime()) {
      throw new TaxResidencyError(
        "TAX_INVALID_CHANGE",
        "occurredAt must not be in the future",
      );
    }
    const jurisdiction =
      input.jurisdiction === undefined
        ? null
        : normalizeJurisdiction(
            input.jurisdiction,
            "TAX_INVALID_CHANGE",
            "change jurisdiction",
          );
    record.changes.push({
      type: input.type,
      jurisdiction,
      occurredAt: occurredAt.toISOString(),
      recordedAt: now.toISOString(),
    });
    record.recertificationRequired = true;
    const assessment = this.assess(id, now);
    this.audit?.append(
      id,
      "tax_change_in_circumstances",
      {
        type: input.type,
        jurisdiction,
        occurredAt: occurredAt.toISOString(),
        status: assessment.status,
      },
      now,
    );
    return assessment;
  }

  /**
   * Erasure goes through the retention registry: inside the AML
   * window it is refused by name and nothing is wiped; outside it,
   * the stored TINs and declaration are wiped and the record reads
   * back as `erased` with empty jurisdiction lists.
   */
  requestErasure(
    personId: string,
    input: { requestedBy: string },
    now = new Date(),
  ): ErasureOutcome {
    const id = requireText(personId, "TAX_RECORD_NOT_FOUND", "personId");
    const record = this.records.get(id);
    if (!record) {
      throw new TaxResidencyError(
        "TAX_RECORD_NOT_FOUND",
        `no tax-residency record for ${id}`,
      );
    }
    if (!this.retention || record.retentionRecordId === null) {
      throw new TaxResidencyError(
        "TAX_ERASURE_NOT_CONFIGURED",
        "erasure requires a retention registry wired into the tax-residency registry",
      );
    }
    const outcome = this.retention.requestErasure(
      record.retentionRecordId,
      { requestedBy: requireText(input?.requestedBy, "TAX_INVALID_DECLARATION", "requestedBy") },
      now,
    );
    if (outcome.status === "ERASED" || outcome.status === "ALREADY_ERASED") {
      record.entries.clear();
      record.indicia = [];
      record.erased = true;
      record.recertificationRequired = false;
    }
    return outcome;
  }

  /** Book-level recount: statuses, overdue cures, reportable headcount. */
  report(now = new Date()): TaxResidencyReport {
    const byStatus: Record<TaxResidencyStatus, number> = {
      certified: 0,
      cure_required: 0,
      recertification_required: 0,
      erased: 0,
    };
    const cureOverduePersonIds: string[] = [];
    const reportableCounts: Record<string, number> = {};
    for (const personId of this.records.keys()) {
      const assessment = this.assess(personId, now);
      byStatus[assessment.status] += 1;
      if (assessment.cureOverdue) cureOverduePersonIds.push(personId);
      for (const jurisdiction of assessment.reportableJurisdictions) {
        reportableCounts[jurisdiction] =
          (reportableCounts[jurisdiction] ?? 0) + 1;
      }
    }
    return {
      asOf: now.toISOString(),
      policyVersion: this.policy.version,
      total: this.records.size,
      byStatus,
      cureOverduePersonIds: cureOverduePersonIds.sort(),
      reportableCounts,
    };
  }

  private validateIndicia(indicia: readonly TaxIndicium[]): TaxIndicium[] {
    if (!Array.isArray(indicia)) {
      throw new TaxResidencyError(
        "TAX_INVALID_INDICIA",
        "indicia must be an array",
      );
    }
    const seen = new Set<string>();
    const validated: TaxIndicium[] = [];
    for (const indicium of indicia) {
      if (!TAX_INDICIA_TYPES.includes(indicium?.type)) {
        throw new TaxResidencyError(
          "TAX_INVALID_INDICIA",
          `unknown indicia type: ${String(indicium?.type)}`,
        );
      }
      const jurisdiction = normalizeJurisdiction(
        indicium.jurisdiction,
        "TAX_INVALID_INDICIA",
        "indicia jurisdiction",
      );
      const key = `${indicium.type}:${jurisdiction}`;
      if (seen.has(key)) continue;
      seen.add(key);
      validated.push({ type: indicium.type, jurisdiction });
    }
    return validated;
  }
}
