/**
 * Suspicious-activity (SAR/STR) evidence bundle export.
 *
 * When transaction monitoring confirms suspicious activity, compliance
 * reporting needs one package that assembles what the engine already
 * knows — the case and its risk reasons, screening hits and the list
 * version they were screened under, transaction-monitoring alerts and
 * their dispositions, maker-checker identities, false-positive
 * clearances, and the case's slice of the hash-chained audit log —
 * instead of an analyst hand-copying four record systems into a
 * filing. This module is that assembly layer: a deterministic,
 * hash-sealed JSON bundle plus a verifier that recomputes the seal
 * and re-checks every audit entry hash inside the bundle.
 *
 * Honest boundaries:
 * - This is an evidence-assembly layer, not a regulatory filing
 *   channel: no goAML/FinCEN schema, no submission transport.
 * - The seal is a SHA-256 over a canonical serialization. It proves
 *   the bundle was not altered after export; it does not prove who
 *   exported it (that identity is caller-supplied, like reviewer
 *   strings elsewhere in this engine) and it is not a signature.
 * - Sensitive-field discipline follows the rest of the engine: the
 *   document number appears only as its HMAC fingerprint, the date
 *   of birth and the proof-of-address street address never enter the
 *   bundle, and the device fingerprint appears only as its hash
 *   prefix. Every exclusion is named in `redactions`.
 * - Adverse-action composition: the customer-facing notice text
 *   (adverse-action.ts) never enters the bundle. The audit slice
 *   carries the notice id and seal digest from issuance/appeal
 *   events, so a reviewer can correlate the sealed customer copy
 *   without the bundle becoming a customer-visible document.
 * - A case with no confirmed-suspicious disposition exports as
 *   `preliminary`, with the reasons named; the bundle never presents
 *   an unconfirmed case as confirmed.
 */

import { createHash } from "node:crypto";
import { hashEntry, type AuditEntry } from "./audit.js";
import type { KycCase } from "./case.js";
import type { ScreeningClearance } from "./clearance.js";
import type { FourEyesProposal } from "./four-eyes.js";
import type { WatchlistEntry } from "./screening.js";
import type { TxAlert } from "./txmonitoring.js";

export type EvidenceBundleStatus = "confirmed-suspicious" | "preliminary";

export interface EvidenceBundleInput {
  kycCase: KycCase;
  /** Current watchlist entries, for hit evidence snapshots. */
  watchlistEntries: readonly WatchlistEntry[];
  /** Watchlist version currently loaded. */
  currentListVersion: string;
  /** Transaction-monitoring alerts linked to this case. */
  alerts: readonly TxAlert[];
  /** Maker-checker proposal history for this case. */
  proposals: readonly FourEyesProposal[];
  /** False-positive clearances dispositioned on this case. */
  clearances: readonly ScreeningClearance[];
  /** Hashed identity record for this case; null when none exists. */
  identity: { documentFingerprint: string; personKey: string } | null;
  /** This case's audit entries, in chain order. */
  auditEntries: readonly AuditEntry[];
  /** Whether the full audit chain verified at export time. */
  auditChainValid: boolean;
  exportedBy: string;
  exportedAt: Date;
}

export interface EvidenceBundle {
  bundleVersion: 1;
  kind: "SAR_EVIDENCE_BUNDLE";
  status: EvidenceBundleStatus;
  preliminary: boolean;
  /** Why the bundle is preliminary; empty when confirmed-suspicious. */
  preliminaryReasons: string[];
  exportedAt: string;
  exportedBy: string;
  case: {
    id: string;
    kind: KycCase["kind"];
    state: KycCase["state"];
    applicantName: string;
    createdAt: string;
    enteredReviewAt: string | null;
    decisionReason: string | null;
    verifiedAt: string | null;
    refreshDueAt: string | null;
    verifiedRiskBand: KycCase["verifiedRiskBand"];
  };
  subject: {
    screenedName: string | null;
    /** HMAC fingerprint only; the raw document number never exports. */
    documentFingerprint: string | null;
    /** Hashed identity key only; never a raw name/DOB pair. */
    personKey: string | null;
  };
  risk: KycCase["risk"];
  /** Eligibility verdict with the date of birth removed. */
  eligibility: Omit<NonNullable<KycCase["eligibility"]>, "dateOfBirth"> | null;
  screening: {
    /** List version the case was last screened under. */
    listVersion: string | null;
    currentListVersion: string;
    hitEntryIds: string[];
    clearedHitEntryIds: string[];
    /**
     * Hit evidence as it stands on the current list. An entry that
     * has since left the list is named with `onCurrentList: false`
     * rather than silently dropped.
     */
    hits: (
      | { entryId: string; onCurrentList: true; entry: WatchlistEntry }
      | { entryId: string; onCurrentList: false }
    )[];
    clearances: ScreeningClearance[];
  };
  aml: KycCase["aml"];
  proofOfAddress: KycCase["proofOfAddress"];
  device: KycCase["device"];
  countryRisk: KycCase["countryRisk"];
  cdd: KycCase["cdd"];
  transactionMonitoring: {
    alerts: {
      id: string;
      customerId: string;
      rule: TxAlert["rule"];
      status: TxAlert["status"];
      openedAt: string;
      lastHitAt: string;
      hitCount: number;
      transactionIds: string[];
      evidence: Record<string, unknown>;
      disposition: {
        outcome: string;
        reasonCode: string;
        reviewer: string;
        at: string;
      } | null;
    }[];
  };
  fourEyes: { proposals: FourEyesProposal[] };
  audit: {
    entryCount: number;
    firstSeq: number | null;
    lastSeq: number | null;
    headHash: string | null;
    chainValidAtExport: boolean;
    entries: AuditEntry[];
  };
  /** Sensitive fields deliberately kept out of the bundle, named. */
  redactions: string[];
  seal: {
    algorithm: "SHA-256";
    canonicalization: "sorted-keys-json-v1";
    /** SHA-256 of the canonical bundle with the seal field removed. */
    digest: string;
  };
}

/**
 * Canonical JSON: object keys sorted recursively, arrays in order,
 * `undefined` object members dropped (JSON semantics). Two bundles
 * with equal content serialize byte-identically regardless of the
 * key insertion order used to build them.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

function sealDigest(bundleWithoutSeal: unknown): string {
  return createHash("sha256").update(canonicalJson(bundleWithoutSeal)).digest("hex");
}

/** Deep-copy through canonical JSON so the bundle shares no references. */
function jsonCopy<T>(value: T): T {
  return JSON.parse(canonicalJson(value)) as T;
}

/**
 * Assemble and seal an evidence bundle from engine records. Pure:
 * the same input always produces a byte-identical bundle. Malformed
 * export metadata fails closed.
 */
export function buildEvidenceBundle(input: EvidenceBundleInput): EvidenceBundle {
  const exportedBy = typeof input.exportedBy === "string" ? input.exportedBy.trim() : "";
  if (exportedBy === "") {
    throw new Error("evidence bundle export requires a named exporter (exportedBy)");
  }
  if (!(input.exportedAt instanceof Date) || Number.isNaN(input.exportedAt.getTime())) {
    throw new Error("evidence bundle export requires a valid exportedAt date");
  }
  const c = input.kycCase;

  const confirmedAlerts = input.alerts.filter(
    (a) => a.disposition?.outcome === "CONFIRMED_SUSPICIOUS",
  );
  const preliminaryReasons: string[] = [];
  if (confirmedAlerts.length === 0) {
    preliminaryReasons.push(
      input.alerts.length === 0
        ? "no transaction-monitoring alert is linked to this case"
        : "no linked transaction-monitoring alert has a confirmed-suspicious disposition",
    );
  }
  const preliminary = preliminaryReasons.length > 0;

  const entriesById = new Map(input.watchlistEntries.map((e) => [e.id, e]));
  const eligibility = c.eligibility
    ? (({ dateOfBirth: _dob, ...rest }) => rest)(c.eligibility)
    : null;

  const withoutSeal = {
    bundleVersion: 1 as const,
    kind: "SAR_EVIDENCE_BUNDLE" as const,
    status: (preliminary ? "preliminary" : "confirmed-suspicious") as EvidenceBundleStatus,
    preliminary,
    preliminaryReasons,
    exportedAt: input.exportedAt.toISOString(),
    exportedBy,
    case: {
      id: c.id,
      kind: c.kind,
      state: c.state,
      applicantName: c.applicantName,
      createdAt: c.createdAt.toISOString(),
      enteredReviewAt: c.enteredReviewAt?.toISOString() ?? null,
      decisionReason: c.decisionReason,
      verifiedAt: c.verifiedAt?.toISOString() ?? null,
      refreshDueAt: c.refreshDueAt?.toISOString() ?? null,
      verifiedRiskBand: c.verifiedRiskBand,
    },
    subject: {
      screenedName: c.screenedName,
      documentFingerprint: input.identity?.documentFingerprint ?? null,
      personKey: input.identity?.personKey ?? null,
    },
    risk: jsonCopy(c.risk),
    eligibility: jsonCopy(eligibility),
    screening: {
      listVersion: c.screeningListVersion,
      currentListVersion: input.currentListVersion,
      hitEntryIds: [...c.screeningHitEntryIds],
      clearedHitEntryIds: [...c.clearedHitEntryIds],
      hits: c.screeningHitEntryIds.map((entryId) => {
        const entry = entriesById.get(entryId);
        return entry
          ? { entryId, onCurrentList: true as const, entry: jsonCopy(entry) }
          : { entryId, onCurrentList: false as const };
      }),
      clearances: jsonCopy([...input.clearances]),
    },
    aml: jsonCopy(c.aml),
    proofOfAddress: jsonCopy(c.proofOfAddress),
    device: jsonCopy(c.device),
    countryRisk: jsonCopy(c.countryRisk),
    cdd: jsonCopy(c.cdd),
    transactionMonitoring: {
      alerts: input.alerts.map((a) => ({
        id: a.id,
        customerId: a.customerId,
        rule: a.rule,
        status: a.status,
        openedAt: a.openedAt.toISOString(),
        lastHitAt: a.lastHitAt.toISOString(),
        hitCount: a.hitCount,
        transactionIds: [...a.transactionIds],
        evidence: jsonCopy(a.evidence),
        disposition: a.disposition
          ? {
              outcome: a.disposition.outcome,
              reasonCode: a.disposition.reasonCode,
              reviewer: a.disposition.reviewer,
              at: a.disposition.at.toISOString(),
            }
          : null,
      })),
    },
    fourEyes: { proposals: jsonCopy([...input.proposals]) },
    audit: {
      entryCount: input.auditEntries.length,
      firstSeq: input.auditEntries[0]?.seq ?? null,
      lastSeq: input.auditEntries[input.auditEntries.length - 1]?.seq ?? null,
      headHash: input.auditEntries[input.auditEntries.length - 1]?.hash ?? null,
      chainValidAtExport: input.auditChainValid,
      entries: jsonCopy([...input.auditEntries]),
    },
    redactions: [
      "raw document number (HMAC fingerprint only)",
      "date of birth",
      "proof-of-address street address (never stored)",
      "raw device fingerprint (hash prefix only)",
      "adverse-action customer notice text (notice id and seal digest only, in audit slice)",
    ],
  };

  return {
    ...withoutSeal,
    seal: {
      algorithm: "SHA-256",
      canonicalization: "sorted-keys-json-v1",
      digest: sealDigest(withoutSeal),
    },
  };
}

/** Canonical byte form of a bundle, for storage or transmission. */
export function serializeEvidenceBundle(bundle: EvidenceBundle): string {
  return canonicalJson(bundle);
}

export interface EvidenceBundleVerification {
  valid: boolean;
  sealValid: boolean;
  /** Every audit entry hash recomputes, and consecutive-seq entries link. */
  auditEntriesValid: boolean;
  /** Status/preliminary flag agree with the dispositions in the bundle. */
  statusConsistent: boolean;
  problems: string[];
}

/**
 * Verify a bundle standalone (no engine state): recompute the seal,
 * re-check each audit entry's hash and the linkage between
 * consecutive sequence numbers, and confirm the preliminary flag
 * matches the dispositions actually inside the bundle — so flipping
 * `preliminary` to confirmed is caught even before the seal check.
 */
export function verifyEvidenceBundle(bundle: EvidenceBundle): EvidenceBundleVerification {
  const problems: string[] = [];
  if (!bundle || typeof bundle !== "object" || bundle.kind !== "SAR_EVIDENCE_BUNDLE") {
    return {
      valid: false,
      sealValid: false,
      auditEntriesValid: false,
      statusConsistent: false,
      problems: ["not a SAR_EVIDENCE_BUNDLE"],
    };
  }

  const { seal, ...withoutSeal } = bundle;
  const sealValid =
    seal?.algorithm === "SHA-256" &&
    seal?.canonicalization === "sorted-keys-json-v1" &&
    typeof seal?.digest === "string" &&
    sealDigest(withoutSeal) === seal.digest;
  if (!sealValid) problems.push("seal digest does not recompute over the bundle content");

  let auditEntriesValid = true;
  const entries = bundle.audit?.entries ?? [];
  if (bundle.audit?.entryCount !== entries.length) {
    auditEntriesValid = false;
    problems.push("audit entryCount does not match the entries in the bundle");
  }
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const { hash, prevHash, ...body } = e;
    if (hashEntry(prevHash, body) !== hash) {
      auditEntriesValid = false;
      problems.push(`audit entry seq ${e.seq} hash does not recompute`);
    }
    if (i > 0 && e.seq === entries[i - 1].seq + 1 && prevHash !== entries[i - 1].hash) {
      auditEntriesValid = false;
      problems.push(`audit entry seq ${e.seq} does not link to its predecessor`);
    }
    if (e.caseId !== bundle.case?.id) {
      auditEntriesValid = false;
      problems.push(`audit entry seq ${e.seq} belongs to a different case`);
    }
  }

  const hasConfirmed = (bundle.transactionMonitoring?.alerts ?? []).some(
    (a) => a.disposition?.outcome === "CONFIRMED_SUSPICIOUS",
  );
  const statusConsistent =
    bundle.preliminary === !hasConfirmed &&
    bundle.status === (hasConfirmed ? "confirmed-suspicious" : "preliminary") &&
    (hasConfirmed ? bundle.preliminaryReasons.length === 0 : bundle.preliminaryReasons.length > 0);
  if (!statusConsistent) {
    problems.push("preliminary/status do not match the dispositions in the bundle");
  }

  return {
    valid: sealValid && auditEntriesValid && statusConsistent,
    sealValid,
    auditEntriesValid,
    statusConsistent,
    problems,
  };
}
