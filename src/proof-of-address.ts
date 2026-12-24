/**
 * Proof-of-address verification: the second onboarding document beside the
 * identity document. A utility bill, bank statement, or government letter
 * only proves residence when three things hold at once:
 *
 * - Recency: it was issued inside the configured window (default 90
 *   calendar days, boundary inclusive — a document issued exactly
 *   `maxAgeDays` ago still passes, one day older does not).
 * - Name consistency: the holder name on the proof matches the identity
 *   document name under the same normalization/similarity engine the
 *   watchlist screening uses, so diacritics and word order do not
 *   false-positive while a different person does.
 * - Jurisdiction fit: the address country matches the declared
 *   jurisdiction, and the document type is one that jurisdiction
 *   accepts (a lease or employer letter may count in one market and
 *   not another).
 *
 * Both the recency window and the accepted-type list are
 * jurisdiction-configurable policy, resolved fail-closed. Malformed
 * documents (unknown type, impossible or future issue date, missing
 * holder/address/country) never silently pass: they return named
 * signals that route the case to manual review.
 *
 * Honest boundary: this validates structured fields extracted from a
 * proof-of-address document. It does not authenticate the document
 * itself — no OCR, no issuer verification, no forgery detection. The
 * street address is checked for presence only and is never written to
 * the audit log.
 */

import { nameSimilarity, normalizeName } from "./screening.js";
import { normalizeJurisdiction } from "./eligibility.js";

export type ProofOfAddressDocumentType =
  | "utility-bill"
  | "bank-statement"
  | "government-letter"
  | "tax-letter"
  | "lease-agreement"
  | "employer-letter"
  | "other";

export const KNOWN_PROOF_OF_ADDRESS_TYPES: readonly ProofOfAddressDocumentType[] = [
  "utility-bill",
  "bank-statement",
  "government-letter",
  "tax-letter",
  "lease-agreement",
  "employer-letter",
  "other",
];

/**
 * Sample default acceptance: the four document types most onboarding
 * policies take everywhere. Lease agreements and employer letters are
 * known types a jurisdiction may opt into; `other` is never accepted
 * by default and must be explained in manual review.
 */
export const DEFAULT_ACCEPTED_PROOF_OF_ADDRESS_TYPES: readonly ProofOfAddressDocumentType[] = [
  "utility-bill",
  "bank-statement",
  "government-letter",
  "tax-letter",
];

export interface ProofOfAddressDocument {
  documentType: ProofOfAddressDocumentType;
  /** Issue date printed on the document, YYYY-MM-DD. */
  issuedAt: string;
  /** Name the document is addressed to. */
  holderName: string;
  /** Street address line; presence-checked, never audited. */
  addressLine: string;
  city?: string;
  postalCode?: string;
  /** Address country code (ISO 3166-1 alpha-2 shape, e.g. "GB"). */
  country: string;
  /** Issuing utility / bank / authority, when extracted. */
  issuer?: string;
}

export interface ProofOfAddressPolicy {
  /** Recency window in calendar days, boundary inclusive. */
  defaultMaxAgeDays: number;
  /** Per-jurisdiction recency overrides, keyed by jurisdiction code. */
  jurisdictionMaxAgeDays: Record<string, number>;
  /** Document types accepted where no jurisdiction override applies. */
  defaultAcceptedDocumentTypes: ProofOfAddressDocumentType[];
  /** Per-jurisdiction accepted-type overrides, keyed by jurisdiction. */
  jurisdictionAcceptedDocumentTypes: Record<string, ProofOfAddressDocumentType[]>;
  /** Holder-vs-identity name similarity floor in (0,1]. */
  nameMatchThreshold: number;
}

export type ProofOfAddressPolicyInput = Partial<
  Omit<
    ProofOfAddressPolicy,
    "jurisdictionMaxAgeDays" | "jurisdictionAcceptedDocumentTypes"
  >
> & {
  jurisdictionMaxAgeDays?: Record<string, number>;
  jurisdictionAcceptedDocumentTypes?: Record<string, ProofOfAddressDocumentType[]>;
};

/** Sample policy: 90-day recency, four default types, 0.8 name floor. */
export const DEFAULT_PROOF_OF_ADDRESS_POLICY: ProofOfAddressPolicy = {
  defaultMaxAgeDays: 90,
  jurisdictionMaxAgeDays: {},
  defaultAcceptedDocumentTypes: [...DEFAULT_ACCEPTED_PROOF_OF_ADDRESS_TYPES],
  jurisdictionAcceptedDocumentTypes: {},
  nameMatchThreshold: 0.8,
};

function checkMaxAgeDays(value: number, label: string): void {
  if (!Number.isInteger(value) || value < 0 || value > 3650) {
    throw new RangeError(
      `${label} must be an integer number of days between 0 and 3650`,
    );
  }
}

function checkAcceptedTypes(
  types: ProofOfAddressDocumentType[],
  label: string,
): ProofOfAddressDocumentType[] {
  if (!Array.isArray(types) || types.length === 0) {
    throw new RangeError(`${label} must accept at least one document type`);
  }
  const seen = new Set<string>();
  for (const t of types) {
    if (!KNOWN_PROOF_OF_ADDRESS_TYPES.includes(t)) {
      throw new RangeError(`${label} names unknown document type ${String(t)}`);
    }
    if (seen.has(t)) throw new RangeError(`${label} lists document type ${t} twice`);
    seen.add(t);
  }
  return [...types];
}

/**
 * Merge a partial policy over the defaults and validate it fail-closed:
 * recency windows are integer days, accepted-type lists are non-empty
 * subsets of the known types without duplicates, jurisdiction keys are
 * non-empty and do not collide once normalized, and the name threshold
 * lies in (0,1]. Bad policy is a programmer error and throws; a bad
 * document is applicant data and returns signals instead.
 */
export function resolveProofOfAddressPolicy(
  input: ProofOfAddressPolicyInput = {},
): ProofOfAddressPolicy {
  const policy: ProofOfAddressPolicy = {
    defaultMaxAgeDays:
      input.defaultMaxAgeDays ?? DEFAULT_PROOF_OF_ADDRESS_POLICY.defaultMaxAgeDays,
    jurisdictionMaxAgeDays: {},
    defaultAcceptedDocumentTypes: checkAcceptedTypes(
      input.defaultAcceptedDocumentTypes ??
        DEFAULT_PROOF_OF_ADDRESS_POLICY.defaultAcceptedDocumentTypes,
      "proof-of-address policy defaultAcceptedDocumentTypes",
    ),
    jurisdictionAcceptedDocumentTypes: {},
    nameMatchThreshold:
      input.nameMatchThreshold ?? DEFAULT_PROOF_OF_ADDRESS_POLICY.nameMatchThreshold,
  };
  checkMaxAgeDays(policy.defaultMaxAgeDays, "proof-of-address policy defaultMaxAgeDays");
  if (
    typeof policy.nameMatchThreshold !== "number" ||
    Number.isNaN(policy.nameMatchThreshold) ||
    policy.nameMatchThreshold <= 0 ||
    policy.nameMatchThreshold > 1
  ) {
    throw new RangeError(
      "proof-of-address policy nameMatchThreshold must be in (0, 1]",
    );
  }
  for (const [rawKey, value] of Object.entries(input.jurisdictionMaxAgeDays ?? {})) {
    const key = normalizeJurisdiction(rawKey);
    if (key.length === 0) {
      throw new RangeError("proof-of-address policy jurisdiction keys must be non-empty");
    }
    if (key in policy.jurisdictionMaxAgeDays) {
      throw new RangeError(
        `proof-of-address policy jurisdiction ${key} is declared more than once after normalization`,
      );
    }
    checkMaxAgeDays(value, `proof-of-address policy jurisdictionMaxAgeDays[${key}]`);
    policy.jurisdictionMaxAgeDays[key] = value;
  }
  for (const [rawKey, types] of Object.entries(
    input.jurisdictionAcceptedDocumentTypes ?? {},
  )) {
    const key = normalizeJurisdiction(rawKey);
    if (key.length === 0) {
      throw new RangeError("proof-of-address policy jurisdiction keys must be non-empty");
    }
    if (key in policy.jurisdictionAcceptedDocumentTypes) {
      throw new RangeError(
        `proof-of-address policy jurisdiction ${key} is declared more than once after normalization`,
      );
    }
    policy.jurisdictionAcceptedDocumentTypes[key] = checkAcceptedTypes(
      types,
      `proof-of-address policy jurisdictionAcceptedDocumentTypes[${key}]`,
    );
  }
  return policy;
}

export type ProofOfAddressSignalCode =
  | "PROOF_OF_ADDRESS_EXPIRED"
  | "PROOF_OF_ADDRESS_NAME_MISMATCH"
  | "PROOF_OF_ADDRESS_COUNTRY_MISMATCH"
  | "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED"
  | "PROOF_OF_ADDRESS_UNVERIFIABLE";

export const PROOF_OF_ADDRESS_WEIGHTS = {
  /** Stale proof routes to manual review on its own (medium band). */
  expired: 30,
  nameMismatch: 25,
  countryMismatch: 25,
  typeNotAccepted: 30,
  unverifiable: 15,
} as const;

export interface ProofOfAddressAssessment {
  /** True only when no signal fired. */
  accepted: boolean;
  /** Document type as supplied (echoed even when unknown). */
  documentType: string;
  /** Issue date as supplied, YYYY-MM-DD when parseable. */
  issuedAt: string | null;
  /** Calendar days from issue to today (UTC); null when unparseable. */
  ageDays: number | null;
  /** Recency window applied, after jurisdiction resolution. */
  maxAgeDays: number;
  maxAgeSource: "jurisdiction" | "default";
  /** Accepted types applied, after jurisdiction resolution. */
  acceptedDocumentTypes: ProofOfAddressDocumentType[];
  acceptedTypesSource: "jurisdiction" | "default";
  /** Holder-vs-identity similarity in [0,1]; null when not comparable. */
  nameSimilarity: number | null;
  /** Normalized address country; null when missing/malformed. */
  country: string | null;
  /** Normalized declared jurisdiction; null when none was declared. */
  jurisdiction: string | null;
  signals: { code: ProofOfAddressSignalCode; points: number; detail: string }[];
  /** Total risk points from proof-of-address signals. */
  points: number;
}

const DAY_MS = 86_400_000;

function parseIssueDate(value: unknown): Date | null {
  if (typeof value !== "string") return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return null;
  const date = new Date(Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
  // Reject impossible dates (30 February rolls into March in Date math).
  return date.toISOString().slice(0, 10) === value ? date : null;
}

export interface ProofOfAddressInput {
  /** Name on the identity document the holder name must match. */
  identityName: string;
  /** Declared jurisdiction of residence; omit to skip the country check. */
  jurisdiction?: string;
  /** Injectable clock; defaults to the real now. */
  now?: Date;
  policy?: ProofOfAddressPolicyInput;
}

/**
 * Assess one proof-of-address document. Never throws on malformed
 * applicant data: every defect becomes a named, weighted signal.
 * Independent defects stack (an expired bill in someone else's name
 * scores both), so the verdict explains itself to a reviewer.
 */
export function assessProofOfAddress(
  document: ProofOfAddressDocument,
  input: ProofOfAddressInput,
): ProofOfAddressAssessment {
  const policy = resolveProofOfAddressPolicy(input.policy);
  const now = input.now ?? new Date();
  if (Number.isNaN(now.getTime())) throw new RangeError("now must be a valid date");
  const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));

  const jurisdiction =
    input.jurisdiction === undefined ? null : normalizeJurisdiction(input.jurisdiction);
  const maxAgeFromJurisdiction =
    jurisdiction !== null && jurisdiction in policy.jurisdictionMaxAgeDays;
  const maxAgeDays = maxAgeFromJurisdiction
    ? policy.jurisdictionMaxAgeDays[jurisdiction as string]
    : policy.defaultMaxAgeDays;
  const typesFromJurisdiction =
    jurisdiction !== null && jurisdiction in policy.jurisdictionAcceptedDocumentTypes;
  const acceptedDocumentTypes = typesFromJurisdiction
    ? [...policy.jurisdictionAcceptedDocumentTypes[jurisdiction as string]]
    : [...policy.defaultAcceptedDocumentTypes];

  const signals: ProofOfAddressAssessment["signals"] = [];
  const add = (code: ProofOfAddressSignalCode, points: number, detail: string) =>
    signals.push({ code, points, detail });

  const doc = (document ?? {}) as Partial<ProofOfAddressDocument>;
  const documentType = typeof doc.documentType === "string" ? doc.documentType : "";

  // Document type: unknown strings and known-but-unaccepted types both
  // fail closed; the detail says which, so the applicant can be told
  // exactly what to re-upload.
  if (!KNOWN_PROOF_OF_ADDRESS_TYPES.includes(documentType as ProofOfAddressDocumentType)) {
    add(
      "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED",
      PROOF_OF_ADDRESS_WEIGHTS.typeNotAccepted,
      `unknown proof-of-address document type ${documentType || "(missing)"}`,
    );
  } else if (!acceptedDocumentTypes.includes(documentType as ProofOfAddressDocumentType)) {
    add(
      "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED",
      PROOF_OF_ADDRESS_WEIGHTS.typeNotAccepted,
      `${documentType} is not accepted proof of address${
        jurisdiction ? ` in ${jurisdiction}` : ""
      }; accepted: ${acceptedDocumentTypes.join(", ")}`,
    );
  }

  // Recency: calendar-day age against the resolved window. Exactly at
  // the window passes; a future-dated document is unverifiable rather
  // than "extra fresh".
  const issued = parseIssueDate(doc.issuedAt);
  let ageDays: number | null = null;
  if (issued === null) {
    add(
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
      PROOF_OF_ADDRESS_WEIGHTS.unverifiable,
      "issue date missing or not a real YYYY-MM-DD calendar date",
    );
  } else {
    ageDays = Math.round((today.getTime() - issued.getTime()) / DAY_MS);
    if (ageDays < 0) {
      add(
        "PROOF_OF_ADDRESS_UNVERIFIABLE",
        PROOF_OF_ADDRESS_WEIGHTS.unverifiable,
        `issue date ${doc.issuedAt} is in the future`,
      );
    } else if (ageDays > maxAgeDays) {
      add(
        "PROOF_OF_ADDRESS_EXPIRED",
        PROOF_OF_ADDRESS_WEIGHTS.expired,
        `issued ${ageDays} days ago, outside the ${maxAgeDays}-day recency window`,
      );
    }
  }

  // Holder name vs identity-document name, same similarity engine as
  // screening. An empty holder name is unverifiable, not a mismatch.
  let similarity: number | null = null;
  const holderName = typeof doc.holderName === "string" ? doc.holderName : "";
  if (normalizeName(holderName) === "" || normalizeName(input.identityName) === "") {
    add(
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
      PROOF_OF_ADDRESS_WEIGHTS.unverifiable,
      "holder name or identity name missing; consistency cannot be checked",
    );
  } else {
    similarity = nameSimilarity(holderName, input.identityName).score;
    if (similarity < policy.nameMatchThreshold) {
      add(
        "PROOF_OF_ADDRESS_NAME_MISMATCH",
        PROOF_OF_ADDRESS_WEIGHTS.nameMismatch,
        `holder name similarity ${similarity.toFixed(2)} below the ${policy.nameMatchThreshold} floor against the identity document`,
      );
    }
  }

  // Address presence and country fit. The street line itself is only
  // presence-checked; it is PII and stays out of verdicts and audit.
  const addressLine = typeof doc.addressLine === "string" ? doc.addressLine.trim() : "";
  if (addressLine === "") {
    add(
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
      PROOF_OF_ADDRESS_WEIGHTS.unverifiable,
      "address line missing",
    );
  }
  const rawCountry = typeof doc.country === "string" ? doc.country.trim().toUpperCase() : "";
  const country = /^[A-Z]{2}$/.test(rawCountry) ? rawCountry : null;
  if (country === null) {
    add(
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
      PROOF_OF_ADDRESS_WEIGHTS.unverifiable,
      "address country missing or not a two-letter country code",
    );
  } else if (jurisdiction !== null && country !== jurisdiction) {
    add(
      "PROOF_OF_ADDRESS_COUNTRY_MISMATCH",
      PROOF_OF_ADDRESS_WEIGHTS.countryMismatch,
      `address country ${country} does not match declared jurisdiction ${jurisdiction}`,
    );
  }

  return {
    accepted: signals.length === 0,
    documentType,
    issuedAt: issued === null ? null : (doc.issuedAt as string),
    ageDays,
    maxAgeDays,
    maxAgeSource: maxAgeFromJurisdiction ? "jurisdiction" : "default",
    acceptedDocumentTypes,
    acceptedTypesSource: typesFromJurisdiction ? "jurisdiction" : "default",
    nameSimilarity: similarity,
    country,
    jurisdiction,
    signals,
    points: signals.reduce((sum, s) => sum + s.points, 0),
  };
}
