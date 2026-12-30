/**
 * Weighted multi-signal risk scoring for KYC decisions. Every point of score
 * is explained by a machine-readable reason code so reviewers and auditors
 * can reconstruct why a case landed in its band.
 */

export type RiskBand = "low" | "medium" | "high";

export type ReasonCode =
  | "DOC_CHECK_FAILED"
  | "DOC_EXPIRED"
  | "DOC_EXPIRING_SOON"
  | "SCREENING_HIT_HIGH"
  | "SCREENING_HIT_MEDIUM"
  | "UNDERAGE"
  | "UNKNOWN_JURISDICTION_DEFAULT_APPLIED"
  | "NAME_MISMATCH"
  | "DOB_MISMATCH"
  | "DUPLICATE_DOCUMENT"
  | "POSSIBLE_DUPLICATE_PERSON"
  | "VELOCITY_HIGH"
  | "REGISTRATION_NUMBER_INVALID"
  | "COMPANY_TOO_NEW"
  | "DIRECTOR_SCREENING_HIT"
  | "UBO_SCREENING_HIT"
  | "UBO_UNVERIFIED"
  | "NO_UBO_IDENTIFIED"
  | "ADVERSE_MEDIA_HIGH"
  | "ADVERSE_MEDIA_MEDIUM"
  | "ADVERSE_MEDIA_LOW"
  | "SOURCE_OF_FUNDS_INCONSISTENT"
  | "SOURCE_OF_FUNDS_UNVERIFIABLE"
  | "PROOF_OF_ADDRESS_EXPIRED"
  | "PROOF_OF_ADDRESS_NAME_MISMATCH"
  | "PROOF_OF_ADDRESS_COUNTRY_MISMATCH"
  | "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED"
  | "PROOF_OF_ADDRESS_UNVERIFIABLE"
  | "SHARED_DEVICE"
  | "SHARED_DEVICE_REJECTED_IDENTITY"
  | "DEVICE_VELOCITY_HIGH"
  | "DEVICE_FINGERPRINT_UNVERIFIABLE"
  | "COUNTRY_RISK_ELEVATED"
  | "COUNTRY_RISK_HIGH"
  | "COUNTRY_RISK_UNKNOWN"
  | "PROHIBITED_JURISDICTION";

export interface RiskSignals {
  documentValid: boolean;
  documentExpired: boolean;
  daysToExpiry: number;
  /** Highest screening score in [0,1], 0 when no hit. */
  screeningScore: number;
  ageYears: number;
  /** Jurisdiction minimum age the age gate applied; default 18. */
  minimumAgeYears?: number;
  /** Expiry warning window in days, boundary inclusive; default 90. */
  expiringSoonDays?: number;
  /** Age gate fell back to the default for an unconfigured jurisdiction. */
  unknownJurisdiction?: boolean;
  /** Declared-vs-document name similarity in [0,1]. */
  nameConsistency: number;
  dobConsistent: boolean;
  /** Cross-case signals from the duplicate index; absent = not checked. */
  duplicateDocument?: boolean;
  possibleDuplicatePerson?: boolean;
  velocityHigh?: boolean;
  /** Capped adverse-media points from aml.ts; absent/0 = no media hit. */
  adverseMediaPoints?: number;
  /** Highest adverse-media severity hit; names the reason code. */
  adverseMediaTopSeverity?: "low" | "medium" | "high" | null;
  /** Source-of-funds signals from aml.ts, points already weighted. */
  sourceOfFundsSignals?: {
    code: "SOURCE_OF_FUNDS_INCONSISTENT" | "SOURCE_OF_FUNDS_UNVERIFIABLE";
    points: number;
  }[];
  /** Proof-of-address signals from proof-of-address.ts, pre-weighted. */
  proofOfAddressSignals?: {
    code:
      | "PROOF_OF_ADDRESS_EXPIRED"
      | "PROOF_OF_ADDRESS_NAME_MISMATCH"
      | "PROOF_OF_ADDRESS_COUNTRY_MISMATCH"
      | "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED"
      | "PROOF_OF_ADDRESS_UNVERIFIABLE";
    points: number;
  }[];
  /** Shared-device signals from device.ts, pre-weighted. */
  deviceSignals?: {
    code:
      | "SHARED_DEVICE"
      | "SHARED_DEVICE_REJECTED_IDENTITY"
      | "DEVICE_VELOCITY_HIGH"
      | "DEVICE_FINGERPRINT_UNVERIFIABLE";
    points: number;
  }[];
  /** Country/jurisdiction risk signals from country-risk.ts, pre-weighted. */
  countryRiskSignals?: {
    code:
      | "COUNTRY_RISK_ELEVATED"
      | "COUNTRY_RISK_HIGH"
      | "COUNTRY_RISK_UNKNOWN"
      | "PROHIBITED_JURISDICTION";
    points: number;
  }[];
}

/** Band thresholds shared by scoring and step-up write-back. */
export function riskBandForScore(score: number): RiskBand {
  return score >= 60 ? "high" : score >= 30 ? "medium" : "low";
}

export interface RiskAssessment {
  score: number;
  band: RiskBand;
  reasons: { code: ReasonCode; points: number }[];
}

export const RISK_WEIGHTS = {
  docCheckFailed: 50,
  docExpired: 50,
  docExpiringSoon: 10,
  screeningHigh: 60,
  screeningMedium: 30,
  underage: 40,
  unknownJurisdiction: 10,
  nameMismatch: 25,
  dobMismatch: 20,
  duplicateDocument: 40,
  possibleDuplicatePerson: 30,
  velocityHigh: 30,
} as const;

export function assessRisk(signals: RiskSignals): RiskAssessment {
  const reasons: { code: ReasonCode; points: number }[] = [];
  const add = (code: ReasonCode, points: number) => reasons.push({ code, points });

  if (!signals.documentValid) add("DOC_CHECK_FAILED", RISK_WEIGHTS.docCheckFailed);
  if (signals.documentExpired) add("DOC_EXPIRED", RISK_WEIGHTS.docExpired);
  else if (signals.daysToExpiry <= (signals.expiringSoonDays ?? 90))
    add("DOC_EXPIRING_SOON", RISK_WEIGHTS.docExpiringSoon);

  if (signals.screeningScore >= 0.95) add("SCREENING_HIT_HIGH", RISK_WEIGHTS.screeningHigh);
  else if (signals.screeningScore >= 0.85) add("SCREENING_HIT_MEDIUM", RISK_WEIGHTS.screeningMedium);

  if (signals.ageYears < (signals.minimumAgeYears ?? 18))
    add("UNDERAGE", RISK_WEIGHTS.underage);
  if (signals.unknownJurisdiction)
    add("UNKNOWN_JURISDICTION_DEFAULT_APPLIED", RISK_WEIGHTS.unknownJurisdiction);
  if (signals.nameConsistency < 0.8) add("NAME_MISMATCH", RISK_WEIGHTS.nameMismatch);
  if (!signals.dobConsistent) add("DOB_MISMATCH", RISK_WEIGHTS.dobMismatch);
  if (signals.duplicateDocument) add("DUPLICATE_DOCUMENT", RISK_WEIGHTS.duplicateDocument);
  if (signals.possibleDuplicatePerson) add("POSSIBLE_DUPLICATE_PERSON", RISK_WEIGHTS.possibleDuplicatePerson);
  if (signals.velocityHigh) add("VELOCITY_HIGH", RISK_WEIGHTS.velocityHigh);

  if (signals.adverseMediaPoints && signals.adverseMediaPoints > 0) {
    const code: ReasonCode =
      signals.adverseMediaTopSeverity === "high"
        ? "ADVERSE_MEDIA_HIGH"
        : signals.adverseMediaTopSeverity === "medium"
          ? "ADVERSE_MEDIA_MEDIUM"
          : "ADVERSE_MEDIA_LOW";
    add(code, signals.adverseMediaPoints);
  }
  for (const s of signals.sourceOfFundsSignals ?? []) add(s.code, s.points);
  for (const s of signals.proofOfAddressSignals ?? []) add(s.code, s.points);
  for (const s of signals.deviceSignals ?? []) add(s.code, s.points);
  for (const s of signals.countryRiskSignals ?? []) add(s.code, s.points);

  const score = reasons.reduce((s, r) => s + r.points, 0);
  const band: RiskBand = riskBandForScore(score);
  return { score, band, reasons };
}

/** KYB (business verification) signals; see kyb.ts for how they are derived. */
export interface KybRiskSignals {
  registrationNumberValid: boolean;
  /** Incorporated fewer than MIN_COMPANY_AGE_DAYS ago. */
  companyTooNew: boolean;
  /** Any director hit the watchlist. */
  directorScreeningHit: boolean;
  /** Any identified UBO hit the watchlist. */
  uboScreeningHit: boolean;
  /** Any identified UBO without an APPROVED individual KYC case. */
  uboUnverified: boolean;
  /** Nobody reaches the UBO threshold (widely held / opaque structure). */
  noUboIdentified: boolean;
}

export const KYB_RISK_WEIGHTS = {
  registrationNumberInvalid: 40,
  companyTooNew: 15,
  directorScreeningHit: 30,
  uboScreeningHit: 30,
  uboUnverified: 30,
  noUboIdentified: 30,
} as const;

/**
 * Business-case risk on the same band scale as individual KYC: a single
 * director/UBO hit or unverified UBO lands in "medium" (manual review,
 * never auto-approve); stacked signals reach "high" (reject).
 */
export function assessKybRisk(signals: KybRiskSignals): RiskAssessment {
  const reasons: { code: ReasonCode; points: number }[] = [];
  const add = (code: ReasonCode, points: number) => reasons.push({ code, points });

  if (!signals.registrationNumberValid) {
    add("REGISTRATION_NUMBER_INVALID", KYB_RISK_WEIGHTS.registrationNumberInvalid);
  }
  if (signals.companyTooNew) add("COMPANY_TOO_NEW", KYB_RISK_WEIGHTS.companyTooNew);
  if (signals.directorScreeningHit) add("DIRECTOR_SCREENING_HIT", KYB_RISK_WEIGHTS.directorScreeningHit);
  if (signals.uboScreeningHit) add("UBO_SCREENING_HIT", KYB_RISK_WEIGHTS.uboScreeningHit);
  if (signals.uboUnverified) add("UBO_UNVERIFIED", KYB_RISK_WEIGHTS.uboUnverified);
  if (signals.noUboIdentified) add("NO_UBO_IDENTIFIED", KYB_RISK_WEIGHTS.noUboIdentified);

  const score = reasons.reduce((s, r) => s + r.points, 0);
  const band: RiskBand = riskBandForScore(score);
  return { score, band, reasons };
}
