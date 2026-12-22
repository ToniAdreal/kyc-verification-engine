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
  | "NAME_MISMATCH"
  | "DOB_MISMATCH"
  | "DUPLICATE_DOCUMENT"
  | "POSSIBLE_DUPLICATE_PERSON"
  | "VELOCITY_HIGH";

export interface RiskSignals {
  documentValid: boolean;
  documentExpired: boolean;
  daysToExpiry: number;
  /** Highest screening score in [0,1], 0 when no hit. */
  screeningScore: number;
  ageYears: number;
  /** Declared-vs-document name similarity in [0,1]. */
  nameConsistency: number;
  dobConsistent: boolean;
  /** Cross-case signals from the duplicate index; absent = not checked. */
  duplicateDocument?: boolean;
  possibleDuplicatePerson?: boolean;
  velocityHigh?: boolean;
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
  else if (signals.daysToExpiry < 90) add("DOC_EXPIRING_SOON", RISK_WEIGHTS.docExpiringSoon);

  if (signals.screeningScore >= 0.95) add("SCREENING_HIT_HIGH", RISK_WEIGHTS.screeningHigh);
  else if (signals.screeningScore >= 0.85) add("SCREENING_HIT_MEDIUM", RISK_WEIGHTS.screeningMedium);

  if (signals.ageYears < 18) add("UNDERAGE", RISK_WEIGHTS.underage);
  if (signals.nameConsistency < 0.8) add("NAME_MISMATCH", RISK_WEIGHTS.nameMismatch);
  if (!signals.dobConsistent) add("DOB_MISMATCH", RISK_WEIGHTS.dobMismatch);
  if (signals.duplicateDocument) add("DUPLICATE_DOCUMENT", RISK_WEIGHTS.duplicateDocument);
  if (signals.possibleDuplicatePerson) add("POSSIBLE_DUPLICATE_PERSON", RISK_WEIGHTS.possibleDuplicatePerson);
  if (signals.velocityHigh) add("VELOCITY_HIGH", RISK_WEIGHTS.velocityHigh);

  const score = reasons.reduce((s, r) => s + r.points, 0);
  const band: RiskBand = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
  return { score, band, reasons };
}
