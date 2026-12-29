/**
 * Risk-based customer due diligence (CDD) tiering with an enhanced
 * due diligence (EDD) evidence gate.
 *
 * The risk score decides how deep due diligence goes, not only whether
 * a case approves / reviews / rejects:
 *
 * - simplified: low score and no hard signal. Identity document only;
 *   proof of address is explicitly not required and its absence must
 *   never block approval.
 * - standard: middle scores. Identity document, proof of address, and
 *   a consistent source-of-funds declaration are the checklist.
 * - enhanced: score at/above the enhanced threshold, or any hard
 *   signal (PEP hit, high-risk jurisdiction, high-severity adverse
 *   media) regardless of score. The standard checklist plus a
 *   source-of-wealth declaration and a named senior approver.
 *
 * Only the enhanced tier carries a hard gate: while any required EDD
 * evidence is missing the assessment is `EDD_EVIDENCE_REQUIRED` with
 * `approvalBlocked: true`, and the engine / four-eyes paths refuse
 * approval until the evidence is supplied and the gate recomputes to
 * `EDD_EVIDENCE_SATISFIED`. Standard-tier gaps are named in
 * `missingEvidence` but already score through their own signals
 * (proof-of-address / source-of-funds points), so they are not
 * double-gated here.
 *
 * Every determination carries named reason codes plus the policy
 * version and thresholds, so a past tier can be recomputed exactly.
 *
 * Honest boundary: thresholds and checklists are caller-injected
 * sample policy, not regulatory text. Which score or signal demands
 * which depth of diligence is the operator's compliance decision.
 */

export type CddTier = "simplified" | "standard" | "enhanced";

export type CddEvidenceItem =
  | "identity_document"
  | "proof_of_address"
  | "source_of_funds"
  | "source_of_wealth"
  | "senior_approval";

export const CDD_REQUIRED_EVIDENCE: Record<CddTier, readonly CddEvidenceItem[]> = {
  simplified: ["identity_document"],
  standard: ["identity_document", "proof_of_address", "source_of_funds"],
  enhanced: [
    "identity_document",
    "proof_of_address",
    "source_of_funds",
    "source_of_wealth",
    "senior_approval",
  ],
};

export interface CddPolicy {
  /** Operator version string recorded with every determination. */
  version: string;
  /** Score at or below this (and no hard signal) is simplified. */
  simplifiedMaxScore: number;
  /** Score at or above this is enhanced. */
  enhancedMinScore: number;
}

export type CddPolicyInput = Partial<CddPolicy>;

export const DEFAULT_CDD_POLICY: CddPolicy = {
  version: "sample-v1",
  simplifiedMaxScore: 9,
  enhancedMinScore: 30,
};

/**
 * Validate a caller-supplied policy fail-closed: thresholds must be
 * finite, non-negative, and strictly ordered so the three tiers are
 * disjoint. A bad policy is an operator error and throws.
 */
export function resolveCddPolicy(input: CddPolicyInput = {}): CddPolicy {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("CDD policy must be an object");
  }
  const version =
    input.version === undefined ? DEFAULT_CDD_POLICY.version : String(input.version).trim();
  if (version.length === 0 || version.length > 128) {
    throw new RangeError("CDD policy version must be 1-128 characters");
  }
  const simplifiedMaxScore = input.simplifiedMaxScore ?? DEFAULT_CDD_POLICY.simplifiedMaxScore;
  const enhancedMinScore = input.enhancedMinScore ?? DEFAULT_CDD_POLICY.enhancedMinScore;
  for (const [name, value] of [
    ["simplifiedMaxScore", simplifiedMaxScore],
    ["enhancedMinScore", enhancedMinScore],
  ] as const) {
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
      throw new RangeError(`CDD policy ${name} must be a finite number >= 0`);
    }
  }
  if (!(simplifiedMaxScore < enhancedMinScore)) {
    throw new RangeError(
      "CDD policy simplifiedMaxScore must be strictly below enhancedMinScore",
    );
  }
  return { version, simplifiedMaxScore, enhancedMinScore };
}

/** Hard signals that force enhanced due diligence at any score. */
export interface CddHardSignals {
  /** Active screening hit in the PEP category. */
  pep?: boolean;
  /** High (or prohibited) country/jurisdiction risk signal. */
  highRiskJurisdiction?: boolean;
  /** High-severity adverse-media hit. */
  adverseMedia?: boolean;
}

export interface CddEvidence {
  identityDocumentVerified?: boolean;
  proofOfAddressVerified?: boolean;
  sourceOfFundsConsistent?: boolean;
  sourceOfWealthDeclared?: boolean;
  /** Named senior approver; blank/missing counts as absent. */
  seniorApprovalBy?: string;
}

export type CddReasonCode =
  | "CDD_SIMPLIFIED_LOW_RISK"
  | "CDD_STANDARD_RISK_SCORE"
  | "CDD_ENHANCED_RISK_SCORE"
  | "CDD_ENHANCED_PEP"
  | "CDD_ENHANCED_HIGH_RISK_JURISDICTION"
  | "CDD_ENHANCED_ADVERSE_MEDIA";

export type CddGateStatus =
  | "EDD_EVIDENCE_REQUIRED"
  | "EDD_EVIDENCE_SATISFIED"
  | "CDD_EVIDENCE_COMPLETE"
  | "CDD_EVIDENCE_INCOMPLETE";

export interface CddAssessment {
  tier: CddTier;
  policyVersion: string;
  simplifiedMaxScore: number;
  enhancedMinScore: number;
  riskScore: number;
  hardSignals: Required<CddHardSignals>;
  reasonCodes: CddReasonCode[];
  requiredEvidence: CddEvidenceItem[];
  /** Checklist items not yet satisfied, in checklist order. */
  missingEvidence: CddEvidenceItem[];
  evidence: Required<Omit<CddEvidence, "seniorApprovalBy">> & {
    seniorApprovalBy: string | null;
  };
  gateStatus: CddGateStatus;
  /** True only for enhanced tier with missing EDD evidence. */
  approvalBlocked: boolean;
}

function evidenceSatisfied(item: CddEvidenceItem, evidence: CddAssessment["evidence"]): boolean {
  switch (item) {
    case "identity_document":
      return evidence.identityDocumentVerified;
    case "proof_of_address":
      return evidence.proofOfAddressVerified;
    case "source_of_funds":
      return evidence.sourceOfFundsConsistent;
    case "source_of_wealth":
      return evidence.sourceOfWealthDeclared;
    case "senior_approval":
      return evidence.seniorApprovalBy !== null;
  }
}

/**
 * Determine the CDD tier and EDD gate state. Pure and recomputable:
 * the same score, signals, evidence, and policy always produce the
 * same assessment. A non-finite or negative score fails closed to
 * enhanced rather than simplified.
 */
export function assessCddTier(
  input: {
    riskScore: number;
    hardSignals?: CddHardSignals;
    evidence?: CddEvidence;
  },
  policyInput: CddPolicyInput | CddPolicy = {},
): CddAssessment {
  const policy = resolveCddPolicy(policyInput);
  const hardSignals: Required<CddHardSignals> = {
    pep: input.hardSignals?.pep === true,
    highRiskJurisdiction: input.hardSignals?.highRiskJurisdiction === true,
    adverseMedia: input.hardSignals?.adverseMedia === true,
  };
  const scoreUsable =
    typeof input.riskScore === "number" &&
    Number.isFinite(input.riskScore) &&
    input.riskScore >= 0;
  const riskScore = scoreUsable ? input.riskScore : Number.POSITIVE_INFINITY;

  const reasonCodes: CddReasonCode[] = [];
  if (hardSignals.pep) reasonCodes.push("CDD_ENHANCED_PEP");
  if (hardSignals.highRiskJurisdiction) {
    reasonCodes.push("CDD_ENHANCED_HIGH_RISK_JURISDICTION");
  }
  if (hardSignals.adverseMedia) reasonCodes.push("CDD_ENHANCED_ADVERSE_MEDIA");
  const hardForced = reasonCodes.length > 0;

  let tier: CddTier;
  if (hardForced || riskScore >= policy.enhancedMinScore) {
    tier = "enhanced";
    if (riskScore >= policy.enhancedMinScore) {
      reasonCodes.push("CDD_ENHANCED_RISK_SCORE");
    }
  } else if (riskScore <= policy.simplifiedMaxScore) {
    tier = "simplified";
    reasonCodes.push("CDD_SIMPLIFIED_LOW_RISK");
  } else {
    tier = "standard";
    reasonCodes.push("CDD_STANDARD_RISK_SCORE");
  }

  const seniorApprovalBy =
    typeof input.evidence?.seniorApprovalBy === "string" &&
    input.evidence.seniorApprovalBy.trim().length > 0
      ? input.evidence.seniorApprovalBy.trim()
      : null;
  const evidence: CddAssessment["evidence"] = {
    identityDocumentVerified: input.evidence?.identityDocumentVerified === true,
    proofOfAddressVerified: input.evidence?.proofOfAddressVerified === true,
    sourceOfFundsConsistent: input.evidence?.sourceOfFundsConsistent === true,
    sourceOfWealthDeclared: input.evidence?.sourceOfWealthDeclared === true,
    seniorApprovalBy,
  };

  const requiredEvidence = [...CDD_REQUIRED_EVIDENCE[tier]];
  const missingEvidence = requiredEvidence.filter(
    (item) => !evidenceSatisfied(item, evidence),
  );
  const approvalBlocked = tier === "enhanced" && missingEvidence.length > 0;
  const gateStatus: CddGateStatus =
    tier === "enhanced"
      ? approvalBlocked
        ? "EDD_EVIDENCE_REQUIRED"
        : "EDD_EVIDENCE_SATISFIED"
      : missingEvidence.length === 0
        ? "CDD_EVIDENCE_COMPLETE"
        : "CDD_EVIDENCE_INCOMPLETE";

  return {
    tier,
    policyVersion: policy.version,
    simplifiedMaxScore: policy.simplifiedMaxScore,
    enhancedMinScore: policy.enhancedMinScore,
    // Keep the recorded score JSON-safe for audit / evidence bundles.
    riskScore: scoreUsable ? riskScore : -1,
    hardSignals,
    reasonCodes,
    requiredEvidence,
    missingEvidence,
    evidence,
    gateStatus,
    approvalBlocked,
  };
}

/**
 * Recompute an assessment after new evidence arrives, preserving the
 * original score, hard signals, and policy so the tier cannot drift
 * just because evidence was supplied.
 */
export function withCddEvidence(
  previous: CddAssessment,
  added: CddEvidence,
): CddAssessment {
  return assessCddTier(
    {
      riskScore: previous.riskScore,
      hardSignals: previous.hardSignals,
      evidence: {
        identityDocumentVerified:
          added.identityDocumentVerified ?? previous.evidence.identityDocumentVerified,
        proofOfAddressVerified:
          added.proofOfAddressVerified ?? previous.evidence.proofOfAddressVerified,
        sourceOfFundsConsistent:
          added.sourceOfFundsConsistent ?? previous.evidence.sourceOfFundsConsistent,
        sourceOfWealthDeclared:
          added.sourceOfWealthDeclared ?? previous.evidence.sourceOfWealthDeclared,
        seniorApprovalBy:
          added.seniorApprovalBy ?? previous.evidence.seniorApprovalBy ?? undefined,
      },
    },
    {
      version: previous.policyVersion,
      simplifiedMaxScore: previous.simplifiedMaxScore,
      enhancedMinScore: previous.enhancedMinScore,
    },
  );
}
