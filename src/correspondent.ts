/**
 * Correspondent-banking due diligence with nested downstream clearing.
 *
 * A respondent institution that clears through a correspondent account
 * may itself clear for downstream institutions ("nested" accounts):
 * the correspondent then carries AML risk for institutions it never
 * onboarded. This registry is the onboarding gate for that
 * relationship:
 *
 * - Declaration: the respondent declares its jurisdiction and licence,
 *   and lists every downstream institution that clears through it,
 *   each with its nesting depth (1 = direct downstream of the
 *   respondent). Clearing activity observed for an institution that is
 *   not on the declared list is `UNDISCLOSED_NESTING` and blocks
 *   onboarding — undisclosed nesting never passes silently. A
 *   questionnaire that denies nested clearing while the declared list
 *   is non-empty is a named inconsistency and also blocks.
 * - Questionnaire gate: caller-supplied due-diligence answers (AML
 *   policy attestation, sanctions-screening attestation, shell-bank
 *   declarations, nested-clearing declaration) are all required.
 *   Missing answers are named field by field; an affirmative
 *   shell-bank answer (the respondent is one, or services them) is a
 *   direct rejection, not a review item. Attestations answered
 *   "false" block by name, distinct from answers never given.
 * - Risk tiering: jurisdiction risk is composed from the country-risk
 *   module (respondent jurisdiction at the residence weight, unknown
 *   jurisdiction fail-closed, prohibited jurisdiction hard-rejected),
 *   plus pinned points per nested institution and per nesting level
 *   beyond the first. Depth at or beyond the EDD depth threshold
 *   (default 2, exact boundary included) or a high total score
 *   requires enhanced-due-diligence evidence before approval; depth
 *   beyond the configured maximum blocks outright.
 * - Periodic review: an approved relationship carries a review due
 *   date. At the due instant exactly the review is overdue and new
 *   business is restricted (`CORRESPONDENT_REVIEW_OVERDUE`) until a
 *   periodic review re-runs the questionnaire and nesting gates and
 *   resets the clock.
 *
 * Honest boundary: questionnaire fields are sample policy in the
 * spirit of industry correspondent-banking questionnaires, not the
 * Wolfsberg CBDDQ text. Licence and jurisdiction signals are caller
 * declarations; this module checks no regulator register and observes
 * no payment traffic — observed clearing institutions are supplied by
 * the caller. State is in-memory, like the other registries.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";
import {
  assessCountryRisk,
  resolveCountryRiskTable,
  type CountryRiskTable,
  type CountryRiskTableInput,
} from "./country-risk.js";

export interface NestedInstitution {
  institutionId: string;
  /** Caller-declared jurisdiction code of the downstream institution. */
  jurisdiction: string;
  /**
   * Nesting depth: 1 clears directly through the respondent, 2 clears
   * through a depth-1 institution, and so on.
   */
  depth: number;
  licenseDeclared: boolean;
}

export interface CorrespondentQuestionnaire {
  amlPolicyAttested?: boolean;
  sanctionsScreeningAttested?: boolean;
  /** Affirmative answer is a direct rejection. */
  isShellBank?: boolean;
  /** Affirmative answer is a direct rejection. */
  providesServicesToShellBanks?: boolean;
  /** Whether downstream institutions clear through the respondent. */
  nestedDownstreamClearing?: boolean;
  /** Required when nested clearing is declared or listed. */
  kycOnNestedCustomersAttested?: boolean;
}

export const REQUIRED_QUESTIONNAIRE_FIELDS: readonly (keyof CorrespondentQuestionnaire)[] = [
  "amlPolicyAttested",
  "sanctionsScreeningAttested",
  "isShellBank",
  "providesServicesToShellBanks",
  "nestedDownstreamClearing",
];

export interface CorrespondentPolicy {
  /** Depth beyond this blocks onboarding. Default 3. */
  maxNestingDepth?: number;
  /** Depth at or beyond this requires EDD evidence. Default 2. */
  eddDepthThreshold?: number;
  /** Total score at or beyond this requires EDD evidence. Default 60. */
  eddScoreThreshold?: number;
  /** Days from approval (or last review) to the next periodic review. */
  reviewPeriodDays?: number;
  /** Days before the due date a review is flagged due soon. */
  reviewDueSoonDays?: number;
}

export interface ResolvedCorrespondentPolicy {
  maxNestingDepth: number;
  eddDepthThreshold: number;
  eddScoreThreshold: number;
  reviewPeriodDays: number;
  reviewDueSoonDays: number;
}

export const DEFAULT_CORRESPONDENT_POLICY: ResolvedCorrespondentPolicy = {
  maxNestingDepth: 3,
  eddDepthThreshold: 2,
  eddScoreThreshold: 60,
  reviewPeriodDays: 365,
  reviewDueSoonDays: 30,
};

/** Pinned scoring: per nested institution, capped. */
export const NESTED_INSTITUTION_POINTS = 5;
export const NESTED_INSTITUTION_POINTS_CAP = 25;
/** Pinned scoring: per nesting level beyond the first, capped. */
export const NESTING_LEVEL_POINTS = 15;
export const NESTING_LEVEL_POINTS_CAP = 30;
export const CORRESPONDENT_SCORE_CAP = 100;

export const EDD_EVIDENCE_REQUIRED: readonly string[] = [
  "senior_management_approval",
  "nested_clearing_verification",
  "enhanced_monitoring_plan",
];

export type CorrespondentStatus =
  | "approved"
  | "edd_required"
  | "blocked"
  | "rejected";

export type CorrespondentRiskTier = "standard" | "elevated" | "high";

export type CorrespondentErrorCode =
  | "CORRESPONDENT_INVALID_POLICY"
  | "CORRESPONDENT_INVALID_RELATIONSHIP"
  | "CORRESPONDENT_RELATIONSHIP_NOT_FOUND"
  | "CORRESPONDENT_RELATIONSHIP_CONFLICT"
  | "CORRESPONDENT_INVALID_EVIDENCE"
  | "CORRESPONDENT_NOT_APPROVED";

export class CorrespondentError extends Error {
  readonly code: CorrespondentErrorCode;
  constructor(code: CorrespondentErrorCode, message: string) {
    super(message);
    this.name = "CorrespondentError";
    this.code = code;
  }
}

export function resolveCorrespondentPolicy(
  partial: CorrespondentPolicy = {},
): ResolvedCorrespondentPolicy {
  const policy: ResolvedCorrespondentPolicy = {
    ...DEFAULT_CORRESPONDENT_POLICY,
    ...partial,
  };
  const bad = (field: string, value: unknown, rule: string) => {
    throw new CorrespondentError(
      "CORRESPONDENT_INVALID_POLICY",
      `${field} must be ${rule}, got ${value}`,
    );
  };
  if (!Number.isInteger(policy.maxNestingDepth) || policy.maxNestingDepth < 1) {
    bad("maxNestingDepth", policy.maxNestingDepth, "an integer >= 1");
  }
  if (
    !Number.isInteger(policy.eddDepthThreshold) ||
    policy.eddDepthThreshold < 1 ||
    policy.eddDepthThreshold > policy.maxNestingDepth
  ) {
    bad("eddDepthThreshold", policy.eddDepthThreshold, "an integer in [1, maxNestingDepth]");
  }
  if (
    !Number.isFinite(policy.eddScoreThreshold) ||
    policy.eddScoreThreshold <= 0 ||
    policy.eddScoreThreshold > CORRESPONDENT_SCORE_CAP
  ) {
    bad("eddScoreThreshold", policy.eddScoreThreshold, `in (0, ${CORRESPONDENT_SCORE_CAP}]`);
  }
  if (
    !Number.isFinite(policy.reviewPeriodDays) ||
    policy.reviewPeriodDays <= 0 ||
    policy.reviewPeriodDays > 3650
  ) {
    bad("reviewPeriodDays", policy.reviewPeriodDays, "in (0, 3650]");
  }
  if (
    !Number.isFinite(policy.reviewDueSoonDays) ||
    policy.reviewDueSoonDays < 0 ||
    policy.reviewDueSoonDays > policy.reviewPeriodDays
  ) {
    bad("reviewDueSoonDays", policy.reviewDueSoonDays, "in [0, reviewPeriodDays]");
  }
  return policy;
}

export interface CorrespondentOnboardingInput {
  relationshipId: string;
  respondentInstitutionId: string;
  /** Caller-declared jurisdiction code of the respondent. */
  respondentJurisdiction: string;
  respondentLicenseDeclared: boolean;
  questionnaire: CorrespondentQuestionnaire;
  /** Every downstream institution declared to clear through the respondent. */
  declaredNested?: NestedInstitution[];
  /**
   * Institution ids the caller has observed clearing through this
   * relationship (e.g. from payment-message originators). Any id not
   * on the declared list is undisclosed nesting.
   */
  observedClearingInstitutionIds?: string[];
}

export interface CorrespondentAssessment {
  relationshipId: string;
  status: CorrespondentStatus;
  riskTier: CorrespondentRiskTier;
  /** Total risk score, capped at CORRESPONDENT_SCORE_CAP. */
  score: number;
  scoreBreakdown: {
    jurisdictionPoints: number;
    nestedInstitutionPoints: number;
    nestingLevelPoints: number;
  };
  jurisdictionTier: string;
  nestedCount: number;
  maxDepth: number;
  reasonCodes: string[];
  /** Questionnaire fields never answered, named. */
  missingQuestionnaireFields: string[];
  /** Observed clearing institutions absent from the declared list. */
  undisclosedNestedInstitutionIds: string[];
  /** EDD evidence still outstanding (empty unless edd_required). */
  missingEddEvidence: string[];
  /** Next periodic-review due instant; set once approved. */
  reviewDueAt?: string;
  reviewOverdue: boolean;
  reviewDueSoon: boolean;
}

export interface NewBusinessAuthorization {
  relationshipId: string;
  decision: "allow" | "block";
  status: CorrespondentStatus;
  reasonCodes: string[];
}

export interface CorrespondentReport {
  relationships: number;
  byStatus: Record<CorrespondentStatus, number>;
  overdueReviews: number;
  reviewsDueSoon: number;
  totalNestedInstitutions: number;
  maxDepthObserved: number;
  blockedNewBusinessAttempts: number;
}

interface RelationshipRecord {
  input: CorrespondentOnboardingInput;
  fingerprint: string;
  status: CorrespondentStatus;
  reasonCodes: string[];
  missingQuestionnaireFields: string[];
  undisclosedNestedInstitutionIds: string[];
  score: number;
  scoreBreakdown: CorrespondentAssessment["scoreBreakdown"];
  jurisdictionTier: string;
  nestedCount: number;
  maxDepth: number;
  eddEvidence: Set<string>;
  approvedAt?: Date;
  reviewDueAt?: Date;
}

const DAY_MS = 24 * 60 * 60 * 1000;

function hashId(id: string): string {
  return createHash("sha256").update(id).digest("hex").slice(0, 16);
}

function fingerprint(input: CorrespondentOnboardingInput): string {
  return createHash("sha256")
    .update(
      JSON.stringify({
        r: input.respondentInstitutionId,
        j: input.respondentJurisdiction,
        l: input.respondentLicenseDeclared,
        q: input.questionnaire,
        n: [...(input.declaredNested ?? [])].sort((a, b) =>
          a.institutionId.localeCompare(b.institutionId),
        ),
        o: [...(input.observedClearingInstitutionIds ?? [])].sort(),
      }),
    )
    .digest("hex");
}

export class CorrespondentBankingRegistry {
  private readonly policy: ResolvedCorrespondentPolicy;
  private readonly audit?: AuditLog;
  private readonly countryRiskTable?: CountryRiskTable;
  private readonly relationships = new Map<string, RelationshipRecord>();
  private blockedNewBusinessAttempts = 0;

  constructor(
    options: {
      policy?: CorrespondentPolicy;
      audit?: AuditLog;
      countryRiskTable?: CountryRiskTableInput;
    } = {},
  ) {
    this.policy = resolveCorrespondentPolicy(options.policy ?? {});
    this.audit = options.audit;
    this.countryRiskTable = options.countryRiskTable
      ? resolveCountryRiskTable(options.countryRiskTable)
      : undefined;
  }

  onboard(
    input: CorrespondentOnboardingInput,
    now = new Date(),
  ): CorrespondentAssessment {
    this.validateInput(input);
    const fp = fingerprint(input);
    const existing = this.relationships.get(input.relationshipId);
    if (existing) {
      if (existing.fingerprint === fp) return this.assess(input.relationshipId, now);
      throw new CorrespondentError(
        "CORRESPONDENT_RELATIONSHIP_CONFLICT",
        `relationship ${input.relationshipId} already onboarded on different facts`,
      );
    }
    const record = this.evaluate(input, new Set());
    if (record.status === "approved") this.markApproved(record, now);
    this.relationships.set(input.relationshipId, record);
    this.audit?.append(
      hashId(input.relationshipId),
      "correspondent_onboarded",
      {
        status: record.status,
        score: record.score,
        nestedCount: record.nestedCount,
        maxDepth: record.maxDepth,
        reasonCodes: record.reasonCodes,
      },
      now,
    );
    return this.assess(input.relationshipId, now);
  }

  submitEddEvidence(
    relationshipId: string,
    evidence: string[],
    now = new Date(),
  ): CorrespondentAssessment {
    const record = this.mustFind(relationshipId);
    if (!Array.isArray(evidence)) {
      throw new CorrespondentError(
        "CORRESPONDENT_INVALID_EVIDENCE",
        "evidence must be an array of evidence codes",
      );
    }
    for (const item of evidence) {
      if (!EDD_EVIDENCE_REQUIRED.includes(item)) {
        throw new CorrespondentError(
          "CORRESPONDENT_INVALID_EVIDENCE",
          `unknown EDD evidence code: ${item}`,
        );
      }
    }
    if (record.status !== "edd_required") {
      throw new CorrespondentError(
        "CORRESPONDENT_NOT_APPROVED",
        `relationship ${relationshipId} is ${record.status}, not edd_required`,
      );
    }
    for (const item of evidence) record.eddEvidence.add(item);
    const missing = EDD_EVIDENCE_REQUIRED.filter((e) => !record.eddEvidence.has(e));
    if (missing.length === 0) {
      record.status = "approved";
      record.reasonCodes = record.reasonCodes.filter(
        (c) => c !== "EDD_EVIDENCE_PENDING",
      );
      this.markApproved(record, now);
    }
    this.audit?.append(
      hashId(relationshipId),
      "correspondent_edd_evidence",
      { status: record.status, missingEvidence: missing },
      now,
    );
    return this.assess(relationshipId, now);
  }

  authorizeNewBusiness(
    relationshipId: string,
    now = new Date(),
  ): NewBusinessAuthorization {
    const record = this.mustFind(relationshipId);
    const assessment = this.assess(relationshipId, now);
    let decision: "allow" | "block" = "allow";
    let reasonCodes: string[] = [];
    if (record.status === "rejected") {
      decision = "block";
      reasonCodes = ["RELATIONSHIP_REJECTED", ...record.reasonCodes];
    } else if (record.status === "blocked") {
      decision = "block";
      reasonCodes = ["ONBOARDING_BLOCKED", ...record.reasonCodes];
    } else if (record.status === "edd_required") {
      decision = "block";
      reasonCodes = ["EDD_EVIDENCE_PENDING"];
    } else if (assessment.reviewOverdue) {
      decision = "block";
      reasonCodes = ["CORRESPONDENT_REVIEW_OVERDUE"];
    } else if (assessment.reviewDueSoon) {
      reasonCodes = ["REVIEW_DUE_SOON"];
    }
    if (decision === "block") {
      this.blockedNewBusinessAttempts += 1;
      this.audit?.append(
        hashId(relationshipId),
        "correspondent_new_business_blocked",
        { status: record.status, reasonCodes },
        now,
      );
    }
    return { relationshipId, decision, status: record.status, reasonCodes };
  }

  /**
   * Periodic review of an approved relationship: re-runs the
   * questionnaire and nesting gates on the refreshed declaration.
   * Passing resets the review clock; a shell-bank answer or
   * undisclosed nesting moves the relationship out of approved.
   */
  completePeriodicReview(
    relationshipId: string,
    refreshed: Omit<CorrespondentOnboardingInput, "relationshipId">,
    now = new Date(),
  ): CorrespondentAssessment {
    const record = this.mustFind(relationshipId);
    if (record.status !== "approved") {
      throw new CorrespondentError(
        "CORRESPONDENT_NOT_APPROVED",
        `relationship ${relationshipId} is ${record.status}; periodic review applies to approved relationships`,
      );
    }
    const input: CorrespondentOnboardingInput = { relationshipId, ...refreshed };
    this.validateInput(input);
    const next = this.evaluate(input, record.eddEvidence);
    next.eddEvidence = record.eddEvidence;
    if (next.status === "approved") this.markApproved(next, now);
    this.relationships.set(relationshipId, next);
    this.audit?.append(
      hashId(relationshipId),
      "correspondent_periodic_review",
      { status: next.status, score: next.score, reasonCodes: next.reasonCodes },
      now,
    );
    return this.assess(relationshipId, now);
  }

  assess(relationshipId: string, now = new Date()): CorrespondentAssessment {
    const record = this.mustFind(relationshipId);
    const reviewOverdue =
      record.status === "approved" &&
      record.reviewDueAt !== undefined &&
      now.getTime() >= record.reviewDueAt.getTime();
    const reviewDueSoon =
      record.status === "approved" &&
      !reviewOverdue &&
      record.reviewDueAt !== undefined &&
      record.reviewDueAt.getTime() - now.getTime() <=
        this.policy.reviewDueSoonDays * DAY_MS;
    return {
      relationshipId,
      status: record.status,
      riskTier:
        record.score >= this.policy.eddScoreThreshold
          ? "high"
          : record.score >= 30
            ? "elevated"
            : "standard",
      score: record.score,
      scoreBreakdown: record.scoreBreakdown,
      jurisdictionTier: record.jurisdictionTier,
      nestedCount: record.nestedCount,
      maxDepth: record.maxDepth,
      reasonCodes: [
        ...record.reasonCodes,
        ...(reviewOverdue ? ["CORRESPONDENT_REVIEW_OVERDUE"] : []),
        ...(reviewDueSoon ? ["REVIEW_DUE_SOON"] : []),
      ],
      missingQuestionnaireFields: record.missingQuestionnaireFields,
      undisclosedNestedInstitutionIds: record.undisclosedNestedInstitutionIds,
      missingEddEvidence:
        record.status === "edd_required"
          ? EDD_EVIDENCE_REQUIRED.filter((e) => !record.eddEvidence.has(e))
          : [],
      reviewDueAt: record.reviewDueAt?.toISOString(),
      reviewOverdue,
      reviewDueSoon,
    };
  }

  report(now = new Date()): CorrespondentReport {
    const byStatus: Record<CorrespondentStatus, number> = {
      approved: 0,
      edd_required: 0,
      blocked: 0,
      rejected: 0,
    };
    let overdueReviews = 0;
    let reviewsDueSoon = 0;
    let totalNestedInstitutions = 0;
    let maxDepthObserved = 0;
    for (const [id, record] of this.relationships) {
      byStatus[record.status] += 1;
      totalNestedInstitutions += record.nestedCount;
      maxDepthObserved = Math.max(maxDepthObserved, record.maxDepth);
      const assessment = this.assess(id, now);
      if (assessment.reviewOverdue) overdueReviews += 1;
      if (assessment.reviewDueSoon) reviewsDueSoon += 1;
    }
    return {
      relationships: this.relationships.size,
      byStatus,
      overdueReviews,
      reviewsDueSoon,
      totalNestedInstitutions,
      maxDepthObserved,
      blockedNewBusinessAttempts: this.blockedNewBusinessAttempts,
    };
  }

  private markApproved(record: RelationshipRecord, now: Date): void {
    record.approvedAt = now;
    record.reviewDueAt = new Date(
      now.getTime() + this.policy.reviewPeriodDays * DAY_MS,
    );
  }

  private mustFind(relationshipId: string): RelationshipRecord {
    const record = this.relationships.get(relationshipId);
    if (!record) {
      throw new CorrespondentError(
        "CORRESPONDENT_RELATIONSHIP_NOT_FOUND",
        `relationship ${relationshipId} not found`,
      );
    }
    return record;
  }

  private validateInput(input: CorrespondentOnboardingInput): void {
    const invalid = (message: string) => {
      throw new CorrespondentError("CORRESPONDENT_INVALID_RELATIONSHIP", message);
    };
    if (!input || typeof input !== "object") invalid("onboarding input is required");
    if (!input.relationshipId || typeof input.relationshipId !== "string") {
      invalid("relationshipId is required");
    }
    if (!input.respondentInstitutionId || typeof input.respondentInstitutionId !== "string") {
      invalid("respondentInstitutionId is required");
    }
    if (typeof input.respondentJurisdiction !== "string" || !input.respondentJurisdiction) {
      invalid("respondentJurisdiction is required");
    }
    if (typeof input.respondentLicenseDeclared !== "boolean") {
      invalid("respondentLicenseDeclared must be a boolean");
    }
    if (!input.questionnaire || typeof input.questionnaire !== "object") {
      invalid("questionnaire is required");
    }
    for (const [field, value] of Object.entries(input.questionnaire)) {
      if (value !== undefined && typeof value !== "boolean") {
        invalid(`questionnaire.${field} must be a boolean when answered`);
      }
    }
    const seen = new Set<string>();
    for (const nested of input.declaredNested ?? []) {
      if (!nested.institutionId || typeof nested.institutionId !== "string") {
        invalid("every nested institution needs an institutionId");
      }
      if (nested.institutionId === input.respondentInstitutionId) {
        invalid("respondent cannot be its own nested institution");
      }
      if (seen.has(nested.institutionId)) {
        invalid(`nested institution ${nested.institutionId} declared more than once`);
      }
      seen.add(nested.institutionId);
      if (!Number.isInteger(nested.depth) || nested.depth < 1) {
        invalid(`nested institution ${nested.institutionId} depth must be an integer >= 1`);
      }
      if (typeof nested.licenseDeclared !== "boolean") {
        invalid(`nested institution ${nested.institutionId} licenseDeclared must be a boolean`);
      }
      if (typeof nested.jurisdiction !== "string" || !nested.jurisdiction) {
        invalid(`nested institution ${nested.institutionId} jurisdiction is required`);
      }
    }
    for (const observed of input.observedClearingInstitutionIds ?? []) {
      if (!observed || typeof observed !== "string") {
        invalid("observedClearingInstitutionIds must be non-empty strings");
      }
    }
  }

  private evaluate(
    input: CorrespondentOnboardingInput,
    eddEvidence: Set<string>,
  ): RelationshipRecord {
    const declared = input.declaredNested ?? [];
    const declaredIds = new Set(declared.map((n) => n.institutionId));
    const undisclosed = [
      ...new Set(
        (input.observedClearingInstitutionIds ?? []).filter(
          (id) => id !== input.respondentInstitutionId && !declaredIds.has(id),
        ),
      ),
    ].sort();
    const nestedCount = declared.length;
    const maxDepth = declared.reduce((max, n) => Math.max(max, n.depth), 0);

    const q = input.questionnaire;
    const required: (keyof CorrespondentQuestionnaire)[] = [
      ...REQUIRED_QUESTIONNAIRE_FIELDS,
    ];
    if (q.nestedDownstreamClearing === true || nestedCount > 0) {
      required.push("kycOnNestedCustomersAttested");
    }
    const missingQuestionnaireFields = required.filter((f) => q[f] === undefined);

    // Jurisdiction risk composed from country-risk; without a caller
    // table the jurisdiction is unknown and charged fail-closed.
    let jurisdictionPoints: number;
    let jurisdictionTier: string;
    let prohibited = false;
    if (this.countryRiskTable) {
      const assessment = assessCountryRisk(
        { residenceCountry: input.respondentJurisdiction },
        this.countryRiskTable,
      );
      jurisdictionPoints = assessment.points;
      jurisdictionTier = assessment.evaluations[0]?.tier ?? "unknown";
      prohibited = assessment.hardReject;
    } else {
      jurisdictionPoints = 30;
      jurisdictionTier = "unknown";
    }
    const nestedInstitutionPoints = Math.min(
      nestedCount * NESTED_INSTITUTION_POINTS,
      NESTED_INSTITUTION_POINTS_CAP,
    );
    const nestingLevelPoints =
      maxDepth <= 1
        ? 0
        : Math.min((maxDepth - 1) * NESTING_LEVEL_POINTS, NESTING_LEVEL_POINTS_CAP);
    const score = Math.min(
      jurisdictionPoints + nestedInstitutionPoints + nestingLevelPoints,
      CORRESPONDENT_SCORE_CAP,
    );

    const reasonCodes: string[] = [];
    let status: CorrespondentStatus = "approved";

    if (q.isShellBank === true) reasonCodes.push("SHELL_BANK");
    if (q.providesServicesToShellBanks === true) {
      reasonCodes.push("SHELL_BANK_SERVICES");
    }
    if (prohibited) reasonCodes.push("PROHIBITED_JURISDICTION");
    if (reasonCodes.length > 0) {
      status = "rejected";
    } else {
      if (!input.respondentLicenseDeclared) {
        reasonCodes.push("RESPONDENT_LICENSE_NOT_DECLARED");
      }
      if (declared.some((n) => !n.licenseDeclared)) {
        reasonCodes.push("NESTED_LICENSE_NOT_DECLARED");
      }
      if (missingQuestionnaireFields.length > 0) {
        reasonCodes.push("QUESTIONNAIRE_INCOMPLETE");
      }
      if (q.amlPolicyAttested === false) reasonCodes.push("AML_POLICY_NOT_ATTESTED");
      if (q.sanctionsScreeningAttested === false) {
        reasonCodes.push("SANCTIONS_SCREENING_NOT_ATTESTED");
      }
      if (q.kycOnNestedCustomersAttested === false && nestedCount > 0) {
        reasonCodes.push("NESTED_KYC_NOT_ATTESTED");
      }
      if (q.nestedDownstreamClearing === false && nestedCount > 0) {
        reasonCodes.push("NESTING_DECLARATION_INCONSISTENT");
      }
      if (undisclosed.length > 0) reasonCodes.push("UNDISCLOSED_NESTING");
      if (maxDepth > this.policy.maxNestingDepth) {
        reasonCodes.push("NESTING_DEPTH_EXCEEDED");
      }
      if (reasonCodes.length > 0) {
        status = "blocked";
      } else if (
        maxDepth >= this.policy.eddDepthThreshold ||
        score >= this.policy.eddScoreThreshold
      ) {
        const missingEvidence = EDD_EVIDENCE_REQUIRED.filter(
          (e) => !eddEvidence.has(e),
        );
        if (missingEvidence.length > 0) {
          status = "edd_required";
          reasonCodes.push("EDD_EVIDENCE_PENDING");
          if (maxDepth >= this.policy.eddDepthThreshold) {
            reasonCodes.push("NESTING_DEPTH_EDD");
          }
          if (score >= this.policy.eddScoreThreshold) {
            reasonCodes.push("HIGH_RISK_SCORE_EDD");
          }
        }
      }
    }

    return {
      input,
      fingerprint: fingerprint(input),
      status,
      reasonCodes,
      missingQuestionnaireFields,
      undisclosedNestedInstitutionIds: undisclosed,
      score,
      scoreBreakdown: {
        jurisdictionPoints,
        nestedInstitutionPoints,
        nestingLevelPoints,
      },
      jurisdictionTier,
      nestedCount,
      maxDepth,
      eddEvidence: new Set(eddEvidence),
    };
  }
}
