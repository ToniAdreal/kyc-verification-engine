import { describe, expect, it } from "vitest";
import {
  CorrespondentBankingRegistry,
  CorrespondentError,
  type CorrespondentOnboardingInput,
} from "../src/correspondent.js";
import { AuditLog } from "../src/audit.js";

const t0 = new Date("2026-01-01T00:00:00Z");
const DAY = 24 * 60 * 60 * 1000;

const table = {
  version: "cb-2026-01",
  tiers: { DE: "standard", PA: "high", KP: "prohibited" } as const,
};

function clean(
  overrides: Partial<CorrespondentOnboardingInput> = {},
): CorrespondentOnboardingInput {
  return {
    relationshipId: "rel-1",
    respondentInstitutionId: "bank-de-1",
    respondentJurisdiction: "DE",
    respondentLicenseDeclared: true,
    questionnaire: {
      amlPolicyAttested: true,
      sanctionsScreeningAttested: true,
      isShellBank: false,
      providesServicesToShellBanks: false,
      nestedDownstreamClearing: false,
    },
    ...overrides,
  };
}

function registry() {
  return new CorrespondentBankingRegistry({ countryRiskTable: table });
}

describe("correspondent banking due diligence", () => {
  it("approves a clean respondent with no nesting and sets the review clock", () => {
    const reg = registry();
    const a = reg.onboard(clean(), t0);
    expect(a.status).toBe("approved");
    expect(a.score).toBe(0);
    expect(a.riskTier).toBe("standard");
    expect(a.reviewDueAt).toBe(new Date(t0.getTime() + 365 * DAY).toISOString());
    expect(reg.authorizeNewBusiness("rel-1", t0).decision).toBe("allow");
  });

  it("blocks undisclosed nesting observed in clearing, naming the institutions", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({ observedClearingInstitutionIds: ["bank-de-1", "shadow-2", "shadow-1"] }),
      t0,
    );
    expect(a.status).toBe("blocked");
    expect(a.reasonCodes).toContain("UNDISCLOSED_NESTING");
    expect(a.undisclosedNestedInstitutionIds).toEqual(["shadow-1", "shadow-2"]);
    const auth = reg.authorizeNewBusiness("rel-1", t0);
    expect(auth.decision).toBe("block");
    expect(auth.reasonCodes).toContain("ONBOARDING_BLOCKED");
  });

  it("declared nested institutions observed clearing are not undisclosed", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: {
          amlPolicyAttested: true,
          sanctionsScreeningAttested: true,
          isShellBank: false,
          providesServicesToShellBanks: false,
          nestedDownstreamClearing: true,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "down-1", jurisdiction: "DE", depth: 1, licenseDeclared: true },
        ],
        observedClearingInstitutionIds: ["down-1"],
      }),
      t0,
    );
    expect(a.status).toBe("approved");
    expect(a.nestedCount).toBe(1);
    expect(a.maxDepth).toBe(1);
    // 0 jurisdiction + 5 for one nested institution + 0 depth points.
    expect(a.score).toBe(5);
  });

  it("names every missing questionnaire field instead of passing silently", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({ questionnaire: { amlPolicyAttested: true } }),
      t0,
    );
    expect(a.status).toBe("blocked");
    expect(a.reasonCodes).toContain("QUESTIONNAIRE_INCOMPLETE");
    expect(a.missingQuestionnaireFields).toEqual([
      "sanctionsScreeningAttested",
      "isShellBank",
      "providesServicesToShellBanks",
      "nestedDownstreamClearing",
    ]);
  });

  it("requires nested-customer KYC attestation only when nesting exists", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: {
          amlPolicyAttested: true,
          sanctionsScreeningAttested: true,
          isShellBank: false,
          providesServicesToShellBanks: false,
          nestedDownstreamClearing: true,
        },
        declaredNested: [
          { institutionId: "down-1", jurisdiction: "DE", depth: 1, licenseDeclared: true },
        ],
      }),
      t0,
    );
    expect(a.status).toBe("blocked");
    expect(a.missingQuestionnaireFields).toEqual(["kycOnNestedCustomersAttested"]);
  });

  it("rejects a shell bank outright, and shell-bank services too", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: { ...clean().questionnaire, isShellBank: true },
      }),
      t0,
    );
    expect(a.status).toBe("rejected");
    expect(a.reasonCodes).toContain("SHELL_BANK");
    expect(reg.authorizeNewBusiness("rel-1", t0).reasonCodes).toContain(
      "RELATIONSHIP_REJECTED",
    );

    const reg2 = registry();
    const b = reg2.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          providesServicesToShellBanks: true,
        },
      }),
      t0,
    );
    expect(b.status).toBe("rejected");
    expect(b.reasonCodes).toContain("SHELL_BANK_SERVICES");
  });

  it("false attestations block by name, distinct from missing answers", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          amlPolicyAttested: false,
          sanctionsScreeningAttested: false,
        },
      }),
      t0,
    );
    expect(a.status).toBe("blocked");
    expect(a.reasonCodes).toContain("AML_POLICY_NOT_ATTESTED");
    expect(a.reasonCodes).toContain("SANCTIONS_SCREENING_NOT_ATTESTED");
    expect(a.missingQuestionnaireFields).toEqual([]);
  });

  it("denying nested clearing while listing nested institutions is inconsistent", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "down-1", jurisdiction: "DE", depth: 1, licenseDeclared: true },
        ],
      }),
      t0,
    );
    expect(a.status).toBe("blocked");
    expect(a.reasonCodes).toContain("NESTING_DECLARATION_INCONSISTENT");
  });

  it("depth exactly at the EDD threshold requires EDD evidence", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          nestedDownstreamClearing: true,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "down-1", jurisdiction: "DE", depth: 1, licenseDeclared: true },
          { institutionId: "down-2", jurisdiction: "DE", depth: 2, licenseDeclared: true },
        ],
      }),
      t0,
    );
    expect(a.status).toBe("edd_required");
    expect(a.reasonCodes).toContain("NESTING_DEPTH_EDD");
    // 0 + 2*5 nested + 15 for the level beyond the first.
    expect(a.score).toBe(25);
    expect(a.missingEddEvidence).toEqual([
      "senior_management_approval",
      "nested_clearing_verification",
      "enhanced_monitoring_plan",
    ]);
    expect(reg.authorizeNewBusiness("rel-1", t0).decision).toBe("block");
  });

  it("EDD evidence completes approval; partial evidence stays pending", () => {
    const reg = registry();
    reg.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          nestedDownstreamClearing: true,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "down-2", jurisdiction: "DE", depth: 2, licenseDeclared: true },
        ],
      }),
      t0,
    );
    const partial = reg.submitEddEvidence(
      "rel-1",
      ["senior_management_approval"],
      t0,
    );
    expect(partial.status).toBe("edd_required");
    expect(partial.missingEddEvidence).toEqual([
      "nested_clearing_verification",
      "enhanced_monitoring_plan",
    ]);
    const done = reg.submitEddEvidence(
      "rel-1",
      ["nested_clearing_verification", "enhanced_monitoring_plan"],
      t0,
    );
    expect(done.status).toBe("approved");
    expect(done.reviewDueAt).toBe(new Date(t0.getTime() + 365 * DAY).toISOString());
    expect(() => reg.submitEddEvidence("rel-1", ["bogus"], t0)).toThrowError(
      CorrespondentError,
    );
  });

  it("depth beyond the maximum blocks outright", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          nestedDownstreamClearing: true,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "deep-1", jurisdiction: "DE", depth: 4, licenseDeclared: true },
        ],
      }),
      t0,
    );
    expect(a.status).toBe("blocked");
    expect(a.reasonCodes).toContain("NESTING_DEPTH_EXCEEDED");
  });

  it("high-risk jurisdiction composes into the score and can force EDD", () => {
    const reg = registry();
    const a = reg.onboard(
      clean({
        respondentJurisdiction: "PA",
        questionnaire: {
          ...clean().questionnaire,
          nestedDownstreamClearing: true,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "down-1", jurisdiction: "PA", depth: 1, licenseDeclared: true },
          { institutionId: "down-2", jurisdiction: "PA", depth: 1, licenseDeclared: true },
          { institutionId: "down-3", jurisdiction: "PA", depth: 1, licenseDeclared: true },
          { institutionId: "down-4", jurisdiction: "PA", depth: 1, licenseDeclared: true },
        ],
      }),
      t0,
    );
    // High jurisdiction at residence weight 40 + 4*5 nested = 60,
    // exactly the EDD score threshold.
    expect(a.scoreBreakdown.jurisdictionPoints).toBe(40);
    expect(a.score).toBe(60);
    expect(a.riskTier).toBe("high");
    expect(a.status).toBe("edd_required");
    expect(a.reasonCodes).toContain("HIGH_RISK_SCORE_EDD");
  });

  it("unknown jurisdiction is charged fail-closed; prohibited rejects", () => {
    const reg = registry();
    const unknown = reg.onboard(clean({ respondentJurisdiction: "ZZ" }), t0);
    expect(unknown.jurisdictionTier).toBe("unknown");
    expect(unknown.score).toBe(30);
    expect(unknown.riskTier).toBe("elevated");

    const reg2 = registry();
    const prohibited = reg2.onboard(clean({ respondentJurisdiction: "KP" }), t0);
    expect(prohibited.status).toBe("rejected");
    expect(prohibited.reasonCodes).toContain("PROHIBITED_JURISDICTION");
  });

  it("undeclared licences block, respondent and nested alike", () => {
    const reg = registry();
    const a = reg.onboard(clean({ respondentLicenseDeclared: false }), t0);
    expect(a.status).toBe("blocked");
    expect(a.reasonCodes).toContain("RESPONDENT_LICENSE_NOT_DECLARED");

    const reg2 = registry();
    const b = reg2.onboard(
      clean({
        questionnaire: {
          ...clean().questionnaire,
          nestedDownstreamClearing: true,
          kycOnNestedCustomersAttested: true,
        },
        declaredNested: [
          { institutionId: "down-1", jurisdiction: "DE", depth: 1, licenseDeclared: false },
        ],
      }),
      t0,
    );
    expect(b.status).toBe("blocked");
    expect(b.reasonCodes).toContain("NESTED_LICENSE_NOT_DECLARED");
  });

  it("review overdue at the due instant restricts new business until review", () => {
    const reg = registry();
    reg.onboard(clean(), t0);
    const dueSoon = new Date(t0.getTime() + 340 * DAY);
    expect(reg.assess("rel-1", dueSoon).reviewDueSoon).toBe(true);
    expect(reg.authorizeNewBusiness("rel-1", dueSoon)).toMatchObject({
      decision: "allow",
      reasonCodes: ["REVIEW_DUE_SOON"],
    });
    const due = new Date(t0.getTime() + 365 * DAY);
    expect(reg.assess("rel-1", due).reviewOverdue).toBe(true);
    const blocked = reg.authorizeNewBusiness("rel-1", due);
    expect(blocked.decision).toBe("block");
    expect(blocked.reasonCodes).toEqual(["CORRESPONDENT_REVIEW_OVERDUE"]);

    const { relationshipId: _id, ...refreshed } = clean();
    const reviewed = reg.completePeriodicReview("rel-1", refreshed, due);
    expect(reviewed.status).toBe("approved");
    expect(reviewed.reviewOverdue).toBe(false);
    expect(reviewed.reviewDueAt).toBe(
      new Date(due.getTime() + 365 * DAY).toISOString(),
    );
    expect(reg.authorizeNewBusiness("rel-1", due).decision).toBe("allow");
  });

  it("periodic review that surfaces undisclosed nesting leaves approved", () => {
    const reg = registry();
    reg.onboard(clean(), t0);
    const { relationshipId: _id, ...refreshed } = clean({
      observedClearingInstitutionIds: ["shadow-9"],
    });
    const reviewed = reg.completePeriodicReview("rel-1", refreshed, t0);
    expect(reviewed.status).toBe("blocked");
    expect(reviewed.reasonCodes).toContain("UNDISCLOSED_NESTING");
    expect(reg.authorizeNewBusiness("rel-1", t0).decision).toBe("block");
  });

  it("re-onboarding identical facts is idempotent; different facts conflict", () => {
    const reg = registry();
    reg.onboard(clean(), t0);
    expect(reg.onboard(clean(), t0).status).toBe("approved");
    expect(() =>
      reg.onboard(clean({ respondentJurisdiction: "PA" }), t0),
    ).toThrowError(/different facts/);
  });

  it("malformed declarations fail closed", () => {
    const reg = registry();
    expect(() =>
      reg.onboard(
        clean({
          declaredNested: [
            { institutionId: "bank-de-1", jurisdiction: "DE", depth: 1, licenseDeclared: true },
          ],
        }),
        t0,
      ),
    ).toThrowError(CorrespondentError);
    expect(() =>
      reg.onboard(
        clean({
          declaredNested: [
            { institutionId: "down-1", jurisdiction: "DE", depth: 0, licenseDeclared: true },
          ],
        }),
        t0,
      ),
    ).toThrowError(CorrespondentError);
    expect(() => reg.assess("nope", t0)).toThrowError(CorrespondentError);
    expect(
      () => new CorrespondentBankingRegistry({ policy: { maxNestingDepth: 0 } }),
    ).toThrowError(CorrespondentError);
  });

  it("audits by hashed relationship id and reports portfolio state", () => {
    const audit = new AuditLog();
    const reg = new CorrespondentBankingRegistry({
      countryRiskTable: table,
      audit,
    });
    reg.onboard(clean(), t0);
    reg.onboard(
      clean({
        relationshipId: "rel-2",
        observedClearingInstitutionIds: ["shadow-1"],
      }),
      t0,
    );
    reg.authorizeNewBusiness("rel-2", t0);
    const types = audit.all.map((e) => e.type);
    expect(types).toContain("correspondent_onboarded");
    expect(types).toContain("correspondent_new_business_blocked");
    expect(audit.all.every((e) => !e.caseId.includes("rel-"))).toBe(true);
    expect(audit.verifyChain()).toBe(true);

    const report = reg.report(new Date(t0.getTime() + 365 * DAY));
    expect(report.relationships).toBe(2);
    expect(report.byStatus).toMatchObject({ approved: 1, blocked: 1 });
    expect(report.overdueReviews).toBe(1);
    expect(report.blockedNewBusinessAttempts).toBe(1);
  });
});
