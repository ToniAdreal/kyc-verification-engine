import { describe, expect, it } from "vitest";
import {
  assessCddTier,
  resolveCddPolicy,
  withCddEvidence,
  CDD_REQUIRED_EVIDENCE,
} from "../src/cdd.js";
import { KycEngine } from "../src/engine.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";

const NOW = new Date(Date.UTC(2011, 0, 1));
const APPLICANT = {
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
  mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
};

const FULL_EDD = {
  identityDocumentVerified: true,
  proofOfAddressVerified: true,
  sourceOfFundsConsistent: true,
  sourceOfWealthDeclared: true,
  seniorApprovalBy: "senior.reviewer",
};

function engine(opts: ConstructorParameters<typeof KycEngine>[2] = {}): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, "test-secret", opts);
}

/** High-severity adverse media in the lowest-weight category: 15 points. */
function adverseEngine(): KycEngine {
  return engine({
    cddPolicy: { version: "cdd-sample-1" },
    adverseMedia: [
      {
        id: "AM-CDD-1",
        name: "Anna Maria Eriksson",
        category: "other",
        severity: "high",
        source: "SAMPLE",
      },
    ],
  });
}

describe("CDD policy resolution", () => {
  it("defaults and records the version", () => {
    expect(resolveCddPolicy()).toEqual({
      version: "sample-v1",
      simplifiedMaxScore: 9,
      enhancedMinScore: 30,
    });
    expect(resolveCddPolicy({ version: " v2 " }).version).toBe("v2");
  });

  it("rejects unordered or malformed thresholds fail-closed", () => {
    expect(() => resolveCddPolicy({ simplifiedMaxScore: 30, enhancedMinScore: 30 })).toThrow(
      RangeError,
    );
    expect(() => resolveCddPolicy({ simplifiedMaxScore: -1 })).toThrow(RangeError);
    expect(() => resolveCddPolicy({ enhancedMinScore: Number.NaN })).toThrow(RangeError);
    expect(() => resolveCddPolicy({ version: " " })).toThrow(RangeError);
  });
});

describe("CDD tier determination", () => {
  it("pins the exact score boundaries", () => {
    const at = (riskScore: number) =>
      assessCddTier({ riskScore, evidence: FULL_EDD }).tier;
    expect(at(0)).toBe("simplified");
    expect(at(9)).toBe("simplified");
    expect(at(10)).toBe("standard");
    expect(at(29)).toBe("standard");
    expect(at(30)).toBe("enhanced");
    expect(at(100)).toBe("enhanced");
  });

  it("hard signals force enhanced at any score, each named", () => {
    for (const [signals, code] of [
      [{ pep: true }, "CDD_ENHANCED_PEP"],
      [{ highRiskJurisdiction: true }, "CDD_ENHANCED_HIGH_RISK_JURISDICTION"],
      [{ adverseMedia: true }, "CDD_ENHANCED_ADVERSE_MEDIA"],
    ] as const) {
      const a = assessCddTier({ riskScore: 0, hardSignals: signals, evidence: FULL_EDD });
      expect(a.tier).toBe("enhanced");
      expect(a.reasonCodes).toContain(code);
    }
  });

  it("a malformed score fails closed to enhanced, never simplified", () => {
    expect(assessCddTier({ riskScore: Number.NaN }).tier).toBe("enhanced");
    expect(assessCddTier({ riskScore: -5 }).tier).toBe("enhanced");
  });

  it("checklists widen by tier; simplified has no proof of address", () => {
    expect(CDD_REQUIRED_EVIDENCE.simplified).toEqual(["identity_document"]);
    expect(CDD_REQUIRED_EVIDENCE.standard).toContain("proof_of_address");
    expect(CDD_REQUIRED_EVIDENCE.enhanced).toContain("source_of_wealth");
    expect(CDD_REQUIRED_EVIDENCE.enhanced).toContain("senior_approval");
  });

  it("simplified missing proof of address is not missing evidence", () => {
    const a = assessCddTier({
      riskScore: 0,
      evidence: { identityDocumentVerified: true },
    });
    expect(a.tier).toBe("simplified");
    expect(a.missingEvidence).toEqual([]);
    expect(a.gateStatus).toBe("CDD_EVIDENCE_COMPLETE");
    expect(a.approvalBlocked).toBe(false);
  });

  it("enhanced with missing EDD evidence is blocked and named", () => {
    const a = assessCddTier({
      riskScore: 45,
      evidence: { identityDocumentVerified: true, proofOfAddressVerified: true },
    });
    expect(a.tier).toBe("enhanced");
    expect(a.gateStatus).toBe("EDD_EVIDENCE_REQUIRED");
    expect(a.approvalBlocked).toBe(true);
    expect(a.missingEvidence).toEqual([
      "source_of_funds",
      "source_of_wealth",
      "senior_approval",
    ]);
  });

  it("blank senior approver counts as absent; named approver satisfies", () => {
    const blank = assessCddTier({
      riskScore: 45,
      evidence: { ...FULL_EDD, seniorApprovalBy: "  " },
    });
    expect(blank.missingEvidence).toEqual(["senior_approval"]);
    const named = assessCddTier({ riskScore: 45, evidence: FULL_EDD });
    expect(named.gateStatus).toBe("EDD_EVIDENCE_SATISFIED");
    expect(named.approvalBlocked).toBe(false);
    expect(named.evidence.seniorApprovalBy).toBe("senior.reviewer");
  });

  it("standard gaps are named but not hard-gated", () => {
    const a = assessCddTier({
      riskScore: 15,
      evidence: { identityDocumentVerified: true },
    });
    expect(a.tier).toBe("standard");
    expect(a.missingEvidence).toEqual(["proof_of_address", "source_of_funds"]);
    expect(a.gateStatus).toBe("CDD_EVIDENCE_INCOMPLETE");
    expect(a.approvalBlocked).toBe(false);
  });

  it("withCddEvidence recomputes the gate without re-tiering", () => {
    const before = assessCddTier({
      riskScore: 0,
      hardSignals: { pep: true },
      evidence: { identityDocumentVerified: true },
    });
    const after = withCddEvidence(before, {
      proofOfAddressVerified: true,
      sourceOfFundsConsistent: true,
      sourceOfWealthDeclared: true,
      seniorApprovalBy: "senior.reviewer",
    });
    expect(after.tier).toBe("enhanced");
    expect(after.reasonCodes).toEqual(before.reasonCodes);
    expect(after.gateStatus).toBe("EDD_EVIDENCE_SATISFIED");
  });
});

describe("CDD tiering in the engine", () => {
  it("no policy configured means null verdict and unchanged approval", () => {
    const out = engine().verify(APPLICANT, NOW);
    expect(out.cdd).toBeNull();
    expect(out.case.cdd).toBeNull();
    expect(out.case.state).toBe("APPROVED");
    expect(out.webhook.payload.cddTier).toBeUndefined();
  });

  it("clean applicant tiers simplified and approves without proof of address", () => {
    const eng = engine({ cddPolicy: { version: "cdd-sample-1" } });
    const out = eng.verify(APPLICANT, NOW);
    expect(out.cdd?.tier).toBe("simplified");
    expect(out.cdd?.missingEvidence).toEqual([]);
    expect(out.case.state).toBe("APPROVED");
    expect(out.case.cdd?.policyVersion).toBe("cdd-sample-1");
    expect(out.webhook.payload.cddTier).toBe("simplified");
    expect(out.webhook.payload.reasonCodes).toContain("CDD_SIMPLIFIED_LOW_RISK");
    const audit = eng.audit.forCase(out.case.id);
    expect(audit.some((e) => e.type === "cdd_tier_determined")).toBe(true);
  });

  it("high-severity adverse media forces enhanced and parks the case at the EDD gate", () => {
    const eng = adverseEngine();
    const out = eng.verify(APPLICANT, NOW);
    expect(out.risk.band).toBe("low");
    expect(out.cdd?.tier).toBe("enhanced");
    expect(out.cdd?.reasonCodes).toContain("CDD_ENHANCED_ADVERSE_MEDIA");
    expect(out.cdd?.gateStatus).toBe("EDD_EVIDENCE_REQUIRED");
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.case.decisionReason).toContain("EDD_EVIDENCE_REQUIRED");
    expect(out.webhook.payload.event).toBe("kyc.review_required");
    expect(out.webhook.payload.cddGateStatus).toBe("EDD_EVIDENCE_REQUIRED");
  });

  it("partial EDD evidence keeps the gate blocked; completing it resumes to approval", () => {
    const eng = adverseEngine();
    const out = eng.verify(APPLICANT, NOW);
    const partial = eng.submitEddEvidence(
      out.case.id,
      { sourceOfWealthDeclared: true },
      NOW,
    );
    expect(partial.gateSatisfied).toBe(false);
    expect(partial.caseState).toBe("MANUAL_REVIEW");
    expect(partial.webhook).toBeNull();
    expect(partial.cdd.missingEvidence).toContain("senior_approval");

    const done = eng.submitEddEvidence(
      out.case.id,
      {
        proofOfAddressVerified: true,
        sourceOfFundsConsistent: true,
        seniorApprovalBy: "senior.reviewer",
      },
      NOW,
    );
    expect(done.gateSatisfied).toBe(true);
    expect(done.caseState).toBe("APPROVED");
    expect(done.webhook?.payload.event).toBe("kyc.approved");
    expect(done.webhook?.payload.cddGateStatus).toBe("EDD_EVIDENCE_SATISFIED");
    // Earlier partial evidence is retained, not reset.
    expect(done.cdd.evidence.sourceOfWealthDeclared).toBe(true);
  });

  it("EDD evidence supplied up front satisfies the gate without parking", () => {
    const eng = adverseEngine();
    const out = eng.verify(
      {
        ...APPLICANT,
        jurisdiction: "GB",
        proofOfAddress: {
          documentType: "utility-bill",
          issuedAt: "2010-12-15",
          holderName: "Anna Maria Eriksson",
          addressLine: "12 Sample Street",
          city: "London",
          postalCode: "SW1A 1AA",
          country: "GB",
          issuer: "Sample Energy",
        },
        sourceOfFunds: {
          category: "employment",
          amountMinor: 50_000_00,
          annualIncomeMinor: 100_000_00,
        },
        cddEvidence: {
          sourceOfWealthDeclared: true,
          seniorApprovalBy: "senior.reviewer",
        },
      },
      NOW,
    );
    expect(out.cdd?.tier).toBe("enhanced");
    expect(out.cdd?.gateStatus).toBe("EDD_EVIDENCE_SATISFIED");
    expect(out.case.state).toBe("APPROVED");
  });

  it("four-eyes approval cannot override a blocked EDD gate", () => {
    const eng = adverseEngine();
    const out = eng.verify(APPLICANT, NOW);
    expect(() =>
      eng.fourEyes.decideDirectly(out.case.id, "analyst.a", "APPROVED", "looks fine", NOW),
    ).toThrow(/EDD evidence missing/);
    eng.fourEyes.proposeDecision(out.case.id, "analyst.a", "APPROVED", "looks fine", NOW);
    expect(() => eng.fourEyes.confirmDecision(out.case.id, "analyst.b", NOW)).toThrow(
      /EDD evidence missing/,
    );
    expect(eng.cases.get(out.case.id).state).toBe("MANUAL_REVIEW");
  });

  it("submitEddEvidence refuses cases without an enhanced gate", () => {
    const eng = engine({ cddPolicy: {} });
    const out = eng.verify(APPLICANT, NOW);
    expect(() => eng.submitEddEvidence(out.case.id, FULL_EDD, NOW)).toThrow(
      /not enhanced/,
    );
    const plain = engine();
    const plainOut = plain.verify(APPLICANT, NOW);
    expect(() => plain.submitEddEvidence(plainOut.case.id, FULL_EDD, NOW)).toThrow(
      /no CDD assessment/,
    );
  });

  it("CDD verdict lands in the SAR evidence bundle", () => {
    const eng = adverseEngine();
    const out = eng.verify(APPLICANT, NOW);
    const bundle = eng.exportEvidenceBundle(out.case.id, {
      exportedBy: "analyst.a",
      now: NOW,
    });
    expect(bundle.cdd?.tier).toBe("enhanced");
    expect(bundle.cdd?.gateStatus).toBe("EDD_EVIDENCE_REQUIRED");
  });
});
