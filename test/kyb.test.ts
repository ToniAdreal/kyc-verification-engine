import { describe, expect, it } from "vitest";
import { KycEngine, type BusinessVerificationOutcome } from "../src/engine.js";
import {
  KybValidationError,
  aggregateOwnership,
  isValidRegistrationNumber,
  type BusinessApplicationInput,
} from "../src/kyb.js";
import { KYB_RISK_WEIGHTS, assessKybRisk } from "../src/risk.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";
import { verifyDecisionWebhook } from "../src/webhook.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const NOW = new Date(Date.UTC(2011, 0, 1));
const ANNA = "Anna Maria Eriksson";

function engine(): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET);
}

function approveAnna(eng: KycEngine): string {
  const out = eng.verify(
    { declaredName: ANNA, declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: LINE2 },
    NOW,
  );
  expect(out.case.state).toBe("APPROVED");
  return out.case.id;
}

/** Clean baseline: old company, valid registration, Anna 80% UBO verified. */
function cleanBusiness(annaCaseId: string): BusinessApplicationInput {
  return {
    companyName: "Eriksson Trading AB",
    registrationNumber: "UTO-2005-00123",
    incorporationDate: "2005-06-01",
    jurisdiction: "UTO",
    directors: [{ name: ANNA, kycCaseId: annaCaseId }],
    shareholders: [
      { kind: "person", name: ANNA, ownershipPercent: 80, kycCaseId: annaCaseId },
      { kind: "person", name: "Bob Lindqvist", ownershipPercent: 20 },
    ],
  };
}

function reasonCodes(out: BusinessVerificationOutcome): string[] {
  return out.risk.reasons.map((r) => r.code);
}

describe("UBO ownership aggregation", () => {
  it("identifies an indirect owner at exactly 25% through a holding company", () => {
    const owners = aggregateOwnership([
      {
        kind: "entity",
        name: "HoldCo BV",
        ownershipPercent: 50,
        shareholders: [
          { kind: "person", name: "Carol Danvers", ownershipPercent: 50 },
          { kind: "person", name: "Dave Smith", ownershipPercent: 50 },
        ],
      },
      { kind: "person", name: "Erin Jones", ownershipPercent: 50 },
    ]);
    const carol = owners.find((o) => o.name === "Carol Danvers")!;
    expect(carol.effectivePercent).toBe(25);
    expect(carol.isUbo).toBe(true);
    expect(carol.contributions).toEqual([{ via: ["HoldCo BV"], effectivePercent: 25 }]);
  });

  it("sums direct and indirect paths to exactly 25% and identifies the UBO", () => {
    const owners = aggregateOwnership([
      { kind: "person", name: "Carol Danvers", ownershipPercent: 10 },
      {
        kind: "entity",
        name: "HoldCo BV",
        ownershipPercent: 50,
        shareholders: [
          { kind: "person", name: "Carol Danvers", ownershipPercent: 30 },
          { kind: "person", name: "Dave Smith", ownershipPercent: 70 },
        ],
      },
      { kind: "person", name: "Erin Jones", ownershipPercent: 40 },
    ]);
    const carol = owners.find((o) => o.name === "Carol Danvers")!;
    expect(carol.effectivePercent).toBe(25);
    expect(carol.isUbo).toBe(true);
    expect(carol.contributions).toHaveLength(2);
  });

  it("does not identify an owner just below the threshold", () => {
    const owners = aggregateOwnership([
      { kind: "person", name: "Carol Danvers", ownershipPercent: 24.99 },
      { kind: "person", name: "Erin Jones", ownershipPercent: 75.01 },
    ]);
    expect(owners.find((o) => o.name === "Carol Danvers")!.isUbo).toBe(false);
    expect(owners.find((o) => o.name === "Erin Jones")!.isUbo).toBe(true);
  });

  it("aggregates repeated entries for the same person", () => {
    const owners = aggregateOwnership([
      { kind: "person", name: "Carol Danvers", ownershipPercent: 15 },
      { kind: "person", name: "carol danvers", ownershipPercent: 15 },
      { kind: "person", name: "Erin Jones", ownershipPercent: 70 },
    ]);
    const carol = owners.find((o) => o.effectivePercent === 30)!;
    expect(carol.isUbo).toBe(true);
    expect(owners).toHaveLength(2);
  });

  it("fails closed when the top-level table does not sum to 100%", () => {
    expect(() =>
      aggregateOwnership([
        { kind: "person", name: "Carol Danvers", ownershipPercent: 60 },
        { kind: "person", name: "Erin Jones", ownershipPercent: 30 },
      ]),
    ).toThrow(KybValidationError);
    expect(() =>
      aggregateOwnership([
        { kind: "person", name: "Carol Danvers", ownershipPercent: 60 },
        { kind: "person", name: "Erin Jones", ownershipPercent: 50 },
      ]),
    ).toThrow(/sum to 110%/);
  });

  it("fails closed when a nested entity table does not sum to 100%", () => {
    expect(() =>
      aggregateOwnership([
        {
          kind: "entity",
          name: "HoldCo BV",
          ownershipPercent: 100,
          shareholders: [{ kind: "person", name: "Carol Danvers", ownershipPercent: 90 }],
        },
      ]),
    ).toThrow(/HoldCo BV/);
  });

  it("fails closed on ambiguous UBO case linkage and empty tables", () => {
    expect(() =>
      aggregateOwnership([
        { kind: "person", name: "Carol Danvers", ownershipPercent: 50, kycCaseId: "case_1" },
        { kind: "person", name: "Carol Danvers", ownershipPercent: 50, kycCaseId: "case_2" },
      ]),
    ).toThrow(/multiple individual KYC cases/);
    expect(() => aggregateOwnership([])).toThrow(KybValidationError);
  });
});

describe("KYB business verification", () => {
  it("approves a clean business whose UBO has an approved individual case", () => {
    const eng = engine();
    const annaCase = approveAnna(eng);
    const out = eng.verifyBusiness(cleanBusiness(annaCase), NOW);
    expect(out.case.state).toBe("APPROVED");
    expect(out.risk).toEqual({ score: 0, band: "low", reasons: [] });
    expect(out.ubos).toHaveLength(1);
    expect(out.ubos[0]).toMatchObject({ name: ANNA, effectivePercent: 80, verified: true, kycState: "APPROVED" });
    expect(out.webhook.payload.event).toBe("kyc.approved");
    expect(verifyDecisionWebhook(SECRET, out.webhook.body, out.webhook.headers["x-kyc-signature"])).toBe(true);
    expect(eng.audit.verifyChain()).toBe(true);
    expect(eng.audit.replayState(out.case.id)).toBe("APPROVED");
    const types = eng.audit.forCase(out.case.id).map((e) => e.type);
    expect(types).toContain("kyb_business_checked");
    expect(types).toContain("kyb_ownership_aggregated");
    expect(types).toContain("kyb_screening_completed");
  });

  it("creates no case when the ownership table is rejected", () => {
    const eng = engine();
    const input = cleanBusiness("case_1");
    input.shareholders = [{ kind: "person", name: ANNA, ownershipPercent: 90 }];
    expect(() => eng.verifyBusiness(input, NOW)).toThrow(KybValidationError);
    expect(eng.cases.all()).toHaveLength(0);
  });

  it("routes a director watchlist hit to manual review", () => {
    const eng = engine();
    const annaCase = approveAnna(eng);
    const input = cleanBusiness(annaCase);
    input.directors = [{ name: "Viktor Petrov" }];
    const out = eng.verifyBusiness(input, NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(reasonCodes(out)).toEqual(["DIRECTOR_SCREENING_HIT"]);
    expect(out.risk.score).toBe(KYB_RISK_WEIGHTS.directorScreeningHit);
    expect(out.directorScreening[0].screening.hits[0].entryId).toBe("SMP-001");
    expect(out.webhook.payload.event).toBe("kyc.review_required");
  });

  it("blocks approval when a UBO has no individual KYC case", () => {
    const eng = engine();
    const input = cleanBusiness("case_1");
    input.shareholders = [
      { kind: "person", name: ANNA, ownershipPercent: 80 },
      { kind: "person", name: "Bob Lindqvist", ownershipPercent: 20 },
    ];
    const out = eng.verifyBusiness(input, NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(reasonCodes(out)).toEqual(["UBO_UNVERIFIED"]);
    expect(out.ubos[0]).toMatchObject({ verified: false, kycState: null, kycCaseId: null });
  });

  it("blocks approval when the UBO's individual case is not approved", () => {
    const eng = engine();
    // Anna's second application is a duplicate document -> MANUAL_REVIEW.
    approveAnna(eng);
    const dup = eng.verify(
      { declaredName: ANNA, declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: LINE2 },
      NOW,
    );
    expect(dup.case.state).toBe("MANUAL_REVIEW");
    const out = eng.verifyBusiness(cleanBusiness(dup.case.id), NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(reasonCodes(out)).toContain("UBO_UNVERIFIED");
    expect(out.ubos[0]).toMatchObject({ verified: false, kycState: "MANUAL_REVIEW" });
  });

  it("blocks approval when the linked case belongs to a different person", () => {
    const eng = engine();
    const annaCase = approveAnna(eng);
    const input = cleanBusiness(annaCase);
    input.shareholders = [
      { kind: "person", name: "Bob Lindqvist", ownershipPercent: 80, kycCaseId: annaCase },
      { kind: "person", name: ANNA, ownershipPercent: 20 },
    ];
    const out = eng.verifyBusiness(input, NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.ubos[0]).toMatchObject({ name: "Bob Lindqvist", verified: false, kycState: "APPROVED" });
  });

  it("rejects when a UBO both hits screening and is unverified", () => {
    const eng = engine();
    const input = cleanBusiness("case_1");
    input.shareholders = [
      { kind: "person", name: "Viktor Petrov", ownershipPercent: 80 },
      { kind: "person", name: "Bob Lindqvist", ownershipPercent: 20 },
    ];
    const out = eng.verifyBusiness(input, NOW);
    expect(out.case.state).toBe("REJECTED");
    expect(reasonCodes(out)).toEqual(["UBO_SCREENING_HIT", "UBO_UNVERIFIED"]);
    expect(out.risk.score).toBe(KYB_RISK_WEIGHTS.uboScreeningHit + KYB_RISK_WEIGHTS.uboUnverified);
  });

  it("flags a newly incorporated company, with the 180-day boundary exact", () => {
    const eng = engine();
    const annaCase = approveAnna(eng);
    const young = cleanBusiness(annaCase);
    young.incorporationDate = "2010-12-02"; // 30 days before NOW
    const outYoung = eng.verifyBusiness(young, NOW);
    expect(outYoung.companyAgeDays).toBe(30);
    expect(reasonCodes(outYoung)).toEqual(["COMPANY_TOO_NEW"]);
    expect(outYoung.risk.score).toBe(KYB_RISK_WEIGHTS.companyTooNew);
    expect(outYoung.case.state).toBe("APPROVED"); // 15 points alone stays low

    const boundary = cleanBusiness(annaCase);
    boundary.incorporationDate = "2010-07-05"; // exactly 180 days before NOW
    const outBoundary = eng.verifyBusiness(boundary, NOW);
    expect(outBoundary.companyAgeDays).toBe(180);
    expect(reasonCodes(outBoundary)).toEqual([]);
  });

  it("routes an invalid registration number to manual review", () => {
    const eng = engine();
    const annaCase = approveAnna(eng);
    const input = cleanBusiness(annaCase);
    input.registrationNumber = "!!bad";
    const out = eng.verifyBusiness(input, NOW);
    expect(out.registrationNumberValid).toBe(false);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(reasonCodes(out)).toEqual(["REGISTRATION_NUMBER_INVALID"]);
    expect(isValidRegistrationNumber("UTO-2005-00123")).toBe(true);
    expect(isValidRegistrationNumber("12345678")).toBe(true);
    expect(isValidRegistrationNumber("ABCDEFGH")).toBe(false); // no digit
    expect(isValidRegistrationNumber("A1")).toBe(false); // too short
  });

  it("routes a widely held company with no UBO to manual review", () => {
    const eng = engine();
    const annaCase = approveAnna(eng);
    const input = cleanBusiness(annaCase);
    input.shareholders = ["A One", "B Two", "C Three", "D Four", "E Five"].map((name) => ({
      kind: "person" as const,
      name,
      ownershipPercent: 20,
    }));
    const out = eng.verifyBusiness(input, NOW);
    expect(out.ubos).toHaveLength(0);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(reasonCodes(out)).toEqual(["NO_UBO_IDENTIFIED"]);
  });

  it("rejects malformed and future incorporation dates before creating a case", () => {
    const eng = engine();
    const bad = cleanBusiness("case_1");
    bad.incorporationDate = "2010-02-30";
    expect(() => eng.verifyBusiness(bad, NOW)).toThrow(KybValidationError);
    const future = cleanBusiness("case_1");
    future.incorporationDate = "2011-01-02";
    expect(() => eng.verifyBusiness(future, NOW)).toThrow(/in the future/);
    expect(eng.cases.all()).toHaveLength(0);
  });

  it("reason-code increments recompute exactly from the weights", () => {
    const risk = assessKybRisk({
      registrationNumberValid: false,
      companyTooNew: true,
      directorScreeningHit: true,
      uboScreeningHit: false,
      uboUnverified: true,
      noUboIdentified: false,
    });
    expect(risk.reasons).toEqual([
      { code: "REGISTRATION_NUMBER_INVALID", points: KYB_RISK_WEIGHTS.registrationNumberInvalid },
      { code: "COMPANY_TOO_NEW", points: KYB_RISK_WEIGHTS.companyTooNew },
      { code: "DIRECTOR_SCREENING_HIT", points: KYB_RISK_WEIGHTS.directorScreeningHit },
      { code: "UBO_UNVERIFIED", points: KYB_RISK_WEIGHTS.uboUnverified },
    ]);
    expect(risk.score).toBe(risk.reasons.reduce((s, r) => s + r.points, 0));
    expect(risk.score).toBe(40 + 15 + 30 + 30);
    expect(risk.band).toBe("high");

    // Engine-level: stacked signals sum to the recorded case risk.
    const eng = engine();
    const annaCase = approveAnna(eng);
    const input = cleanBusiness(annaCase);
    input.incorporationDate = "2010-12-02";
    input.directors = [{ name: "Viktor Petrov" }];
    const out = eng.verifyBusiness(input, NOW);
    expect(out.risk.score).toBe(KYB_RISK_WEIGHTS.companyTooNew + KYB_RISK_WEIGHTS.directorScreeningHit);
    expect(out.case.risk?.score).toBe(out.risk.score);
    expect(out.case.state).toBe("MANUAL_REVIEW");
  });
});
