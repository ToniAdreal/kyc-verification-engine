import { describe, expect, it } from "vitest";
import {
  DEFAULT_AGE_GATE_POLICY,
  capRefreshDueAt,
  evaluateDocumentEligibility,
  evaluateMrzEligibility,
  resolveAgeGatePolicy,
} from "../src/eligibility.js";
import { KycEngine } from "../src/engine.js";
import { computeCheckDigit } from "../src/mrz.js";
import { assessRisk } from "../src/risk.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";

const NOW = new Date(Date.UTC(2011, 0, 1));
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const ANNA = {
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: LINE1,
  mrzLine2: LINE2,
};

/** Build a check-digit-valid TD3 line 2 for a given DOB/expiry (YYMMDD). */
function line2For(dob: string, expiry: string): string {
  const doc = "L898902C3";
  const personal = "ZE184226B<<<<<";
  const body =
    doc + computeCheckDigit(doc) + "UTO" + dob + computeCheckDigit(dob) + "F" +
    expiry + computeCheckDigit(expiry) + personal + computeCheckDigit(personal);
  const composite = body.slice(0, 10) + body.slice(13, 20) + body.slice(21, 28) + body.slice(28, 43);
  const line = body + computeCheckDigit(composite);
  expect(line).toHaveLength(44);
  return line;
}

function engine(ageGatePolicy?: Parameters<typeof resolveAgeGatePolicy>[0]): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, "test-secret", { ageGatePolicy });
}

describe("age-gate policy resolution", () => {
  it("defaults to 18 with a 90-day warning window and normalizes overrides", () => {
    expect(resolveAgeGatePolicy()).toEqual(DEFAULT_AGE_GATE_POLICY);
    const policy = resolveAgeGatePolicy({
      jurisdictionMinimumAgeYears: { " us ": 21, JP: 20 },
      expiringSoonDays: 30,
    });
    expect(policy.jurisdictionMinimumAgeYears).toEqual({ US: 21, JP: 20 });
    expect(policy.defaultMinimumAgeYears).toBe(18);
    expect(policy.expiringSoonDays).toBe(30);
  });

  it("fails closed on invalid ages, windows, and colliding jurisdiction keys", () => {
    expect(() => resolveAgeGatePolicy({ defaultMinimumAgeYears: 17.5 })).toThrow(RangeError);
    expect(() => resolveAgeGatePolicy({ defaultMinimumAgeYears: 131 })).toThrow(RangeError);
    expect(() => resolveAgeGatePolicy({ expiringSoonDays: -1 })).toThrow(RangeError);
    expect(() =>
      resolveAgeGatePolicy({ jurisdictionMinimumAgeYears: { US: 21, "us ": 18 } }),
    ).toThrow(/more than once/);
    expect(() => resolveAgeGatePolicy({ jurisdictionMinimumAgeYears: { " ": 18 } })).toThrow(
      RangeError,
    );
    expect(() => engine({ defaultMinimumAgeYears: -1 })).toThrow(RangeError);
  });
});

describe("age gate", () => {
  const base = { documentExpiryDate: "2030-01-01", now: NOW };

  it("passes exactly on the minimum-age birthday and fails the day before", () => {
    const exact = evaluateDocumentEligibility({ ...base, dateOfBirth: "1993-01-01" });
    expect(exact.ageYears).toBe(18);
    expect(exact.ageGate).toBe("pass");
    expect(exact.eligible).toBe(true);

    const dayBefore = evaluateDocumentEligibility({
      ...base,
      dateOfBirth: "1993-01-02",
    });
    expect(dayBefore.ageYears).toBe(17);
    expect(dayBefore.ageGate).toBe("underage");
    expect(dayBefore.eligible).toBe(false);
    expect(dayBefore.reasonCodes).toContain("UNDERAGE");
  });

  it("pins leap-day birthdays to 1 March in non-leap years", () => {
    const dob = "2004-02-29";
    const feb28 = evaluateDocumentEligibility({
      dateOfBirth: dob,
      documentExpiryDate: "2030-01-01",
      now: new Date(Date.UTC(2022, 1, 28)),
    });
    expect(feb28.ageYears).toBe(17);
    expect(feb28.ageGate).toBe("underage");
    const mar1 = evaluateDocumentEligibility({
      dateOfBirth: dob,
      documentExpiryDate: "2030-01-01",
      now: new Date(Date.UTC(2022, 2, 1)),
    });
    expect(mar1.ageYears).toBe(18);
    expect(mar1.ageGate).toBe("pass");
    const leapDay = evaluateDocumentEligibility({
      dateOfBirth: dob,
      documentExpiryDate: "2030-01-01",
      now: new Date(Date.UTC(2024, 1, 29)),
    });
    expect(leapDay.ageYears).toBe(20);
  });

  it("applies jurisdiction overrides and fails closed to the default when unknown", () => {
    const policy = { jurisdictionMinimumAgeYears: { US: 21 } };
    const twenty = { ...base, dateOfBirth: "1990-06-01", policy }; // age 20 at NOW

    const us = evaluateDocumentEligibility({ ...twenty, jurisdiction: "us" });
    expect(us.minimumAgeYears).toBe(21);
    expect(us.minimumAgeSource).toBe("jurisdiction");
    expect(us.ageGate).toBe("underage");

    const unknown = evaluateDocumentEligibility({ ...twenty, jurisdiction: "ZZ" });
    expect(unknown.minimumAgeYears).toBe(18);
    expect(unknown.minimumAgeSource).toBe("unknown_jurisdiction_default");
    expect(unknown.ageGate).toBe("pass");
    expect(unknown.reasonCodes).toContain("UNKNOWN_JURISDICTION_DEFAULT_APPLIED");

    const none = evaluateDocumentEligibility(twenty);
    expect(none.jurisdiction).toBeNull();
    expect(none.minimumAgeSource).toBe("default");
    expect(none.reasonCodes).not.toContain("UNKNOWN_JURISDICTION_DEFAULT_APPLIED");
  });

  it("names a future date of birth instead of passing the gate", () => {
    const v = evaluateDocumentEligibility({ ...base, dateOfBirth: "2012-01-01" });
    expect(v.ageGate).toBe("underage");
    expect(v.eligible).toBe(false);
    expect(v.reasonCodes).toContain("DATE_OF_BIRTH_IN_FUTURE");
    expect(v.reasonCodes).toContain("UNDERAGE");
  });
});

describe("document expiry gate", () => {
  const adult = { dateOfBirth: "1974-08-12", now: NOW };

  it("is valid through the printed expiry date and expired the day after", () => {
    const onDay = evaluateDocumentEligibility({
      ...adult,
      documentExpiryDate: "2011-01-01",
    });
    expect(onDay.daysToExpiry).toBe(0);
    expect(onDay.documentStatus).toBe("expiring_soon");
    expect(onDay.eligible).toBe(true);
    expect(onDay.documentValidThrough).toBe("2011-01-02T00:00:00.000Z");

    const dayAfter = evaluateDocumentEligibility({
      dateOfBirth: adult.dateOfBirth,
      documentExpiryDate: "2011-01-01",
      now: new Date(Date.UTC(2011, 0, 2)),
    });
    expect(dayAfter.daysToExpiry).toBe(-1);
    expect(dayAfter.documentStatus).toBe("expired");
    expect(dayAfter.eligible).toBe(false);
    expect(dayAfter.reasonCodes).toContain("DOCUMENT_EXPIRED");
  });

  it("warns at exactly the warning-window boundary and not one day beyond", () => {
    const at90 = evaluateDocumentEligibility({ ...adult, documentExpiryDate: "2011-04-01" });
    expect(at90.daysToExpiry).toBe(90);
    expect(at90.documentStatus).toBe("expiring_soon");
    expect(at90.reasonCodes).toContain("DOCUMENT_EXPIRING_SOON");

    const at91 = evaluateDocumentEligibility({ ...adult, documentExpiryDate: "2011-04-02" });
    expect(at91.daysToExpiry).toBe(91);
    expect(at91.documentStatus).toBe("valid");
    expect(at91.reasonCodes).toEqual([]);

    const custom = evaluateDocumentEligibility({
      ...adult,
      documentExpiryDate: "2011-01-31",
      policy: { expiringSoonDays: 30 },
    });
    expect(custom.daysToExpiry).toBe(30);
    expect(custom.documentStatus).toBe("expiring_soon");
  });

  it("rejects impossible calendar dates fail-closed, including in the MRZ", () => {
    expect(() =>
      evaluateDocumentEligibility({ ...adult, documentExpiryDate: "2011-02-30" }),
    ).toThrow(RangeError);
    expect(() =>
      evaluateMrzEligibility({ dateOfBirth: "740230", expiryDate: "120415" }, { now: NOW }),
    ).toThrow(/not a real calendar date/);
  });

  it("caps the refresh-due instant at document validity when earlier", () => {
    const tier = new Date(Date.UTC(2014, 0, 1));
    const capped = capRefreshDueAt(tier, "2012-04-16T00:00:00.000Z");
    expect(capped.cappedByDocument).toBe(true);
    expect(capped.refreshDueAt.toISOString()).toBe("2012-04-16T00:00:00.000Z");

    const uncapped = capRefreshDueAt(new Date(Date.UTC(2012, 0, 1)), "2012-04-16T00:00:00.000Z");
    expect(uncapped.cappedByDocument).toBe(false);
    expect(uncapped.refreshDueAt.toISOString()).toBe("2012-01-01T00:00:00.000Z");

    expect(capRefreshDueAt(tier, null)).toEqual({ refreshDueAt: tier, cappedByDocument: false });
  });
});

describe("risk scoring integration", () => {
  const CLEAN = {
    documentValid: true,
    documentExpired: false,
    daysToExpiry: 400,
    screeningScore: 0,
    ageYears: 30,
    nameConsistency: 1,
    dobConsistent: true,
  };

  it("scores underage against the jurisdiction minimum, not a hardcoded 18", () => {
    expect(assessRisk({ ...CLEAN, ageYears: 20 }).reasons).toEqual([]);
    const r = assessRisk({ ...CLEAN, ageYears: 20, minimumAgeYears: 21 });
    expect(r.reasons).toEqual([{ code: "UNDERAGE", points: 40 }]);
  });

  it("fires expiry-soon at the configured window boundary and names unknown jurisdiction", () => {
    expect(assessRisk({ ...CLEAN, daysToExpiry: 90 }).reasons.map((x) => x.code)).toEqual([
      "DOC_EXPIRING_SOON",
    ]);
    expect(assessRisk({ ...CLEAN, daysToExpiry: 91 }).reasons).toEqual([]);
    expect(
      assessRisk({ ...CLEAN, daysToExpiry: 31, expiringSoonDays: 30 }).reasons,
    ).toEqual([]);

    const unknown = assessRisk({ ...CLEAN, unknownJurisdiction: true });
    expect(unknown.reasons).toEqual([
      { code: "UNKNOWN_JURISDICTION_DEFAULT_APPLIED", points: 10 },
    ]);
    // Score is exactly the sum of its reason points (recomputed).
    expect(unknown.score).toBe(unknown.reasons.reduce((s, x) => s + x.points, 0));
  });
});

describe("engine integration", () => {
  it("records the eligibility verdict on the outcome and case, capping validity", () => {
    const out = engine().verify(ANNA, NOW);
    expect(out.eligibility.eligible).toBe(true);
    expect(out.eligibility.ageYears).toBe(36);
    expect(out.eligibility.documentStatus).toBe("valid");
    expect(out.eligibility.documentExpiryDate).toBe("2012-04-15");
    expect(out.case.eligibility).toEqual(out.eligibility);
    expect(out.case.documentValidThrough?.toISOString()).toBe("2012-04-16T00:00:00.000Z");
    // Low-risk tier (36 months) capped by document expiry.
    expect(out.case.refreshDueAt?.toISOString()).toBe("2012-04-16T00:00:00.000Z");
  });

  it("routes an underage applicant to manual review with the UNDERAGE reason", () => {
    const out = engine().verify(
      { ...ANNA, declaredDob: "1995-01-01", mrzLine2: line2For("950101", "200101") },
      NOW,
    );
    expect(out.eligibility.ageYears).toBe(16);
    expect(out.eligibility.ageGate).toBe("underage");
    expect(out.risk.reasons.map((r) => r.code)).toContain("UNDERAGE");
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.webhook.payload.reasonCodes).toContain("UNDERAGE");
  });

  it("passes an applicant who turns 18 exactly on the verification day", () => {
    const out = engine().verify(
      { ...ANNA, declaredDob: "1993-01-01", mrzLine2: line2For("930101", "200101") },
      NOW,
    );
    expect(out.eligibility.ageYears).toBe(18);
    expect(out.eligibility.ageGate).toBe("pass");
    expect(out.case.state).toBe("APPROVED");
  });

  it("applies a jurisdiction override from engine policy and applicant jurisdiction", () => {
    const eng = engine({ jurisdictionMinimumAgeYears: { US: 21 } });
    const out = eng.verify(
      {
        ...ANNA,
        declaredDob: "1990-06-01",
        mrzLine2: line2For("900601", "200101"),
        jurisdiction: "US",
      },
      NOW,
    );
    expect(out.eligibility.minimumAgeYears).toBe(21);
    expect(out.eligibility.ageGate).toBe("underage");
    expect(out.case.state).toBe("MANUAL_REVIEW");
  });

  it("names an unknown jurisdiction in risk and webhook, still defaulting the gate", () => {
    const out = engine().verify({ ...ANNA, jurisdiction: "ZZ" }, NOW);
    expect(out.eligibility.minimumAgeSource).toBe("unknown_jurisdiction_default");
    expect(out.risk.reasons).toEqual([
      { code: "UNKNOWN_JURISDICTION_DEFAULT_APPLIED", points: 10 },
    ]);
    expect(out.webhook.payload.reasonCodes).toContain(
      "UNKNOWN_JURISDICTION_DEFAULT_APPLIED",
    );
    expect(out.case.state).toBe("APPROVED"); // 10 points stays in the low band
  });

  it("treats the expiry date itself as valid and the next day as expired", () => {
    const onExpiryDay = engine().verify(ANNA, new Date(Date.UTC(2012, 3, 15)));
    expect(onExpiryDay.eligibility.documentStatus).toBe("expiring_soon");
    expect(onExpiryDay.risk.reasons.map((r) => r.code)).toEqual(["DOC_EXPIRING_SOON"]);
    expect(onExpiryDay.case.state).toBe("APPROVED");

    const dayAfter = engine().verify(ANNA, new Date(Date.UTC(2012, 3, 16)));
    expect(dayAfter.eligibility.documentStatus).toBe("expired");
    expect(dayAfter.risk.reasons.map((r) => r.code)).toContain("DOC_EXPIRED");
    expect(dayAfter.case.state).toBe("MANUAL_REVIEW"); // 50 points, medium band
  });
});
