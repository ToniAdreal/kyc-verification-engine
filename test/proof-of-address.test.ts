import { describe, expect, it } from "vitest";
import {
  assessProofOfAddress,
  resolveProofOfAddressPolicy,
  type ProofOfAddressDocument,
} from "../src/proof-of-address.js";
import { KycEngine } from "../src/engine.js";
import { assessRisk } from "../src/risk.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const NOW = new Date(Date.UTC(2011, 0, 1));
const APPLICANT = {
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: LINE1,
  mrzLine2: LINE2,
};

// Issued exactly 90 calendar days before NOW (2011-01-01): the recency
// boundary itself. One day earlier is expired under the default policy.
const BOUNDARY_BILL: ProofOfAddressDocument = {
  documentType: "utility-bill",
  issuedAt: "2010-10-03",
  holderName: "Anna Maria Eriksson",
  addressLine: "12 Sample Street",
  city: "London",
  postalCode: "SW1A 1AA",
  country: "GB",
  issuer: "Sample Energy",
};

function engine(opts: ConstructorParameters<typeof KycEngine>[2] = {}): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET, opts);
}

describe("proof-of-address recency", () => {
  it("a document issued exactly maxAgeDays ago passes; one day older is expired", () => {
    const atBoundary = assessProofOfAddress(BOUNDARY_BILL, {
      identityName: "Anna Maria Eriksson",
      jurisdiction: "GB",
      now: NOW,
    });
    expect(atBoundary.ageDays).toBe(90);
    expect(atBoundary.maxAgeDays).toBe(90);
    expect(atBoundary.accepted).toBe(true);
    expect(atBoundary.points).toBe(0);

    const expired = assessProofOfAddress(
      { ...BOUNDARY_BILL, issuedAt: "2010-10-02" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(expired.ageDays).toBe(91);
    expect(expired.accepted).toBe(false);
    expect(expired.signals.map((s) => s.code)).toEqual(["PROOF_OF_ADDRESS_EXPIRED"]);
    expect(expired.points).toBe(30);
  });

  it("jurisdiction override widens the recency window and is named as the source", () => {
    // 120 days old: expired under the 90-day default, fresh under a
    // 180-day GB override.
    const old = { ...BOUNDARY_BILL, issuedAt: "2010-09-03" };
    const byDefault = assessProofOfAddress(old, {
      identityName: "Anna Maria Eriksson",
      jurisdiction: "GB",
      now: NOW,
    });
    expect(byDefault.ageDays).toBe(120);
    expect(byDefault.maxAgeSource).toBe("default");
    expect(byDefault.signals.map((s) => s.code)).toEqual(["PROOF_OF_ADDRESS_EXPIRED"]);

    const overridden = assessProofOfAddress(old, {
      identityName: "Anna Maria Eriksson",
      jurisdiction: "gb", // normalized before lookup
      now: NOW,
      policy: { jurisdictionMaxAgeDays: { GB: 180 } },
    });
    expect(overridden.maxAgeDays).toBe(180);
    expect(overridden.maxAgeSource).toBe("jurisdiction");
    expect(overridden.accepted).toBe(true);
  });

  it("future-dated and impossible issue dates are unverifiable, never extra-fresh", () => {
    const future = assessProofOfAddress(
      { ...BOUNDARY_BILL, issuedAt: "2011-01-02" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(future.ageDays).toBe(-1);
    expect(future.signals.map((s) => s.code)).toEqual(["PROOF_OF_ADDRESS_UNVERIFIABLE"]);

    const impossible = assessProofOfAddress(
      { ...BOUNDARY_BILL, issuedAt: "2010-02-30" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(impossible.ageDays).toBeNull();
    expect(impossible.issuedAt).toBeNull();
    expect(impossible.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
    ]);
  });
});

describe("proof-of-address consistency", () => {
  it("holder-name mismatch signals; word-order and diacritic variants pass", () => {
    const mismatch = assessProofOfAddress(
      { ...BOUNDARY_BILL, holderName: "John Smith" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(mismatch.nameSimilarity).not.toBeNull();
    expect(mismatch.nameSimilarity as number).toBeLessThan(0.8);
    expect(mismatch.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_NAME_MISMATCH",
    ]);
    expect(mismatch.points).toBe(25);

    const variant = assessProofOfAddress(
      { ...BOUNDARY_BILL, holderName: "Eriksson, Anna María" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(variant.accepted).toBe(true);
    expect(variant.nameSimilarity).toBe(1);
  });

  it("address country must match the declared jurisdiction (case-insensitively)", () => {
    const mismatch = assessProofOfAddress(BOUNDARY_BILL, {
      identityName: "Anna Maria Eriksson",
      jurisdiction: "DE",
      now: NOW,
    });
    expect(mismatch.country).toBe("GB");
    expect(mismatch.jurisdiction).toBe("DE");
    expect(mismatch.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_COUNTRY_MISMATCH",
    ]);
    expect(mismatch.points).toBe(25);

    const lower = assessProofOfAddress(
      { ...BOUNDARY_BILL, country: "gb" },
      { identityName: "Anna Maria Eriksson", jurisdiction: " GB ", now: NOW },
    );
    expect(lower.accepted).toBe(true);
    expect(lower.country).toBe("GB");
  });

  it("independent defects stack with recomputed points", () => {
    const stacked = assessProofOfAddress(
      { ...BOUNDARY_BILL, issuedAt: "2010-10-02", holderName: "John Smith" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "DE", now: NOW },
    );
    expect(stacked.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_EXPIRED",
      "PROOF_OF_ADDRESS_NAME_MISMATCH",
      "PROOF_OF_ADDRESS_COUNTRY_MISMATCH",
    ]);
    expect(stacked.points).toBe(30 + 25 + 25);
    expect(stacked.accepted).toBe(false);
  });
});

describe("proof-of-address document types and policy", () => {
  it("unknown document type fails closed; known-but-unaccepted names the accepted list", () => {
    const unknown = assessProofOfAddress(
      { ...BOUNDARY_BILL, documentType: "gym-membership" as never },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(unknown.accepted).toBe(false);
    expect(unknown.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED",
    ]);
    expect(unknown.signals[0].detail).toMatch(/unknown/);
    expect(unknown.points).toBe(30);

    const lease = assessProofOfAddress(
      { ...BOUNDARY_BILL, documentType: "lease-agreement" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(lease.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED",
    ]);
    expect(lease.signals[0].detail).toMatch(/utility-bill/);
  });

  it("a jurisdiction may accept extra types (lease in DE) without changing the default", () => {
    const leaseDe = { ...BOUNDARY_BILL, documentType: "lease-agreement" as const, country: "DE" };
    const verdict = assessProofOfAddress(leaseDe, {
      identityName: "Anna Maria Eriksson",
      jurisdiction: "DE",
      now: NOW,
      policy: {
        jurisdictionAcceptedDocumentTypes: {
          DE: ["utility-bill", "bank-statement", "government-letter", "lease-agreement"],
        },
      },
    });
    expect(verdict.accepted).toBe(true);
    expect(verdict.acceptedTypesSource).toBe("jurisdiction");
    expect(verdict.acceptedDocumentTypes).toContain("lease-agreement");
  });

  it("missing holder/address/country are unverifiable, each named", () => {
    const verdict = assessProofOfAddress(
      { ...BOUNDARY_BILL, holderName: "  ", addressLine: "", country: "GBR" },
      { identityName: "Anna Maria Eriksson", jurisdiction: "GB", now: NOW },
    );
    expect(verdict.accepted).toBe(false);
    expect(verdict.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
      "PROOF_OF_ADDRESS_UNVERIFIABLE",
    ]);
    expect(verdict.nameSimilarity).toBeNull();
    expect(verdict.country).toBeNull();
    expect(verdict.points).toBe(45);
  });

  it("policy validation fails closed on bad windows, types, keys, and threshold", () => {
    expect(() => resolveProofOfAddressPolicy({ defaultMaxAgeDays: -1 })).toThrow(
      /defaultMaxAgeDays/,
    );
    expect(() => resolveProofOfAddressPolicy({ defaultMaxAgeDays: 90.5 })).toThrow(
      /defaultMaxAgeDays/,
    );
    expect(() =>
      resolveProofOfAddressPolicy({ defaultAcceptedDocumentTypes: [] }),
    ).toThrow(/at least one/);
    expect(() =>
      resolveProofOfAddressPolicy({
        defaultAcceptedDocumentTypes: ["passport" as never],
      }),
    ).toThrow(/unknown document type/);
    expect(() =>
      resolveProofOfAddressPolicy({
        jurisdictionMaxAgeDays: { GB: 180, " gb ": 120 },
      }),
    ).toThrow(/more than once/);
    expect(() => resolveProofOfAddressPolicy({ nameMatchThreshold: 0 })).toThrow(
      /nameMatchThreshold/,
    );
    expect(() => resolveProofOfAddressPolicy({ nameMatchThreshold: 1.5 })).toThrow(
      /nameMatchThreshold/,
    );
  });
});

describe("proof of address in risk scoring and the engine flow", () => {
  const cleanSignals = {
    documentValid: true,
    documentExpired: false,
    daysToExpiry: 400,
    screeningScore: 0,
    ageYears: 36,
    nameConsistency: 1,
    dobConsistent: true,
  };

  it("no proof-of-address signal adds zero risk increment", () => {
    const baseline = assessRisk(cleanSignals);
    const withPoa = assessRisk({ ...cleanSignals, proofOfAddressSignals: [] });
    expect(withPoa).toEqual(baseline);
    expect(withPoa.score).toBe(0);
  });

  it("clean proof at the recency boundary auto-approves with the verdict on outcome and case", () => {
    const eng = engine({
      ageGatePolicy: { jurisdictionMinimumAgeYears: { GB: 18 } },
    });
    const out = eng.verify(
      { ...APPLICANT, jurisdiction: "GB", proofOfAddress: BOUNDARY_BILL },
      NOW,
    );
    expect(out.case.state).toBe("APPROVED");
    expect(out.risk.score).toBe(0);
    expect(out.proofOfAddress?.accepted).toBe(true);
    expect(out.proofOfAddress?.ageDays).toBe(90);
    expect(out.case.proofOfAddress?.accepted).toBe(true);
  });

  it("expired proof routes to manual review; reason in risk, webhook, case, and audit (address never audited)", () => {
    const eng = engine({
      ageGatePolicy: { jurisdictionMinimumAgeYears: { GB: 18 } },
    });
    const out = eng.verify(
      {
        ...APPLICANT,
        jurisdiction: "GB",
        proofOfAddress: { ...BOUNDARY_BILL, issuedAt: "2010-10-02" },
      },
      NOW,
    );
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.risk.reasons).toContainEqual({
      code: "PROOF_OF_ADDRESS_EXPIRED",
      points: 30,
    });
    expect(out.webhook.payload.reasonCodes).toContain("PROOF_OF_ADDRESS_EXPIRED");
    expect(out.case.proofOfAddress?.signals.map((s) => s.code)).toEqual([
      "PROOF_OF_ADDRESS_EXPIRED",
    ]);
    const entries = eng.audit.forCase(out.case.id);
    const poaEntry = entries.find((e) => e.type === "proof_of_address_checked");
    expect(poaEntry).toBeDefined();
    expect(poaEntry?.payload.signals).toEqual(["PROOF_OF_ADDRESS_EXPIRED"]);
    expect(JSON.stringify(entries)).not.toContain("12 Sample Street");
  });

  it("engine jurisdiction policy override accepts a 120-day proof in GB", () => {
    const eng = engine({
      ageGatePolicy: { jurisdictionMinimumAgeYears: { GB: 18 } },
      proofOfAddressPolicy: { jurisdictionMaxAgeDays: { GB: 180 } },
    });
    const out = eng.verify(
      {
        ...APPLICANT,
        jurisdiction: "GB",
        proofOfAddress: { ...BOUNDARY_BILL, issuedAt: "2010-09-03" },
      },
      NOW,
    );
    expect(out.case.state).toBe("APPROVED");
    expect(out.proofOfAddress?.maxAgeDays).toBe(180);
    expect(out.proofOfAddress?.maxAgeSource).toBe("jurisdiction");
    expect(eng.proofOfAddressPolicy.jurisdictionMaxAgeDays.GB).toBe(180);
  });

  it("no proof supplied means null verdict and no signal (back-compatible)", () => {
    const eng = engine();
    const out = eng.verify(APPLICANT, NOW);
    expect(out.case.state).toBe("APPROVED");
    expect(out.proofOfAddress).toBeNull();
    expect(out.case.proofOfAddress).toBeNull();
    expect(out.risk.score).toBe(0);
    const types = eng.audit.forCase(out.case.id).map((e) => e.type);
    expect(types).not.toContain("proof_of_address_checked");
  });
});
