import { describe, expect, it } from "vitest";
import {
  assessCountryRisk,
  normalizeCountryCode,
  resolveCountryRiskTable,
  COUNTRY_RISK_POINTS_CAP,
  type CountryRiskTable,
} from "../src/country-risk.js";
import { KycEngine } from "../src/engine.js";
import { assessRisk } from "../src/risk.js";
import { computeCheckDigit } from "../src/mrz.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";

const NOW = new Date(Date.UTC(2011, 0, 1));
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const APPLICANT = {
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: LINE1,
  mrzLine2: LINE2,
};

/** Sample operator table (fictional assignments, not a real list). */
const TABLE: CountryRiskTable = resolveCountryRiskTable({
  version: "sample-2026-12",
  tiers: {
    UTO: "standard",
    GBR: "standard",
    DEU: "elevated",
    FRA: "elevated",
    ESP: "high",
    ITA: "high",
    PRT: "high",
    XXX: "prohibited",
  },
});

function engine(opts: ConstructorParameters<typeof KycEngine>[2] = {}): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, "test-secret", opts);
}

/** Check-digit-valid TD3 line 2 with a later expiry, for refresh tests. */
function line2WithExpiry(expiry: string): string {
  const doc = "L898902C3";
  const personal = "ZE184226B<<<<<";
  const dob = "740812";
  const body =
    doc + computeCheckDigit(doc) + "UTO" + dob + computeCheckDigit(dob) + "F" +
    expiry + computeCheckDigit(expiry) + personal + computeCheckDigit(personal);
  const composite =
    body.slice(0, 10) + body.slice(13, 20) + body.slice(21, 28) + body.slice(28, 43);
  return body + computeCheckDigit(composite);
}

describe("country-risk table resolution", () => {
  it("normalizes keys and records the version", () => {
    const table = resolveCountryRiskTable({
      version: " v9 ",
      tiers: { " gbr ": "standard", deu: "elevated" },
    });
    expect(table.version).toBe("v9");
    expect(table.tiers).toEqual({ GBR: "standard", DEU: "elevated" });
  });

  it("fails closed on empty version, empty tiers, bad keys, collisions, and unknown tiers", () => {
    expect(() => resolveCountryRiskTable({ version: " ", tiers: { GBR: "standard" } })).toThrow(
      /version/,
    );
    expect(() => resolveCountryRiskTable({ version: "v1", tiers: {} })).toThrow(/at least one/);
    expect(() =>
      resolveCountryRiskTable({ version: "v1", tiers: { G1R: "standard" } }),
    ).toThrow(/country code/);
    expect(() =>
      resolveCountryRiskTable({ version: "v1", tiers: { GBR: "standard", " gbr": "high" } }),
    ).toThrow(/more than once/);
    expect(() =>
      resolveCountryRiskTable({
        version: "v1",
        tiers: { GBR: "extreme" as never },
      }),
    ).toThrow(/tier/);
  });

  it("normalizeCountryCode strips MRZ fillers and rejects malformed codes", () => {
    expect(normalizeCountryCode(" uto ")).toBe("UTO");
    expect(normalizeCountryCode("GB<")).toBe("GB");
    expect(normalizeCountryCode("<<<")).toBeNull();
    expect(normalizeCountryCode("G1")).toBeNull();
    expect(normalizeCountryCode("GBRR")).toBeNull();
    expect(normalizeCountryCode(undefined)).toBeNull();
  });
});

describe("country-risk scoring", () => {
  it("standard countries in all roles score zero with no signals", () => {
    const verdict = assessCountryRisk(
      { residenceCountry: "GBR", nationalityCountry: "UTO", issuingCountry: "UTO" },
      TABLE,
    );
    expect(verdict.points).toBe(0);
    expect(verdict.signals).toEqual([]);
    expect(verdict.hardReject).toBe(false);
    expect(verdict.tableVersion).toBe("sample-2026-12");
  });

  it("tier weights are pinned per role: residence > nationality > issuing", () => {
    const elevated = (role: "residenceCountry" | "nationalityCountry" | "issuingCountry") =>
      assessCountryRisk({ [role]: "DEU" }, TABLE).points;
    expect(elevated("residenceCountry")).toBe(20);
    expect(elevated("nationalityCountry")).toBe(15);
    expect(elevated("issuingCountry")).toBe(10);
    const high = (role: "residenceCountry" | "nationalityCountry" | "issuingCountry") =>
      assessCountryRisk({ [role]: "ESP" }, TABLE).points;
    expect(high("residenceCountry")).toBe(40);
    expect(high("nationalityCountry")).toBe(30);
    expect(high("issuingCountry")).toBe(20);
  });

  it("distinct countries stack and recompute exactly", () => {
    const verdict = assessCountryRisk(
      { residenceCountry: "DEU", nationalityCountry: "ESP", issuingCountry: "FRA" },
      TABLE,
    );
    // elevated residence 20 + high nationality 30 + elevated issuing 10
    expect(verdict.rawPoints).toBe(60);
    expect(verdict.points).toBe(60);
    expect(verdict.capped).toBe(false);
    expect(verdict.signals.map((s) => [s.code, s.country, s.points])).toEqual([
      ["COUNTRY_RISK_ELEVATED", "DEU", 20],
      ["COUNTRY_RISK_HIGH", "ESP", 30],
      ["COUNTRY_RISK_ELEVATED", "FRA", 10],
    ]);
  });

  it("the same country in several roles is charged once at the highest role weight", () => {
    const verdict = assessCountryRisk(
      { residenceCountry: "ESP", nationalityCountry: "ESP", issuingCountry: "ESP" },
      TABLE,
    );
    expect(verdict.evaluations).toHaveLength(1);
    expect(verdict.evaluations[0].roles).toEqual(["residence", "nationality", "issuing"]);
    expect(verdict.evaluations[0].chargedRole).toBe("residence");
    expect(verdict.points).toBe(40); // not 40 + 30 + 20
    const nationalityAndIssuing = assessCountryRisk(
      { nationalityCountry: "ESP", issuingCountry: "ESP" },
      TABLE,
    );
    expect(nationalityAndIssuing.points).toBe(30); // max(nationality, issuing)
    expect(nationalityAndIssuing.evaluations[0].chargedRole).toBe("nationality");
  });

  it("total points cap at the pinned ceiling, allocated in role order", () => {
    const verdict = assessCountryRisk(
      { residenceCountry: "ESP", nationalityCountry: "ITA", issuingCountry: "PRT" },
      TABLE,
    );
    expect(verdict.rawPoints).toBe(90); // 40 + 30 + 20
    expect(verdict.points).toBe(COUNTRY_RISK_POINTS_CAP);
    expect(verdict.capped).toBe(true);
    expect(verdict.signals.map((s) => s.points)).toEqual([40, 20, 0]);
    expect(verdict.signals.reduce((sum, s) => sum + s.points, 0)).toBe(verdict.points);
  });

  it("a country absent from the table is unknown fail-closed, never standard", () => {
    const verdict = assessCountryRisk({ residenceCountry: "ZZZ" }, TABLE);
    expect(verdict.points).toBe(30);
    expect(verdict.signals).toHaveLength(1);
    expect(verdict.signals[0].code).toBe("COUNTRY_RISK_UNKNOWN");
    expect(verdict.signals[0].tier).toBe("unknown");
    expect(verdict.unknownCountries).toEqual(["ZZZ"]);
    // Malformed codes are unknown too, merged into one signal.
    const malformed = assessCountryRisk(
      { residenceCountry: "<<<", nationalityCountry: "G1" },
      TABLE,
    );
    expect(malformed.signals).toHaveLength(1);
    expect(malformed.signals[0].code).toBe("COUNTRY_RISK_UNKNOWN");
    expect(malformed.signals[0].country).toBeNull();
    expect(malformed.points).toBe(30);
  });

  it("prohibited is a hard gate and is charged before the cap truncates others", () => {
    const verdict = assessCountryRisk(
      { residenceCountry: "ESP", nationalityCountry: "ITA", issuingCountry: "XXX" },
      TABLE,
    );
    expect(verdict.hardReject).toBe(true);
    expect(verdict.prohibitedCountries).toEqual(["XXX"]);
    const prohibited = verdict.signals.find((s) => s.code === "PROHIBITED_JURISDICTION");
    expect(prohibited?.points).toBe(60);
    expect(verdict.points).toBe(60);
  });

  it("omitted roles are skipped, not unknown", () => {
    const verdict = assessCountryRisk({}, TABLE);
    expect(verdict.evaluations).toEqual([]);
    expect(verdict.points).toBe(0);
  });
});

describe("country risk in the engine flow", () => {
  it("no table configured means null verdict and zero increment (back-compatible)", () => {
    const eng = engine();
    const out = eng.verify({ ...APPLICANT, residenceCountry: "XXX" }, NOW);
    expect(out.countryRisk).toBeNull();
    expect(out.case.countryRisk).toBeNull();
    expect(out.case.state).toBe("APPROVED");
    expect(out.risk.score).toBe(0);
    expect(eng.countryRiskTable).toBeNull();
    const types = eng.audit.forCase(out.case.id).map((e) => e.type);
    expect(types).not.toContain("country_risk_checked");
  });

  it("standard residence + MRZ nationality/issuing auto-approves; table version on case and audit", () => {
    const eng = engine({ countryRisk: TABLE });
    const out = eng.verify({ ...APPLICANT, residenceCountry: "GBR" }, NOW);
    expect(out.case.state).toBe("APPROVED");
    expect(out.risk.score).toBe(0);
    expect(out.countryRisk?.tableVersion).toBe("sample-2026-12");
    expect(out.case.countryRisk?.tableVersion).toBe("sample-2026-12");
    // UTO fills nationality + issuing and merges into one evaluation.
    expect(out.countryRisk?.evaluations.map((e) => [e.country, e.roles])).toEqual([
      ["GBR", ["residence"]],
      ["UTO", ["nationality", "issuing"]],
    ]);
    const entry = eng.audit.forCase(out.case.id).find((e) => e.type === "country_risk_checked");
    expect(entry?.payload.tableVersion).toBe("sample-2026-12");
    expect(entry?.payload.points).toBe(0);
  });

  it("high-risk residence routes to manual review; reason in risk, webhook, case, and audit", () => {
    const eng = engine({ countryRisk: TABLE });
    const out = eng.verify({ ...APPLICANT, residenceCountry: "ESP" }, NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.risk.reasons).toContainEqual({ code: "COUNTRY_RISK_HIGH", points: 40 });
    expect(out.webhook.payload.reasonCodes).toContain("COUNTRY_RISK_HIGH");
    expect(out.case.countryRisk?.signals.map((s) => s.code)).toEqual(["COUNTRY_RISK_HIGH"]);
    const entry = eng.audit.forCase(out.case.id).find((e) => e.type === "country_risk_checked");
    expect(entry?.payload.signals).toEqual(["COUNTRY_RISK_HIGH"]);
    expect(entry?.payload.tableVersion).toBe("sample-2026-12");
  });

  it("residence falls back to the declared jurisdiction when not given explicitly", () => {
    const eng = engine({
      countryRisk: TABLE,
      ageGatePolicy: { jurisdictionMinimumAgeYears: { ESP: 18 } },
    });
    const out = eng.verify({ ...APPLICANT, jurisdiction: "ESP" }, NOW);
    expect(out.countryRisk?.evaluations[0]).toMatchObject({
      country: "ESP",
      roles: ["residence"],
      tier: "high",
    });
    expect(out.case.state).toBe("MANUAL_REVIEW");
  });

  it("unknown MRZ nationality country fails closed to manual review", () => {
    const table = resolveCountryRiskTable({
      version: "sample-2026-12",
      tiers: { GBR: "standard" }, // UTO deliberately unlisted
    });
    const eng = engine({ countryRisk: table });
    const out = eng.verify({ ...APPLICANT, residenceCountry: "GBR" }, NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.risk.reasons).toContainEqual({ code: "COUNTRY_RISK_UNKNOWN", points: 30 });
    expect(out.webhook.payload.reasonCodes).toContain("COUNTRY_RISK_UNKNOWN");
    expect(out.countryRisk?.unknownCountries).toEqual(["UTO"]);
  });

  it("prohibited residence hard-rejects instead of routing to manual review", () => {
    const eng = engine({ countryRisk: TABLE });
    const out = eng.verify({ ...APPLICANT, residenceCountry: "XXX" }, NOW);
    expect(out.case.state).toBe("REJECTED");
    expect(out.case.decisionReason).toContain("prohibited jurisdiction XXX");
    expect(out.case.decisionReason).toContain("sample-2026-12");
    expect(out.webhook.payload.event).toBe("kyc.rejected");
    expect(out.webhook.payload.reasonCodes).toContain("PROHIBITED_JURISDICTION");
    expect(out.countryRisk?.hardReject).toBe(true);
  });

  it("prohibited at re-KYC refresh also hard-rejects (refresh never auto-rejects on band alone)", () => {
    const eng = engine({ countryRisk: TABLE });
    const applicant = { ...APPLICANT, mrzLine2: line2WithExpiry("300415") };
    const approved = eng.verify({ ...applicant, residenceCountry: "GBR" }, NOW);
    expect(approved.case.state).toBe("APPROVED");
    const later = new Date(Date.UTC(2014, 1, 1)); // past the 36-month low-tier window
    eng.tickRefresh(later);
    expect(eng.cases.get(approved.case.id).state).toBe("REFRESH_DUE");
    const refreshed = eng.refreshCase(
      approved.case.id,
      { ...applicant, residenceCountry: "XXX" },
      later,
    );
    expect(refreshed.case.state).toBe("REJECTED");
    expect(refreshed.webhook.payload.event).toBe("kyc.rejected");
    expect(refreshed.countryRisk?.hardReject).toBe(true);
  });

  it("country-risk signals add zero risk increment when absent", () => {
    const clean = {
      documentValid: true,
      documentExpired: false,
      daysToExpiry: 400,
      screeningScore: 0,
      ageYears: 36,
      nameConsistency: 1,
      dobConsistent: true,
    };
    expect(assessRisk({ ...clean, countryRiskSignals: [] })).toEqual(assessRisk(clean));
    expect(
      assessRisk({
        ...clean,
        countryRiskSignals: [{ code: "COUNTRY_RISK_ELEVATED", points: 20 }],
      }).score,
    ).toBe(20);
  });
});
