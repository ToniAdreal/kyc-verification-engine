import { describe, expect, it } from "vitest";
import {
  ADVERSE_MEDIA_POINTS_CAP,
  AdverseMediaIndex,
  adverseMediaHitPoints,
  assessSourceOfFunds,
  type AdverseMediaEntry,
} from "../src/aml.js";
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

function engine(adverseMedia: AdverseMediaEntry[] = []): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET, { adverseMedia });
}

describe("adverse-media screening", () => {
  it("scores hits by category weight x severity multiplier, recomputed exactly", () => {
    expect(adverseMediaHitPoints("financial-crime", "high")).toBe(45); // 30 x 1.5
    expect(adverseMediaHitPoints("regulatory-penalty", "medium")).toBe(20); // 20 x 1
    expect(adverseMediaHitPoints("corruption", "low")).toBe(13); // round(25 x 0.5)
    expect(adverseMediaHitPoints("other", "low")).toBe(5); // 10 x 0.5
    expect(adverseMediaHitPoints("terrorism-financing", "high")).toBe(60); // 40 x 1.5
  });

  it("matches on aliases and reports category, severity, and points per hit", () => {
    const index = new AdverseMediaIndex([
      {
        id: "AM-1",
        name: "A. M. Eriksson",
        aliases: ["Anna Maria Eriksson"],
        category: "fraud",
        severity: "high",
        source: "SAMPLE",
      },
    ]);
    const result = index.screen("Anna Maria Eriksson");
    expect(result.hits).toHaveLength(1);
    expect(result.hits[0]).toMatchObject({
      entryId: "AM-1",
      matchedName: "Anna Maria Eriksson",
      category: "fraud",
      severity: "high",
      points: 45,
    });
    expect(result.points).toBe(45);
    expect(result.topSeverity).toBe("high");
  });

  it("caps aggregate points so many articles about one event cannot stack unbounded", () => {
    const entries: AdverseMediaEntry[] = [1, 2, 3].map((n) => ({
      id: `AM-${n}`,
      name: "Anna Maria Eriksson",
      category: "financial-crime",
      severity: "high",
    }));
    const result = new AdverseMediaIndex(entries).screen("Anna Maria Eriksson");
    expect(result.hits).toHaveLength(3);
    expect(result.points).toBe(ADVERSE_MEDIA_POINTS_CAP);
  });

  it("no hit means zero points and null top severity", () => {
    const index = new AdverseMediaIndex([
      { id: "AM-1", name: "Viktor Petrov", category: "fraud", severity: "high" },
    ]);
    const result = index.screen("Anna Maria Eriksson");
    expect(result.hits).toEqual([]);
    expect(result.points).toBe(0);
    expect(result.topSeverity).toBeNull();
  });

  it("fails closed on duplicate ids and unknown category/severity", () => {
    const entry: AdverseMediaEntry = {
      id: "AM-1",
      name: "X Y",
      category: "fraud",
      severity: "low",
    };
    expect(() => new AdverseMediaIndex([entry, entry])).toThrow(/duplicate/);
    expect(
      () => new AdverseMediaIndex([{ ...entry, category: "gossip" as never }]),
    ).toThrow(/unknown adverse-media category/);
    expect(
      () => new AdverseMediaIndex([{ ...entry, severity: "severe" as never }]),
    ).toThrow(/unknown adverse-media severity/);
  });
});

describe("source-of-funds consistency", () => {
  it("income-derived funds at exactly the 5x multiple pass; above it is inconsistent", () => {
    const atLimit = assessSourceOfFunds({
      category: "employment",
      amountMinor: 500_000_00,
      annualIncomeMinor: 100_000_00,
    });
    expect(atLimit.consistent).toBe(true);
    expect(atLimit.amountToIncomeRatio).toBe(5);
    expect(atLimit.points).toBe(0);

    const over = assessSourceOfFunds({
      category: "employment",
      amountMinor: 500_001_00,
      annualIncomeMinor: 100_000_00,
    });
    expect(over.consistent).toBe(false);
    expect(over.signals.map((s) => s.code)).toEqual(["SOURCE_OF_FUNDS_INCONSISTENT"]);
    expect(over.points).toBe(30);
  });

  it("windfall categories are exempt from the income ratio", () => {
    for (const category of ["inheritance", "gift", "loan"] as const) {
      const verdict = assessSourceOfFunds({
        category,
        amountMinor: 10_000_000_00,
        annualIncomeMinor: 50_000_00,
      });
      expect(verdict.consistent).toBe(true);
      expect(verdict.points).toBe(0);
    }
  });

  it("missing income for income-derived funds and 'other' are unverifiable, not silent passes", () => {
    const noIncome = assessSourceOfFunds({ category: "savings", amountMinor: 10_000_00 });
    expect(noIncome.signals.map((s) => s.code)).toEqual(["SOURCE_OF_FUNDS_UNVERIFIABLE"]);
    expect(noIncome.points).toBe(15);

    const other = assessSourceOfFunds({ category: "other", amountMinor: 10_000_00 });
    expect(other.signals.map((s) => s.code)).toEqual(["SOURCE_OF_FUNDS_UNVERIFIABLE"]);
  });

  it("unknown category and malformed amounts fail closed as inconsistent", () => {
    const unknown = assessSourceOfFunds({ category: "crypto" as never, amountMinor: 1_00 });
    expect(unknown.signals.map((s) => s.code)).toEqual(["SOURCE_OF_FUNDS_INCONSISTENT"]);

    const fractional = assessSourceOfFunds({
      category: "employment",
      amountMinor: 100.5,
      annualIncomeMinor: 100_000_00,
    });
    expect(fractional.signals.map((s) => s.code)).toEqual(["SOURCE_OF_FUNDS_INCONSISTENT"]);

    const negative = assessSourceOfFunds({
      category: "employment",
      amountMinor: -5,
      annualIncomeMinor: 100_000_00,
    });
    expect(negative.consistent).toBe(false);
  });
});

describe("AML signals in risk scoring and the engine flow", () => {
  const cleanSignals = {
    documentValid: true,
    documentExpired: false,
    daysToExpiry: 400,
    screeningScore: 0,
    ageYears: 36,
    nameConsistency: 1,
    dobConsistent: true,
  };

  it("no media hit and no funds signal adds zero risk increment", () => {
    const baseline = assessRisk(cleanSignals);
    const withAml = assessRisk({
      ...cleanSignals,
      adverseMediaPoints: 0,
      adverseMediaTopSeverity: null,
      sourceOfFundsSignals: [],
    });
    expect(withAml).toEqual(baseline);
    expect(withAml.score).toBe(0);
  });

  it("high-severity adverse media routes to manual review with the reason in risk, webhook, case, and audit", () => {
    const eng = engine([
      {
        id: "AM-1",
        name: "Anna Maria Eriksson",
        category: "financial-crime",
        severity: "high",
        source: "SAMPLE",
      },
    ]);
    const out = eng.verify(APPLICANT, NOW);
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.risk.reasons).toContainEqual({ code: "ADVERSE_MEDIA_HIGH", points: 45 });
    expect(out.webhook.payload.reasonCodes).toContain("ADVERSE_MEDIA_HIGH");
    expect(out.aml.adverseMedia.hits.map((h) => h.entryId)).toEqual(["AM-1"]);
    expect(out.case.aml?.adverseMedia.points).toBe(45);
    const auditTypes = eng.audit.forCase(out.case.id).map((e) => e.type);
    expect(auditTypes).toContain("aml_screening_completed");
  });

  it("inconsistent source of funds routes to manual review with its reason code in the webhook", () => {
    const eng = engine();
    const out = eng.verify(
      {
        ...APPLICANT,
        sourceOfFunds: {
          category: "employment",
          amountMinor: 2_000_000_00,
          annualIncomeMinor: 100_000_00,
        },
      },
      NOW,
    );
    expect(out.case.state).toBe("MANUAL_REVIEW");
    expect(out.risk.reasons).toContainEqual({
      code: "SOURCE_OF_FUNDS_INCONSISTENT",
      points: 30,
    });
    expect(out.webhook.payload.reasonCodes).toContain("SOURCE_OF_FUNDS_INCONSISTENT");
    expect(out.aml.sourceOfFunds?.amountToIncomeRatio).toBe(20);
  });

  it("clean applicant with consistent funds still auto-approves with zero AML points", () => {
    const eng = engine();
    const out = eng.verify(
      {
        ...APPLICANT,
        sourceOfFunds: {
          category: "employment",
          amountMinor: 50_000_00,
          annualIncomeMinor: 100_000_00,
        },
      },
      NOW,
    );
    expect(out.case.state).toBe("APPROVED");
    expect(out.aml.adverseMedia.points).toBe(0);
    expect(out.aml.sourceOfFunds?.consistent).toBe(true);
    expect(out.risk.score).toBe(0);
  });
});
