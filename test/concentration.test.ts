import { describe, expect, it } from "vitest";
import {
  AuditLog,
  ConcentrationError,
  PortfolioConcentration,
} from "../src/index.js";

const T0 = new Date("2026-12-30T00:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const plus = (days: number) => new Date(T0.getTime() + days * DAY);
const minus = (days: number) => new Date(T0.getTime() - days * DAY);

const ng = { country: "NG", industry: "fintech", riskBand: "high" as const };
const de = { country: "DE", industry: "retail", riskBand: "low" as const };

describe("portfolio concentration limits", () => {
  it("admits up to exactly the count cap and refuses the next by name", () => {
    const book = new PortfolioConcentration({
      limits: [{ dimension: "country", key: "NG", maxCount: 2 }],
    });
    expect(book.admit(ng, T0).status).toBe("admitted");
    const second = book.admit(ng, T0);
    expect(second.status).toBe("admitted");
    if (second.status === "admitted") {
      // Exactly at the cap: utilization 1, no headroom, not breached.
      expect(second.check.tightest?.utilization).toBe(1);
      expect(second.check.tightest?.headroom).toBe(0);
      expect(second.check.tightest?.breached).toBe(false);
    }
    const third = book.admit(ng, T0);
    expect(third.status).toBe("refused");
    if (third.status === "refused") {
      expect(third.code).toBe("CONCENTRATION_LIMIT");
      expect(third.tightest.dimension).toBe("country");
      expect(third.tightest.key).toBe("NG");
      expect(third.tightest.projectedCount).toBe(3);
    }
    // The refused approval occupies nothing.
    expect(book.report(T0).totalMembers).toBe(2);
    // A different country is unaffected by the NG cap.
    expect(book.admit(de, T0).status).toBe("admitted");
  });

  it("share cap allows exactly-at-cap and refuses one past it", () => {
    const book = new PortfolioConcentration({
      limits: [{ dimension: "country", key: "NG", maxShareBps: 5000 }],
      seed: [
        { ...de, approvedAt: minus(60) },
        { ...de, approvedAt: minus(60) },
        { ...ng, approvedAt: minus(60) },
      ],
    });
    // 2 of 4 = exactly 50%: allowed.
    const exact = book.admit(ng, T0);
    expect(exact.status).toBe("admitted");
    if (exact.status === "admitted") {
      expect(exact.check.tightest?.projectedShareBps).toBe(5000);
      expect(exact.check.tightest?.utilization).toBe(1);
    }
    // 3 of 5 = 60% > 50%: refused.
    expect(book.admit(ng, T0).status).toBe("refused");
    expect(book.report(T0).totalMembers).toBe(4);
  });

  it("check is pure and reports hand-computed headroom", () => {
    const book = new PortfolioConcentration({
      limits: [
        { dimension: "industry", key: "fintech", maxCount: 5 },
        { dimension: "risk_band", key: "high", maxShareBps: 2500 },
      ],
      seed: [
        { ...de, approvedAt: minus(60) },
        { ...de, approvedAt: minus(60) },
        { ...de, approvedAt: minus(60) },
      ],
    });
    const check = book.check(ng);
    expect(check.allowed).toBe(true);
    expect(check.totalMembers).toBe(3);
    const industry = check.segments.find((s) => s.dimension === "industry");
    expect(industry?.projectedCount).toBe(1);
    expect(industry?.headroom).toBe(4);
    const band = check.segments.find((s) => s.dimension === "risk_band");
    // 1 of 4 = exactly 25% of the book, at the cap.
    expect(band?.projectedShareBps).toBe(2500);
    expect(band?.utilization).toBe(1);
    // No further high-band approval fits until the book grows.
    expect(band?.headroom).toBe(0);
    // check recorded nothing.
    expect(book.report(T0).totalMembers).toBe(3);
  });

  it("names every breached segment and the tightest contributor", () => {
    const book = new PortfolioConcentration({
      limits: [
        { dimension: "country", key: "NG", maxCount: 1 },
        { dimension: "industry", key: "fintech", maxCount: 10 },
        { dimension: "risk_band", key: "high", maxCount: 1 },
      ],
      seed: [{ ...ng, approvedAt: minus(10) }],
    });
    const result = book.admit(ng, T0);
    expect(result.status).toBe("refused");
    if (result.status === "refused") {
      expect(result.breaches.map((b) => b.dimension).sort()).toEqual([
        "country",
        "risk_band",
      ]);
      // Both at utilization 2; the first declared wins deterministically.
      expect(result.tightest.dimension).toBe("country");
      expect(result.tightest.utilization).toBe(2);
    }
  });

  it("rejects malformed limit declarations fail-closed", () => {
    const bad: Array<Parameters<typeof PortfolioConcentration>[0]["limits"]> = [
      [{ dimension: "country", key: "NG", maxCount: 2, maxShareBps: 5000 }],
      [{ dimension: "country", key: "NG" }],
      [{ dimension: "country", key: "NG", maxCount: 0 }],
      [{ dimension: "country", key: "NG", maxCount: 1.5 }],
      [{ dimension: "country", key: "NG", maxShareBps: 0 }],
      [{ dimension: "country", key: "NG", maxShareBps: 10001 }],
      [{ dimension: "country", key: "NGA", maxCount: 2 }],
      [{ dimension: "risk_band", key: "severe", maxCount: 2 }],
      [{ dimension: "industry", key: "  ", maxCount: 2 }],
      [
        { dimension: "country", key: "NG", maxCount: 2 },
        { dimension: "country", key: "ng", maxCount: 3 },
      ],
    ];
    for (const limits of bad) {
      expect(() => new PortfolioConcentration({ limits })).toThrowError(
        ConcentrationError,
      );
    }
    expect(
      () =>
        new PortfolioConcentration({
          limits: [{ dimension: "country", key: "NG", maxCount: 2 }],
          warningThreshold: 0,
        }),
    ).toThrowError(ConcentrationError);
  });

  it("rejects malformed candidates instead of guessing a segment", () => {
    const book = new PortfolioConcentration({
      limits: [{ dimension: "country", key: "NG", maxCount: 2 }],
    });
    expect(() =>
      book.admit({ country: "NG", industry: "", riskBand: "low" }, T0),
    ).toThrowError(ConcentrationError);
    expect(() =>
      book.admit(
        { country: "NG", industry: "retail", riskBand: "severe" as never },
        T0,
      ),
    ).toThrowError(ConcentrationError);
    expect(book.report(T0).totalMembers).toBe(0);
  });

  it("report shows warning status, trend window, and sampling advice", () => {
    const seed = Array.from({ length: 8 }, () => ({
      ...ng,
      approvedAt: minus(5),
    }));
    const book = new PortfolioConcentration({
      limits: [
        { dimension: "country", key: "NG", maxCount: 10 },
        { dimension: "country", key: "DE", maxCount: 10 },
      ],
      seed: [...seed, { ...ng, approvedAt: minus(90) }, { ...de, approvedAt: minus(90) }],
    });
    const report = book.report(T0, 30);
    expect(report.totalMembers).toBe(10);
    expect(report.recentApprovals).toBe(8);
    const ngSegment = report.segments.find((s) => s.key === "NG");
    expect(ngSegment?.count).toBe(9);
    expect(ngSegment?.shareBps).toBe(9000);
    expect(ngSegment?.utilization).toBeCloseTo(0.9);
    expect(ngSegment?.headroom).toBe(1);
    expect(ngSegment?.status).toBe("warning");
    expect(ngSegment?.recentApprovals).toBe(8);
    const deSegment = report.segments.find((s) => s.key === "DE");
    expect(deSegment?.status).toBe("ok");
    expect(report.reviewSampling).toEqual([
      {
        dimension: "country",
        key: "NG",
        status: "warning",
        suggestedSampleSize: 1,
      },
    ]);
  });

  it("tightening limits never removes members but gates new admissions", () => {
    const audit = new AuditLog();
    const book = new PortfolioConcentration({
      limits: [{ dimension: "country", key: "NG", maxCount: 5 }],
      seed: [
        { ...ng, approvedAt: minus(10) },
        { ...ng, approvedAt: minus(10) },
        { ...ng, approvedAt: minus(10) },
      ],
      audit,
    });
    book.updateLimits([{ dimension: "country", key: "NG", maxCount: 2 }], {
      policyVersion: "sample-v2",
      changedBy: "risk-committee",
      at: T0,
    });
    const report = book.report(T0);
    expect(report.policyVersion).toBe("sample-v2");
    expect(report.totalMembers).toBe(3);
    expect(report.segments[0]?.status).toBe("breached");
    expect(report.segments[0]?.headroom).toBe(-1);
    expect(book.admit(ng, T0).status).toBe("refused");
    expect(book.admit(de, T0).status).toBe("admitted");
    const types = audit.all.map((entry) => entry.type);
    expect(types).toContain("concentration_limits_updated");
    expect(types).toContain("concentration_admission_refused");
  });

  it("withdrawal frees headroom and unknown members are refused by name", () => {
    const book = new PortfolioConcentration({
      limits: [{ dimension: "country", key: "NG", maxCount: 1 }],
    });
    expect(book.admit(ng, T0).status).toBe("admitted");
    expect(book.admit(ng, T0).status).toBe("refused");
    expect(book.withdraw(ng, plus(1)).totalMembers).toBe(0);
    expect(book.admit(ng, plus(1)).status).toBe("admitted");
    expect(() => book.withdraw(de, plus(1))).toThrowError(
      expect.objectContaining({ code: "CONCENTRATION_MEMBER_NOT_FOUND" }),
    );
  });

  it("share headroom counts further approvals the segment could take", () => {
    const book = new PortfolioConcentration({
      limits: [{ dimension: "risk_band", key: "high", maxShareBps: 5000 }],
      seed: Array.from({ length: 6 }, () => ({ ...de, approvedAt: minus(10) })),
    });
    const check = book.check(ng);
    // After this admission: 1 high of 7. x more highs keep
    // (1+x)/(7+x) <= 1/2 while x <= 5.
    expect(check.tightest?.headroom).toBe(5);
    for (let i = 0; i < 6; i += 1) {
      expect(book.admit(ng, T0).status).toBe("admitted");
    }
    // 6 high of 12 = exactly at cap; the seventh breaches.
    expect(book.admit(ng, T0).status).toBe("refused");
  });

  it("audit payloads carry segments and counts, never identifiers", () => {
    const audit = new AuditLog();
    const book = new PortfolioConcentration({
      limits: [{ dimension: "country", key: "NG", maxCount: 1 }],
      audit,
    });
    book.admit(ng, T0);
    book.admit(ng, T0);
    const entries = audit.all;
    expect(entries.map((e) => e.type)).toEqual([
      "concentration_admission_recorded",
      "concentration_admission_refused",
    ]);
    const serialized = JSON.stringify(entries);
    expect(serialized).toContain("country:NG");
    expect(serialized).not.toContain("fintech");
  });
});
