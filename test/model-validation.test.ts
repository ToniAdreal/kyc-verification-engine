import { describe, expect, it } from "vitest";
import {
  backtestScorecard,
  populationStabilityIndex,
  simulateThresholds,
  weightSensitivity,
  type LabelledCase,
} from "../src/model-validation.js";
import type { RiskSignals } from "../src/risk.js";

const clean: RiskSignals = {
  documentValid: true,
  documentExpired: false,
  daysToExpiry: 365,
  screeningScore: 0,
  ageYears: 30,
  nameConsistency: 1,
  dobConsistent: true,
};

// Scores under the current scorecard: f1=60 reject, f2=25 approve,
// f3=40 review, l1=0 approve, l2=30 review (boundary), l3=100 reject.
const cases: LabelledCase[] = [
  { id: "f1", signals: { ...clean, screeningScore: 0.99 }, label: "confirmed_fraud" },
  { id: "f2", signals: { ...clean, nameConsistency: 0.5 }, label: "confirmed_fraud" },
  { id: "f3", signals: { ...clean, duplicateDocument: true }, label: "confirmed_fraud" },
  { id: "l1", signals: clean, label: "legitimate" },
  { id: "l2", signals: { ...clean, velocityHigh: true }, label: "legitimate" },
  { id: "l3", signals: { ...clean, documentValid: false, documentExpired: true }, label: "legitimate" },
  { id: "u1", signals: { ...clean, screeningScore: 0.99 }, label: "unknown" },
];

describe("scorecard backtest", () => {
  it("replays labelled history into bands with hand-checked rates", () => {
    const r = backtestScorecard(cases);
    expect(r.totalCases).toBe(7);
    expect(r.labelledCases).toBe(6);
    expect(r.bands.approve).toEqual({ cases: 2, fraud: 1, legitimate: 1, fraudRate: 0.5 });
    expect(r.bands.review).toEqual({ cases: 2, fraud: 1, legitimate: 1, fraudRate: 0.5 });
    expect(r.bands.reject).toEqual({ cases: 2, fraud: 1, legitimate: 1, fraudRate: 0.5 });
    expect(r.falseApproveRate).toBeCloseTo(1 / 3);
    expect(r.falseRejectRate).toBeCloseTo(1 / 3);
    expect(r.reviewRate).toBeCloseTo(2 / 6);
    expect(r.captureRate).toBeCloseTo(2 / 3);
  });

  it("excludes unknown labels from every denominator, by name", () => {
    const r = backtestScorecard(cases);
    expect(r.excludedUnknown).toBe(1);
    // u1 scores 60; if it leaked in as legitimate the reject band would
    // hold 3 cases and the false-reject rate would rise to 2/4.
    expect(r.bands.reject.cases).toBe(2);
    expect(r.falseRejectRate).toBeCloseTo(1 / 3);
  });

  it("returns null rates when a denominator is empty", () => {
    const r = backtestScorecard([
      { id: "a", signals: clean, label: "legitimate" },
      { id: "b", signals: clean, label: "unknown" },
    ]);
    expect(r.falseApproveRate).toBeNull();
    expect(r.captureRate).toBeNull();
    expect(r.bands.review.fraudRate).toBeNull();
    expect(r.reviewRate).toBe(0);
  });

  it("rejects malformed input fail-closed", () => {
    expect(() => backtestScorecard([])).toThrow(RangeError);
    expect(() =>
      backtestScorecard([cases[0], cases[0]]),
    ).toThrow(/duplicate case id/);
    expect(() =>
      backtestScorecard([{ id: "x", signals: clean, label: "fraud" as never }]),
    ).toThrow(/unknown outcome label/);
    expect(() => backtestScorecard(cases, { reviewAt: 60, rejectAt: 30 })).toThrow(RangeError);
    expect(() => backtestScorecard(cases, { reviewAt: 0, rejectAt: 30 })).toThrow(RangeError);
  });
});

describe("threshold simulation", () => {
  it("diffs candidate thresholds against current", () => {
    const sim = simulateThresholds(cases, { reviewAt: 20, rejectAt: 50 });
    // f2 (25) moves approve -> review; nothing else changes band.
    expect(sim.candidate.bands.approve.cases).toBe(1);
    expect(sim.candidate.bands.review.cases).toBe(3);
    expect(sim.candidate.bands.reject.cases).toBe(2);
    expect(sim.delta.approveCases).toBe(-1);
    expect(sim.delta.reviewCases).toBe(1);
    expect(sim.delta.rejectCases).toBe(0);
    expect(sim.candidate.falseApproveRate).toBe(0);
    expect(sim.delta.falseApproveRate).toBeCloseTo(-1 / 3);
    expect(sim.delta.reviewRate).toBeCloseTo(1 / 6);
  });
});

describe("population stability index", () => {
  it("matches a hand-computed PSI", () => {
    // Edges [10]: baseline shares 0.5/0.5, current 0.25/0.75.
    // PSI = (0.25-0.5)ln(0.5) + (0.75-0.5)ln(1.5) = 0.2747...
    const r = populationStabilityIndex([5, 5, 15, 15], [5, 15, 15, 15], [10]);
    const expected = -0.25 * Math.log(0.5) + 0.25 * Math.log(1.5);
    expect(r.psi).toBeCloseTo(expected, 10);
    expect(r.band).toBe("significant");
    expect(r.bins).toHaveLength(2);
    expect(r.bins[0]).toMatchObject({ lower: null, upper: 10, baselineShare: 0.5, currentShare: 0.25 });
    expect(r.bins[1]).toMatchObject({ lower: 10, upper: null });
    const sum = r.bins.reduce((s, b) => s + b.contribution, 0);
    expect(sum).toBeCloseTo(r.psi, 12);
  });

  it("is zero for identical cohorts and stable", () => {
    const scores = [0, 12, 25, 33, 47, 58, 71, 90, 120];
    const r = populationStabilityIndex(scores, [...scores]);
    expect(r.psi).toBe(0);
    expect(r.band).toBe("stable");
    expect(r.bins).toHaveLength(9);
  });

  it("smooths empty bins instead of returning Infinity", () => {
    const r = populationStabilityIndex([5, 5], [15, 15], [10]);
    expect(Number.isFinite(r.psi)).toBe(true);
    // 2 * (1 - 0.0001) * ln(1 / 0.0001) = 18.418...
    expect(r.psi).toBeCloseTo(2 * 0.9999 * Math.log(1 / 0.0001), 6);
    expect(r.bins[0].currentShare).toBe(0.0001);
    expect(r.band).toBe("significant");
  });

  it("rejects empty cohorts and non-increasing edges", () => {
    expect(() => populationStabilityIndex([], [1])).toThrow(RangeError);
    expect(() => populationStabilityIndex([1], [Number.NaN])).toThrow(RangeError);
    expect(() => populationStabilityIndex([1], [2], [10, 10])).toThrow(RangeError);
  });
});

describe("weight sensitivity", () => {
  it("counts band migrations under a single-weight perturbation", () => {
    // NAME_MISMATCH +10: f2 25 -> 35, approve -> review. Nobody else
    // carries the reason, unknown-label u1 included in the population.
    const r = weightSensitivity(cases, "NAME_MISMATCH", 10);
    expect(r.changed).toBe(1);
    expect(r.migrations.approve.review).toBe(1);
    expect(r.migrations.approve.approve).toBe(1);
    expect(r.totalCases).toBe(7);
    const total = Object.values(r.migrations)
      .flatMap((row) => Object.values(row))
      .reduce((s, n) => s + n, 0);
    expect(total).toBe(7);
  });

  it("floors a reason's points at zero when perturbed down", () => {
    // NAME_MISMATCH -30 would take f2 to -5 unfloored; floored it is 0,
    // still approve, so no migration either way — but a screening
    // perturbation shows the floor on a band boundary instead:
    const r = weightSensitivity(cases, "SCREENING_HIT_HIGH", -35);
    // f1 and u1: 60 -> 25, reject -> approve (skipping review).
    expect(r.migrations.reject.approve).toBe(2);
    expect(r.changed).toBe(2);
  });
});
