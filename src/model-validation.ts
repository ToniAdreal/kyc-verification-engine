/**
 * Risk-model validation for the scorecard in risk.ts: backtesting against
 * caller-labelled historical outcomes, approval-threshold simulation,
 * score-distribution drift (PSI) between cohorts, and single-weight
 * sensitivity. This is the model-governance surface a regulated KYC
 * deployment needs before changing weights or band thresholds: every
 * candidate change is replayed over labelled history first, with the
 * false-approve / false-reject / manual-review trade-off made explicit.
 *
 * Honest boundaries: labels are supplied by the caller (this repo ships no
 * real fraud outcomes), and the PSI band cut-offs are the widely used
 * industry rule of thumb, not a regulatory requirement.
 */

import { assessRisk, type ReasonCode, type RiskSignals } from "./risk.js";

export type OutcomeLabel = "confirmed_fraud" | "legitimate" | "unknown";

export interface LabelledCase {
  id: string;
  /** Signal snapshot as scored at decision time. */
  signals: RiskSignals;
  label: OutcomeLabel;
}

export interface BandThresholds {
  /** Score at or above which a case goes to manual review. */
  reviewAt: number;
  /** Score at or above which a case is rejected outright. */
  rejectAt: number;
}

/** The thresholds assessRisk's bands encode today (medium >= 30, high >= 60). */
export const CURRENT_THRESHOLDS: BandThresholds = { reviewAt: 30, rejectAt: 60 };

export type DecisionBand = "approve" | "review" | "reject";

export interface BandOutcome {
  cases: number;
  fraud: number;
  legitimate: number;
  /** fraud / cases in band; null when the band is empty. */
  fraudRate: number | null;
}

export interface BacktestResult {
  thresholds: BandThresholds;
  totalCases: number;
  /** Cases with a confirmed label; the denominator for every rate. */
  labelledCases: number;
  /** Unknown-label cases, excluded from every count and rate by name. */
  excludedUnknown: number;
  bands: Record<DecisionBand, BandOutcome>;
  /** Confirmed fraud that would have been auto-approved / all fraud. */
  falseApproveRate: number | null;
  /** Legitimate cases that would have been rejected / all legitimate. */
  falseRejectRate: number | null;
  /** Share of labelled cases landing in manual review (reviewer workload). */
  reviewRate: number | null;
  /** Confirmed fraud caught in review or reject / all fraud. */
  captureRate: number | null;
}

function validateCases(cases: LabelledCase[]): void {
  if (!Array.isArray(cases) || cases.length === 0) {
    throw new RangeError("model-validation cases must be a non-empty array");
  }
  const seen = new Set<string>();
  for (const c of cases) {
    if (!c || typeof c.id !== "string" || c.id.length === 0) {
      throw new RangeError("model-validation case id must be a non-empty string");
    }
    if (seen.has(c.id)) {
      throw new RangeError(`model-validation duplicate case id: ${c.id}`);
    }
    seen.add(c.id);
    if (c.label !== "confirmed_fraud" && c.label !== "legitimate" && c.label !== "unknown") {
      throw new RangeError(`model-validation unknown outcome label for case ${c.id}: ${String(c.label)}`);
    }
  }
}

function validateThresholds(t: BandThresholds): void {
  if (
    !t ||
    !Number.isFinite(t.reviewAt) ||
    !Number.isFinite(t.rejectAt) ||
    t.reviewAt <= 0 ||
    t.rejectAt <= t.reviewAt
  ) {
    throw new RangeError(
      "model-validation thresholds must satisfy 0 < reviewAt < rejectAt",
    );
  }
}

export function decisionBand(score: number, thresholds: BandThresholds): DecisionBand {
  if (score >= thresholds.rejectAt) return "reject";
  if (score >= thresholds.reviewAt) return "review";
  return "approve";
}

const rate = (num: number, den: number): number | null => (den === 0 ? null : num / den);

/**
 * Replay labelled history through the scorecard at the given thresholds.
 * Unknown-label cases are counted in `excludedUnknown` and excluded from
 * every band count and rate denominator — an unlabelled case is evidence
 * of nothing, and silently treating it as legitimate would flatter the
 * false-approve rate.
 */
export function backtestScorecard(
  cases: LabelledCase[],
  thresholds: BandThresholds = CURRENT_THRESHOLDS,
): BacktestResult {
  validateCases(cases);
  validateThresholds(thresholds);

  const bands: Record<DecisionBand, BandOutcome> = {
    approve: { cases: 0, fraud: 0, legitimate: 0, fraudRate: null },
    review: { cases: 0, fraud: 0, legitimate: 0, fraudRate: null },
    reject: { cases: 0, fraud: 0, legitimate: 0, fraudRate: null },
  };
  let excludedUnknown = 0;
  let totalFraud = 0;
  let totalLegitimate = 0;

  for (const c of cases) {
    if (c.label === "unknown") {
      excludedUnknown++;
      continue;
    }
    const { score } = assessRisk(c.signals);
    const band = bands[decisionBand(score, thresholds)];
    band.cases++;
    if (c.label === "confirmed_fraud") {
      band.fraud++;
      totalFraud++;
    } else {
      band.legitimate++;
      totalLegitimate++;
    }
  }
  for (const band of Object.values(bands)) {
    band.fraudRate = rate(band.fraud, band.cases);
  }
  const labelledCases = totalFraud + totalLegitimate;
  return {
    thresholds,
    totalCases: cases.length,
    labelledCases,
    excludedUnknown,
    bands,
    falseApproveRate: rate(bands.approve.fraud, totalFraud),
    falseRejectRate: rate(bands.reject.legitimate, totalLegitimate),
    reviewRate: rate(bands.review.cases, labelledCases),
    captureRate: rate(bands.review.fraud + bands.reject.fraud, totalFraud),
  };
}

export interface ThresholdSimulation {
  current: BacktestResult;
  candidate: BacktestResult;
  /** Candidate minus current; rates are null when either side is null. */
  delta: {
    approveCases: number;
    reviewCases: number;
    rejectCases: number;
    falseApproveRate: number | null;
    falseRejectRate: number | null;
    reviewRate: number | null;
  };
}

/** Side-by-side backtest of candidate thresholds against the current ones. */
export function simulateThresholds(
  cases: LabelledCase[],
  candidate: BandThresholds,
  current: BandThresholds = CURRENT_THRESHOLDS,
): ThresholdSimulation {
  const cur = backtestScorecard(cases, current);
  const cand = backtestScorecard(cases, candidate);
  const rateDelta = (a: number | null, b: number | null): number | null =>
    a === null || b === null ? null : a - b;
  return {
    current: cur,
    candidate: cand,
    delta: {
      approveCases: cand.bands.approve.cases - cur.bands.approve.cases,
      reviewCases: cand.bands.review.cases - cur.bands.review.cases,
      rejectCases: cand.bands.reject.cases - cur.bands.reject.cases,
      falseApproveRate: rateDelta(cand.falseApproveRate, cur.falseApproveRate),
      falseRejectRate: rateDelta(cand.falseRejectRate, cur.falseRejectRate),
      reviewRate: rateDelta(cand.reviewRate, cur.reviewRate),
    },
  };
}

/** Share floor applied to empty PSI bins so the log term stays finite. */
export const PSI_SMOOTHING = 0.0001;

/** Default score bin edges; bins are (-inf,e0), [e0,e1), ..., [eLast,inf). */
export const PSI_DEFAULT_EDGES = [10, 20, 30, 40, 50, 60, 80, 100] as const;

export type PsiBand = "stable" | "moderate" | "significant";

export interface PsiBin {
  /** Inclusive lower bound; null for the open first bin. */
  lower: number | null;
  /** Exclusive upper bound; null for the open last bin. */
  upper: number | null;
  baselineShare: number;
  currentShare: number;
  /** (current - baseline) * ln(current / baseline), after smoothing. */
  contribution: number;
}

export interface PsiResult {
  psi: number;
  /** Industry rule of thumb: < 0.1 stable, < 0.25 moderate, else significant. */
  band: PsiBand;
  bins: PsiBin[];
  baselineCases: number;
  currentCases: number;
}

function validateScores(scores: number[], name: string): void {
  if (!Array.isArray(scores) || scores.length === 0) {
    throw new RangeError(`model-validation ${name} scores must be a non-empty array`);
  }
  for (const s of scores) {
    if (!Number.isFinite(s)) {
      throw new RangeError(`model-validation ${name} score must be finite: ${String(s)}`);
    }
  }
}

/**
 * Population Stability Index between a baseline cohort's scores and a
 * current cohort's. Empty bins are floored at PSI_SMOOTHING (0.01%) on
 * both sides before the log term, so a bin that appears or vanishes
 * contributes a large but finite amount instead of Infinity.
 */
export function populationStabilityIndex(
  baselineScores: number[],
  currentScores: number[],
  edges: readonly number[] = PSI_DEFAULT_EDGES,
): PsiResult {
  validateScores(baselineScores, "baseline");
  validateScores(currentScores, "current");
  for (let i = 0; i < edges.length; i++) {
    if (!Number.isFinite(edges[i]) || (i > 0 && edges[i] <= edges[i - 1])) {
      throw new RangeError("model-validation PSI edges must be strictly increasing");
    }
  }

  const binOf = (score: number): number => {
    let idx = 0;
    while (idx < edges.length && score >= edges[idx]) idx++;
    return idx;
  };
  const binCount = edges.length + 1;
  const baselineCounts = new Array<number>(binCount).fill(0);
  const currentCounts = new Array<number>(binCount).fill(0);
  for (const s of baselineScores) baselineCounts[binOf(s)]++;
  for (const s of currentScores) currentCounts[binOf(s)]++;

  const bins: PsiBin[] = [];
  let psi = 0;
  for (let i = 0; i < binCount; i++) {
    const baselineShare = Math.max(baselineCounts[i] / baselineScores.length, PSI_SMOOTHING);
    const currentShare = Math.max(currentCounts[i] / currentScores.length, PSI_SMOOTHING);
    const contribution = (currentShare - baselineShare) * Math.log(currentShare / baselineShare);
    psi += contribution;
    bins.push({
      lower: i === 0 ? null : edges[i - 1],
      upper: i === binCount - 1 ? null : edges[i],
      baselineShare,
      currentShare,
      contribution,
    });
  }
  const band: PsiBand = psi < 0.1 ? "stable" : psi < 0.25 ? "moderate" : "significant";
  return { psi, band, bins, baselineCases: baselineScores.length, currentCases: currentScores.length };
}

export interface WeightSensitivity {
  code: ReasonCode;
  deltaPoints: number;
  thresholds: BandThresholds;
  /** Band migration counts over all supplied cases, labels included or not. */
  migrations: Record<DecisionBand, Record<DecisionBand, number>>;
  /** Cases whose decision band changes under the perturbation. */
  changed: number;
  totalCases: number;
}

/**
 * Perturb one reason code's weight by `deltaPoints` (floored at zero
 * points for that reason) and count how many cases migrate decision
 * band. Migration is a population question, so unknown-label cases are
 * included here, unlike the backtest rates.
 */
export function weightSensitivity(
  cases: LabelledCase[],
  code: ReasonCode,
  deltaPoints: number,
  thresholds: BandThresholds = CURRENT_THRESHOLDS,
): WeightSensitivity {
  validateCases(cases);
  validateThresholds(thresholds);
  if (!Number.isFinite(deltaPoints)) {
    throw new RangeError("model-validation deltaPoints must be finite");
  }

  const migrations: Record<DecisionBand, Record<DecisionBand, number>> = {
    approve: { approve: 0, review: 0, reject: 0 },
    review: { approve: 0, review: 0, reject: 0 },
    reject: { approve: 0, review: 0, reject: 0 },
  };
  let changed = 0;
  for (const c of cases) {
    const { score, reasons } = assessRisk(c.signals);
    const reason = reasons.find((r) => r.code === code);
    const perturbed = reason
      ? score - reason.points + Math.max(0, reason.points + deltaPoints)
      : score;
    const from = decisionBand(score, thresholds);
    const to = decisionBand(perturbed, thresholds);
    migrations[from][to]++;
    if (from !== to) changed++;
  }
  return { code, deltaPoints, thresholds, migrations, changed, totalCases: cases.length };
}
