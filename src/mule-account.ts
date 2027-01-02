/**
 * Mule-account pass-through detection.
 *
 * A money-mule account is used as a conduit: funds arrive from many
 * senders and leave again quickly — to other beneficiaries, as cash,
 * or into crypto — leaving almost nothing behind, often on a new
 * account whose turnover dwarfs the customer's declared profile.
 * This monitor scores that shape over a caller-supplied transaction
 * window and names every signal it finds:
 *
 * - Rapid pass-through: debits are FIFO-matched against earlier
 *   credits; when at least 80% of inbound value is matched out with
 *   an amount-weighted dwell of 24h or less (exact boundaries fire),
 *   it is `RAPID_PASS_THROUGH`.
 * - Profile mismatch: inbound turnover strictly above 3x the declared
 *   expected monthly turnover is `HIGH_TURNOVER_VS_PROFILE` (exactly
 *   3x passes). No declared profile is named in `missingSignals`,
 *   never silently treated as consistent.
 * - New-account burst: an account younger than 90 days (exactly 90
 *   passes) receiving at least the high-turnover floor is
 *   `NEW_ACCOUNT_HIGH_TURNOVER`.
 * - Fan-in / fan-out: 10 or more distinct credit counterparties is
 *   `MANY_DISTINCT_SENDERS`; 10 or more distinct debit counterparties
 *   is `FAN_OUT_TO_MANY_BENEFICIARIES`. Transactions without a
 *   counterparty id are named as a missing signal instead of being
 *   counted as one anonymous party.
 * - Cash-out: cash/crypto-channel debits within 24h after an inbound
 *   credit totalling at least 50% of inbound value is
 *   `CASH_OUT_AFTER_INBOUND`.
 * - Near-threshold inbound cluster: 3 or more credits in the
 *   [90%, 100%) band below the reporting threshold is
 *   `NEAR_THRESHOLD_INBOUND_CLUSTER`.
 * - Round amounts: at least 5 transactions of which 80% or more are
 *   exact round hundreds is `ROUND_AMOUNT_PATTERN`.
 *
 * Flags carry pinned points and stack in a fixed order, then
 * caller-supplied transaction-monitoring rule codes merge in their
 * pinned order regardless of input order. At or beyond the review
 * threshold (default 30) the account is held for case review; at or
 * beyond the freeze threshold (default 60) outbound payments are
 * blocked pending a named reviewer disposition (release with a
 * reason, or confirm mule, which keeps the block). Amounts are
 * integer minor units, a single currency per assessment — mixed
 * currencies fail closed rather than inventing an FX rate.
 * Re-assessing on the same facts is idempotent; different facts,
 * duplicate transaction ids, future transactions, and malformed
 * records fail closed. Audit entries carry only hashed ids,
 * decision, score, and reason codes — never counterparty ids.
 *
 * Honest boundary: this is deterministic rule scoring over
 * caller-supplied transactions, not a validated fraud model and not
 * a finding that the account holder is a mule — recruited mules,
 * account-takeover victims, and legitimate high-turnover traders can
 * share parts of this shape, which is why disposition is a named
 * human decision. Thresholds are sample policy. State is in-memory.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";
import type { TxRuleCode } from "./txmonitoring.js";

export type MuleChannel = "bank_transfer" | "card" | "cash" | "crypto" | "other";

export interface MuleTransactionInput {
  id: string;
  direction: "credit" | "debit";
  /** Positive integer amount in minor units (e.g. cents). */
  amountMinor: number;
  /** ISO 4217 alphabetic code, uppercase (e.g. "USD"). */
  currency: string;
  /** ISO timestamp. */
  occurredAt: string;
  counterpartyId?: string;
  channel?: MuleChannel;
}

export interface MuleAccountInput {
  assessmentId: string;
  accountId: string;
  /** ISO timestamp the account was opened, when known. */
  accountOpenedAt?: string;
  /** Declared expected monthly inbound turnover, minor units. */
  expectedMonthlyTurnoverMinor?: number;
  transactions: readonly MuleTransactionInput[];
  /** Transaction-monitoring rule codes already fired for this account. */
  externalSignals?: readonly TxRuleCode[];
}

export interface MuleAccountPolicy {
  /** Matched-out share of inbound (bps) at/above which pass-through fires. */
  passThroughRatioThresholdBps?: number;
  /** Amount-weighted dwell at/below which pass-through counts as rapid. */
  maxDwellHours?: number;
  /** Inbound strictly above this multiple of declared profile flags. */
  profileMultipleThreshold?: number;
  /** Account younger than this (days) can flag new-account burst. */
  newAccountMaxAgeDays?: number;
  /** Inbound floor (minor units) for new-account burst. */
  highTurnoverFloorMinor?: number;
  /** Distinct senders at/above which fan-in fires. */
  fanInThreshold?: number;
  /** Distinct beneficiaries at/above which fan-out fires. */
  fanOutThreshold?: number;
  /** Cash-out share of inbound (bps) at/above which cash-out fires. */
  cashOutRatioThresholdBps?: number;
  /** Reporting threshold (minor units) for the near-threshold band. */
  reportingThresholdMinor?: number;
  /** Minimum near-threshold credits for the cluster flag. */
  nearThresholdMinCount?: number;
  /** Score at/above this holds the account for case review. */
  reviewScoreThreshold?: number;
  /** Score at/above this blocks outbound pending disposition. */
  freezeScoreThreshold?: number;
}

export interface ResolvedMuleAccountPolicy {
  passThroughRatioThresholdBps: number;
  maxDwellHours: number;
  profileMultipleThreshold: number;
  newAccountMaxAgeDays: number;
  highTurnoverFloorMinor: number;
  fanInThreshold: number;
  fanOutThreshold: number;
  cashOutRatioThresholdBps: number;
  reportingThresholdMinor: number;
  nearThresholdMinCount: number;
  reviewScoreThreshold: number;
  freezeScoreThreshold: number;
}

export const DEFAULT_MULE_ACCOUNT_POLICY: ResolvedMuleAccountPolicy = {
  passThroughRatioThresholdBps: 8000,
  maxDwellHours: 24,
  profileMultipleThreshold: 3,
  newAccountMaxAgeDays: 90,
  highTurnoverFloorMinor: 1_000_000,
  fanInThreshold: 10,
  fanOutThreshold: 10,
  cashOutRatioThresholdBps: 5000,
  reportingThresholdMinor: 1_000_000,
  nearThresholdMinCount: 3,
  reviewScoreThreshold: 30,
  freezeScoreThreshold: 60,
};

export const MULE_SCORE_CAP = 100;

/** Pinned flag points, in scoring order. */
export const MULE_FLAG_POINTS = {
  RAPID_PASS_THROUGH: 30,
  HIGH_TURNOVER_VS_PROFILE: 25,
  NEW_ACCOUNT_HIGH_TURNOVER: 20,
  CASH_OUT_AFTER_INBOUND: 20,
  NEAR_THRESHOLD_INBOUND_CLUSTER: 20,
  MANY_DISTINCT_SENDERS: 15,
  FAN_OUT_TO_MANY_BENEFICIARIES: 15,
  ROUND_AMOUNT_PATTERN: 10,
} as const;

export type MuleFlagCode = keyof typeof MULE_FLAG_POINTS;

/** Pinned points for merged transaction-monitoring signals, in order. */
export const MULE_EXTERNAL_SIGNAL_POINTS: Readonly<Record<TxRuleCode, number>> = {
  VELOCITY: 15,
  STRUCTURING: 25,
  DORMANT_BURST: 20,
  HIGH_RISK_COUNTERPARTY: 25,
};

const EXTERNAL_SIGNAL_ORDER: readonly TxRuleCode[] = [
  "VELOCITY",
  "STRUCTURING",
  "DORMANT_BURST",
  "HIGH_RISK_COUNTERPARTY",
];

const CHANNELS: readonly MuleChannel[] = ["bank_transfer", "card", "cash", "crypto", "other"];
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export type MuleDecision = "allow" | "review_required" | "freeze_recommended";
export type MuleDisposition = "none" | "released_by_reviewer" | "confirmed_mule";

export interface MuleFlag {
  code: MuleFlagCode;
  points: number;
  detail: Record<string, number | string | boolean>;
}

export interface MuleAccountAssessment {
  assessmentId: string;
  accountId: string;
  decision: MuleDecision;
  disposition: MuleDisposition;
  /** Total score, capped at MULE_SCORE_CAP. */
  score: number;
  scoreBreakdown: {
    behaviourPoints: number;
    externalSignalPoints: number;
    rawScore: number;
  };
  flags: MuleFlag[];
  /** Flag codes in scoring order, then merged external signal codes. */
  reasonCodes: string[];
  /** Signals the caller did not supply, in pinned order. */
  missingSignals: string[];
  metrics: {
    transactionCount: number;
    totalInMinor: number;
    totalOutMinor: number;
    /** FIFO-matched outbound as a share of inbound, bps (rounded). */
    passThroughRatioBps: number;
    /** Amount-weighted dwell of matched funds, hours (2dp); null if none matched. */
    weightedDwellHours: number | null;
    distinctSenders: number;
    distinctBeneficiaries: number;
    cashOutMinor: number;
    accountAgeDays: number | null;
  };
}

export interface MuleOutboundAuthorization {
  assessmentId: string;
  decision: "allow" | "hold_for_review" | "block";
  reasonCodes: string[];
}

export interface MuleAccountReport {
  assessments: number;
  byDecision: Record<MuleDecision, number>;
  byFlag: Partial<Record<MuleFlagCode, number>>;
  released: number;
  confirmedMule: number;
}

export type MuleAccountErrorCode =
  | "MULE_INVALID_POLICY"
  | "MULE_INVALID_RECORD"
  | "MULE_NOT_FOUND"
  | "MULE_CONFLICT"
  | "MULE_INVALID_DISPOSITION";

export class MuleAccountError extends Error {
  readonly code: MuleAccountErrorCode;
  constructor(code: MuleAccountErrorCode, message: string) {
    super(message);
    this.name = "MuleAccountError";
    this.code = code;
  }
}

export function resolveMuleAccountPolicy(
  partial: MuleAccountPolicy = {},
): ResolvedMuleAccountPolicy {
  const policy: ResolvedMuleAccountPolicy = { ...DEFAULT_MULE_ACCOUNT_POLICY, ...partial };
  const bad = (field: string, value: unknown, rule: string): never => {
    throw new MuleAccountError("MULE_INVALID_POLICY", `${field} must be ${rule}, got ${value}`);
  };
  const intIn = (field: keyof ResolvedMuleAccountPolicy, lo: number, hi: number) => {
    if (!Number.isInteger(policy[field]) || policy[field] < lo || policy[field] > hi) {
      bad(field, policy[field], `an integer in [${lo}, ${hi}]`);
    }
  };
  intIn("passThroughRatioThresholdBps", 1, 10000);
  intIn("cashOutRatioThresholdBps", 1, 10000);
  intIn("newAccountMaxAgeDays", 1, 3650);
  intIn("fanInThreshold", 2, 10000);
  intIn("fanOutThreshold", 2, 10000);
  intIn("nearThresholdMinCount", 2, 1000);
  for (const field of ["highTurnoverFloorMinor", "reportingThresholdMinor"] as const) {
    if (!Number.isSafeInteger(policy[field]) || policy[field] < 1) {
      bad(field, policy[field], "a positive safe integer");
    }
  }
  if (!Number.isFinite(policy.maxDwellHours) || policy.maxDwellHours <= 0 || policy.maxDwellHours > 24 * 365) {
    bad("maxDwellHours", policy.maxDwellHours, "in (0, 8760]");
  }
  if (
    !Number.isFinite(policy.profileMultipleThreshold) ||
    policy.profileMultipleThreshold <= 0 ||
    policy.profileMultipleThreshold > 1000
  ) {
    bad("profileMultipleThreshold", policy.profileMultipleThreshold, "in (0, 1000]");
  }
  if (
    !Number.isFinite(policy.reviewScoreThreshold) ||
    policy.reviewScoreThreshold <= 0 ||
    policy.reviewScoreThreshold > MULE_SCORE_CAP
  ) {
    bad("reviewScoreThreshold", policy.reviewScoreThreshold, `in (0, ${MULE_SCORE_CAP}]`);
  }
  if (
    !Number.isFinite(policy.freezeScoreThreshold) ||
    policy.freezeScoreThreshold <= policy.reviewScoreThreshold ||
    policy.freezeScoreThreshold > MULE_SCORE_CAP
  ) {
    bad("freezeScoreThreshold", policy.freezeScoreThreshold, `in (reviewScoreThreshold, ${MULE_SCORE_CAP}]`);
  }
  return policy;
}

interface AssessmentRecord {
  fingerprint: string;
  assessment: Omit<MuleAccountAssessment, "disposition">;
  disposition: MuleDisposition;
}

function hashId(id: string): string {
  return createHash("sha256").update(id).digest("hex").slice(0, 16);
}

export class MuleAccountMonitor {
  private readonly policy: ResolvedMuleAccountPolicy;
  private readonly audit?: AuditLog;
  private readonly assessments = new Map<string, AssessmentRecord>();

  constructor(options: { policy?: MuleAccountPolicy; audit?: AuditLog } = {}) {
    this.policy = resolveMuleAccountPolicy(options.policy ?? {});
    this.audit = options.audit;
  }

  assess(input: MuleAccountInput, now = new Date()): MuleAccountAssessment {
    this.validateInput(input, now);
    const fingerprint = createHash("sha256")
      .update(
        JSON.stringify({
          account: input.accountId,
          opened: input.accountOpenedAt ?? null,
          expected: input.expectedMonthlyTurnoverMinor ?? null,
          tx: [...input.transactions]
            .sort((a, b) => a.id.localeCompare(b.id))
            .map((t) => [t.id, t.direction, t.amountMinor, t.currency, t.occurredAt, t.counterpartyId ?? null, t.channel ?? null]),
          x: [...new Set(input.externalSignals ?? [])].sort(),
        }),
      )
      .digest("hex");
    const existing = this.assessments.get(input.assessmentId);
    if (existing) {
      if (existing.fingerprint === fingerprint) {
        return { ...existing.assessment, disposition: existing.disposition };
      }
      throw new MuleAccountError(
        "MULE_CONFLICT",
        `assessment ${input.assessmentId} already assessed on different facts`,
      );
    }

    const txs = [...input.transactions]
      .map((t) => ({ ...t, atMs: Date.parse(t.occurredAt) }))
      .sort((a, b) => a.atMs - b.atMs || a.id.localeCompare(b.id));
    const credits = txs.filter((t) => t.direction === "credit");
    const debits = txs.filter((t) => t.direction === "debit");
    const totalInMinor = credits.reduce((s, t) => s + t.amountMinor, 0);
    const totalOutMinor = debits.reduce((s, t) => s + t.amountMinor, 0);

    // FIFO-match debits against earlier credits for dwell measurement.
    const queue = credits.map((t) => ({ atMs: t.atMs, remaining: t.amountMinor }));
    let matchedMinor = 0;
    let dwellWeightedMs = 0;
    for (const debit of debits) {
      let remaining = debit.amountMinor;
      for (const lot of queue) {
        if (remaining === 0) break;
        if (lot.atMs > debit.atMs || lot.remaining === 0) continue;
        const take = Math.min(lot.remaining, remaining);
        lot.remaining -= take;
        remaining -= take;
        matchedMinor += take;
        dwellWeightedMs += take * (debit.atMs - lot.atMs);
      }
    }
    const passThroughRatioBps =
      totalInMinor === 0 ? 0 : Math.round((matchedMinor * 10000) / totalInMinor);
    const weightedDwellHours =
      matchedMinor === 0
        ? null
        : Math.round((dwellWeightedMs / matchedMinor / HOUR_MS) * 100) / 100;

    const distinctSenders = new Set(
      credits.map((t) => t.counterpartyId).filter((c): c is string => c !== undefined),
    ).size;
    const distinctBeneficiaries = new Set(
      debits.map((t) => t.counterpartyId).filter((c): c is string => c !== undefined),
    ).size;

    const cashOutMinor = debits
      .filter(
        (d) =>
          (d.channel === "cash" || d.channel === "crypto") &&
          credits.some((c) => c.atMs <= d.atMs && d.atMs - c.atMs <= DAY_MS),
      )
      .reduce((s, t) => s + t.amountMinor, 0);

    const accountAgeDays =
      input.accountOpenedAt === undefined
        ? null
        : Math.floor((now.getTime() - Date.parse(input.accountOpenedAt)) / DAY_MS);

    const flags: MuleFlag[] = [];
    const add = (code: MuleFlagCode, detail: MuleFlag["detail"]) =>
      flags.push({ code, points: MULE_FLAG_POINTS[code], detail });

    if (
      totalInMinor > 0 &&
      passThroughRatioBps >= this.policy.passThroughRatioThresholdBps &&
      weightedDwellHours !== null &&
      weightedDwellHours <= this.policy.maxDwellHours
    ) {
      add("RAPID_PASS_THROUGH", {
        passThroughRatioBps,
        weightedDwellHours,
        totalInMinor,
        totalOutMinor,
      });
    }
    if (
      input.expectedMonthlyTurnoverMinor !== undefined &&
      totalInMinor > input.expectedMonthlyTurnoverMinor * this.policy.profileMultipleThreshold
    ) {
      add("HIGH_TURNOVER_VS_PROFILE", {
        totalInMinor,
        expectedMonthlyTurnoverMinor: input.expectedMonthlyTurnoverMinor,
        multipleBps: Math.round((totalInMinor * 10000) / input.expectedMonthlyTurnoverMinor),
      });
    }
    if (
      accountAgeDays !== null &&
      accountAgeDays < this.policy.newAccountMaxAgeDays &&
      totalInMinor >= this.policy.highTurnoverFloorMinor
    ) {
      add("NEW_ACCOUNT_HIGH_TURNOVER", { accountAgeDays, totalInMinor });
    }
    if (
      totalInMinor > 0 &&
      cashOutMinor > 0 &&
      Math.round((cashOutMinor * 10000) / totalInMinor) >= this.policy.cashOutRatioThresholdBps
    ) {
      add("CASH_OUT_AFTER_INBOUND", {
        cashOutMinor,
        cashOutRatioBps: Math.round((cashOutMinor * 10000) / totalInMinor),
      });
    }
    const nearThresholdCount = credits.filter(
      (t) =>
        t.amountMinor < this.policy.reportingThresholdMinor &&
        t.amountMinor * 10 >= this.policy.reportingThresholdMinor * 9,
    ).length;
    if (nearThresholdCount >= this.policy.nearThresholdMinCount) {
      add("NEAR_THRESHOLD_INBOUND_CLUSTER", {
        nearThresholdCount,
        reportingThresholdMinor: this.policy.reportingThresholdMinor,
      });
    }
    if (distinctSenders >= this.policy.fanInThreshold) {
      add("MANY_DISTINCT_SENDERS", { distinctSenders });
    }
    if (distinctBeneficiaries >= this.policy.fanOutThreshold) {
      add("FAN_OUT_TO_MANY_BENEFICIARIES", { distinctBeneficiaries });
    }
    const roundCount = txs.filter((t) => t.amountMinor % 10000 === 0).length;
    if (txs.length >= 5 && roundCount * 10000 >= txs.length * 8000) {
      add("ROUND_AMOUNT_PATTERN", { roundCount, transactionCount: txs.length });
    }

    const missingSignals: string[] = [];
    if (input.accountOpenedAt === undefined) missingSignals.push("accountOpenedAt");
    if (input.expectedMonthlyTurnoverMinor === undefined) {
      missingSignals.push("expectedMonthlyTurnoverMinor");
    }
    if (txs.some((t) => t.counterpartyId === undefined)) missingSignals.push("counterpartyId");
    if (txs.some((t) => t.channel === undefined)) missingSignals.push("channel");

    const behaviourPoints = flags.reduce((sum, f) => sum + f.points, 0);
    const signals = EXTERNAL_SIGNAL_ORDER.filter((code) =>
      (input.externalSignals ?? []).includes(code),
    );
    const externalSignalPoints = signals.reduce(
      (sum, code) => sum + MULE_EXTERNAL_SIGNAL_POINTS[code],
      0,
    );
    const rawScore = behaviourPoints + externalSignalPoints;
    const score = Math.min(rawScore, MULE_SCORE_CAP);
    const decision: MuleDecision =
      score >= this.policy.freezeScoreThreshold
        ? "freeze_recommended"
        : score >= this.policy.reviewScoreThreshold
          ? "review_required"
          : "allow";
    const reasonCodes = [...flags.map((f) => f.code), ...signals];

    const assessment: Omit<MuleAccountAssessment, "disposition"> = {
      assessmentId: input.assessmentId,
      accountId: input.accountId,
      decision,
      score,
      scoreBreakdown: { behaviourPoints, externalSignalPoints, rawScore },
      flags,
      reasonCodes,
      missingSignals,
      metrics: {
        transactionCount: txs.length,
        totalInMinor,
        totalOutMinor,
        passThroughRatioBps,
        weightedDwellHours,
        distinctSenders,
        distinctBeneficiaries,
        cashOutMinor,
        accountAgeDays,
      },
    };
    this.assessments.set(input.assessmentId, { fingerprint, assessment, disposition: "none" });
    this.audit?.append(
      hashId(input.assessmentId),
      "mule_account_assessed",
      { accountIdHash: hashId(input.accountId), decision, score, reasonCodes, missingSignals },
      now,
    );
    return { ...assessment, disposition: "none" };
  }

  authorizeOutbound(assessmentId: string): MuleOutboundAuthorization {
    const record = this.mustFind(assessmentId);
    if (record.disposition === "released_by_reviewer") {
      return { assessmentId, decision: "allow", reasonCodes: ["MANUAL_RELEASE"] };
    }
    if (record.disposition === "confirmed_mule") {
      return {
        assessmentId,
        decision: "block",
        reasonCodes: ["CONFIRMED_MULE", ...record.assessment.reasonCodes],
      };
    }
    const { decision, reasonCodes } = record.assessment;
    return {
      assessmentId,
      decision:
        decision === "allow" ? "allow" : decision === "review_required" ? "hold_for_review" : "block",
      reasonCodes,
    };
  }

  dispose(
    assessmentId: string,
    disposition: { action: "release" | "confirm_mule"; reviewerId: string; reason: string },
    now = new Date(),
  ): MuleAccountAssessment {
    const record = this.mustFind(assessmentId);
    if (
      !disposition ||
      (disposition.action !== "release" && disposition.action !== "confirm_mule") ||
      typeof disposition.reviewerId !== "string" ||
      disposition.reviewerId.trim() === "" ||
      typeof disposition.reason !== "string" ||
      disposition.reason.trim() === ""
    ) {
      throw new MuleAccountError(
        "MULE_INVALID_DISPOSITION",
        "disposition requires action release|confirm_mule, a reviewerId, and a reason",
      );
    }
    if (record.disposition !== "none") {
      throw new MuleAccountError(
        "MULE_INVALID_DISPOSITION",
        `assessment ${assessmentId} already disposed as ${record.disposition}`,
      );
    }
    if (record.assessment.decision === "allow") {
      throw new MuleAccountError(
        "MULE_INVALID_DISPOSITION",
        `assessment ${assessmentId} was allowed; there is no hold to dispose`,
      );
    }
    record.disposition =
      disposition.action === "release" ? "released_by_reviewer" : "confirmed_mule";
    this.audit?.append(
      hashId(assessmentId),
      "mule_account_disposed",
      { disposition: record.disposition, reviewerIdHash: hashId(disposition.reviewerId) },
      now,
    );
    return { ...record.assessment, disposition: record.disposition };
  }

  report(): MuleAccountReport {
    const byDecision: Record<MuleDecision, number> = {
      allow: 0,
      review_required: 0,
      freeze_recommended: 0,
    };
    const byFlag: Partial<Record<MuleFlagCode, number>> = {};
    let released = 0;
    let confirmedMule = 0;
    for (const record of this.assessments.values()) {
      byDecision[record.assessment.decision] += 1;
      for (const flag of record.assessment.flags) {
        byFlag[flag.code] = (byFlag[flag.code] ?? 0) + 1;
      }
      if (record.disposition === "released_by_reviewer") released += 1;
      if (record.disposition === "confirmed_mule") confirmedMule += 1;
    }
    return { assessments: this.assessments.size, byDecision, byFlag, released, confirmedMule };
  }

  private mustFind(assessmentId: string): AssessmentRecord {
    const record = this.assessments.get(assessmentId);
    if (!record) {
      throw new MuleAccountError("MULE_NOT_FOUND", `unknown assessment ${assessmentId}`);
    }
    return record;
  }

  private validateInput(input: MuleAccountInput, now: Date): void {
    const bad = (message: string): never => {
      throw new MuleAccountError("MULE_INVALID_RECORD", message);
    };
    if (!input || typeof input !== "object") bad("assessment record must be an object");
    for (const field of ["assessmentId", "accountId"] as const) {
      if (typeof input[field] !== "string" || input[field].trim() === "") {
        bad(`${field} must be a non-empty string`);
      }
    }
    if (input.accountOpenedAt !== undefined) {
      const opened = Date.parse(input.accountOpenedAt);
      if (!Number.isFinite(opened)) bad("accountOpenedAt must be an ISO timestamp");
      if (opened > now.getTime()) bad("accountOpenedAt must not be in the future");
    }
    if (
      input.expectedMonthlyTurnoverMinor !== undefined &&
      (!Number.isSafeInteger(input.expectedMonthlyTurnoverMinor) ||
        input.expectedMonthlyTurnoverMinor < 1)
    ) {
      bad("expectedMonthlyTurnoverMinor must be a positive safe integer");
    }
    if (!Array.isArray(input.transactions)) bad("transactions must be an array");
    const seen = new Set<string>();
    let currency: string | null = null;
    for (const tx of input.transactions) {
      if (!tx || typeof tx !== "object") bad("each transaction must be an object");
      if (typeof tx.id !== "string" || tx.id.trim() === "") bad("transaction id must be non-empty");
      if (seen.has(tx.id)) bad(`duplicate transaction id: ${tx.id}`);
      seen.add(tx.id);
      if (tx.direction !== "credit" && tx.direction !== "debit") {
        bad(`transaction ${tx.id} direction must be credit|debit`);
      }
      if (!Number.isSafeInteger(tx.amountMinor) || tx.amountMinor < 1) {
        bad(`transaction ${tx.id} amountMinor must be a positive safe integer`);
      }
      if (typeof tx.currency !== "string" || !/^[A-Z]{3}$/.test(tx.currency)) {
        bad(`transaction ${tx.id} currency must be an uppercase ISO 4217 code`);
      }
      if (currency === null) currency = tx.currency;
      else if (tx.currency !== currency) {
        bad("mixed currencies in one assessment; no FX rate is invented");
      }
      const at = Date.parse(tx.occurredAt);
      if (!Number.isFinite(at)) bad(`transaction ${tx.id} occurredAt must be an ISO timestamp`);
      if (at > now.getTime()) bad(`transaction ${tx.id} occurredAt must not be in the future`);
      if (
        tx.counterpartyId !== undefined &&
        (typeof tx.counterpartyId !== "string" || tx.counterpartyId.trim() === "")
      ) {
        bad(`transaction ${tx.id} counterpartyId must be non-empty when supplied`);
      }
      if (tx.channel !== undefined && !CHANNELS.includes(tx.channel)) {
        bad(`transaction ${tx.id} channel is not a known channel`);
      }
    }
    for (const signal of input.externalSignals ?? []) {
      if (!EXTERNAL_SIGNAL_ORDER.includes(signal)) bad(`unknown external signal: ${signal}`);
    }
  }
}
