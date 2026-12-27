/**
 * Transaction monitoring: rule-based AML surveillance over
 * post-onboarding transactions.
 *
 * Onboarding verification answers "who is this customer?"; transaction
 * monitoring answers "what are they doing with the account?". Each
 * ingested transaction is evaluated against four deterministic rules:
 *
 *   - VELOCITY: count or aggregate amount inside a sliding window
 *     reaches the configured threshold (exactly at threshold fires).
 *   - STRUCTURING: several transactions each just below a reporting
 *     threshold (in the near-threshold band, never at/above it) whose
 *     window aggregate exceeds that threshold — the classic pattern
 *     for evading a reporting requirement by splitting.
 *   - DORMANT_BURST: a large transaction after a long inactivity gap.
 *   - HIGH_RISK_COUNTERPARTY: a counterparty flag hits a configured
 *     high-risk category.
 *
 * Every rule hit opens (or merges into) an alert linked to a review
 * case in the shared CaseStore, so alerts sit in the same manual-review
 * queue and hash-chained audit trail as onboarding cases. Repeat hits
 * for the same customer + rule inside the dedupe window merge into the
 * open alert instead of flooding the queue. Reviewers dispose alerts
 * as confirmed-suspicious or false-positive with a reason code; both
 * outcomes are audited and close the linked case.
 *
 * Amounts are integer minor units end to end (no float aggregation).
 * Window aggregates only sum same-currency, same-direction
 * transactions for the customer. Honest boundary: this is rule-based
 * threshold monitoring, not an ML model, and every threshold below is
 * sample configuration to be tuned per institution — not a regulatory
 * prescription.
 */

import type { AuditLog } from "./audit.js";
import type { CaseStore } from "./case.js";

export type TxDirection = "credit" | "debit";

export type TxRuleCode =
  | "VELOCITY"
  | "STRUCTURING"
  | "DORMANT_BURST"
  | "HIGH_RISK_COUNTERPARTY";

export interface TransactionEventInput {
  /** Caller-supplied id; generated as tx_N when omitted. Must be unique. */
  id?: string;
  customerId: string;
  /** Positive integer amount in minor units (e.g. cents). */
  amountMinor: number;
  /** ISO 4217 alphabetic code, uppercase (e.g. "USD"). */
  currency: string;
  direction: TxDirection;
  /** Counterparty risk flags/categories attached by upstream screening. */
  counterpartyFlags?: readonly string[];
  occurredAt: Date | string;
}

export interface TransactionEvent {
  id: string;
  customerId: string;
  amountMinor: number;
  currency: string;
  direction: TxDirection;
  counterpartyFlags: string[];
  occurredAt: Date;
}

export interface TxMonitoringPolicy {
  velocity: {
    windowMs: number;
    /** Fires when window count >= maxCount. */
    maxCount: number;
    /** Fires when window aggregate (minor units) >= maxAmountMinor. */
    maxAmountMinor: number;
  };
  structuring: {
    windowMs: number;
    /** Reporting threshold in minor units; single tx at/above is not structuring. */
    reportingThresholdMinor: number;
    /** Near-threshold band floor as integer percent of the threshold (1-99). */
    nearThresholdPercent: number;
    /** Minimum near-threshold transactions in the window. */
    minCount: number;
  };
  dormantBurst: {
    /** Inactivity gap at/above which the account counts as dormant. */
    inactivityMs: number;
    /** Fires when the post-gap amount >= minAmountMinor. */
    minAmountMinor: number;
  };
  highRiskCounterparty: {
    /** Counterparty flag categories that fire on any amount. */
    categories: readonly string[];
  };
  /** Same customer + rule hits within this span merge into one alert. */
  dedupeWindowMs: number;
}

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/** Sample thresholds — configuration, not regulatory prescription. */
export const DEFAULT_TX_MONITORING_POLICY: TxMonitoringPolicy = {
  velocity: { windowMs: HOUR_MS, maxCount: 10, maxAmountMinor: 500_000 },
  structuring: {
    windowMs: DAY_MS,
    reportingThresholdMinor: 1_000_000,
    nearThresholdPercent: 80,
    minCount: 3,
  },
  dormantBurst: { inactivityMs: 180 * DAY_MS, minAmountMinor: 500_000 },
  highRiskCounterparty: {
    categories: ["sanctions", "pep", "high_risk_jurisdiction", "mixer", "darknet_market"],
  },
  dedupeWindowMs: DAY_MS,
};

export type TxMonitoringPolicyInput = {
  velocity?: Partial<TxMonitoringPolicy["velocity"]>;
  structuring?: Partial<TxMonitoringPolicy["structuring"]>;
  dormantBurst?: Partial<TxMonitoringPolicy["dormantBurst"]>;
  highRiskCounterparty?: Partial<TxMonitoringPolicy["highRiskCounterparty"]>;
  dedupeWindowMs?: number;
};

function positiveInt(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`tx monitoring policy ${label} must be a positive integer`);
  }
  return value;
}

/** Merge a partial policy over the defaults, validated fail-closed. */
export function resolveTxMonitoringPolicy(
  input: TxMonitoringPolicyInput = {},
): TxMonitoringPolicy {
  const policy: TxMonitoringPolicy = {
    velocity: { ...DEFAULT_TX_MONITORING_POLICY.velocity, ...input.velocity },
    structuring: { ...DEFAULT_TX_MONITORING_POLICY.structuring, ...input.structuring },
    dormantBurst: { ...DEFAULT_TX_MONITORING_POLICY.dormantBurst, ...input.dormantBurst },
    highRiskCounterparty: {
      categories: [
        ...(input.highRiskCounterparty?.categories ??
          DEFAULT_TX_MONITORING_POLICY.highRiskCounterparty.categories),
      ],
    },
    dedupeWindowMs: input.dedupeWindowMs ?? DEFAULT_TX_MONITORING_POLICY.dedupeWindowMs,
  };
  positiveInt(policy.velocity.windowMs, "velocity.windowMs");
  positiveInt(policy.velocity.maxCount, "velocity.maxCount");
  positiveInt(policy.velocity.maxAmountMinor, "velocity.maxAmountMinor");
  positiveInt(policy.structuring.windowMs, "structuring.windowMs");
  positiveInt(policy.structuring.reportingThresholdMinor, "structuring.reportingThresholdMinor");
  positiveInt(policy.structuring.minCount, "structuring.minCount");
  if (
    !Number.isSafeInteger(policy.structuring.nearThresholdPercent) ||
    policy.structuring.nearThresholdPercent < 1 ||
    policy.structuring.nearThresholdPercent > 99
  ) {
    throw new RangeError(
      "tx monitoring policy structuring.nearThresholdPercent must be an integer in 1..99",
    );
  }
  positiveInt(policy.dormantBurst.inactivityMs, "dormantBurst.inactivityMs");
  positiveInt(policy.dormantBurst.minAmountMinor, "dormantBurst.minAmountMinor");
  positiveInt(policy.dedupeWindowMs, "dedupeWindowMs");
  if (
    policy.highRiskCounterparty.categories.length === 0 ||
    policy.highRiskCounterparty.categories.some((c) => typeof c !== "string" || !c.trim())
  ) {
    throw new RangeError(
      "tx monitoring policy highRiskCounterparty.categories must be non-empty strings",
    );
  }
  return policy;
}

/** Malformed transaction input; ingestion fails closed, nothing is recorded. */
export class TxMonitoringValidationError extends Error {
  readonly code = "TX_MONITORING_VALIDATION" as const;
  constructor(message: string) {
    super(message);
    this.name = "TxMonitoringValidationError";
  }
}

export type AlertDispositionOutcome = "CONFIRMED_SUSPICIOUS" | "FALSE_POSITIVE";

export const CONFIRMED_SUSPICIOUS_REASONS = [
  "STRUCTURING_CONFIRMED",
  "VELOCITY_ABUSE",
  "DORMANT_ACCOUNT_TAKEOVER_SUSPECTED",
  "HIGH_RISK_COUNTERPARTY_CONFIRMED",
  "OTHER_SUSPICIOUS",
] as const;

export const FALSE_POSITIVE_REASONS = [
  "LEGITIMATE_BUSINESS_ACTIVITY",
  "KNOWN_CUSTOMER_BEHAVIOR",
  "DATA_ERROR",
  "OTHER_FALSE_POSITIVE",
] as const;

export type AlertDispositionReason =
  | (typeof CONFIRMED_SUSPICIOUS_REASONS)[number]
  | (typeof FALSE_POSITIVE_REASONS)[number];

export interface AlertDisposition {
  outcome: AlertDispositionOutcome;
  reasonCode: AlertDispositionReason;
  reviewer: string;
  at: Date;
}

export interface TxAlert {
  id: string;
  customerId: string;
  rule: TxRuleCode;
  /** Linked review case in the shared CaseStore (kind "alert"). */
  caseId: string;
  status: "OPEN" | AlertDispositionOutcome;
  openedAt: Date;
  lastHitAt: Date;
  /** Rule firings merged into this alert (>= 1). */
  hitCount: number;
  /** Transactions that contributed to firings, in ingestion order. */
  transactionIds: string[];
  /** Evidence from the most recent firing. */
  evidence: Record<string, unknown>;
  disposition: AlertDisposition | null;
}

export interface TxRuleHit {
  rule: TxRuleCode;
  alert: TxAlert;
  /** True when the firing merged into an existing open alert. */
  merged: boolean;
  evidence: Record<string, unknown>;
}

export interface TxIngestResult {
  transaction: TransactionEvent;
  hits: TxRuleHit[];
}

export interface TxMonitoringReport {
  asOf: string;
  transactionsIngested: number;
  alertsOpened: number;
  openAlerts: number;
  disposedAlerts: number;
  /** disposed / opened; 0 when no alert has opened yet. */
  dispositionRate: number;
  /** Mean opened->disposed span; null until the first disposition. */
  meanDispositionMs: number | null;
  /** Firings (including merged) and distinct alerts, per rule. */
  ruleHits: Record<TxRuleCode, { hits: number; alerts: number }>;
  dispositions: Record<AlertDispositionOutcome, number>;
}

const RULE_CODES: TxRuleCode[] = [
  "VELOCITY",
  "STRUCTURING",
  "DORMANT_BURST",
  "HIGH_RISK_COUNTERPARTY",
];

export class TransactionMonitor {
  readonly policy: TxMonitoringPolicy;
  private transactions: TransactionEvent[] = [];
  private transactionIds = new Set<string>();
  private alerts = new Map<string, TxAlert>();
  private txCounter = 0;
  private alertCounter = 0;
  private ruleHitCounts: Record<TxRuleCode, number> = {
    VELOCITY: 0,
    STRUCTURING: 0,
    DORMANT_BURST: 0,
    HIGH_RISK_COUNTERPARTY: 0,
  };

  constructor(
    private readonly cases: CaseStore,
    private readonly audit: AuditLog,
    policy: TxMonitoringPolicyInput = {},
  ) {
    this.policy = resolveTxMonitoringPolicy(policy);
  }

  private validate(input: TransactionEventInput): TransactionEvent {
    if (!input || typeof input !== "object") {
      throw new TxMonitoringValidationError("transaction must be an object");
    }
    if (typeof input.customerId !== "string" || !input.customerId.trim()) {
      throw new TxMonitoringValidationError("transaction customerId must be a non-empty string");
    }
    if (!Number.isSafeInteger(input.amountMinor) || input.amountMinor < 1) {
      throw new TxMonitoringValidationError(
        "transaction amountMinor must be a positive integer (minor units)",
      );
    }
    if (typeof input.currency !== "string" || !/^[A-Z]{3}$/.test(input.currency)) {
      throw new TxMonitoringValidationError(
        "transaction currency must be an uppercase ISO 4217 code",
      );
    }
    if (input.direction !== "credit" && input.direction !== "debit") {
      throw new TxMonitoringValidationError('transaction direction must be "credit" or "debit"');
    }
    const flags = input.counterpartyFlags ?? [];
    if (!Array.isArray(flags) || flags.some((f) => typeof f !== "string" || !f.trim())) {
      throw new TxMonitoringValidationError(
        "transaction counterpartyFlags must be non-empty strings",
      );
    }
    const occurredAt =
      input.occurredAt instanceof Date ? input.occurredAt : new Date(input.occurredAt);
    if (Number.isNaN(occurredAt.getTime())) {
      throw new TxMonitoringValidationError("transaction occurredAt must be a valid date");
    }
    const id = input.id ?? `tx_${++this.txCounter}`;
    if (typeof id !== "string" || !id.trim()) {
      throw new TxMonitoringValidationError("transaction id must be a non-empty string");
    }
    if (this.transactionIds.has(id)) {
      throw new TxMonitoringValidationError(`duplicate transaction id ${id}`);
    }
    return {
      id,
      customerId: input.customerId,
      amountMinor: input.amountMinor,
      currency: input.currency,
      direction: input.direction,
      counterpartyFlags: [...new Set(flags)],
      occurredAt,
    };
  }

  /** Same customer/currency/direction transactions in (t-window, t], incl. tx. */
  private windowPeers(tx: TransactionEvent, windowMs: number): TransactionEvent[] {
    const t = tx.occurredAt.getTime();
    return this.transactions.filter(
      (p) =>
        p.customerId === tx.customerId &&
        p.currency === tx.currency &&
        p.direction === tx.direction &&
        p.occurredAt.getTime() > t - windowMs &&
        p.occurredAt.getTime() <= t,
    );
  }

  private evaluate(tx: TransactionEvent): { rule: TxRuleCode; evidence: Record<string, unknown>; contributing: string[] }[] {
    const hits: { rule: TxRuleCode; evidence: Record<string, unknown>; contributing: string[] }[] = [];
    const p = this.policy;

    // VELOCITY: count or aggregate inside the sliding window; exactly
    // at either threshold fires.
    const velocityPeers = this.windowPeers(tx, p.velocity.windowMs);
    const velocityAggregate = velocityPeers.reduce((sum, x) => sum + x.amountMinor, 0);
    if (
      velocityPeers.length >= p.velocity.maxCount ||
      velocityAggregate >= p.velocity.maxAmountMinor
    ) {
      hits.push({
        rule: "VELOCITY",
        contributing: velocityPeers.map((x) => x.id),
        evidence: {
          windowMs: p.velocity.windowMs,
          windowCount: velocityPeers.length,
          maxCount: p.velocity.maxCount,
          windowAggregateMinor: velocityAggregate,
          maxAmountMinor: p.velocity.maxAmountMinor,
          currency: tx.currency,
          direction: tx.direction,
        },
      });
    }

    // STRUCTURING: near-threshold transactions (band floor <= amount <
    // reporting threshold, integer comparison) numbering at least
    // minCount whose aggregate strictly exceeds the threshold. A
    // single transaction at/above the threshold is reportable, not
    // structuring, and never contributes.
    const threshold = p.structuring.reportingThresholdMinor;
    const inBand = (amount: number) =>
      amount < threshold && amount * 100 >= threshold * p.structuring.nearThresholdPercent;
    if (inBand(tx.amountMinor)) {
      const bandPeers = this.windowPeers(tx, p.structuring.windowMs).filter((x) =>
        inBand(x.amountMinor),
      );
      const aggregate = bandPeers.reduce((sum, x) => sum + x.amountMinor, 0);
      if (bandPeers.length >= p.structuring.minCount && aggregate > threshold) {
        hits.push({
          rule: "STRUCTURING",
          contributing: bandPeers.map((x) => x.id),
          evidence: {
            windowMs: p.structuring.windowMs,
            reportingThresholdMinor: threshold,
            nearThresholdPercent: p.structuring.nearThresholdPercent,
            nearThresholdCount: bandPeers.length,
            minCount: p.structuring.minCount,
            aggregateMinor: aggregate,
            currency: tx.currency,
            direction: tx.direction,
          },
        });
      }
    }

    // DORMANT_BURST: large transaction after a long gap since the
    // customer's previous transaction (any currency/direction). A
    // first-ever transaction has no dormancy history and never fires.
    if (tx.amountMinor >= p.dormantBurst.minAmountMinor) {
      const t = tx.occurredAt.getTime();
      let previousAt: number | null = null;
      for (const prior of this.transactions) {
        if (prior.customerId !== tx.customerId || prior.id === tx.id) continue;
        const at = prior.occurredAt.getTime();
        if (at < t && (previousAt === null || at > previousAt)) previousAt = at;
      }
      if (previousAt !== null && t - previousAt >= p.dormantBurst.inactivityMs) {
        hits.push({
          rule: "DORMANT_BURST",
          contributing: [tx.id],
          evidence: {
            inactivityMs: p.dormantBurst.inactivityMs,
            gapMs: t - previousAt,
            previousTransactionAt: new Date(previousAt).toISOString(),
            amountMinor: tx.amountMinor,
            minAmountMinor: p.dormantBurst.minAmountMinor,
            currency: tx.currency,
          },
        });
      }
    }

    // HIGH_RISK_COUNTERPARTY: any flag in the configured categories.
    const matched = tx.counterpartyFlags.filter((f) =>
      p.highRiskCounterparty.categories.includes(f),
    );
    if (matched.length > 0) {
      hits.push({
        rule: "HIGH_RISK_COUNTERPARTY",
        contributing: [tx.id],
        evidence: {
          matchedCategories: matched,
          counterpartyFlags: [...tx.counterpartyFlags],
          amountMinor: tx.amountMinor,
          currency: tx.currency,
        },
      });
    }

    return hits;
  }

  private openOrMergeAlert(
    tx: TransactionEvent,
    rule: TxRuleCode,
    evidence: Record<string, unknown>,
    contributing: string[],
  ): TxRuleHit {
    const t = tx.occurredAt.getTime();
    for (const alert of this.alerts.values()) {
      if (
        alert.status === "OPEN" &&
        alert.customerId === tx.customerId &&
        alert.rule === rule &&
        t - alert.lastHitAt.getTime() <= this.policy.dedupeWindowMs &&
        t >= alert.openedAt.getTime()
      ) {
        alert.hitCount++;
        alert.lastHitAt = tx.occurredAt;
        alert.evidence = evidence;
        for (const id of contributing) {
          if (!alert.transactionIds.includes(id)) alert.transactionIds.push(id);
        }
        this.audit.append(
          alert.caseId,
          "tx_alert_merged",
          { alertId: alert.id, rule, hitCount: alert.hitCount, transactionId: tx.id, evidence },
          tx.occurredAt,
        );
        return { rule, alert, merged: true, evidence };
      }
    }

    const alertCase = this.cases.create(tx.customerId, tx.occurredAt, "alert");
    const reason = `transaction monitoring: ${rule} alert for customer ${tx.customerId}`;
    this.cases.transition(alertCase.id, "DOCUMENT_CHECK", { reason, now: tx.occurredAt });
    this.cases.transition(alertCase.id, "SCREENING", { reason, now: tx.occurredAt });
    this.cases.transition(alertCase.id, "MANUAL_REVIEW", { reason, now: tx.occurredAt });

    const alert: TxAlert = {
      id: `alert_${++this.alertCounter}`,
      customerId: tx.customerId,
      rule,
      caseId: alertCase.id,
      status: "OPEN",
      openedAt: tx.occurredAt,
      lastHitAt: tx.occurredAt,
      hitCount: 1,
      transactionIds: [...contributing],
      evidence,
      disposition: null,
    };
    this.alerts.set(alert.id, alert);
    this.audit.append(
      alertCase.id,
      "tx_alert_opened",
      { alertId: alert.id, rule, customerId: tx.customerId, transactionId: tx.id, evidence },
      tx.occurredAt,
    );
    return { rule, alert, merged: false, evidence };
  }

  /**
   * Ingest one transaction and evaluate every rule. Malformed input
   * throws TxMonitoringValidationError and records nothing.
   */
  ingest(input: TransactionEventInput): TxIngestResult {
    const tx = this.validate(input);
    this.transactions.push(tx);
    this.transactionIds.add(tx.id);
    const hits = this.evaluate(tx).map(({ rule, evidence, contributing }) => {
      this.ruleHitCounts[rule]++;
      return this.openOrMergeAlert(tx, rule, evidence, contributing);
    });
    return { transaction: tx, hits };
  }

  getAlert(alertId: string): TxAlert {
    const alert = this.alerts.get(alertId);
    if (!alert) throw new Error(`unknown alert ${alertId}`);
    return alert;
  }

  /** Alerts linked to one review case, oldest first (evidence export). */
  alertsForCase(caseId: string): TxAlert[] {
    return [...this.alerts.values()].filter((a) => a.caseId === caseId);
  }

  allAlerts(): TxAlert[] {
    return [...this.alerts.values()];
  }

  /**
   * Dispose an open alert. Confirmed-suspicious rejects the linked
   * case; false-positive approves (clears) it without granting any
   * verification validity window. Reason codes must match the outcome;
   * double disposition fails closed. Both paths are audited.
   */
  disposeAlert(
    alertId: string,
    outcome: AlertDispositionOutcome,
    reasonCode: AlertDispositionReason,
    reviewer: string,
    now = new Date(),
  ): TxAlert {
    const alert = this.getAlert(alertId);
    if (alert.status !== "OPEN") {
      throw new Error(`alert ${alertId} is already disposed (${alert.status})`);
    }
    const allowed: readonly string[] =
      outcome === "CONFIRMED_SUSPICIOUS"
        ? CONFIRMED_SUSPICIOUS_REASONS
        : outcome === "FALSE_POSITIVE"
          ? FALSE_POSITIVE_REASONS
          : [];
    if (allowed.length === 0) {
      throw new TxMonitoringValidationError(
        'disposition outcome must be "CONFIRMED_SUSPICIOUS" or "FALSE_POSITIVE"',
      );
    }
    if (!allowed.includes(reasonCode)) {
      throw new TxMonitoringValidationError(
        `disposition reason ${reasonCode} does not match outcome ${outcome}`,
      );
    }
    if (typeof reviewer !== "string" || !reviewer.trim()) {
      throw new TxMonitoringValidationError("disposition reviewer must be a non-empty string");
    }
    alert.status = outcome;
    alert.disposition = { outcome, reasonCode, reviewer, at: now };
    this.cases.transition(alert.caseId, outcome === "CONFIRMED_SUSPICIOUS" ? "REJECTED" : "APPROVED", {
      reason: `tx alert ${alert.id} disposed ${outcome}: ${reasonCode} by ${reviewer}`,
      now,
    });
    this.audit.append(
      alert.caseId,
      "tx_alert_disposed",
      {
        alertId: alert.id,
        rule: alert.rule,
        outcome,
        reasonCode,
        reviewer,
        hitCount: alert.hitCount,
        dispositionMs: now.getTime() - alert.openedAt.getTime(),
      },
      now,
    );
    return alert;
  }

  report(now = new Date()): TxMonitoringReport {
    const alerts = this.allAlerts();
    const disposed = alerts.filter((a) => a.disposition !== null);
    const ruleHits = Object.fromEntries(
      RULE_CODES.map((rule) => [
        rule,
        {
          hits: this.ruleHitCounts[rule],
          alerts: alerts.filter((a) => a.rule === rule).length,
        },
      ]),
    ) as TxMonitoringReport["ruleHits"];
    return {
      asOf: now.toISOString(),
      transactionsIngested: this.transactions.length,
      alertsOpened: alerts.length,
      openAlerts: alerts.length - disposed.length,
      disposedAlerts: disposed.length,
      dispositionRate: alerts.length === 0 ? 0 : disposed.length / alerts.length,
      meanDispositionMs:
        disposed.length === 0
          ? null
          : disposed.reduce(
              (sum, a) => sum + (a.disposition!.at.getTime() - a.openedAt.getTime()),
              0,
            ) / disposed.length,
      ruleHits,
      dispositions: {
        CONFIRMED_SUSPICIOUS: disposed.filter((a) => a.status === "CONFIRMED_SUSPICIOUS").length,
        FALSE_POSITIVE: disposed.filter((a) => a.status === "FALSE_POSITIVE").length,
      },
    };
  }
}
