/**
 * Trade-based money-laundering (TBML) document screening.
 *
 * Trade finance moves value through goods, so the classic laundering
 * shapes hide in the documents rather than in the payment alone:
 * over- or under-invoicing against a reference price, payment for a
 * shipment that never happened (phantom shipment), a third party
 * paying the buyer's invoice, and the same invoice number reused
 * across trades. This monitor cross-matches the three caller-supplied
 * records for one trade — invoice, shipment, payment — and names
 * every red flag it finds:
 *
 * - Price deviation: invoice unit price against the caller-supplied
 *   reference unit price. Deviation at or beyond the threshold
 *   (default 20%, exact boundary included) is `OVER_INVOICING` above
 *   the reference and `UNDER_INVOICING` below it.
 * - Phantom shipment: a payment record with no shipment record is
 *   `PHANTOM_SHIPMENT`. No payment and no shipment is not flagged —
 *   the trade may simply not have shipped yet.
 * - Third-party payment: payer other than the buyer is
 *   `THIRD_PARTY_PAYMENT`.
 * - Duplicate invoice: the same seller reusing an invoice number
 *   (case/whitespace-normalised) on a different trade is
 *   `DUPLICATE_INVOICE` on the later trade. Re-assessing the same
 *   trade on the same facts is idempotent and never self-flags.
 * - Document consistency: declared invoice total that disagrees with
 *   quantity x unit price (`INVOICE_TOTAL_MISMATCH`), shipped
 *   quantity deviating from invoiced quantity beyond tolerance
 *   (`QUANTITY_MISMATCH`, exactly at tolerance passes), payment
 *   amount deviating from the invoice total beyond tolerance
 *   (`PAYMENT_AMOUNT_MISMATCH`), and payment currency differing from
 *   invoice currency (`CURRENCY_MISMATCH` — amounts are then not
 *   compared; no FX rate is invented).
 *
 * Flags carry pinned points and stack: document flags are scored
 * first in a fixed order, then caller-supplied transaction-monitoring
 * signals (the txmonitoring rule codes) in their pinned order,
 * regardless of input order, so the same facts always produce the
 * same score and reason-code sequence. At or beyond the review
 * threshold the trade is held for case review; at or beyond the
 * block threshold payment is blocked pending a named reviewer
 * disposition (release with a reason, or confirm suspicious, which
 * keeps the block permanently). Malformed records fail closed.
 *
 * Honest boundary: reference prices, tolerances, and points are
 * caller-supplied sample policy. This module checks no customs
 * database, price index, carrier, or bank record — invoice, shipment,
 * and payment records are supplied by the caller, and a flag is a
 * reason to review, not a finding of laundering. State is in-memory,
 * like the other registries.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";
import type { TxRuleCode } from "./txmonitoring.js";

export interface TradeInvoice {
  invoiceNumber: string;
  currency: string;
  /** Integer units shipped/invoiced. */
  quantity: number;
  /** Integer minor units per unit. */
  unitPriceMinor: number;
  /** Caller-supplied reference unit price, integer minor units. */
  referenceUnitPriceMinor: number;
  /** Declared invoice total, integer minor units, when stated. */
  declaredTotalMinor?: number;
}

export interface TradeShipment {
  shipmentId: string;
  quantity: number;
}

export interface TradePayment {
  paymentId: string;
  payerId: string;
  amountMinor: number;
  currency: string;
}

export interface TradeAssessmentInput {
  tradeId: string;
  buyerId: string;
  sellerId: string;
  invoice: TradeInvoice;
  /** Null/omitted when no shipment record exists for the trade. */
  shipment?: TradeShipment | null;
  /** Null/omitted when no payment has been made yet. */
  payment?: TradePayment | null;
  /** Transaction-monitoring rule codes already fired for this trade. */
  externalSignals?: readonly TxRuleCode[];
}

export interface TradeFinancePolicy {
  /** Price deviation at/above this (bps) flags over/under-invoicing. */
  priceDeviationThresholdBps?: number;
  /** Shipped-quantity deviation beyond this (bps) flags. */
  quantityToleranceBps?: number;
  /** Payment-amount deviation beyond this (bps) flags. */
  paymentToleranceBps?: number;
  /** Score at/above this holds the trade for case review. */
  reviewScoreThreshold?: number;
  /** Score at/above this blocks payment pending disposition. */
  blockScoreThreshold?: number;
}

export interface ResolvedTradeFinancePolicy {
  priceDeviationThresholdBps: number;
  quantityToleranceBps: number;
  paymentToleranceBps: number;
  reviewScoreThreshold: number;
  blockScoreThreshold: number;
}

export const DEFAULT_TRADE_FINANCE_POLICY: ResolvedTradeFinancePolicy = {
  priceDeviationThresholdBps: 2000,
  quantityToleranceBps: 500,
  paymentToleranceBps: 100,
  reviewScoreThreshold: 30,
  blockScoreThreshold: 60,
};

export const TRADE_SCORE_CAP = 100;

/** Pinned flag points, in scoring order. */
export const TRADE_FLAG_POINTS = {
  OVER_INVOICING: 30,
  UNDER_INVOICING: 30,
  PHANTOM_SHIPMENT: 40,
  THIRD_PARTY_PAYMENT: 25,
  DUPLICATE_INVOICE: 35,
  INVOICE_TOTAL_MISMATCH: 20,
  QUANTITY_MISMATCH: 20,
  PAYMENT_AMOUNT_MISMATCH: 20,
  CURRENCY_MISMATCH: 20,
} as const;

export type TradeFlagCode = keyof typeof TRADE_FLAG_POINTS;

/** Pinned points for merged transaction-monitoring signals, in order. */
export const TRADE_EXTERNAL_SIGNAL_POINTS: Readonly<Record<TxRuleCode, number>> = {
  VELOCITY: 10,
  STRUCTURING: 20,
  DORMANT_BURST: 15,
  HIGH_RISK_COUNTERPARTY: 25,
};

const EXTERNAL_SIGNAL_ORDER: readonly TxRuleCode[] = [
  "VELOCITY",
  "STRUCTURING",
  "DORMANT_BURST",
  "HIGH_RISK_COUNTERPARTY",
];

export type TradeDecision = "allow" | "review" | "block_payment";
export type TradeDisposition = "none" | "released_by_reviewer" | "confirmed_suspicious";

export interface TradeFlag {
  code: TradeFlagCode;
  points: number;
  detail: Record<string, number | string>;
}

export interface TradeAssessment {
  tradeId: string;
  decision: TradeDecision;
  disposition: TradeDisposition;
  /** Total score, capped at TRADE_SCORE_CAP. */
  score: number;
  scoreBreakdown: {
    documentPoints: number;
    externalSignalPoints: number;
    rawScore: number;
  };
  flags: TradeFlag[];
  /** Flag codes in scoring order, then TX_<rule> external signals. */
  reasonCodes: string[];
  /** Signed unit-price deviation from reference, in bps (rounded). */
  priceDeviationBps: number;
  /** Absolute shipped-vs-invoiced quantity deviation bps, if shipped. */
  quantityDeviationBps: number | null;
  /** Absolute payment-vs-invoice-total deviation bps, if comparable. */
  paymentDeviationBps: number | null;
  invoiceTotalMinor: number;
}

export interface TradePaymentAuthorization {
  tradeId: string;
  decision: "allow" | "hold_for_review" | "block";
  reasonCodes: string[];
}

export interface TradeFinanceReport {
  trades: number;
  byDecision: Record<TradeDecision, number>;
  byFlag: Partial<Record<TradeFlagCode, number>>;
  released: number;
  confirmedSuspicious: number;
  duplicateInvoiceGroups: number;
}

export type TradeFinanceErrorCode =
  | "TRADE_INVALID_POLICY"
  | "TRADE_INVALID_RECORD"
  | "TRADE_NOT_FOUND"
  | "TRADE_CONFLICT"
  | "TRADE_INVALID_DISPOSITION";

export class TradeFinanceError extends Error {
  readonly code: TradeFinanceErrorCode;
  constructor(code: TradeFinanceErrorCode, message: string) {
    super(message);
    this.name = "TradeFinanceError";
    this.code = code;
  }
}

export function resolveTradeFinancePolicy(
  partial: TradeFinancePolicy = {},
): ResolvedTradeFinancePolicy {
  const policy: ResolvedTradeFinancePolicy = {
    ...DEFAULT_TRADE_FINANCE_POLICY,
    ...partial,
  };
  const bad = (field: string, value: unknown, rule: string) => {
    throw new TradeFinanceError(
      "TRADE_INVALID_POLICY",
      `${field} must be ${rule}, got ${value}`,
    );
  };
  if (
    !Number.isInteger(policy.priceDeviationThresholdBps) ||
    policy.priceDeviationThresholdBps < 1 ||
    policy.priceDeviationThresholdBps > 9999
  ) {
    bad("priceDeviationThresholdBps", policy.priceDeviationThresholdBps, "an integer in [1, 9999]");
  }
  for (const field of ["quantityToleranceBps", "paymentToleranceBps"] as const) {
    if (!Number.isInteger(policy[field]) || policy[field] < 0 || policy[field] > 10000) {
      bad(field, policy[field], "an integer in [0, 10000]");
    }
  }
  if (
    !Number.isFinite(policy.reviewScoreThreshold) ||
    policy.reviewScoreThreshold <= 0 ||
    policy.reviewScoreThreshold > TRADE_SCORE_CAP
  ) {
    bad("reviewScoreThreshold", policy.reviewScoreThreshold, `in (0, ${TRADE_SCORE_CAP}]`);
  }
  if (
    !Number.isFinite(policy.blockScoreThreshold) ||
    policy.blockScoreThreshold <= policy.reviewScoreThreshold ||
    policy.blockScoreThreshold > TRADE_SCORE_CAP
  ) {
    bad(
      "blockScoreThreshold",
      policy.blockScoreThreshold,
      `in (reviewScoreThreshold, ${TRADE_SCORE_CAP}]`,
    );
  }
  return policy;
}

interface TradeRecord {
  fingerprint: string;
  assessment: Omit<TradeAssessment, "disposition">;
  disposition: TradeDisposition;
}

function hashId(id: string): string {
  return createHash("sha256").update(id).digest("hex").slice(0, 16);
}

function deviationBps(actual: number, expected: number): number {
  return Math.round(((actual - expected) * 10000) / expected);
}

export class TradeFinanceMonitor {
  private readonly policy: ResolvedTradeFinancePolicy;
  private readonly audit?: AuditLog;
  private readonly trades = new Map<string, TradeRecord>();
  /** sellerId + normalised invoice number -> first tradeId seen. */
  private readonly invoiceIndex = new Map<string, string>();
  private duplicateInvoiceGroups = 0;

  constructor(options: { policy?: TradeFinancePolicy; audit?: AuditLog } = {}) {
    this.policy = resolveTradeFinancePolicy(options.policy ?? {});
    this.audit = options.audit;
  }

  assess(input: TradeAssessmentInput, now = new Date()): TradeAssessment {
    this.validateInput(input);
    const fingerprint = createHash("sha256")
      .update(
        JSON.stringify({
          b: input.buyerId,
          s: input.sellerId,
          i: input.invoice,
          sh: input.shipment ?? null,
          p: input.payment ?? null,
          x: [...new Set(input.externalSignals ?? [])].sort(),
        }),
      )
      .digest("hex");
    const existing = this.trades.get(input.tradeId);
    if (existing) {
      if (existing.fingerprint === fingerprint) {
        return { ...existing.assessment, disposition: existing.disposition };
      }
      throw new TradeFinanceError(
        "TRADE_CONFLICT",
        `trade ${input.tradeId} already assessed on different facts`,
      );
    }

    const flags: TradeFlag[] = [];
    const add = (code: TradeFlagCode, detail: TradeFlag["detail"]) =>
      flags.push({ code, points: TRADE_FLAG_POINTS[code], detail });

    const { invoice, shipment, payment } = input;
    const invoiceTotalMinor = invoice.quantity * invoice.unitPriceMinor;
    const priceDeviationBps = deviationBps(
      invoice.unitPriceMinor,
      invoice.referenceUnitPriceMinor,
    );
    if (priceDeviationBps >= this.policy.priceDeviationThresholdBps) {
      add("OVER_INVOICING", { priceDeviationBps });
    } else if (priceDeviationBps <= -this.policy.priceDeviationThresholdBps) {
      add("UNDER_INVOICING", { priceDeviationBps });
    }
    if (payment && !shipment) {
      add("PHANTOM_SHIPMENT", { paymentAmountMinor: payment.amountMinor });
    }
    if (payment && payment.payerId !== input.buyerId) {
      add("THIRD_PARTY_PAYMENT", { payerIdHash: hashId(payment.payerId) });
    }
    const invoiceKey = `${input.sellerId}\n${invoice.invoiceNumber.trim().toUpperCase()}`;
    const firstSeenTradeId = this.invoiceIndex.get(invoiceKey);
    if (firstSeenTradeId !== undefined && firstSeenTradeId !== input.tradeId) {
      add("DUPLICATE_INVOICE", { firstSeenTradeIdHash: hashId(firstSeenTradeId) });
    }
    if (
      invoice.declaredTotalMinor !== undefined &&
      invoice.declaredTotalMinor !== invoiceTotalMinor
    ) {
      add("INVOICE_TOTAL_MISMATCH", {
        declaredTotalMinor: invoice.declaredTotalMinor,
        computedTotalMinor: invoiceTotalMinor,
      });
    }
    let quantityDeviationBps: number | null = null;
    if (shipment) {
      quantityDeviationBps = Math.abs(deviationBps(shipment.quantity, invoice.quantity));
      if (quantityDeviationBps > this.policy.quantityToleranceBps) {
        add("QUANTITY_MISMATCH", {
          quantityDeviationBps,
          invoicedQuantity: invoice.quantity,
          shippedQuantity: shipment.quantity,
        });
      }
    }
    let paymentDeviationBps: number | null = null;
    if (payment && payment.currency !== invoice.currency) {
      add("CURRENCY_MISMATCH", {
        invoiceCurrency: invoice.currency,
        paymentCurrency: payment.currency,
      });
    } else if (payment) {
      paymentDeviationBps = Math.abs(deviationBps(payment.amountMinor, invoiceTotalMinor));
      if (paymentDeviationBps > this.policy.paymentToleranceBps) {
        add("PAYMENT_AMOUNT_MISMATCH", {
          paymentDeviationBps,
          invoiceTotalMinor,
          paymentAmountMinor: payment.amountMinor,
        });
      }
    }

    const documentPoints = flags.reduce((sum, f) => sum + f.points, 0);
    const signals = EXTERNAL_SIGNAL_ORDER.filter((code) =>
      (input.externalSignals ?? []).includes(code),
    );
    const externalSignalPoints = signals.reduce(
      (sum, code) => sum + TRADE_EXTERNAL_SIGNAL_POINTS[code],
      0,
    );
    const rawScore = documentPoints + externalSignalPoints;
    const score = Math.min(rawScore, TRADE_SCORE_CAP);
    const decision: TradeDecision =
      score >= this.policy.blockScoreThreshold
        ? "block_payment"
        : score >= this.policy.reviewScoreThreshold
          ? "review"
          : "allow";
    const reasonCodes = [
      ...flags.map((f) => f.code),
      ...signals.map((code) => `TX_${code}`),
    ];

    const assessment: Omit<TradeAssessment, "disposition"> = {
      tradeId: input.tradeId,
      decision,
      score,
      scoreBreakdown: { documentPoints, externalSignalPoints, rawScore },
      flags,
      reasonCodes,
      priceDeviationBps,
      quantityDeviationBps,
      paymentDeviationBps,
      invoiceTotalMinor,
    };
    this.trades.set(input.tradeId, { fingerprint, assessment, disposition: "none" });
    if (firstSeenTradeId === undefined) {
      this.invoiceIndex.set(invoiceKey, input.tradeId);
    } else if (firstSeenTradeId !== input.tradeId) {
      this.duplicateInvoiceGroups += 1;
    }
    this.audit?.append(
      hashId(input.tradeId),
      "trade_assessed",
      { decision, score, reasonCodes },
      now,
    );
    return { ...assessment, disposition: "none" };
  }

  authorizePayment(tradeId: string): TradePaymentAuthorization {
    const record = this.mustFind(tradeId);
    if (record.disposition === "released_by_reviewer") {
      return { tradeId, decision: "allow", reasonCodes: ["MANUAL_RELEASE"] };
    }
    if (record.disposition === "confirmed_suspicious") {
      return {
        tradeId,
        decision: "block",
        reasonCodes: ["CONFIRMED_SUSPICIOUS", ...record.assessment.reasonCodes],
      };
    }
    const { decision, reasonCodes } = record.assessment;
    return {
      tradeId,
      decision:
        decision === "allow" ? "allow" : decision === "review" ? "hold_for_review" : "block",
      reasonCodes,
    };
  }

  dispose(
    tradeId: string,
    disposition: {
      action: "release" | "confirm_suspicious";
      reviewerId: string;
      reason: string;
    },
    now = new Date(),
  ): TradeAssessment {
    const record = this.mustFind(tradeId);
    if (
      !disposition ||
      (disposition.action !== "release" && disposition.action !== "confirm_suspicious") ||
      typeof disposition.reviewerId !== "string" ||
      disposition.reviewerId.trim() === "" ||
      typeof disposition.reason !== "string" ||
      disposition.reason.trim() === ""
    ) {
      throw new TradeFinanceError(
        "TRADE_INVALID_DISPOSITION",
        "disposition requires action release|confirm_suspicious, a reviewerId, and a reason",
      );
    }
    if (record.disposition !== "none") {
      throw new TradeFinanceError(
        "TRADE_INVALID_DISPOSITION",
        `trade ${tradeId} already disposed as ${record.disposition}`,
      );
    }
    if (record.assessment.decision === "allow") {
      throw new TradeFinanceError(
        "TRADE_INVALID_DISPOSITION",
        `trade ${tradeId} was allowed; there is no hold to dispose`,
      );
    }
    record.disposition =
      disposition.action === "release" ? "released_by_reviewer" : "confirmed_suspicious";
    this.audit?.append(
      hashId(tradeId),
      "trade_disposed",
      {
        disposition: record.disposition,
        reviewerIdHash: hashId(disposition.reviewerId),
      },
      now,
    );
    return { ...record.assessment, disposition: record.disposition };
  }

  report(): TradeFinanceReport {
    const byDecision: Record<TradeDecision, number> = {
      allow: 0,
      review: 0,
      block_payment: 0,
    };
    const byFlag: Partial<Record<TradeFlagCode, number>> = {};
    let released = 0;
    let confirmedSuspicious = 0;
    for (const record of this.trades.values()) {
      byDecision[record.assessment.decision] += 1;
      for (const flag of record.assessment.flags) {
        byFlag[flag.code] = (byFlag[flag.code] ?? 0) + 1;
      }
      if (record.disposition === "released_by_reviewer") released += 1;
      if (record.disposition === "confirmed_suspicious") confirmedSuspicious += 1;
    }
    return {
      trades: this.trades.size,
      byDecision,
      byFlag,
      released,
      confirmedSuspicious,
      duplicateInvoiceGroups: this.duplicateInvoiceGroups,
    };
  }

  private mustFind(tradeId: string): TradeRecord {
    const record = this.trades.get(tradeId);
    if (!record) {
      throw new TradeFinanceError("TRADE_NOT_FOUND", `unknown trade ${tradeId}`);
    }
    return record;
  }

  private validateInput(input: TradeAssessmentInput): void {
    const bad = (message: string): never => {
      throw new TradeFinanceError("TRADE_INVALID_RECORD", message);
    };
    if (!input || typeof input !== "object") bad("trade record must be an object");
    for (const field of ["tradeId", "buyerId", "sellerId"] as const) {
      if (typeof input[field] !== "string" || input[field].trim() === "") {
        bad(`${field} must be a non-empty string`);
      }
    }
    const invoice = input.invoice;
    if (!invoice || typeof invoice !== "object") bad("invoice is required");
    if (typeof invoice.invoiceNumber !== "string" || invoice.invoiceNumber.trim() === "") {
      bad("invoice.invoiceNumber must be a non-empty string");
    }
    if (!/^[A-Z]{3}$/.test(invoice.currency ?? "")) {
      bad("invoice.currency must be an uppercase ISO 4217 code");
    }
    for (const field of ["quantity", "unitPriceMinor", "referenceUnitPriceMinor"] as const) {
      if (!Number.isInteger(invoice[field]) || invoice[field] <= 0) {
        bad(`invoice.${field} must be a positive integer`);
      }
    }
    if (
      invoice.declaredTotalMinor !== undefined &&
      (!Number.isInteger(invoice.declaredTotalMinor) || invoice.declaredTotalMinor < 0)
    ) {
      bad("invoice.declaredTotalMinor must be a non-negative integer");
    }
    if (input.shipment != null) {
      const shipment = input.shipment;
      if (typeof shipment.shipmentId !== "string" || shipment.shipmentId.trim() === "") {
        bad("shipment.shipmentId must be a non-empty string");
      }
      if (!Number.isInteger(shipment.quantity) || shipment.quantity < 0) {
        bad("shipment.quantity must be a non-negative integer");
      }
    }
    if (input.payment != null) {
      const payment = input.payment;
      if (typeof payment.paymentId !== "string" || payment.paymentId.trim() === "") {
        bad("payment.paymentId must be a non-empty string");
      }
      if (typeof payment.payerId !== "string" || payment.payerId.trim() === "") {
        bad("payment.payerId must be a non-empty string");
      }
      if (!Number.isInteger(payment.amountMinor) || payment.amountMinor <= 0) {
        bad("payment.amountMinor must be a positive integer");
      }
      if (!/^[A-Z]{3}$/.test(payment.currency ?? "")) {
        bad("payment.currency must be an uppercase ISO 4217 code");
      }
    }
    for (const signal of input.externalSignals ?? []) {
      if (!EXTERNAL_SIGNAL_ORDER.includes(signal)) {
        bad(`unknown external signal: ${signal}`);
      }
    }
  }
}
