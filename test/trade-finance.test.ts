import { describe, expect, it } from "vitest";
import {
  TradeFinanceError,
  TradeFinanceMonitor,
  type TradeAssessmentInput,
} from "../src/trade-finance.js";
import { AuditLog } from "../src/audit.js";

const t0 = new Date("2026-01-01T00:00:00Z");

function clean(overrides: Partial<TradeAssessmentInput> = {}): TradeAssessmentInput {
  return {
    tradeId: "trade-1",
    buyerId: "buyer-1",
    sellerId: "seller-1",
    invoice: {
      invoiceNumber: "INV-100",
      currency: "USD",
      quantity: 100,
      unitPriceMinor: 1000,
      referenceUnitPriceMinor: 1000,
      declaredTotalMinor: 100_000,
    },
    shipment: { shipmentId: "ship-1", quantity: 100 },
    payment: { paymentId: "pay-1", payerId: "buyer-1", amountMinor: 100_000, currency: "USD" },
    ...overrides,
  };
}

describe("trade-based money-laundering screening", () => {
  it("allows a clean trade whose documents agree", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(clean(), t0);
    expect(a.decision).toBe("allow");
    expect(a.score).toBe(0);
    expect(a.flags).toEqual([]);
    expect(a.invoiceTotalMinor).toBe(100_000);
    expect(monitor.authorizePayment("trade-1").decision).toBe("allow");
  });

  it("flags over-invoicing at exactly the deviation threshold", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        invoice: {
          invoiceNumber: "INV-101",
          currency: "USD",
          quantity: 100,
          unitPriceMinor: 1200,
          referenceUnitPriceMinor: 1000,
        },
        payment: { paymentId: "pay-1", payerId: "buyer-1", amountMinor: 120_000, currency: "USD" },
      }),
      t0,
    );
    expect(a.priceDeviationBps).toBe(2000);
    expect(a.reasonCodes).toEqual(["OVER_INVOICING"]);
    expect(a.decision).toBe("review");
    expect(monitor.authorizePayment("trade-1").decision).toBe("hold_for_review");
  });

  it("does not flag price deviation one bp inside the threshold", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        invoice: {
          invoiceNumber: "INV-102",
          currency: "USD",
          quantity: 10000,
          unitPriceMinor: 1199,
          referenceUnitPriceMinor: 1000,
        },
        shipment: { shipmentId: "ship-1", quantity: 10000 },
        payment: {
          paymentId: "pay-1",
          payerId: "buyer-1",
          amountMinor: 11_990_000,
          currency: "USD",
        },
      }),
      t0,
    );
    expect(a.priceDeviationBps).toBe(1990);
    expect(a.decision).toBe("allow");
  });

  it("flags under-invoicing below the reference price", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        invoice: {
          invoiceNumber: "INV-103",
          currency: "USD",
          quantity: 100,
          unitPriceMinor: 800,
          referenceUnitPriceMinor: 1000,
        },
        payment: { paymentId: "pay-1", payerId: "buyer-1", amountMinor: 80_000, currency: "USD" },
      }),
      t0,
    );
    expect(a.priceDeviationBps).toBe(-2000);
    expect(a.reasonCodes).toEqual(["UNDER_INVOICING"]);
  });

  it("names phantom shipment when payment exists without a shipment", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(clean({ shipment: null }), t0);
    expect(a.reasonCodes).toEqual(["PHANTOM_SHIPMENT"]);
    expect(a.score).toBe(40);
    expect(a.decision).toBe("review");
  });

  it("does not flag a trade with neither shipment nor payment yet", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(clean({ shipment: null, payment: null }), t0);
    expect(a.decision).toBe("allow");
    expect(a.flags).toEqual([]);
  });

  it("names third-party payment when the payer is not the buyer", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        payment: { paymentId: "pay-1", payerId: "someone-else", amountMinor: 100_000, currency: "USD" },
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual(["THIRD_PARTY_PAYMENT"]);
    expect(a.score).toBe(25);
    expect(a.decision).toBe("allow");
    expect(JSON.stringify(a.flags)).not.toContain("someone-else");
  });

  it("flags a reused invoice number on a later trade from the same seller", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean(), t0);
    const a = monitor.assess(clean({ tradeId: "trade-2" }), t0);
    expect(a.reasonCodes).toEqual(["DUPLICATE_INVOICE"]);
    expect(monitor.report().duplicateInvoiceGroups).toBe(1);
  });

  it("normalises invoice numbers and scopes duplicates to the seller", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean(), t0);
    const otherSeller = monitor.assess(
      clean({ tradeId: "trade-2", sellerId: "seller-2" }),
      t0,
    );
    expect(otherSeller.flags).toEqual([]);
    const reused = monitor.assess(
      clean({
        tradeId: "trade-3",
        invoice: { ...clean().invoice, invoiceNumber: " inv-100 " },
      }),
      t0,
    );
    expect(reused.reasonCodes).toEqual(["DUPLICATE_INVOICE"]);
  });

  it("re-assessing the same trade on the same facts is idempotent, never self-flagging", () => {
    const monitor = new TradeFinanceMonitor();
    const first = monitor.assess(clean(), t0);
    const second = monitor.assess(clean(), t0);
    expect(second).toEqual(first);
    expect(monitor.report().trades).toBe(1);
  });

  it("refuses re-assessment of a trade on different facts", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean(), t0);
    expect(() => monitor.assess(clean({ buyerId: "buyer-2" }), t0)).toThrowError(
      expect.objectContaining({ code: "TRADE_CONFLICT" }),
    );
  });

  it("flags declared-total, quantity, and payment-amount mismatches", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        invoice: { ...clean().invoice, declaredTotalMinor: 90_000 },
        shipment: { shipmentId: "ship-1", quantity: 80 },
        payment: { paymentId: "pay-1", payerId: "buyer-1", amountMinor: 120_000, currency: "USD" },
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual([
      "INVOICE_TOTAL_MISMATCH",
      "QUANTITY_MISMATCH",
      "PAYMENT_AMOUNT_MISMATCH",
    ]);
    expect(a.quantityDeviationBps).toBe(2000);
    expect(a.paymentDeviationBps).toBe(2000);
    expect(a.score).toBe(60);
    expect(a.decision).toBe("block_payment");
  });

  it("passes quantity exactly at tolerance and flags beyond it", () => {
    const monitor = new TradeFinanceMonitor();
    const at = monitor.assess(
      clean({ shipment: { shipmentId: "ship-1", quantity: 95 } }),
      t0,
    );
    expect(at.quantityDeviationBps).toBe(500);
    expect(at.flags).toEqual([]);
    const beyond = new TradeFinanceMonitor().assess(
      clean({ shipment: { shipmentId: "ship-1", quantity: 94 } }),
      t0,
    );
    expect(beyond.reasonCodes).toEqual(["QUANTITY_MISMATCH"]);
  });

  it("names currency mismatch and does not compare amounts across currencies", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        payment: { paymentId: "pay-1", payerId: "buyer-1", amountMinor: 1, currency: "EUR" },
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual(["CURRENCY_MISMATCH"]);
    expect(a.paymentDeviationBps).toBeNull();
  });

  it("stacks flags past the block threshold and blocks payment", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        invoice: {
          invoiceNumber: "INV-104",
          currency: "USD",
          quantity: 100,
          unitPriceMinor: 1500,
          referenceUnitPriceMinor: 1000,
        },
        shipment: null,
        payment: { paymentId: "pay-1", payerId: "third-party", amountMinor: 150_000, currency: "USD" },
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual([
      "OVER_INVOICING",
      "PHANTOM_SHIPMENT",
      "THIRD_PARTY_PAYMENT",
    ]);
    expect(a.score).toBe(95);
    expect(a.decision).toBe("block_payment");
    expect(monitor.authorizePayment("trade-1").decision).toBe("block");
  });

  it("merges transaction-monitoring signals after document flags in pinned order", () => {
    const monitor = new TradeFinanceMonitor();
    const a = monitor.assess(
      clean({
        shipment: null,
        externalSignals: ["HIGH_RISK_COUNTERPARTY", "STRUCTURING", "STRUCTURING"],
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual([
      "PHANTOM_SHIPMENT",
      "TX_STRUCTURING",
      "TX_HIGH_RISK_COUNTERPARTY",
    ]);
    expect(a.scoreBreakdown).toEqual({
      documentPoints: 40,
      externalSignalPoints: 45,
      rawScore: 85,
    });
    expect(a.decision).toBe("block_payment");
  });

  it("caps the score at 100 while keeping the raw score visible", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean(), t0);
    const a = monitor.assess(
      clean({
        tradeId: "trade-2",
        invoice: {
          invoiceNumber: "INV-100",
          currency: "USD",
          quantity: 100,
          unitPriceMinor: 2000,
          referenceUnitPriceMinor: 1000,
          declaredTotalMinor: 1,
        },
        shipment: null,
        payment: { paymentId: "pay-2", payerId: "third-party", amountMinor: 200_000, currency: "USD" },
        externalSignals: ["HIGH_RISK_COUNTERPARTY"],
      }),
      t0,
    );
    expect(a.score).toBe(100);
    expect(a.scoreBreakdown.rawScore).toBeGreaterThan(100);
  });

  it("releases a blocked trade only through a named reviewer disposition", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean({ shipment: null, externalSignals: ["STRUCTURING"] }), t0);
    expect(monitor.authorizePayment("trade-1").decision).toBe("block");
    const released = monitor.dispose(
      "trade-1",
      { action: "release", reviewerId: "rev-1", reason: "bill of lading verified" },
      t0,
    );
    expect(released.disposition).toBe("released_by_reviewer");
    expect(monitor.authorizePayment("trade-1")).toEqual({
      tradeId: "trade-1",
      decision: "allow",
      reasonCodes: ["MANUAL_RELEASE"],
    });
    expect(() =>
      monitor.dispose("trade-1", { action: "release", reviewerId: "rev-1", reason: "again" }, t0),
    ).toThrowError(expect.objectContaining({ code: "TRADE_INVALID_DISPOSITION" }));
  });

  it("keeps a confirmed-suspicious trade blocked permanently", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean({ shipment: null, externalSignals: ["STRUCTURING"] }), t0);
    monitor.dispose(
      "trade-1",
      { action: "confirm_suspicious", reviewerId: "rev-1", reason: "no carrier record" },
      t0,
    );
    const auth = monitor.authorizePayment("trade-1");
    expect(auth.decision).toBe("block");
    expect(auth.reasonCodes[0]).toBe("CONFIRMED_SUSPICIOUS");
    expect(monitor.report().confirmedSuspicious).toBe(1);
  });

  it("refuses disposition of an allowed trade and disposition without a reason", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean(), t0);
    expect(() =>
      monitor.dispose("trade-1", { action: "release", reviewerId: "rev-1", reason: "ok" }, t0),
    ).toThrowError(expect.objectContaining({ code: "TRADE_INVALID_DISPOSITION" }));

    const held = new TradeFinanceMonitor();
    held.assess(clean({ shipment: null }), t0);
    expect(() =>
      held.dispose("trade-1", { action: "release", reviewerId: "rev-1", reason: " " }, t0),
    ).toThrowError(expect.objectContaining({ code: "TRADE_INVALID_DISPOSITION" }));
  });

  it("fails closed on malformed records and unknown signals", () => {
    const monitor = new TradeFinanceMonitor();
    const malformed: TradeAssessmentInput[] = [
      clean({ invoice: { ...clean().invoice, quantity: 0 } }),
      clean({ invoice: { ...clean().invoice, unitPriceMinor: 10.5 } }),
      clean({ invoice: { ...clean().invoice, currency: "usd" } }),
      clean({ invoice: { ...clean().invoice, referenceUnitPriceMinor: 0 } }),
      clean({
        payment: { paymentId: "pay-1", payerId: "buyer-1", amountMinor: -1, currency: "USD" },
      }),
      clean({ externalSignals: ["NOPE" as never] }),
    ];
    for (const input of malformed) {
      expect(() => monitor.assess(input, t0)).toThrowError(TradeFinanceError);
    }
    expect(monitor.report().trades).toBe(0);
  });

  it("validates policy thresholds", () => {
    expect(() => new TradeFinanceMonitor({ policy: { priceDeviationThresholdBps: 0 } })).toThrowError(
      expect.objectContaining({ code: "TRADE_INVALID_POLICY" }),
    );
    expect(
      () =>
        new TradeFinanceMonitor({
          policy: { reviewScoreThreshold: 60, blockScoreThreshold: 60 },
        }),
    ).toThrowError(expect.objectContaining({ code: "TRADE_INVALID_POLICY" }));
  });

  it("audits by hashed trade id without raw party ids", () => {
    const audit = new AuditLog();
    const monitor = new TradeFinanceMonitor({ audit });
    monitor.assess(
      clean({
        payment: { paymentId: "pay-1", payerId: "secret-payer", amountMinor: 100_000, currency: "USD" },
      }),
      t0,
    );
    const entries = audit.all;
    expect(entries).toHaveLength(1);
    expect(entries[0].type).toBe("trade_assessed");
    expect(JSON.stringify(entries)).not.toContain("secret-payer");
    expect(JSON.stringify(entries)).not.toContain("buyer-1");
    expect(audit.verifyChain()).toBe(true);
  });

  it("reports decisions and flag counts", () => {
    const monitor = new TradeFinanceMonitor();
    monitor.assess(clean(), t0);
    monitor.assess(clean({ tradeId: "trade-2", invoice: { ...clean().invoice, invoiceNumber: "INV-200" }, shipment: null }), t0);
    const report = monitor.report();
    expect(report.trades).toBe(2);
    expect(report.byDecision).toEqual({ allow: 1, review: 1, block_payment: 0 });
    expect(report.byFlag).toEqual({ PHANTOM_SHIPMENT: 1 });
  });
});
