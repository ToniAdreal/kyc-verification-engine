import { describe, expect, it } from "vitest";
import {
  MuleAccountError,
  MuleAccountMonitor,
  type MuleAccountInput,
  type MuleTransactionInput,
} from "../src/mule-account.js";
import { AuditLog } from "../src/audit.js";

const now = new Date("2026-02-01T00:00:00Z");

function tx(overrides: Partial<MuleTransactionInput> & { id: string }): MuleTransactionInput {
  return {
    direction: "credit",
    amountMinor: 100_000,
    currency: "USD",
    occurredAt: "2026-01-30T00:00:00Z",
    counterpartyId: "sender-1",
    channel: "bank_transfer",
    ...overrides,
  };
}

function clean(overrides: Partial<MuleAccountInput> = {}): MuleAccountInput {
  return {
    assessmentId: "mule-1",
    accountId: "acct-1",
    accountOpenedAt: "2024-01-01T00:00:00Z",
    expectedMonthlyTurnoverMinor: 500_000,
    transactions: [
      tx({ id: "c1", amountMinor: 300_123 }),
      tx({
        id: "d1",
        direction: "debit",
        amountMinor: 50_123,
        occurredAt: "2026-01-31T12:00:00Z",
        counterpartyId: "landlord",
      }),
    ],
    ...overrides,
  };
}

describe("mule-account pass-through detection", () => {
  it("allows ordinary retained funds with no flags", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(clean(), now);
    expect(a.decision).toBe("allow");
    expect(a.score).toBe(0);
    expect(a.flags).toEqual([]);
    expect(a.missingSignals).toEqual([]);
    expect(a.metrics.passThroughRatioBps).toBe(1670);
    expect(monitor.authorizeOutbound("mule-1").decision).toBe("allow");
  });

  it("names unsupplied profile, account age, counterparty and channel", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(
      {
        assessmentId: "bare",
        accountId: "acct-bare",
        transactions: [tx({ id: "c1", counterpartyId: undefined, channel: undefined })],
      },
      now,
    );
    expect(a.missingSignals).toEqual([
      "accountOpenedAt",
      "expectedMonthlyTurnoverMinor",
      "counterpartyId",
      "channel",
    ]);
    expect(a.metrics.accountAgeDays).toBeNull();
  });

  it("fires rapid pass-through at the exact 80% / 24h boundaries", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(
      clean({
        transactions: [
          tx({ id: "c1", amountMinor: 100_123 }),
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 80_123, // 80.02% matched, dwell exactly 24h
            occurredAt: "2026-01-31T00:00:00Z",
            counterpartyId: "beneficiary-1",
          }),
        ],
      }),
      now,
    );
    expect(a.reasonCodes).toEqual(["RAPID_PASS_THROUGH"]);
    expect(a.metrics.weightedDwellHours).toBe(24);
    expect(a.score).toBe(30);
    expect(a.decision).toBe("review_required");
    expect(monitor.authorizeOutbound("mule-1").decision).toBe("hold_for_review");
  });

  it("does not fire pass-through when dwell exceeds 24h", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(
      clean({
        transactions: [
          tx({ id: "c1", amountMinor: 100_123, occurredAt: "2026-01-20T00:00:00Z" }),
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 95_123,
            occurredAt: "2026-01-31T00:00:00Z",
            counterpartyId: "beneficiary-1",
          }),
        ],
      }),
      now,
    );
    expect(a.reasonCodes).toEqual([]);
    expect(a.metrics.weightedDwellHours).toBe(264);
  });

  it("debits before any credit never match inbound funds", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(
      clean({
        transactions: [
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 95_123,
            occurredAt: "2026-01-29T00:00:00Z",
            counterpartyId: "beneficiary-1",
          }),
          tx({ id: "c1", amountMinor: 100_123 }),
        ],
      }),
      now,
    );
    expect(a.metrics.passThroughRatioBps).toBe(0);
    expect(a.metrics.weightedDwellHours).toBeNull();
    expect(a.reasonCodes).toEqual([]);
  });

  it("profile multiple: exactly 3x passes, above flags", () => {
    const monitor = new MuleAccountMonitor();
    const exact = monitor.assess(
      clean({ assessmentId: "exact", transactions: [tx({ id: "c1", amountMinor: 1_500_000 })] }),
      now,
    );
    expect(exact.reasonCodes).not.toContain("HIGH_TURNOVER_VS_PROFILE");
    const over = monitor.assess(
      clean({ assessmentId: "over", transactions: [tx({ id: "c1", amountMinor: 1_500_001 })] }),
      now,
    );
    expect(over.reasonCodes).toContain("HIGH_TURNOVER_VS_PROFILE");
    expect(over.flags[0].detail.multipleBps).toBe(30000);
  });

  it("new-account burst: age exactly 90 days passes, 89 flags at the floor", () => {
    const monitor = new MuleAccountMonitor();
    const txs = [tx({ id: "c1", amountMinor: 1_000_123 })];
    const exact = monitor.assess(
      clean({ assessmentId: "age90", accountOpenedAt: "2025-11-03T00:00:00Z", transactions: txs }),
      now,
    );
    expect(exact.metrics.accountAgeDays).toBe(90);
    expect(exact.reasonCodes).not.toContain("NEW_ACCOUNT_HIGH_TURNOVER");
    const young = monitor.assess(
      clean({ assessmentId: "age89", accountOpenedAt: "2025-11-04T00:00:00Z", transactions: txs }),
      now,
    );
    expect(young.reasonCodes).toContain("NEW_ACCOUNT_HIGH_TURNOVER");
  });

  it("cash-out at exactly 50% of inbound within 24h flags; late cash-out does not", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(
      clean({
        transactions: [
          tx({ id: "c1", amountMinor: 200_246, occurredAt: "2026-01-30T00:00:00Z" }),
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 100_123,
            occurredAt: "2026-01-30T12:00:00Z",
            counterpartyId: "atm",
            channel: "cash",
          }),
        ],
      }),
      now,
    );
    expect(a.reasonCodes).toContain("CASH_OUT_AFTER_INBOUND");
    const late = monitor.assess(
      clean({
        assessmentId: "late",
        transactions: [
          tx({ id: "c1", amountMinor: 200_246, occurredAt: "2026-01-20T00:00:00Z" }),
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 100_123,
            occurredAt: "2026-01-30T12:00:00Z",
            counterpartyId: "atm",
            channel: "crypto",
          }),
        ],
      }),
      now,
    );
    expect(late.reasonCodes).not.toContain("CASH_OUT_AFTER_INBOUND");
    expect(late.metrics.cashOutMinor).toBe(0);
  });

  it("near-threshold cluster counts the [90%,100%) band only", () => {
    const monitor = new MuleAccountMonitor();
    const a = monitor.assess(
      clean({
        expectedMonthlyTurnoverMinor: 10_000_000,
        transactions: [
          tx({ id: "c1", amountMinor: 900_000 }),
          tx({ id: "c2", amountMinor: 950_123, counterpartyId: "sender-2" }),
          tx({ id: "c3", amountMinor: 999_999, counterpartyId: "sender-3" }),
          tx({ id: "c4", amountMinor: 1_000_000, counterpartyId: "sender-4" }),
        ],
      }),
      now,
    );
    expect(a.reasonCodes).toContain("NEAR_THRESHOLD_INBOUND_CLUSTER");
    expect(a.flags.find((f) => f.code === "NEAR_THRESHOLD_INBOUND_CLUSTER")?.detail.nearThresholdCount).toBe(3);
  });

  it("fan-in and fan-out fire at exactly 10 distinct counterparties", () => {
    const monitor = new MuleAccountMonitor();
    const credits = Array.from({ length: 10 }, (_, i) =>
      tx({ id: `c${i}`, amountMinor: 10_123, counterpartyId: `sender-${i}` }),
    );
    const debits = Array.from({ length: 10 }, (_, i) =>
      tx({
        id: `d${i}`,
        direction: "debit" as const,
        amountMinor: 1_123,
        occurredAt: "2026-01-31T00:00:00Z",
        counterpartyId: `beneficiary-${i}`,
      }),
    );
    const a = monitor.assess(clean({ transactions: [...credits, ...debits] }), now);
    expect(a.reasonCodes).toEqual(
      expect.arrayContaining(["MANY_DISTINCT_SENDERS", "FAN_OUT_TO_MANY_BENEFICIARIES"]),
    );
    expect(a.metrics.distinctSenders).toBe(10);
    expect(a.metrics.distinctBeneficiaries).toBe(10);
  });

  it("round-amount pattern needs 5 transactions at 80% round", () => {
    const monitor = new MuleAccountMonitor();
    const round = [100_000, 200_000, 300_000, 400_000].map((amountMinor, i) =>
      tx({ id: `c${i}`, amountMinor, counterpartyId: `sender-${i}` }),
    );
    const a = monitor.assess(
      clean({
        expectedMonthlyTurnoverMinor: 10_000_000,
        transactions: [...round, tx({ id: "c9", amountMinor: 123, counterpartyId: "sender-9" })],
      }),
      now,
    );
    expect(a.reasonCodes).toContain("ROUND_AMOUNT_PATTERN");
  });

  it("worked example: stacked flags freeze and cap the score", () => {
    const monitor = new MuleAccountMonitor();
    const credits = Array.from({ length: 10 }, (_, i) =>
      tx({
        id: `c${i}`,
        amountMinor: 200_000,
        occurredAt: "2026-01-30T00:00:00Z",
        counterpartyId: `sender-${i}`,
      }),
    );
    const a = monitor.assess(
      {
        assessmentId: "mule-worked",
        accountId: "acct-worked",
        accountOpenedAt: "2026-01-20T00:00:00Z",
        expectedMonthlyTurnoverMinor: 300_000,
        transactions: [
          ...credits,
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 1_900_000,
            occurredAt: "2026-01-30T06:00:00Z",
            counterpartyId: "cash-out",
            channel: "cash",
          }),
        ],
        externalSignals: ["STRUCTURING", "VELOCITY"],
      },
      now,
    );
    expect(a.decision).toBe("freeze_recommended");
    expect(a.score).toBe(100);
    expect(a.scoreBreakdown.rawScore).toBeGreaterThan(100);
    // External signals merge in pinned order regardless of input order.
    expect(a.reasonCodes.slice(-2)).toEqual(["VELOCITY", "STRUCTURING"]);
    expect(a.reasonCodes).toContain("RAPID_PASS_THROUGH");
    expect(a.reasonCodes).toContain("MANY_DISTINCT_SENDERS");
    expect(monitor.authorizeOutbound("mule-worked").decision).toBe("block");
  });

  it("reviewer release unblocks; confirm-mule keeps the block", () => {
    const monitor = new MuleAccountMonitor();
    const flagged = (assessmentId: string): MuleAccountInput =>
      clean({
        assessmentId,
        transactions: [
          tx({ id: "c1", amountMinor: 100_123 }),
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 90_123,
            occurredAt: "2026-01-30T06:00:00Z",
            counterpartyId: "beneficiary-1",
          }),
        ],
      });
    monitor.assess(flagged("rel"), now);
    const released = monitor.dispose(
      "rel",
      { action: "release", reviewerId: "rev-1", reason: "verified payroll pass-through" },
      now,
    );
    expect(released.disposition).toBe("released_by_reviewer");
    expect(monitor.authorizeOutbound("rel").decision).toBe("allow");

    monitor.assess(flagged("conf"), now);
    monitor.dispose("conf", { action: "confirm_mule", reviewerId: "rev-2", reason: "recruited mule" }, now);
    const auth = monitor.authorizeOutbound("conf");
    expect(auth.decision).toBe("block");
    expect(auth.reasonCodes[0]).toBe("CONFIRMED_MULE");
    expect(() =>
      monitor.dispose("conf", { action: "release", reviewerId: "rev-2", reason: "again" }, now),
    ).toThrow(MuleAccountError);
  });

  it("disposing an allowed assessment is refused", () => {
    const monitor = new MuleAccountMonitor();
    monitor.assess(clean(), now);
    expect(() =>
      monitor.dispose("mule-1", { action: "release", reviewerId: "rev-1", reason: "x" }, now),
    ).toThrow(/no hold to dispose/);
  });

  it("re-assessment is idempotent; different facts conflict", () => {
    const monitor = new MuleAccountMonitor();
    const first = monitor.assess(clean(), now);
    expect(monitor.assess(clean(), now)).toEqual(first);
    expect(() =>
      monitor.assess(clean({ transactions: [tx({ id: "c1", amountMinor: 1 })] }), now),
    ).toThrow(/different facts/);
  });

  it("malformed records fail closed by name", () => {
    const monitor = new MuleAccountMonitor();
    const bad = (input: MuleAccountInput) => () => monitor.assess(input, now);
    expect(bad(clean({ transactions: [tx({ id: "c1" }), tx({ id: "c1" })] }))).toThrow(
      /duplicate transaction id/,
    );
    expect(
      bad(clean({ transactions: [tx({ id: "c1" }), tx({ id: "c2", currency: "EUR" })] })),
    ).toThrow(/mixed currencies/);
    expect(
      bad(clean({ transactions: [tx({ id: "c1", occurredAt: "2026-02-02T00:00:00Z" })] })),
    ).toThrow(/future/);
    expect(bad(clean({ transactions: [tx({ id: "c1", amountMinor: 0 })] }))).toThrow(
      /positive safe integer/,
    );
    expect(bad(clean({ accountOpenedAt: "2026-03-01T00:00:00Z" }))).toThrow(/future/);
  });

  it("invalid policy fails closed", () => {
    expect(() => new MuleAccountMonitor({ policy: { freezeScoreThreshold: 30 } })).toThrow(
      MuleAccountError,
    );
    expect(() => new MuleAccountMonitor({ policy: { fanInThreshold: 1 } })).toThrow(
      MuleAccountError,
    );
  });

  it("audit carries hashed ids only, never counterparty ids", () => {
    const audit = new AuditLog();
    const monitor = new MuleAccountMonitor({ audit });
    monitor.assess(clean(), now);
    const serialized = JSON.stringify(audit.all);
    expect(serialized).toContain("mule_account_assessed");
    expect(serialized).not.toContain("sender-1");
    expect(serialized).not.toContain("acct-1");
  });

  it("report aggregates decisions, flags and dispositions", () => {
    const monitor = new MuleAccountMonitor();
    monitor.assess(clean(), now);
    monitor.assess(
      clean({
        assessmentId: "flagged",
        transactions: [
          tx({ id: "c1", amountMinor: 100_123 }),
          tx({
            id: "d1",
            direction: "debit",
            amountMinor: 90_123,
            occurredAt: "2026-01-30T06:00:00Z",
            counterpartyId: "beneficiary-1",
          }),
        ],
      }),
      now,
    );
    const report = monitor.report();
    expect(report.assessments).toBe(2);
    expect(report.byDecision.allow).toBe(1);
    expect(report.byDecision.review_required).toBe(1);
    expect(report.byFlag.RAPID_PASS_THROUGH).toBe(1);
  });
});
