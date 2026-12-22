import { describe, expect, it } from "vitest";
import { AuditLog } from "../src/audit.js";
import { CaseStore } from "../src/case.js";
import { KycEngine } from "../src/engine.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";
import {
  TransactionMonitor,
  TxMonitoringValidationError,
  resolveTxMonitoringPolicy,
  type TransactionEventInput,
  type TxMonitoringPolicyInput,
} from "../src/txmonitoring.js";

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const T0 = Date.UTC(2026, 0, 1);

/** Small sample thresholds so boundary arithmetic stays readable. */
const POLICY: TxMonitoringPolicyInput = {
  velocity: { windowMs: HOUR, maxCount: 3, maxAmountMinor: 100_000 },
  structuring: {
    windowMs: DAY,
    reportingThresholdMinor: 100_000,
    nearThresholdPercent: 80,
    minCount: 3,
  },
  dormantBurst: { inactivityMs: 30 * DAY, minAmountMinor: 50_000 },
  highRiskCounterparty: { categories: ["sanctions", "mixer"] },
  dedupeWindowMs: DAY,
};

function monitor(policy: TxMonitoringPolicyInput = POLICY) {
  const audit = new AuditLog();
  const cases = new CaseStore(audit);
  return { audit, cases, mon: new TransactionMonitor(cases, audit, policy) };
}

let seq = 0;
function tx(over: Partial<TransactionEventInput> = {}): TransactionEventInput {
  return {
    id: `t_${++seq}`,
    customerId: "cust_1",
    amountMinor: 1_000,
    currency: "USD",
    direction: "debit",
    occurredAt: new Date(T0),
    ...over,
  };
}

describe("velocity rule", () => {
  it("fires exactly at the count threshold, not below", () => {
    const { mon } = monitor();
    expect(mon.ingest(tx({ occurredAt: new Date(T0) })).hits).toEqual([]);
    expect(mon.ingest(tx({ occurredAt: new Date(T0 + 60_000) })).hits).toEqual([]);
    const third = mon.ingest(tx({ occurredAt: new Date(T0 + 120_000) }));
    expect(third.hits.map((h) => h.rule)).toEqual(["VELOCITY"]);
    expect(third.hits[0].evidence.windowCount).toBe(3);
  });

  it("fires exactly at the amount threshold, not one minor unit below", () => {
    const { mon } = monitor();
    const below = mon.ingest(tx({ amountMinor: 99_999 }));
    expect(below.hits).toEqual([]);
    const { mon: mon2 } = monitor();
    const exact = mon2.ingest(tx({ amountMinor: 100_000 }));
    // 100_000 is at the reporting threshold, so structuring must not fire.
    expect(exact.hits.map((h) => h.rule)).toEqual(["VELOCITY"]);
    expect(exact.hits[0].evidence.windowAggregateMinor).toBe(100_000);
  });

  it("excludes transactions exactly one window old", () => {
    const { mon } = monitor();
    mon.ingest(tx({ occurredAt: new Date(T0) }));
    mon.ingest(tx({ occurredAt: new Date(T0 + HOUR - 1) }));
    // Third tx at T0+HOUR: the first is exactly windowMs old -> outside
    // (t-window, t], so the window holds 2, below maxCount 3.
    const third = mon.ingest(tx({ occurredAt: new Date(T0 + HOUR) }));
    expect(third.hits).toEqual([]);
  });

  it("does not aggregate across currencies or directions", () => {
    const { mon } = monitor();
    mon.ingest(tx({ amountMinor: 60_000, currency: "USD" }));
    mon.ingest(tx({ amountMinor: 60_000, currency: "EUR", occurredAt: new Date(T0 + 1) }));
    const third = mon.ingest(
      tx({ amountMinor: 60_000, direction: "credit", occurredAt: new Date(T0 + 2) }),
    );
    expect(third.hits).toEqual([]);
  });
});

describe("structuring rule", () => {
  // Space transactions >1h apart so the velocity amount rule stays quiet.
  const spaced = (n: number) => new Date(T0 + n * 2 * HOUR);

  it("fires when near-threshold splits aggregate over the threshold", () => {
    const { mon } = monitor();
    expect(mon.ingest(tx({ amountMinor: 90_000, occurredAt: spaced(0) })).hits).toEqual([]);
    expect(mon.ingest(tx({ amountMinor: 90_000, occurredAt: spaced(1) })).hits).toEqual([]);
    const third = mon.ingest(tx({ amountMinor: 90_000, occurredAt: spaced(2) }));
    expect(third.hits.map((h) => h.rule)).toEqual(["STRUCTURING"]);
    expect(third.hits[0].evidence.aggregateMinor).toBe(270_000);
    expect(third.hits[0].evidence.nearThresholdCount).toBe(3);
    expect(third.hits[0].alert.transactionIds).toHaveLength(3);
  });

  it("aggregate exactly at the threshold does not fire; one minor unit over does", () => {
    const policy: TxMonitoringPolicyInput = {
      ...POLICY,
      velocity: { windowMs: HOUR, maxCount: 99, maxAmountMinor: 10_000_000 },
      structuring: {
        windowMs: DAY,
        reportingThresholdMinor: 100_000,
        nearThresholdPercent: 40,
        minCount: 2,
      },
    };
    const { mon } = monitor(policy);
    mon.ingest(tx({ amountMinor: 50_000, occurredAt: spaced(0) }));
    const exact = mon.ingest(tx({ amountMinor: 50_000, occurredAt: spaced(1) }));
    expect(exact.hits).toEqual([]); // aggregate 100_000, not > threshold
    const over = mon.ingest(tx({ amountMinor: 50_001, occurredAt: spaced(2) }));
    expect(over.hits.map((h) => h.rule)).toEqual(["STRUCTURING"]);
    expect(over.hits[0].evidence.aggregateMinor).toBe(150_001);
  });

  it("band edges: exactly at the floor counts, below the floor and at the threshold do not", () => {
    const { mon } = monitor();
    // 79_999 is below the 80% floor; 100_000 is reportable, not structuring.
    mon.ingest(tx({ amountMinor: 79_999, occurredAt: spaced(0) }));
    mon.ingest(tx({ amountMinor: 100_000, occurredAt: spaced(1) }));
    mon.ingest(tx({ amountMinor: 80_000, occurredAt: spaced(2) }));
    const second = mon.ingest(tx({ amountMinor: 80_000, occurredAt: spaced(3) }));
    expect(second.hits.filter((h) => h.rule === "STRUCTURING")).toEqual([]);
    const third = mon.ingest(tx({ amountMinor: 80_000, occurredAt: spaced(4) }));
    expect(third.hits.map((h) => h.rule)).toEqual(["STRUCTURING"]);
    expect(third.hits[0].evidence.aggregateMinor).toBe(240_000);
  });

  it("integer minor-unit aggregation has no float error", () => {
    const policy: TxMonitoringPolicyInput = {
      ...POLICY,
      velocity: { windowMs: HOUR, maxCount: 99, maxAmountMinor: 10_000_000 },
      structuring: {
        windowMs: DAY,
        reportingThresholdMinor: 100_001,
        nearThresholdPercent: 33,
        minCount: 3,
      },
    };
    const { mon } = monitor(policy);
    mon.ingest(tx({ amountMinor: 33_334, occurredAt: spaced(0) }));
    mon.ingest(tx({ amountMinor: 33_334, occurredAt: spaced(1) }));
    const third = mon.ingest(tx({ amountMinor: 33_334, occurredAt: spaced(2) }));
    // 3 * 33_334 = 100_002 > 100_001 exactly.
    expect(third.hits.map((h) => h.rule)).toEqual(["STRUCTURING"]);
    expect(third.hits[0].evidence.aggregateMinor).toBe(100_002);
  });
});

describe("dormant-burst rule", () => {
  it("fires at exactly the inactivity gap and amount floor", () => {
    const { mon } = monitor();
    mon.ingest(tx({ amountMinor: 1_000, occurredAt: new Date(T0) }));
    const burst = mon.ingest(
      tx({ amountMinor: 50_000, occurredAt: new Date(T0 + 30 * DAY) }),
    );
    expect(burst.hits.map((h) => h.rule)).toEqual(["DORMANT_BURST"]);
    expect(burst.hits[0].evidence.gapMs).toBe(30 * DAY);
  });

  it("does not fire one millisecond short, below the amount floor, or on first activity", () => {
    const { mon } = monitor();
    // First-ever transaction: no dormancy history, never fires.
    expect(mon.ingest(tx({ amountMinor: 90_000, occurredAt: new Date(T0) })).hits).toEqual([]);
    const short = mon.ingest(
      tx({ amountMinor: 90_000, occurredAt: new Date(T0 + 30 * DAY - 1) }),
    );
    expect(short.hits.filter((h) => h.rule === "DORMANT_BURST")).toEqual([]);

    const { mon: mon2 } = monitor();
    mon2.ingest(tx({ amountMinor: 1_000, occurredAt: new Date(T0) }));
    const small = mon2.ingest(
      tx({ amountMinor: 49_999, occurredAt: new Date(T0 + 31 * DAY) }),
    );
    expect(small.hits).toEqual([]);
  });
});

describe("high-risk counterparty rule", () => {
  it("fires on a configured category at any amount, not on unknown flags", () => {
    const { mon } = monitor();
    expect(mon.ingest(tx({ counterpartyFlags: ["domestic"] })).hits).toEqual([]);
    const hit = mon.ingest(
      tx({ amountMinor: 1, counterpartyFlags: ["domestic", "mixer"], occurredAt: new Date(T0 + 1) }),
    );
    expect(hit.hits.map((h) => h.rule)).toEqual(["HIGH_RISK_COUNTERPARTY"]);
    expect(hit.hits[0].evidence.matchedCategories).toEqual(["mixer"]);
  });
});

describe("alert cases, dedupe, and disposition", () => {
  function velocityBurst(mon: TransactionMonitor, customerId: string, start: number) {
    let last;
    for (let i = 0; i < 3; i++) {
      last = mon.ingest(
        tx({ customerId, occurredAt: new Date(start + i * 60_000) }),
      );
    }
    return last!;
  }

  it("opens a linked MANUAL_REVIEW alert case in the shared queue and audit chain", () => {
    const { audit, cases, mon } = monitor();
    const hit = velocityBurst(mon, "cust_1", T0).hits[0];
    const alertCase = cases.get(hit.alert.caseId);
    expect(alertCase.kind).toBe("alert");
    expect(alertCase.state).toBe("MANUAL_REVIEW");
    expect(cases.reviewQueue().map((c) => c.id)).toContain(alertCase.id);
    expect(audit.verifyChain()).toBe(true);
    expect(audit.replayState(alertCase.id)).toBe("MANUAL_REVIEW");
    expect(audit.forCase(alertCase.id).map((e) => e.type)).toContain("tx_alert_opened");
  });

  it("merges repeat hits inside the dedupe window, opens a new alert after it", () => {
    const { audit, cases, mon } = monitor();
    const first = velocityBurst(mon, "cust_1", T0).hits[0];
    expect(first.merged).toBe(false);
    // More velocity hits an hour later merge into the same alert/case.
    const again = velocityBurst(mon, "cust_1", T0 + 2 * HOUR);
    expect(again.hits[0].merged).toBe(true);
    expect(again.hits[0].alert.id).toBe(first.alert.id);
    expect(again.hits[0].alert.hitCount).toBeGreaterThan(1);
    expect(cases.all().filter((c) => c.kind === "alert")).toHaveLength(1);
    expect(
      audit.forCase(first.alert.caseId).some((e) => e.type === "tx_alert_merged"),
    ).toBe(true);
    // A different customer gets a separate alert.
    const other = velocityBurst(mon, "cust_2", T0 + 2 * HOUR).hits[0];
    expect(other.alert.id).not.toBe(first.alert.id);
    // After the dedupe window from the last hit, a fresh alert opens.
    const later = velocityBurst(mon, "cust_1", T0 + 2 * DAY).hits[0];
    expect(later.merged).toBe(false);
    expect(later.alert.id).not.toBe(first.alert.id);
  });

  it("confirmed-suspicious disposition rejects the case and audits the reason", () => {
    const { audit, cases, mon } = monitor();
    const alert = velocityBurst(mon, "cust_1", T0).hits[0].alert;
    const disposed = mon.disposeAlert(
      alert.id,
      "CONFIRMED_SUSPICIOUS",
      "VELOCITY_ABUSE",
      "reviewer-7",
      new Date(T0 + 2 * HOUR),
    );
    expect(disposed.status).toBe("CONFIRMED_SUSPICIOUS");
    expect(cases.get(alert.caseId).state).toBe("REJECTED");
    const entry = audit.forCase(alert.caseId).find((e) => e.type === "tx_alert_disposed");
    expect(entry?.payload.reasonCode).toBe("VELOCITY_ABUSE");
    expect(entry?.payload.dispositionMs).toBe(2 * HOUR - 2 * 60_000);
    expect(audit.verifyChain()).toBe(true);
    // A later hit opens a new alert rather than merging into the disposed one.
    const next = velocityBurst(mon, "cust_1", T0 + 3 * HOUR).hits[0];
    expect(next.alert.id).not.toBe(alert.id);
  });

  it("false-positive disposition clears the case without granting validity", () => {
    const { cases, mon } = monitor();
    const alert = velocityBurst(mon, "cust_1", T0).hits[0].alert;
    mon.disposeAlert(
      alert.id,
      "FALSE_POSITIVE",
      "KNOWN_CUSTOMER_BEHAVIOR",
      "reviewer-7",
      new Date(T0 + HOUR),
    );
    const alertCase = cases.get(alert.caseId);
    expect(alertCase.state).toBe("APPROVED");
    expect(alertCase.verifiedAt).toBeNull();
    expect(alertCase.refreshDueAt).toBeNull();
  });

  it("disposition fails closed on reason mismatch, double disposition, unknown alert", () => {
    const { mon } = monitor();
    const alert = velocityBurst(mon, "cust_1", T0).hits[0].alert;
    expect(() =>
      mon.disposeAlert(alert.id, "FALSE_POSITIVE", "VELOCITY_ABUSE", "reviewer-7"),
    ).toThrow(TxMonitoringValidationError);
    expect(mon.getAlert(alert.id).status).toBe("OPEN");
    mon.disposeAlert(alert.id, "FALSE_POSITIVE", "DATA_ERROR", "reviewer-7");
    expect(() =>
      mon.disposeAlert(alert.id, "FALSE_POSITIVE", "DATA_ERROR", "reviewer-7"),
    ).toThrow(/already disposed/);
    expect(() =>
      mon.disposeAlert("alert_999", "FALSE_POSITIVE", "DATA_ERROR", "reviewer-7"),
    ).toThrow(/unknown alert/);
  });

  it("report counts rule hits, disposition rate, and mean disposition time", () => {
    const { mon } = monitor();
    const a = velocityBurst(mon, "cust_1", T0).hits[0].alert; // opened T0+2min
    const b = mon.ingest(
      tx({ customerId: "cust_2", counterpartyFlags: ["sanctions"], occurredAt: new Date(T0) }),
    ).hits[0].alert;
    mon.disposeAlert(a.id, "CONFIRMED_SUSPICIOUS", "VELOCITY_ABUSE", "r1", new Date(T0 + 2 * HOUR + 2 * 60_000));
    mon.disposeAlert(b.id, "FALSE_POSITIVE", "DATA_ERROR", "r1", new Date(T0 + 4 * HOUR));
    const report = mon.report(new Date(T0 + 5 * HOUR));
    expect(report.transactionsIngested).toBe(4);
    expect(report.alertsOpened).toBe(2);
    expect(report.openAlerts).toBe(0);
    expect(report.disposedAlerts).toBe(2);
    expect(report.dispositionRate).toBe(1);
    expect(report.meanDispositionMs).toBe(3 * HOUR);
    expect(report.ruleHits.VELOCITY).toEqual({ hits: 1, alerts: 1 });
    expect(report.ruleHits.HIGH_RISK_COUNTERPARTY).toEqual({ hits: 1, alerts: 1 });
    expect(report.ruleHits.STRUCTURING).toEqual({ hits: 0, alerts: 0 });
    expect(report.dispositions).toEqual({ CONFIRMED_SUSPICIOUS: 1, FALSE_POSITIVE: 1 });
  });

  it("empty report is zeroed with null mean disposition time", () => {
    const { mon } = monitor();
    const report = mon.report(new Date(T0));
    expect(report.alertsOpened).toBe(0);
    expect(report.dispositionRate).toBe(0);
    expect(report.meanDispositionMs).toBeNull();
  });
});

describe("fail-closed input and policy validation", () => {
  it("malformed transactions throw and record nothing", () => {
    const { cases, mon } = monitor();
    const bad: Partial<TransactionEventInput>[] = [
      { customerId: " " },
      { amountMinor: 0 },
      { amountMinor: -100 },
      { amountMinor: 10.5 },
      { currency: "usd" },
      { currency: "US" },
      { direction: "sideways" as never },
      { occurredAt: "not-a-date" },
      { counterpartyFlags: [""] },
    ];
    for (const over of bad) {
      expect(() => mon.ingest(tx(over))).toThrow(TxMonitoringValidationError);
    }
    expect(mon.report().transactionsIngested).toBe(0);
    expect(cases.all()).toHaveLength(0);
  });

  it("duplicate transaction ids are rejected", () => {
    const { mon } = monitor();
    mon.ingest(tx({ id: "dup_1" }));
    expect(() => mon.ingest(tx({ id: "dup_1" }))).toThrow(/duplicate transaction id/);
    expect(mon.report().transactionsIngested).toBe(1);
  });

  it("invalid policy values throw at construction", () => {
    expect(() =>
      resolveTxMonitoringPolicy({ structuring: { nearThresholdPercent: 100 } }),
    ).toThrow(RangeError);
    expect(() => resolveTxMonitoringPolicy({ velocity: { maxCount: 0 } })).toThrow(RangeError);
    expect(() =>
      resolveTxMonitoringPolicy({ highRiskCounterparty: { categories: [] } }),
    ).toThrow(RangeError);
  });
});

describe("engine integration", () => {
  it("KycEngine ingests, disposes, and reports with sample defaults", () => {
    const wl = new Watchlist();
    wl.load(SAMPLE_WATCHLIST, "sample-v1");
    const eng = new KycEngine(wl, "test-secret", { txMonitoring: POLICY });
    let alertId = "";
    for (let i = 0; i < 3; i++) {
      const res = eng.ingestTransaction(tx({ occurredAt: new Date(T0 + i * 60_000) }));
      if (res.hits.length > 0) alertId = res.hits[0].alert.id;
    }
    expect(alertId).toBe("alert_1");
    eng.disposeTxAlert(alertId, "FALSE_POSITIVE", "LEGITIMATE_BUSINESS_ACTIVITY", "reviewer-7", new Date(T0 + HOUR));
    const report = eng.txMonitoringReport(new Date(T0 + HOUR));
    expect(report.alertsOpened).toBe(1);
    expect(report.dispositionRate).toBe(1);
    expect(eng.audit.verifyChain()).toBe(true);
  });
});
