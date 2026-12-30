import { describe, expect, it } from "vitest";
import {
  AuditLog,
  CustomerExitError,
  CustomerExitRegistry,
  resolveCustomerExitPolicy,
} from "../src/index.js";

const T0 = new Date("2026-12-30T00:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const plus = (days: number) => new Date(T0.getTime() + days * DAY);

function riskExit(registry = new CustomerExitRegistry()) {
  return registry.initiateExit({
    customerId: "cust-1",
    reason: "risk_appetite_breach",
    proposedBy: "analyst-a",
    approvedBy: "manager-b",
    at: T0,
  });
}

describe("customer-exit orchestration", () => {
  it("sanctions hit freezes immediately with no notice period", () => {
    const registry = new CustomerExitRegistry();
    const exit = registry.initiateExit({
      customerId: "cust-s",
      reason: "sanctions_hit",
      proposedBy: "analyst-a",
      approvedBy: "manager-b",
      at: T0,
    });
    expect(exit.status).toBe("frozen");
    expect(exit.noticeEndsAt).toBe(T0.toISOString());
    expect(registry.restrictionsFor("cust-s")).toContain("account_frozen");
    // Closable at once once obligations are clear.
    expect(registry.closeExit("cust-s", { at: T0 }).status).toBe("closed");
  });

  it("refuses a policy that gives sanctions hits a grace period", () => {
    expect(() =>
      resolveCustomerExitPolicy({ noticeDays: { sanctions_hit: 5 } }),
    ).toThrow(/freezes immediately/);
    expect(() =>
      resolveCustomerExitPolicy({ noticeDays: { bogus: 1 } as never }),
    ).toThrow(/unknown exit reason/);
    expect(() => resolveCustomerExitPolicy({ retentionDays: 0 })).toThrow(
      RangeError,
    );
  });

  it("involuntary exits require four-eyes approval by another person", () => {
    const registry = new CustomerExitRegistry();
    expect(() =>
      registry.initiateExit({
        customerId: "cust-1",
        reason: "fraud_confirmed",
        proposedBy: "analyst-a",
        at: T0,
      }),
    ).toThrowError(
      expect.objectContaining({ code: "EXIT_FOUR_EYES_REQUIRED" }),
    );
    expect(() =>
      registry.initiateExit({
        customerId: "cust-1",
        reason: "fraud_confirmed",
        proposedBy: "analyst-a",
        approvedBy: "analyst-a",
        at: T0,
      }),
    ).toThrowError(expect.objectContaining({ code: "EXIT_SELF_APPROVAL" }));
    // Voluntary exits need no checker.
    const voluntary = registry.initiateExit({
      customerId: "cust-1",
      reason: "voluntary",
      proposedBy: "customer-self-service",
      at: T0,
    });
    expect(voluntary.approvedBy).toBeNull();
  });

  it("notice period blocks closure until the exact expiry instant", () => {
    const registry = new CustomerExitRegistry();
    const exit = riskExit(registry);
    expect(exit.status).toBe("notice");
    expect(exit.noticeEndsAt).toBe(plus(30).toISOString());
    expect(registry.restrictionsFor("cust-1")).toContain("outbound_only");
    expect(() => registry.closeExit("cust-1", { at: plus(29) })).toThrowError(
      expect.objectContaining({ code: "EXIT_NOTICE_ACTIVE" }),
    );
    // Exact equality: closable.
    const closed = registry.closeExit("cust-1", { at: plus(30) });
    expect(closed.status).toBe("closed");
    if (closed.status === "closed") {
      expect(closed.exit.closedAt).toBe(plus(30).toISOString());
      expect(closed.exit.retentionUntil).toBe(plus(30 + 1825).toISOString());
    }
  });

  it("open cases, funds in transit, and disputes block closure by name", () => {
    const registry = new CustomerExitRegistry();
    riskExit(registry);
    const blocked = registry.closeExit("cust-1", {
      openCases: 1,
      fundsInTransitMinor: 500,
      openDisputes: 2,
      at: plus(31),
    });
    expect(blocked.status).toBe("blocked");
    if (blocked.status === "blocked") {
      expect(blocked.code).toBe("EXIT_BLOCKED");
      expect(blocked.blockers).toEqual([
        "open_cases",
        "funds_in_transit",
        "open_disputes",
      ]);
      expect(blocked.exit.status).toBe("notice");
    }
    // Clearing one blocker still names the rest.
    const stillBlocked = registry.closeExit("cust-1", {
      fundsInTransitMinor: 1,
      at: plus(31),
    });
    expect(stillBlocked.status).toBe("blocked");
    if (stillBlocked.status === "blocked") {
      expect(stillBlocked.blockers).toEqual(["funds_in_transit"]);
    }
    // All clear: closure proceeds on retry.
    expect(registry.closeExit("cust-1", { at: plus(31) }).status).toBe(
      "closed",
    );
  });

  it("malformed guard counts fail closed instead of closing", () => {
    const registry = new CustomerExitRegistry();
    riskExit(registry);
    expect(() =>
      registry.closeExit("cust-1", { openCases: -1, at: plus(31) }),
    ).toThrowError(expect.objectContaining({ code: "EXIT_INVALID_INPUT" }));
    expect(registry.getExit("cust-1").status).toBe("notice");
  });

  it("erasure is refused inside retention and queued at expiry", () => {
    const registry = new CustomerExitRegistry({
      policy: { retentionDays: 365 },
    });
    registry.initiateExit({
      customerId: "cust-1",
      reason: "voluntary",
      proposedBy: "customer-self-service",
      at: T0,
    });
    expect(registry.requestErasure("cust-1", T0)).toEqual({
      status: "not_closed",
      code: "EXIT_NOT_CLOSED",
    });
    registry.closeExit("cust-1", { at: T0 });
    const refused = registry.requestErasure("cust-1", plus(364));
    expect(refused).toEqual({
      status: "refused",
      code: "AML_RETENTION_ACTIVE",
      retentionUntil: plus(365).toISOString(),
    });
    // Exact expiry instant: queued, and idempotent.
    expect(registry.requestErasure("cust-1", plus(365))).toEqual({
      status: "queued",
      queuedAt: plus(365).toISOString(),
    });
    expect(registry.requestErasure("cust-1", plus(400))).toEqual({
      status: "queued",
      queuedAt: plus(365).toISOString(),
    });
  });

  it("sweep queues expired retentions once and reports counts", () => {
    const registry = new CustomerExitRegistry({
      policy: { retentionDays: 10 },
    });
    for (const id of ["cust-a", "cust-b"]) {
      registry.initiateExit({
        customerId: id,
        reason: "voluntary",
        proposedBy: "customer-self-service",
        at: T0,
      });
      registry.closeExit(id, { at: T0 });
    }
    expect(registry.sweepErasureQueue(plus(9))).toEqual([]);
    const queued = registry.sweepErasureQueue(plus(10));
    expect(queued).toHaveLength(2);
    expect(queued[0]).not.toContain("cust-");
    expect(registry.sweepErasureQueue(plus(11))).toEqual([]);
    const report = registry.report();
    expect(report.byStatus.closed).toBe(2);
    expect(report.byReason.voluntary).toBe(2);
    expect(report.erasureQueued).toBe(2);
  });

  it("notice exits can cancel; frozen and closed exits cannot", () => {
    const registry = new CustomerExitRegistry();
    riskExit(registry);
    const cancelled = registry.cancelExit("cust-1", plus(1));
    expect(cancelled.status).toBe("cancelled");
    expect(registry.restrictionsFor("cust-1")).toEqual([]);
    // A fresh exit may start after cancellation.
    expect(riskExit(registry).status).toBe("notice");

    const frozen = new CustomerExitRegistry();
    frozen.initiateExit({
      customerId: "cust-s",
      reason: "sanctions_hit",
      proposedBy: "analyst-a",
      approvedBy: "manager-b",
      at: T0,
    });
    expect(() => frozen.cancelExit("cust-s", T0)).toThrowError(
      expect.objectContaining({ code: "EXIT_NOT_CANCELLABLE" }),
    );
  });

  it("duplicate active exits and double closure are refused by name", () => {
    const registry = new CustomerExitRegistry();
    riskExit(registry);
    expect(() => riskExit(registry)).toThrowError(
      expect.objectContaining({ code: "EXIT_ALREADY_ACTIVE" }),
    );
    registry.closeExit("cust-1", { at: plus(30) });
    expect(() => registry.closeExit("cust-1", { at: plus(31) })).toThrowError(
      expect.objectContaining({ code: "EXIT_ALREADY_CLOSED" }),
    );
    expect(() => registry.getExit("nobody")).toThrowError(CustomerExitError);
  });

  it("audit chain records the lifecycle without customer identifiers", () => {
    const audit = new AuditLog();
    const registry = new CustomerExitRegistry({ audit });
    riskExit(registry);
    registry.closeExit("cust-1", { openCases: 1, at: plus(30) });
    registry.closeExit("cust-1", { at: plus(30) });
    registry.requestErasure("cust-1", plus(31));
    expect(audit.verifyChain()).toBe(true);
    const types = audit.all.map((e) => e.type);
    expect(types).toEqual([
      "customer_exit_initiated",
      "customer_exit_blocked",
      "customer_exit_closed",
      "customer_exit_erasure_refused",
    ]);
    const serialized = JSON.stringify(audit.all);
    expect(serialized).not.toContain("cust-1");
    expect(serialized).not.toContain("analyst-a");
  });
});
