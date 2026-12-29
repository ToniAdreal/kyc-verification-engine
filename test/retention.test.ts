import { describe, expect, it } from "vitest";
import { AuditLog } from "../src/audit.js";
import { KycEngine } from "../src/engine.js";
import {
  DataRetentionRegistry,
  RetentionError,
  resolveRetentionSchedule,
  type RetentionScheduleInput,
} from "../src/retention.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";

const ANCHOR = new Date(Date.UTC(2020, 0, 1));
const DAY = 24 * 60 * 60 * 1000;
const at = (days: number, extraMs = 0) => new Date(ANCHOR.getTime() + days * DAY + extraMs);

const SCHEDULE: RetentionScheduleInput = {
  version: "test-v1",
  periodsDays: {
    identity_materials: 30,
    screening_results: 60,
    audit_chain: 90,
    transaction_monitoring: 45,
  },
};

function registry(audit = new AuditLog()) {
  return { audit, reg: new DataRetentionRegistry({ schedule: SCHEDULE, audit }) };
}

function registerIdentity(reg: DataRetentionRegistry, id = "rec-id-1") {
  return reg.registerRecord(
    {
      id,
      caseId: "case_1",
      recordClass: "identity_materials",
      retentionAnchorAt: ANCHOR,
      pii: { fullName: "Anna Maria Eriksson", documentNumber: "L898902C3" },
    },
    ANCHOR,
  );
}

describe("retention schedule resolution", () => {
  it("defaults every record class and records the version", () => {
    expect(resolveRetentionSchedule()).toEqual({
      version: "sample-v1",
      periodsDays: {
        identity_materials: 1825,
        screening_results: 1825,
        audit_chain: 2555,
        transaction_monitoring: 1825,
      },
    });
  });

  it("merges a caller-injected partial table over the defaults", () => {
    const schedule = resolveRetentionSchedule({
      version: " operator-2026 ",
      periodsDays: { audit_chain: 3650 },
    });
    expect(schedule.version).toBe("operator-2026");
    expect(schedule.periodsDays.audit_chain).toBe(3650);
    expect(schedule.periodsDays.identity_materials).toBe(1825);
  });

  it("rejects malformed tables fail-closed", () => {
    expect(() =>
      resolveRetentionSchedule({ periodsDays: { marketing: 30 } as never }),
    ).toThrow(RangeError);
    expect(() =>
      resolveRetentionSchedule({ periodsDays: { identity_materials: 0 } }),
    ).toThrow(RangeError);
    expect(() =>
      resolveRetentionSchedule({ periodsDays: { identity_materials: -30 } }),
    ).toThrow(RangeError);
    expect(() =>
      resolveRetentionSchedule({ periodsDays: { identity_materials: 30.5 } }),
    ).toThrow(RangeError);
    expect(() =>
      resolveRetentionSchedule({ periodsDays: { identity_materials: Number.NaN } }),
    ).toThrow(RangeError);
    expect(() => resolveRetentionSchedule({ version: " " })).toThrow(RangeError);
    expect(() => resolveRetentionSchedule({ periodsDays: [] as never })).toThrow(
      RangeError,
    );
  });
});

describe("record registration", () => {
  it("pins each class to its own expiry from the anchor", () => {
    const { reg } = registry();
    const identity = registerIdentity(reg);
    const screening = reg.registerRecord(
      {
        id: "rec-scr-1",
        caseId: "case_1",
        recordClass: "screening_results",
        retentionAnchorAt: ANCHOR,
        pii: { fullName: "Anna Maria Eriksson" },
      },
      ANCHOR,
    );
    expect(identity.retentionExpiresAt).toBe(at(30).toISOString());
    expect(identity.retentionPeriodDays).toBe(30);
    expect(identity.scheduleVersion).toBe("test-v1");
    expect(screening.retentionExpiresAt).toBe(at(60).toISOString());
  });

  it("audits registration with field names only, never PII values", () => {
    const { audit, reg } = registry();
    registerIdentity(reg);
    const entry = audit.all.find((e) => e.type === "retention_record_registered");
    expect(entry?.payload.piiFieldNames).toEqual(["documentNumber", "fullName"]);
    expect(JSON.stringify(audit.all)).not.toContain("Eriksson");
    expect(JSON.stringify(audit.all)).not.toContain("L898902C3");
    expect(audit.verifyChain()).toBe(true);
  });

  it("fails closed on duplicate ids, unknown classes, and malformed records", () => {
    const { reg } = registry();
    registerIdentity(reg);
    expect(() => registerIdentity(reg)).toThrow(RetentionError);
    expect(() =>
      reg.registerRecord(
        {
          id: "rec-x",
          caseId: "case_1",
          recordClass: "marketing" as never,
          retentionAnchorAt: ANCHOR,
        },
        ANCHOR,
      ),
    ).toThrow(RetentionError);
    expect(() =>
      reg.registerRecord(
        {
          id: "rec-y",
          caseId: "case_1",
          recordClass: "identity_materials",
          retentionAnchorAt: "not-a-date",
        },
        ANCHOR,
      ),
    ).toThrow(RetentionError);
    expect(() =>
      reg.registerRecord(
        {
          id: "rec-z",
          caseId: "case_1",
          recordClass: "identity_materials",
          retentionAnchorAt: ANCHOR,
          pii: { fullName: 42 as never },
        },
        ANCHOR,
      ),
    ).toThrow(RetentionError);
  });

  it("isolates stored PII from caller-side mutation", () => {
    const { reg } = registry();
    const pii = { fullName: "Anna Maria Eriksson" };
    const snapshot = reg.registerRecord(
      {
        id: "rec-iso",
        caseId: "case_1",
        recordClass: "identity_materials",
        retentionAnchorAt: ANCHOR,
        pii,
      },
      ANCHOR,
    );
    pii.fullName = "Changed After Registration";
    snapshot.pii.fullName = "Changed Snapshot";
    expect(reg.getRecord("rec-iso").pii.fullName).toBe("Anna Maria Eriksson");
  });
});

describe("expiry disposition and erasure", () => {
  it("pins the exact-expiry boundary: retained 1ms before, deletable at expiry", () => {
    const { reg } = registry();
    registerIdentity(reg);
    const before = reg.dispositionReport(at(30, -1));
    expect(before.deletable).toEqual([]);
    expect(before.retainedCount).toBe(1);
    const atExpiry = reg.dispositionReport(at(30));
    expect(atExpiry.deletable.map((d) => d.recordId)).toEqual(["rec-id-1"]);
    expect(atExpiry.retainedCount).toBe(0);
  });

  it("refuses in-window erasure by name with the expiry date, PII intact", () => {
    const { audit, reg } = registry();
    registerIdentity(reg);
    const outcome = reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(29));
    expect(outcome).toMatchObject({
      status: "REFUSED",
      reasonCode: "AML_RETENTION_ACTIVE",
      retentionExpiresAt: at(30).toISOString(),
      scheduleVersion: "test-v1",
      legalHold: null,
    });
    expect(reg.getRecord("rec-id-1").pii.fullName).toBe("Anna Maria Eriksson");
    const refusal = audit.all.find((e) => e.type === "erasure_refused");
    expect(refusal?.payload.reasonCode).toBe("AML_RETENTION_ACTIVE");
    expect(audit.verifyChain()).toBe(true);
  });

  it("executes erasure at the expiry instant, zeroing PII behind a tombstone", () => {
    const { audit, reg } = registry();
    registerIdentity(reg);
    const outcome = reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(30));
    expect(outcome.status).toBe("ERASED");
    if (outcome.status !== "ERASED") throw new Error("unreachable");
    expect(outcome.erasedFieldNames).toEqual(["documentNumber", "fullName"]);
    expect(reg.getRecord("rec-id-1").pii).toEqual({ fullName: "", documentNumber: "" });
    // Tombstone and the whole audit chain carry no PII values, and the
    // chain still verifies because history was appended to, not rewritten.
    expect(JSON.stringify(outcome.tombstone)).not.toContain("Eriksson");
    expect(JSON.stringify(outcome.tombstone)).not.toContain("L898902C3");
    expect(outcome.tombstone.contentHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(audit.all)).not.toContain("Eriksson");
    expect(audit.verifyChain()).toBe(true);
    expect(reg.dispositionReport(at(31))).toMatchObject({
      deletable: [],
      erasedCount: 1,
    });
  });

  it("returns the original tombstone on a repeat erasure request", () => {
    const { audit, reg } = registry();
    registerIdentity(reg);
    const first = reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(30));
    const second = reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(40));
    expect(second.status).toBe("ALREADY_ERASED");
    if (first.status !== "ERASED" || second.status !== "ALREADY_ERASED") {
      throw new Error("unreachable");
    }
    expect(second.tombstone).toEqual(first.tombstone);
    expect(audit.all.filter((e) => e.type === "record_erased")).toHaveLength(1);
  });

  it("commits the tombstone hash to the erased content", () => {
    const a = registry().reg;
    const b = registry().reg;
    registerIdentity(a);
    b.registerRecord(
      {
        id: "rec-id-1",
        caseId: "case_1",
        recordClass: "identity_materials",
        retentionAnchorAt: ANCHOR,
        pii: { fullName: "Someone Else", documentNumber: "L898902C3" },
      },
      ANCHOR,
    );
    const erasedA = a.requestErasure("rec-id-1", { requestedBy: "subject" }, at(30));
    const erasedB = b.requestErasure("rec-id-1", { requestedBy: "subject" }, at(30));
    if (erasedA.status !== "ERASED" || erasedB.status !== "ERASED") {
      throw new Error("unreachable");
    }
    expect(erasedA.tombstone.contentHash).not.toBe(erasedB.tombstone.contentHash);
  });

  it("reports a mixed book: deletable, retained, and erased counted apart", () => {
    const { reg } = registry();
    registerIdentity(reg);
    reg.registerRecord(
      {
        id: "rec-tx-1",
        caseId: "case_1",
        recordClass: "transaction_monitoring",
        retentionAnchorAt: ANCHOR,
        pii: { fullName: "Anna Maria Eriksson" },
      },
      ANCHOR,
    );
    reg.registerRecord(
      {
        id: "rec-audit-1",
        caseId: "case_1",
        recordClass: "audit_chain",
        retentionAnchorAt: ANCHOR,
      },
      ANCHOR,
    );
    const report = reg.dispositionReport(at(45));
    expect(report.deletable.map((d) => d.recordId)).toEqual(["rec-id-1", "rec-tx-1"]);
    expect(report.retainedCount).toBe(1);
    expect(report.totalCount).toBe(3);
    expect(report.scheduleVersion).toBe("test-v1");
  });

  it("throws a coded error for unknown records", () => {
    const { reg } = registry();
    for (const fn of [
      () => reg.getRecord("nope"),
      () => reg.requestErasure("nope", { requestedBy: "subject" }, at(30)),
      () => reg.placeLegalHold("nope", { reason: "litigation", placedBy: "legal" }),
    ]) {
      try {
        fn();
        throw new Error("should have thrown");
      } catch (err) {
        expect(err).toBeInstanceOf(RetentionError);
        expect((err as RetentionError).code).toBe("RETENTION_RECORD_NOT_FOUND");
      }
    }
  });
});

describe("legal hold", () => {
  it("freezes an expired record as named non-deletable until released", () => {
    const { audit, reg } = registry();
    registerIdentity(reg);
    const held = reg.placeLegalHold(
      "rec-id-1",
      { reason: "regulatory inquiry 2020-014", placedBy: "legal-1" },
      at(10),
    );
    expect(held.legalHold?.holdId).toBe("HOLD-1");

    const report = reg.dispositionReport(at(31));
    expect(report.deletable).toEqual([]);
    expect(report.heldExpired).toHaveLength(1);
    expect(report.heldExpired[0]).toMatchObject({
      recordId: "rec-id-1",
      nonDeletableReason: "LEGAL_HOLD_ACTIVE",
      legalHold: { holdId: "HOLD-1", placedBy: "legal-1" },
    });

    const refused = reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(31));
    expect(refused).toMatchObject({
      status: "REFUSED",
      reasonCode: "LEGAL_HOLD_ACTIVE",
      retentionExpiresAt: at(30).toISOString(),
    });
    expect(reg.getRecord("rec-id-1").pii.fullName).toBe("Anna Maria Eriksson");

    reg.releaseLegalHold("rec-id-1", { releasedBy: "legal-1" }, at(32));
    expect(reg.dispositionReport(at(32)).deletable.map((d) => d.recordId)).toEqual([
      "rec-id-1",
    ]);
    expect(reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(32)).status).toBe(
      "ERASED",
    );
    expect(audit.all.map((e) => e.type)).toContain("legal_hold_placed");
    expect(audit.all.map((e) => e.type)).toContain("legal_hold_released");
    expect(audit.verifyChain()).toBe(true);
  });

  it("names the hold (not the window) when both would refuse", () => {
    const { reg } = registry();
    registerIdentity(reg);
    reg.placeLegalHold("rec-id-1", { reason: "litigation", placedBy: "legal-1" }, at(1));
    const outcome = reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(2));
    expect(outcome).toMatchObject({ status: "REFUSED", reasonCode: "LEGAL_HOLD_ACTIVE" });
  });

  it("refuses double holds, unheld releases, and holding an erased record", () => {
    const { reg } = registry();
    registerIdentity(reg);
    expect(() => reg.releaseLegalHold("rec-id-1", { releasedBy: "legal-1" })).toThrow(
      RetentionError,
    );
    reg.placeLegalHold("rec-id-1", { reason: "litigation", placedBy: "legal-1" }, at(1));
    expect(() =>
      reg.placeLegalHold("rec-id-1", { reason: "again", placedBy: "legal-2" }, at(2)),
    ).toThrow(RetentionError);
    reg.releaseLegalHold("rec-id-1", { releasedBy: "legal-1" }, at(3));
    reg.requestErasure("rec-id-1", { requestedBy: "subject" }, at(30));
    expect(() =>
      reg.placeLegalHold("rec-id-1", { reason: "too late", placedBy: "legal-1" }, at(31)),
    ).toThrow(RetentionError);
  });
});

describe("engine integration", () => {
  function engine(opts: ConstructorParameters<typeof KycEngine>[2] = {}): KycEngine {
    const wl = new Watchlist();
    wl.load(SAMPLE_WATCHLIST, "sample-v1");
    return new KycEngine(wl, "test-secret", opts);
  }

  it("shares the engine audit chain under a caller-injected schedule", () => {
    const eng = engine({ retention: SCHEDULE });
    expect(eng.retention.schedule.version).toBe("test-v1");
    registerIdentity(eng.retention);
    const refused = eng.retention.requestErasure(
      "rec-id-1",
      { requestedBy: "subject" },
      at(10),
    );
    expect(refused).toMatchObject({
      status: "REFUSED",
      reasonCode: "AML_RETENTION_ACTIVE",
    });
    const erased = eng.retention.requestErasure(
      "rec-id-1",
      { requestedBy: "subject" },
      at(30),
    );
    expect(erased.status).toBe("ERASED");
    expect(eng.audit.all.map((e) => e.type)).toEqual([
      "retention_record_registered",
      "erasure_refused",
      "record_erased",
    ]);
    expect(eng.audit.verifyChain()).toBe(true);
  });

  it("rejects a malformed schedule at engine construction", () => {
    expect(() =>
      engine({ retention: { periodsDays: { identity_materials: 0 } } }),
    ).toThrow(RangeError);
    expect(engine().retention.schedule.version).toBe("sample-v1");
  });
});
