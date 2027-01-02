import { describe, expect, it } from "vitest";
import {
  SyntheticIdentityError,
  SyntheticIdentityMonitor,
  type SyntheticIdentityInput,
} from "../src/synthetic-identity.js";
import { AuditLog } from "../src/audit.js";

const t0 = new Date("2026-01-01T00:00:00Z");

function clean(overrides: Partial<SyntheticIdentityInput> = {}): SyntheticIdentityInput {
  return {
    applicationId: "app-1",
    declaredName: "Anna Maria Eriksson",
    documentName: "Anna Maria Eriksson",
    dateOfBirth: "1974-08-12",
    documentIssuedOn: "2020-05-01",
    documentExpiresOn: "2030-05-01",
    creditFileAgeMonths: 120,
    addressHistoryMonths: 60,
    phoneHistoryMonths: 60,
    emailDomainAgeDays: 3000,
    ...overrides,
  };
}

describe("synthetic-identity signal consistency", () => {
  it("allows a consistent identity with deep history", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(clean(), t0);
    expect(a.decision).toBe("allow");
    expect(a.score).toBe(0);
    expect(a.flags).toEqual([]);
    expect(a.missingSignals).toEqual([]);
    expect(a.ageYears).toBe(51);
    expect(a.nameSimilarityBps).toBe(10000);
    expect(monitor.authorizeOpening("app-1").decision).toBe("allow");
  });

  it("names unsupplied signals instead of treating them as clean", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(
      {
        applicationId: "app-bare",
        declaredName: "Anna Maria Eriksson",
        documentName: "Anna Maria Eriksson",
        dateOfBirth: "1974-08-12",
      },
      t0,
    );
    expect(a.score).toBe(0);
    expect(a.missingSignals).toEqual([
      "documentIssuedOn",
      "documentExpiresOn",
      "creditFileAgeMonths",
      "addressHistoryMonths",
      "phoneHistoryMonths",
      "emailDomainAgeDays",
    ]);
  });

  it("passes a document issued exactly on the minimum-age birthday", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(
      clean({ dateOfBirth: "2010-01-01", documentIssuedOn: "2026-01-01" }),
      t0,
    );
    expect(a.reasonCodes).toEqual([]);
    expect(a.decision).toBe("allow");
  });

  it("flags issuance one day before that birthday at the step-up threshold", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(
      clean({ dateOfBirth: "2010-01-01", documentIssuedOn: "2025-12-31" }),
      t0,
    );
    expect(a.reasonCodes).toEqual(["DOB_ISSUANCE_MISMATCH"]);
    expect(a.flags[0].detail.ageAtIssuanceYears).toBe(15);
    expect(a.score).toBe(30);
    expect(a.decision).toBe("step_up_required");
    expect(monitor.authorizeOpening("app-1").decision).toBe("hold_for_step_up");
  });

  it("ignores name token order and diacritics", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(clean({ declaredName: "Eriksson Anna María" }), t0);
    expect(a.nameSimilarityBps).toBe(10000);
    expect(a.reasonCodes).toEqual([]);
  });

  it("passes name similarity exactly at the threshold and flags below it", () => {
    const monitor = new SyntheticIdentityMonitor();
    const at = monitor.assess(
      clean({
        applicationId: "app-at",
        declaredName: "Abcdefghij",
        documentName: "Abcdefghxy",
      }),
      t0,
    );
    expect(at.nameSimilarityBps).toBe(8000);
    expect(at.reasonCodes).toEqual([]);
    const below = monitor.assess(
      clean({
        applicationId: "app-below",
        declaredName: "Abcdefghij",
        documentName: "Abcdefgxyz",
      }),
      t0,
    );
    expect(below.nameSimilarityBps).toBe(7000);
    expect(below.reasonCodes).toEqual(["NAME_DOCUMENT_MISMATCH"]);
    expect(below.score).toBe(25);
  });

  it("passes a credit file exactly at the minimum age and flags younger or absent files", () => {
    const monitor = new SyntheticIdentityMonitor();
    expect(
      monitor.assess(clean({ applicationId: "app-24", creditFileAgeMonths: 24 }), t0)
        .reasonCodes,
    ).toEqual([]);
    const young = monitor.assess(
      clean({ applicationId: "app-23", creditFileAgeMonths: 23 }),
      t0,
    );
    expect(young.reasonCodes).toEqual(["THIN_FILE_IDENTITY"]);
    expect(young.score).toBe(20);
    const absent = monitor.assess(
      clean({ applicationId: "app-none", creditFileAgeMonths: null }),
      t0,
    );
    expect(absent.reasonCodes).toEqual(["THIN_FILE_IDENTITY"]);
    expect(absent.flags[0].detail.noFile).toBe(true);
    expect(absent.missingSignals).toEqual([]);
  });

  it("passes history depths exactly at their minima and stacks shallow ones", () => {
    const monitor = new SyntheticIdentityMonitor();
    const at = monitor.assess(
      clean({
        applicationId: "app-at",
        addressHistoryMonths: 12,
        phoneHistoryMonths: 6,
        emailDomainAgeDays: 90,
      }),
      t0,
    );
    expect(at.reasonCodes).toEqual([]);
    const shallow = monitor.assess(
      clean({
        applicationId: "app-shallow",
        addressHistoryMonths: 11,
        phoneHistoryMonths: 5,
        emailDomainAgeDays: 89,
      }),
      t0,
    );
    expect(shallow.reasonCodes).toEqual([
      "ADDRESS_HISTORY_SHALLOW",
      "PHONE_HISTORY_SHALLOW",
      "EMAIL_DOMAIN_YOUNG",
    ]);
    expect(shallow.score).toBe(35);
    expect(shallow.decision).toBe("step_up_required");
  });

  it("flags future dates of birth and implausible ages, exact maximum passes", () => {
    const monitor = new SyntheticIdentityMonitor();
    const future = monitor.assess(
      clean({ applicationId: "app-future", dateOfBirth: "2027-01-01" }),
      t0,
    );
    expect(future.reasonCodes).toContain("DOB_IN_FUTURE");
    expect(future.ageYears).toBe(-1);
    const atMax = monitor.assess(
      clean({ applicationId: "app-110", dateOfBirth: "1916-01-01" }),
      t0,
    );
    expect(atMax.ageYears).toBe(110);
    expect(atMax.reasonCodes).toEqual([]);
    const over = monitor.assess(
      clean({ applicationId: "app-111", dateOfBirth: "1915-01-01" }),
      t0,
    );
    expect(over.reasonCodes).toEqual(["AGE_IMPLAUSIBLE"]);
  });

  it("flags future issuance and expiry on or before issuance", () => {
    const monitor = new SyntheticIdentityMonitor();
    const future = monitor.assess(
      clean({
        applicationId: "app-issued-future",
        documentIssuedOn: "2026-01-02",
        documentExpiresOn: "2036-01-02",
      }),
      t0,
    );
    expect(future.reasonCodes).toEqual(["DOCUMENT_ISSUED_IN_FUTURE"]);
    expect(future.score).toBe(30);
    const inconsistent = monitor.assess(
      clean({
        applicationId: "app-dates",
        documentIssuedOn: "2020-01-01",
        documentExpiresOn: "2020-01-01",
      }),
      t0,
    );
    expect(inconsistent.reasonCodes).toEqual(["DOCUMENT_DATE_INCONSISTENT"]);
  });

  it("stacks inconsistencies into a block and releases only by named reviewer", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(
      clean({
        dateOfBirth: "2010-01-01",
        documentIssuedOn: "2020-01-01",
        creditFileAgeMonths: 3,
        addressHistoryMonths: 2,
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual([
      "DOB_ISSUANCE_MISMATCH",
      "THIN_FILE_IDENTITY",
      "ADDRESS_HISTORY_SHALLOW",
    ]);
    expect(a.score).toBe(65);
    expect(a.decision).toBe("block_opening");
    expect(monitor.authorizeOpening("app-1").decision).toBe("block");
    const released = monitor.dispose(
      "app-1",
      { action: "release", reviewerId: "rev-1", reason: "step-up documents verified" },
      t0,
    );
    expect(released.disposition).toBe("released_by_reviewer");
    expect(monitor.authorizeOpening("app-1")).toEqual({
      applicationId: "app-1",
      decision: "allow",
      reasonCodes: ["MANUAL_RELEASE"],
    });
    expect(() =>
      monitor.dispose("app-1", { action: "release", reviewerId: "rev-2", reason: "again" }, t0),
    ).toThrowError(expect.objectContaining({ code: "SYNTHETIC_INVALID_DISPOSITION" }));
  });

  it("keeps a confirmed-synthetic block with its reason codes", () => {
    const monitor = new SyntheticIdentityMonitor();
    monitor.assess(clean({ externalSignals: ["DUPLICATE_DOCUMENT", "SHARED_DEVICE"] }), t0);
    monitor.dispose(
      "app-1",
      { action: "confirm_synthetic", reviewerId: "rev-1", reason: "assembled identity" },
      t0,
    );
    const auth = monitor.authorizeOpening("app-1");
    expect(auth.decision).toBe("block");
    expect(auth.reasonCodes).toEqual([
      "CONFIRMED_SYNTHETIC",
      "DUPLICATE_DOCUMENT",
      "SHARED_DEVICE",
    ]);
  });

  it("merges external signals in pinned order regardless of input order, deduped", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(
      clean({ externalSignals: ["SHARED_DEVICE", "DUPLICATE_DOCUMENT", "SHARED_DEVICE"] }),
      t0,
    );
    expect(a.reasonCodes).toEqual(["DUPLICATE_DOCUMENT", "SHARED_DEVICE"]);
    expect(a.scoreBreakdown).toEqual({
      consistencyPoints: 0,
      externalSignalPoints: 55,
      rawScore: 55,
    });
    expect(a.decision).toBe("step_up_required");
  });

  it("lets external signals alone escalate to a block", () => {
    const monitor = new SyntheticIdentityMonitor();
    const a = monitor.assess(
      clean({
        externalSignals: ["SHARED_DEVICE_REJECTED_IDENTITY", "DUPLICATE_DOCUMENT"],
      }),
      t0,
    );
    expect(a.reasonCodes).toEqual(["DUPLICATE_DOCUMENT", "SHARED_DEVICE_REJECTED_IDENTITY"]);
    expect(a.score).toBe(75);
    expect(a.decision).toBe("block_opening");
  });

  it("replays identical facts idempotently and refuses changed facts", () => {
    const monitor = new SyntheticIdentityMonitor();
    const first = monitor.assess(clean(), t0);
    const replay = monitor.assess(clean(), new Date("2026-06-01T00:00:00Z"));
    expect(replay).toEqual(first);
    expect(() => monitor.assess(clean({ creditFileAgeMonths: 2 }), t0)).toThrowError(
      expect.objectContaining({ code: "SYNTHETIC_CONFLICT" }),
    );
  });

  it("fails closed on malformed records and policy", () => {
    const monitor = new SyntheticIdentityMonitor();
    for (const bad of [
      clean({ dateOfBirth: "2026-02-30" }),
      clean({ documentIssuedOn: "2020-13-01" }),
      clean({ creditFileAgeMonths: -1 }),
      clean({ addressHistoryMonths: 1.5 }),
      clean({ declaredName: "---" }),
      clean({ externalSignals: ["NOPE" as never] }),
    ]) {
      expect(() => monitor.assess(bad, t0)).toThrowError(
        expect.objectContaining({ code: "SYNTHETIC_INVALID_RECORD" }),
      );
    }
    expect(
      () => new SyntheticIdentityMonitor({ policy: { blockScoreThreshold: 30 } }),
    ).toThrowError(expect.objectContaining({ code: "SYNTHETIC_INVALID_POLICY" }));
    expect(() => monitor.authorizeOpening("app-unknown")).toThrowError(
      expect.objectContaining({ code: "SYNTHETIC_NOT_FOUND" }),
    );
  });

  it("refuses to dispose an allowed application", () => {
    const monitor = new SyntheticIdentityMonitor();
    monitor.assess(clean(), t0);
    expect(() =>
      monitor.dispose("app-1", { action: "release", reviewerId: "rev-1", reason: "n/a" }, t0),
    ).toThrowError(SyntheticIdentityError);
  });

  it("audits hashed ids and reason codes only, never names or birth dates", () => {
    const audit = new AuditLog();
    const monitor = new SyntheticIdentityMonitor({ audit });
    monitor.assess(clean({ creditFileAgeMonths: null }), t0);
    const serialized = JSON.stringify(audit.all);
    expect(serialized).not.toContain("Anna");
    expect(serialized).not.toContain("1974-08-12");
    expect(serialized).not.toContain("app-1");
    expect(serialized).toContain("THIN_FILE_IDENTITY");
    expect(audit.verifyChain()).toBe(true);
  });

  it("reports decisions, flags, and dispositions", () => {
    const monitor = new SyntheticIdentityMonitor();
    monitor.assess(clean({ applicationId: "app-ok" }), t0);
    monitor.assess(clean({ applicationId: "app-thin", creditFileAgeMonths: 1 }), t0);
    monitor.assess(
      clean({
        applicationId: "app-block",
        externalSignals: ["DUPLICATE_DOCUMENT", "SHARED_DEVICE_REJECTED_IDENTITY"],
      }),
      t0,
    );
    monitor.dispose(
      "app-block",
      { action: "confirm_synthetic", reviewerId: "rev-1", reason: "confirmed" },
      t0,
    );
    expect(monitor.report()).toEqual({
      applications: 3,
      byDecision: { allow: 2, step_up_required: 0, block_opening: 1 },
      byFlag: { THIN_FILE_IDENTITY: 1 },
      released: 0,
      confirmedSynthetic: 1,
    });
  });
});
