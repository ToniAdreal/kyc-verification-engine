import { describe, expect, it } from "vitest";
import {
  AuditLog,
  ConsentError,
  ConsentRegistry,
  hashConsentPersonKey,
  resolveConsentPolicy,
} from "../src/index.js";

const T0 = new Date(Date.UTC(2026, 0, 1));
const DAY = 24 * 60 * 60 * 1000;
const at = (days: number) => new Date(T0.getTime() + days * DAY);

function captureAll(registry: ConsentRegistry, personKey = "person-1", now = T0) {
  for (const purpose of [
    "identity_verification",
    "screening",
    "transaction_monitoring",
    "marketing",
  ] as const) {
    registry.capture(
      { personKey, purpose, channel: "web", evidenceRef: `ev-${purpose}` },
      now,
    );
  }
}

describe("consent purpose gating", () => {
  it("blocks screening and monitoring with no lawful-basis record, by name", () => {
    const audit = new AuditLog();
    const registry = new ConsentRegistry({ audit });
    for (const purpose of ["screening", "transaction_monitoring"] as const) {
      const verdict = registry.checkPurpose("person-1", purpose, T0);
      expect(verdict.allowed).toBe(false);
      expect(verdict.reasonCode).toBe("CONSENT_REQUIRED");
      expect(verdict.lawfulBasis).toBe("legal_obligation");
      expect(() => registry.requirePurpose("person-1", purpose, T0)).toThrowError(
        expect.objectContaining({ code: "CONSENT_REQUIRED" }),
      );
    }
    const denials = audit.all.filter((e) => e.type === "consent_gate_denied");
    expect(denials).toHaveLength(2);
    expect(audit.verifyChain()).toBe(true);
  });

  it("allows legal-obligation purposes once the basis record exists", () => {
    const registry = new ConsentRegistry();
    const record = registry.capture(
      { personKey: "person-1", purpose: "screening", channel: "web", evidenceRef: "ev-1" },
      T0,
    );
    expect(record.lawfulBasis).toBe("legal_obligation");
    expect(record.noticeVersion).toBe("privacy-2026-01");
    expect(record.personKeyHash).toBe(hashConsentPersonKey("person-1"));
    const verdict = registry.requirePurpose("person-1", "screening", at(30));
    expect(verdict.allowed).toBe(true);
    expect(verdict.reasonCode).toBeNull();
    // A different person has no record and stays blocked.
    expect(registry.checkPurpose("person-2", "screening", T0).allowed).toBe(false);
  });

  it("blocks a consent-basis purpose until consent is captured", () => {
    const registry = new ConsentRegistry();
    expect(registry.checkPurpose("person-1", "marketing", T0).reasonCode).toBe(
      "CONSENT_REQUIRED",
    );
    registry.capture(
      { personKey: "person-1", purpose: "marketing", channel: "mobile", evidenceRef: "ev-m" },
      T0,
    );
    expect(registry.checkPurpose("person-1", "marketing", at(364)).allowed).toBe(true);
  });
});

describe("consent withdrawal", () => {
  it("stops optional purposes, names legal obligations that continue, deletes nothing", () => {
    const audit = new AuditLog();
    const registry = new ConsentRegistry({ audit });
    captureAll(registry);
    const receipt = registry.withdraw("person-1", { channel: "web" }, at(10));
    expect(receipt.stoppedPurposes).toEqual(["marketing"]);
    expect(receipt.continuingPurposes.map((c) => c.purpose)).toEqual([
      "identity_verification",
      "screening",
      "transaction_monitoring",
    ]);
    expect(
      receipt.continuingPurposes.every((c) => c.lawfulBasis === "legal_obligation"),
    ).toBe(true);
    expect(receipt.recordsRetained).toBe(true);

    const marketing = registry.checkPurpose("person-1", "marketing", at(11));
    expect(marketing.allowed).toBe(false);
    expect(marketing.reasonCode).toBe("CONSENT_WITHDRAWN");
    // AML purposes keep running after withdrawal.
    expect(registry.checkPurpose("person-1", "screening", at(11)).allowed).toBe(true);
    expect(
      registry.checkPurpose("person-1", "transaction_monitoring", at(11)).allowed,
    ).toBe(true);

    // History is retained, not deleted.
    const history = registry.recordsFor("person-1");
    expect(history).toHaveLength(4);
    expect(history.find((r) => r.purpose === "marketing")?.withdrawnAt).toBe(
      at(10).toISOString(),
    );
    expect(audit.verifyChain()).toBe(true);
  });

  it("names already-withdrawn and no-record purposes on repeat withdrawal", () => {
    const registry = new ConsentRegistry();
    registry.capture(
      { personKey: "person-1", purpose: "marketing", channel: "web", evidenceRef: "ev-m" },
      T0,
    );
    registry.withdraw("person-1", { purposes: ["marketing"], channel: "web" }, at(1));
    const again = registry.withdraw("person-1", { channel: "api" }, at(2));
    expect(again.stoppedPurposes).toEqual([]);
    expect(again.alreadyWithdrawnPurposes).toEqual(["marketing"]);
    expect(again.noRecordPurposes).toEqual([
      "identity_verification",
      "screening",
      "transaction_monitoring",
    ]);
  });

  it("recapture after withdrawal re-enables the purpose and supersedes history", () => {
    const registry = new ConsentRegistry();
    registry.capture(
      { personKey: "person-1", purpose: "marketing", channel: "web", evidenceRef: "ev-1" },
      T0,
    );
    registry.withdraw("person-1", { purposes: ["marketing"], channel: "web" }, at(1));
    registry.capture(
      { personKey: "person-1", purpose: "marketing", channel: "web", evidenceRef: "ev-2" },
      at(2),
    );
    expect(registry.checkPurpose("person-1", "marketing", at(3)).allowed).toBe(true);
    const history = registry.recordsFor("person-1");
    expect(history).toHaveLength(2);
    expect(history[0].supersededAt).toBe(at(2).toISOString());
    expect(history[1].supersededAt).toBeNull();
  });
});

describe("notice version staleness and expiry", () => {
  it("stale consent stops until recapture; stale legal-obligation flags recapture", () => {
    const registry = new ConsentRegistry();
    captureAll(registry);
    registry.updatePolicy(
      {
        version: "sample-v2",
        purposes: {
          marketing: { noticeVersion: "privacy-2026-06" },
          screening: { noticeVersion: "privacy-2026-06" },
        },
      },
      at(30),
    );
    const marketing = registry.checkPurpose("person-1", "marketing", at(31));
    expect(marketing.allowed).toBe(false);
    expect(marketing.reasonCode).toBe("CONSENT_STALE");
    expect(marketing.stale).toBe(true);
    expect(marketing.currentNoticeVersion).toBe("privacy-2026-06");

    const screening = registry.checkPurpose("person-1", "screening", at(31));
    expect(screening.allowed).toBe(true);
    expect(screening.stale).toBe(true);
    expect(screening.recaptureRequired).toBe(true);

    registry.capture(
      { personKey: "person-1", purpose: "marketing", channel: "web", evidenceRef: "ev-new" },
      at(32),
    );
    expect(registry.checkPurpose("person-1", "marketing", at(33)).allowed).toBe(true);
  });

  it("refuses capture against a non-current notice version", () => {
    const registry = new ConsentRegistry();
    expect(() =>
      registry.capture(
        {
          personKey: "person-1",
          purpose: "marketing",
          noticeVersion: "privacy-2025-01",
          channel: "web",
          evidenceRef: "ev-old",
        },
        T0,
      ),
    ).toThrowError(expect.objectContaining({ code: "CONSENT_STALE" }));
    expect(registry.recordsFor("person-1")).toHaveLength(0);
  });

  it("expires consent at the exact validity boundary", () => {
    const registry = new ConsentRegistry({
      policy: { purposes: { marketing: { validityDays: 30 } } },
    });
    const record = registry.capture(
      { personKey: "person-1", purpose: "marketing", channel: "web", evidenceRef: "ev-m" },
      T0,
    );
    expect(record.expiresAt).toBe(at(30).toISOString());
    expect(registry.checkPurpose("person-1", "marketing", at(29)).allowed).toBe(true);
    const atExpiry = registry.checkPurpose("person-1", "marketing", at(30));
    expect(atExpiry.allowed).toBe(false);
    expect(atExpiry.reasonCode).toBe("CONSENT_EXPIRED");
    expect(atExpiry.expired).toBe(true);
  });
});

describe("consent report and privacy", () => {
  it("report counts recount by purpose, version, and bucket", () => {
    const registry = new ConsentRegistry({
      policy: { purposes: { marketing: { validityDays: 30 } } },
    });
    captureAll(registry, "person-1");
    registry.capture(
      { personKey: "person-2", purpose: "marketing", channel: "web", evidenceRef: "ev-p2" },
      T0,
    );
    registry.withdraw("person-2", { purposes: ["marketing"], channel: "web" }, at(1));
    registry.updatePolicy(
      { version: "sample-v2", purposes: { screening: { noticeVersion: "privacy-2026-06" } } },
      at(2),
    );
    const report = registry.consentReport(at(31));
    // Latest: person-1 x4 + person-2 marketing = 5.
    expect(report.latestCount).toBe(5);
    expect(report.totalCaptures).toBe(5);
    expect(report.byPurpose.marketing).toEqual({
      active: 0,
      withdrawn: 1,
      stale: 0,
      expired: 1,
      total: 2,
    });
    expect(report.byPurpose.screening).toEqual({
      active: 0,
      withdrawn: 0,
      stale: 1,
      expired: 0,
      total: 1,
    });
    expect(report.byPurpose.identity_verification.active).toBe(1);
    expect(report.activeCount).toBe(2);
    expect(report.withdrawnCount).toBe(1);
    expect(report.staleCount).toBe(1);
    expect(report.expiredCount).toBe(1);
    expect(report.byNoticeVersion).toEqual({ "privacy-2026-01": 5 });
    expect(report.policyVersion).toBe("sample-v2");
  });

  it("never stores or audits the raw person key", () => {
    const audit = new AuditLog();
    const registry = new ConsentRegistry({ audit });
    captureAll(registry, "person-secret-42");
    registry.withdraw("person-secret-42", { channel: "web" }, at(1));
    const serialized = JSON.stringify({
      records: registry.recordsFor("person-secret-42"),
      report: registry.consentReport(at(2)),
      audit: audit.all,
    });
    expect(serialized).not.toContain("person-secret-42");
    expect(serialized).toContain(hashConsentPersonKey("person-secret-42"));
    expect(audit.verifyChain()).toBe(true);
  });
});

describe("consent validation fails closed", () => {
  it("rejects malformed policy, purpose, channel, and blank fields", () => {
    expect(() =>
      resolveConsentPolicy({ purposes: { bogus: {} } as never }),
    ).toThrowError(RangeError);
    expect(() =>
      resolveConsentPolicy({
        purposes: { marketing: { lawfulBasis: "contract" as never } },
      }),
    ).toThrowError(RangeError);
    expect(() =>
      resolveConsentPolicy({ purposes: { marketing: { validityDays: 0 } } }),
    ).toThrowError(RangeError);
    expect(() =>
      resolveConsentPolicy({ purposes: { marketing: { noticeVersion: "  " } } }),
    ).toThrowError(RangeError);

    const registry = new ConsentRegistry();
    expect(() =>
      registry.capture(
        { personKey: "p", purpose: "bogus" as never, channel: "web", evidenceRef: "e" },
        T0,
      ),
    ).toThrowError(ConsentError);
    expect(() =>
      registry.capture(
        { personKey: "p", purpose: "marketing", channel: "sms" as never, evidenceRef: "e" },
        T0,
      ),
    ).toThrowError(ConsentError);
    expect(() =>
      registry.capture(
        { personKey: " ", purpose: "marketing", channel: "web", evidenceRef: "e" },
        T0,
      ),
    ).toThrowError(ConsentError);
    expect(() =>
      registry.capture(
        { personKey: "p", purpose: "marketing", channel: "web", evidenceRef: "" },
        T0,
      ),
    ).toThrowError(ConsentError);
    expect(registry.consentReport(T0).totalCaptures).toBe(0);
  });
});
