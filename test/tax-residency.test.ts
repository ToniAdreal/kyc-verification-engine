import { describe, expect, it } from "vitest";
import {
  AuditLog,
  ConsentRegistry,
  DataRetentionRegistry,
  TaxResidencyError,
  TaxResidencyRegistry,
  isSampleTinShape,
} from "../src/index.js";

const T0 = new Date("2026-12-31T00:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const plus = (days: number) => new Date(T0.getTime() + days * DAY);

function cleanCert(personId = "person-1") {
  return {
    personId,
    formVersion: "crs-self-cert-v3",
    signedAt: T0,
    residencies: [
      { jurisdiction: "DE", tin: "12345678901" },
      { jurisdiction: "GB", noTinReason: "tin_not_required_to_disclose" as const },
    ],
    indicia: [
      { type: "residence_address" as const, jurisdiction: "DE" },
      { type: "phone" as const, jurisdiction: "GB" },
    ],
  };
}

describe("FATCA/CRS tax-residency self-certification", () => {
  it("certifies a multi-jurisdiction declaration whose indicia agree", () => {
    const registry = new TaxResidencyRegistry();
    const assessment = registry.submitSelfCertification(cleanCert(), T0);
    expect(assessment.status).toBe("certified");
    expect(assessment.declaredJurisdictions).toEqual(["DE", "GB"]);
    expect(assessment.noTinJurisdictions).toEqual(["GB"]);
    expect(assessment.conflicts).toEqual([]);
    expect(assessment.reportableJurisdictions).toEqual(["DE", "GB"]);
    expect(assessment.cureDueAt).toBeNull();
    expect(assessment.reasonCodes).toContain("TAX_NO_TIN_DECLARED");
  });

  it("names indicia conflicts and routes to cure instead of passing silently", () => {
    const registry = new TaxResidencyRegistry();
    const assessment = registry.submitSelfCertification(
      {
        ...cleanCert(),
        indicia: [
          { type: "residence_address", jurisdiction: "DE" },
          { type: "birthplace", jurisdiction: "US" },
          { type: "phone", jurisdiction: "US" },
          { type: "mailing_address", jurisdiction: "FR" },
        ],
      },
      T0,
    );
    expect(assessment.status).toBe("cure_required");
    expect(assessment.conflicts).toEqual([
      {
        code: "TAX_INDICIA_CONFLICT",
        jurisdiction: "FR",
        indiciaTypes: ["mailing_address"],
      },
      {
        code: "TAX_INDICIA_CONFLICT",
        jurisdiction: "US",
        indiciaTypes: ["birthplace", "phone"],
      },
    ]);
    expect(assessment.reasonCodes).toContain("TAX_INDICIA_CONFLICT");
    // Uncured conflict jurisdictions stay reportable (conservative).
    expect(assessment.reportableJurisdictions).toEqual(["DE", "FR", "GB", "US"]);
    expect(assessment.cureDueAt).toBe(plus(90).toISOString());
    expect(assessment.cureOverdue).toBe(false);
  });

  it("cure by named reviewer clears one jurisdiction; the other stays open", () => {
    const registry = new TaxResidencyRegistry();
    registry.submitSelfCertification(
      {
        ...cleanCert(),
        indicia: [
          { type: "birthplace", jurisdiction: "US" },
          { type: "mailing_address", jurisdiction: "FR" },
        ],
      },
      T0,
    );
    const cured = registry.cureConflict(
      "person-1",
      {
        jurisdiction: "US",
        method: "documentary_evidence",
        reviewer: "rev-7",
        reason: "certificate of loss of nationality on file",
      },
      plus(10),
    );
    expect(cured.status).toBe("cure_required");
    expect(cured.conflicts.map((c) => c.jurisdiction)).toEqual(["FR"]);
    expect(cured.cures).toHaveLength(1);
    expect(cured.cures[0]).toMatchObject({
      jurisdiction: "US",
      method: "documentary_evidence",
      reviewer: "rev-7",
      indiciaTypes: ["birthplace"],
    });
    expect(cured.reportableJurisdictions).toEqual(["DE", "FR", "GB"]);

    const done = registry.cureConflict(
      "person-1",
      {
        jurisdiction: "FR",
        method: "reasonable_explanation",
        reviewer: "rev-7",
        reason: "mailing address is a relative's, residency DE/GB evidenced",
      },
      plus(11),
    );
    expect(done.status).toBe("certified");
    expect(done.reportableJurisdictions).toEqual(["DE", "GB"]);
  });

  it("refuses to cure a jurisdiction with no open conflict", () => {
    const registry = new TaxResidencyRegistry();
    registry.submitSelfCertification(cleanCert(), T0);
    expect(() =>
      registry.cureConflict(
        "person-1",
        {
          jurisdiction: "US",
          method: "reasonable_explanation",
          reviewer: "rev-7",
          reason: "pre-emptive",
        },
        T0,
      ),
    ).toThrowError(
      expect.objectContaining({ code: "TAX_NO_OPEN_CONFLICT" }),
    );
  });

  it("cure deadline boundary: at the due instant the cure is overdue", () => {
    const registry = new TaxResidencyRegistry({
      policy: { cureDeadlineDays: 30 },
    });
    registry.submitSelfCertification(
      {
        ...cleanCert(),
        indicia: [{ type: "birthplace", jurisdiction: "US" }],
      },
      T0,
    );
    expect(registry.assess("person-1", plus(29)).cureOverdue).toBe(false);
    const atDue = registry.assess("person-1", plus(30));
    expect(atDue.cureOverdue).toBe(true);
    expect(atDue.reasonCodes).toContain("TAX_CURE_OVERDUE");
    expect(registry.report(plus(30)).cureOverduePersonIds).toEqual(["person-1"]);
  });

  it("change in circumstances forces recertification until a fresh declaration", () => {
    const registry = new TaxResidencyRegistry();
    registry.submitSelfCertification(cleanCert(), T0);
    const changed = registry.recordChangeInCircumstances(
      "person-1",
      { type: "residency_gained", jurisdiction: "CH", occurredAt: plus(5) },
      plus(5),
    );
    expect(changed.status).toBe("recertification_required");
    expect(changed.reasonCodes).toContain("TAX_CHANGE_IN_CIRCUMSTANCES");
    // The standing declaration is not edited by the change itself.
    expect(changed.declaredJurisdictions).toEqual(["DE", "GB"]);

    const recertified = registry.submitSelfCertification(
      {
        personId: "person-1",
        formVersion: "crs-self-cert-v3",
        signedAt: plus(6),
        residencies: [
          { jurisdiction: "DE", tin: "12345678901" },
          { jurisdiction: "CH", tin: "7561234567890" },
        ],
        indicia: [{ type: "residence_address", jurisdiction: "CH" }],
      },
      plus(6),
    );
    expect(recertified.status).toBe("certified");
    expect(recertified.declaredJurisdictions).toEqual(["CH", "DE"]);
    expect(recertified.changes).toEqual([]);
    expect(recertified.supersededCount).toBe(1);
  });

  it("a fresh declaration declaring the conflicted jurisdiction cures it", () => {
    const registry = new TaxResidencyRegistry();
    const first = registry.submitSelfCertification(
      {
        ...cleanCert(),
        indicia: [{ type: "birthplace", jurisdiction: "US" }],
      },
      T0,
    );
    expect(first.status).toBe("cure_required");
    const second = registry.submitSelfCertification(
      {
        personId: "person-1",
        formVersion: "fatca-w9-sample-v1",
        signedAt: plus(2),
        residencies: [
          { jurisdiction: "DE", tin: "12345678901" },
          { jurisdiction: "US", tin: "123456789" },
        ],
        indicia: [{ type: "birthplace", jurisdiction: "US" }],
      },
      plus(2),
    );
    expect(second.status).toBe("certified");
    expect(second.conflicts).toEqual([]);
  });

  it("reportable list excludes home and intersects the configured list", () => {
    const registry = new TaxResidencyRegistry({
      policy: {
        version: "ops-v2",
        homeJurisdiction: "DE",
        reportableJurisdictions: ["GB", "US"],
      },
    });
    const assessment = registry.submitSelfCertification(
      {
        ...cleanCert(),
        residencies: [
          { jurisdiction: "DE", tin: "12345678901" },
          { jurisdiction: "GB", tin: "AB123456C" },
          { jurisdiction: "FR", tin: "1234567890123" },
        ],
        indicia: [{ type: "birthplace", jurisdiction: "US" }],
      },
      T0,
    );
    // Hand-computed: declared {DE,GB,FR} + conflict {US}, minus home
    // DE = {FR,GB,US}, intersect reportable {GB,US} = {GB,US}.
    expect(assessment.reportableJurisdictions).toEqual(["GB", "US"]);
    expect(assessment.policyVersion).toBe("ops-v2");
  });

  it("malformed declarations fail closed", () => {
    const registry = new TaxResidencyRegistry();
    const base = cleanCert();
    const bad: Array<Parameters<TaxResidencyRegistry["submitSelfCertification"]>[0]> = [
      { ...base, residencies: [] },
      {
        ...base,
        residencies: [
          { jurisdiction: "DE", tin: "12345678901" },
          { jurisdiction: "de", tin: "12345678901" },
        ],
      },
      { ...base, residencies: [{ jurisdiction: "DE" }] },
      {
        ...base,
        residencies: [
          {
            jurisdiction: "DE",
            tin: "12345678901",
            noTinReason: "unable_to_obtain_tin",
            noTinExplanation: "pending",
          },
        ],
      },
      {
        ...base,
        residencies: [{ jurisdiction: "DE", noTinReason: "unable_to_obtain_tin" }],
      },
      { ...base, residencies: [{ jurisdiction: "DE", tin: "!!" }] },
      { ...base, residencies: [{ jurisdiction: "DEU", tin: "12345678901" }] },
      { ...base, formVersion: "  " },
      { ...base, signedAt: plus(1) },
    ];
    for (const input of bad) {
      expect(() => registry.submitSelfCertification(input, T0)).toThrowError(
        TaxResidencyError,
      );
    }
    expect(() =>
      registry.submitSelfCertification(
        {
          ...base,
          indicia: [{ type: "phone", jurisdiction: "USA" }],
        },
        T0,
      ),
    ).toThrowError(expect.objectContaining({ code: "TAX_INVALID_INDICIA" }));
    expect(isSampleTinShape("123-45-6789")).toBe(true);
    expect(isSampleTinShape("12")).toBe(false);
  });

  it("audit chain records jurisdictions and cures, never TIN values", () => {
    const audit = new AuditLog();
    const registry = new TaxResidencyRegistry({ audit });
    registry.submitSelfCertification(
      {
        ...cleanCert(),
        indicia: [{ type: "birthplace", jurisdiction: "US" }],
      },
      T0,
    );
    registry.cureConflict(
      "person-1",
      {
        jurisdiction: "US",
        method: "reasonable_explanation",
        reviewer: "rev-7",
        reason: "born in US, never resident, evidenced",
      },
      plus(3),
    );
    expect(audit.verifyChain()).toBe(true);
    expect(audit.all.map((e) => e.type)).toEqual([
      "tax_self_certification_submitted",
      "tax_indicia_conflict_cured",
    ]);
    expect(JSON.stringify(audit.all)).not.toContain("12345678901");
  });

  it("erasure is refused inside the AML retention window, executed after it", () => {
    const retention = new DataRetentionRegistry({
      schedule: { periodsDays: { identity_materials: 365 } },
    });
    const registry = new TaxResidencyRegistry({ retention });
    registry.submitSelfCertification(cleanCert(), T0);

    const refused = registry.requestErasure(
      "person-1",
      { requestedBy: "person-1" },
      plus(10),
    );
    expect(refused.status).toBe("REFUSED");
    if (refused.status === "REFUSED") {
      expect(refused.reasonCode).toBe("AML_RETENTION_ACTIVE");
    }
    expect(registry.assess("person-1", plus(10)).status).toBe("certified");

    const erased = registry.requestErasure(
      "person-1",
      { requestedBy: "person-1" },
      plus(365),
    );
    expect(erased.status).toBe("ERASED");
    const after = registry.assess("person-1", plus(365));
    expect(after.status).toBe("erased");
    expect(after.declaredJurisdictions).toEqual([]);
    expect(after.reportableJurisdictions).toEqual([]);
  });

  it("consent gate blocks submission without an identity-verification record", () => {
    const consent = new ConsentRegistry();
    const registry = new TaxResidencyRegistry({ consent });
    expect(() => registry.submitSelfCertification(cleanCert(), T0)).toThrow();
    consent.capture(
      {
        personKey: "person-1",
        purpose: "identity_verification",
        channel: "web",
        evidenceRef: "consent-evidence-1",
      },
      T0,
    );
    expect(registry.submitSelfCertification(cleanCert(), T0).status).toBe(
      "certified",
    );
  });

  it("report recounts statuses and reportable headcount", () => {
    const registry = new TaxResidencyRegistry();
    registry.submitSelfCertification(cleanCert("person-1"), T0);
    registry.submitSelfCertification(
      {
        ...cleanCert("person-2"),
        indicia: [{ type: "birthplace", jurisdiction: "US" }],
      },
      T0,
    );
    const report = registry.report(T0);
    expect(report.total).toBe(2);
    expect(report.byStatus).toEqual({
      certified: 1,
      cure_required: 1,
      recertification_required: 0,
      erased: 0,
    });
    expect(report.reportableCounts).toEqual({ DE: 2, GB: 2, US: 1 });
  });
});
