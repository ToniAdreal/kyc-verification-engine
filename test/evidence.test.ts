import { describe, expect, it } from "vitest";
import { KycEngine } from "../src/engine.js";
import {
  buildEvidenceBundle,
  canonicalJson,
  serializeEvidenceBundle,
  verifyEvidenceBundle,
  type EvidenceBundle,
} from "../src/evidence.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";

const T0 = new Date(Date.UTC(2011, 0, 1)); // before specimen expiry
const ANNA = {
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
  mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
};

function engineWithAnnaHit() {
  const watchlist = new Watchlist();
  watchlist.load(
    [...SAMPLE_WATCHLIST, { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" }],
    "sample-v2",
  );
  return new KycEngine(watchlist, "test-secret");
}

function confirmedAlertEngine() {
  const watchlist = new Watchlist();
  watchlist.load(SAMPLE_WATCHLIST, "sample-v1");
  const engine = new KycEngine(watchlist, "test-secret");
  const { hits } = engine.ingestTransaction({
    id: "tx_1",
    customerId: "cust_9",
    amountMinor: 100_000,
    currency: "USD",
    direction: "debit",
    occurredAt: T0,
    counterpartyFlags: ["sanctions"],
  });
  const alert = hits[0].alert;
  engine.disposeTxAlert(alert.id, "CONFIRMED_SUSPICIOUS", "HIGH_RISK_COUNTERPARTY_CONFIRMED", "mlro-1", T0);
  return { engine, alert };
}

describe("SAR evidence bundle export", () => {
  it("exports a confirmed-suspicious alert case with contents matching the source records", () => {
    const { engine, alert } = confirmedAlertEngine();
    const bundle = engine.exportEvidenceBundle(alert.caseId, { exportedBy: "mlro-1", now: T0 });

    expect(bundle.status).toBe("confirmed-suspicious");
    expect(bundle.preliminary).toBe(false);
    expect(bundle.preliminaryReasons).toEqual([]);
    expect(bundle.case.id).toBe(alert.caseId);
    expect(bundle.case.kind).toBe("alert");
    expect(bundle.case.state).toBe("REJECTED");
    expect(bundle.transactionMonitoring.alerts).toHaveLength(1);
    const exported = bundle.transactionMonitoring.alerts[0];
    expect(exported.id).toBe(alert.id);
    expect(exported.rule).toBe(alert.rule);
    expect(exported.transactionIds).toEqual(alert.transactionIds);
    expect(exported.evidence).toEqual(alert.evidence);
    expect(exported.disposition).toEqual({
      outcome: "CONFIRMED_SUSPICIOUS",
      reasonCode: "HIGH_RISK_COUNTERPARTY_CONFIRMED",
      reviewer: "mlro-1",
      at: T0.toISOString(),
    });
    // Audit slice is the case's chain as of export (the export entry
    // itself is appended after, so it is not inside its own bundle).
    const sourceEntries = engine.audit.forCase(alert.caseId);
    expect(bundle.audit.entries).toEqual(sourceEntries.slice(0, -1));
    expect(bundle.audit.chainValidAtExport).toBe(true);
    expect(bundle.audit.headHash).toBe(bundle.audit.entries.at(-1)?.hash);
    expect(verifyEvidenceBundle(bundle)).toMatchObject({ valid: true, problems: [] });
  });

  it("marks a case with no confirmed disposition preliminary, with named reasons", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(ANNA, T0);
    const bundle = engine.exportEvidenceBundle(outcome.case.id, { exportedBy: "analyst-1", now: T0 });
    expect(bundle.status).toBe("preliminary");
    expect(bundle.preliminary).toBe(true);
    expect(bundle.preliminaryReasons[0]).toContain("no transaction-monitoring alert");
    expect(verifyEvidenceBundle(bundle).valid).toBe(true);
  });

  it("marks an open (undisposed) alert preliminary rather than confirmed", () => {
    const watchlist = new Watchlist();
    watchlist.load(SAMPLE_WATCHLIST, "sample-v1");
    const engine = new KycEngine(watchlist, "test-secret");
    const { hits } = engine.ingestTransaction({
      id: "tx_open",
      customerId: "cust_2",
      amountMinor: 100_000,
      currency: "USD",
      direction: "debit",
      occurredAt: T0,
      counterpartyFlags: ["sanctions"],
    });
    const bundle = engine.exportEvidenceBundle(hits[0].alert.caseId, { exportedBy: "analyst-1", now: T0 });
    expect(bundle.preliminary).toBe(true);
    expect(bundle.preliminaryReasons[0]).toContain("no linked transaction-monitoring alert has a confirmed-suspicious disposition");
  });

  it("includes screening hit evidence, list version, risk reasons, and hashed identity", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(ANNA, T0);
    const bundle = engine.exportEvidenceBundle(outcome.case.id, { exportedBy: "analyst-1", now: T0 });
    expect(bundle.screening.listVersion).toBe("sample-v2");
    expect(bundle.screening.hitEntryIds).toEqual(["SMP-101"]);
    expect(bundle.screening.hits).toEqual([
      {
        entryId: "SMP-101",
        onCurrentList: true,
        entry: { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" },
      },
    ]);
    expect(bundle.risk?.reasons.map((r) => r.code)).toContain("SCREENING_HIT_HIGH");
    expect(bundle.subject.documentFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(bundle.subject.personKey).toMatch(/^[0-9a-f]{64}$/);
  });

  it("names a hit whose entry has left the current list instead of dropping it", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(ANNA, T0);
    engine.cases.recordScreening(outcome.case.id, {
      screenedName: "Anna Maria Eriksson",
      hitEntryIds: ["SMP-101", "GONE-1"],
      listVersion: "sample-v2",
    });
    const bundle = engine.exportEvidenceBundle(outcome.case.id, { exportedBy: "analyst-1", now: T0 });
    expect(bundle.screening.hits[1]).toEqual({ entryId: "GONE-1", onCurrentList: false });
    expect(verifyEvidenceBundle(bundle).valid).toBe(true);
  });

  it("keeps raw document number, DOB, street address, and device fingerprint out of the bundle", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(
      {
        ...ANNA,
        deviceFingerprint: "raw-device-fingerprint-xyz",
        proofOfAddress: {
          documentType: "utility_bill",
          issuedAt: "2010-12-01",
          holderName: "Anna Maria Eriksson",
          streetAddress: "1 Secret Street",
          country: "UTO",
        },
      },
      T0,
    );
    const bundle = engine.exportEvidenceBundle(outcome.case.id, { exportedBy: "analyst-1", now: T0 });
    const serialized = serializeEvidenceBundle(bundle);
    expect(serialized).not.toContain("L898902C3");
    expect(serialized).not.toContain("1974-08-12");
    expect(serialized).not.toContain("1 Secret Street");
    expect(serialized).not.toContain("raw-device-fingerprint-xyz");
    expect(bundle.eligibility).not.toHaveProperty("dateOfBirth");
    expect(bundle.device?.deviceHashPrefix).toMatch(/^[0-9a-f]{12}$/);
    expect(bundle.redactions.join(" ")).toContain("date of birth");
  });

  it("includes maker-checker identities and false-positive clearances", () => {
    const watchlist = new Watchlist();
    watchlist.load(SAMPLE_WATCHLIST, "sample-v1");
    const engine = new KycEngine(watchlist, "test-secret");
    engine.verify(ANNA, T0);
    const again = engine.verify(ANNA, T0); // duplicate -> manual review
    expect(again.case.state).toBe("MANUAL_REVIEW");
    engine.fourEyes.proposeDecision(again.case.id, "analyst-1", "REJECTED", "duplicate document", T0);
    engine.fourEyes.confirmDecision(again.case.id, "lead-2", T0);
    const bundle = engine.exportEvidenceBundle(again.case.id, { exportedBy: "mlro-1", now: T0 });
    expect(bundle.fourEyes.proposals).toHaveLength(1);
    expect(bundle.fourEyes.proposals[0]).toMatchObject({
      maker: "analyst-1",
      checker: "lead-2",
      decision: "REJECTED",
      status: "CONFIRMED",
    });

    const hitEngine = engineWithAnnaHit();
    const hit = hitEngine.verify(ANNA, T0);
    hitEngine.clearScreeningHit(hit.case.id, "SMP-101", "analyst-9", "NAMESAKE_DIFFERENT_PERSON", { now: T0 });
    const cleared = hitEngine.exportEvidenceBundle(hit.case.id, { exportedBy: "mlro-1", now: T0 });
    expect(cleared.screening.clearances).toHaveLength(1);
    expect(cleared.screening.clearances[0]).toMatchObject({
      entryId: "SMP-101",
      reviewer: "analyst-9",
      reasonCode: "NAMESAKE_DIFFERENT_PERSON",
      listVersion: "sample-v2",
    });
    expect(cleared.screening.clearedHitEntryIds).toEqual(["SMP-101"]);
  });

  it("seal recomputes, and tampering with any field breaks verification", () => {
    const { engine, alert } = confirmedAlertEngine();
    const bundle = engine.exportEvidenceBundle(alert.caseId, { exportedBy: "mlro-1", now: T0 });
    expect(verifyEvidenceBundle(bundle).sealValid).toBe(true);

    const tamperedCase: EvidenceBundle = structuredClone(bundle);
    tamperedCase.case.state = "APPROVED";
    expect(verifyEvidenceBundle(tamperedCase)).toMatchObject({ valid: false, sealValid: false });

    const tamperedDisposition: EvidenceBundle = structuredClone(bundle);
    tamperedDisposition.transactionMonitoring.alerts[0].disposition!.reviewer = "someone-else";
    expect(verifyEvidenceBundle(tamperedDisposition).valid).toBe(false);
  });

  it("tampering with an audit entry inside the bundle fails the entry-hash check", () => {
    const { engine, alert } = confirmedAlertEngine();
    const bundle = engine.exportEvidenceBundle(alert.caseId, { exportedBy: "mlro-1", now: T0 });
    const tampered: EvidenceBundle = structuredClone(bundle);
    const entry = tampered.audit.entries.find((e) => e.type === "tx_alert_disposed")!;
    entry.payload = { ...entry.payload, reviewer: "forged" };
    const result = verifyEvidenceBundle(tampered);
    expect(result.auditEntriesValid).toBe(false);
    expect(result.valid).toBe(false);
    expect(result.problems.join(" ")).toContain("hash does not recompute");
  });

  it("flipping preliminary to confirmed is caught by the status check, not only the seal", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(ANNA, T0);
    const bundle = engine.exportEvidenceBundle(outcome.case.id, { exportedBy: "analyst-1", now: T0 });
    const flipped: EvidenceBundle = structuredClone(bundle);
    flipped.preliminary = false;
    flipped.status = "confirmed-suspicious";
    flipped.preliminaryReasons = [];
    const result = verifyEvidenceBundle(flipped);
    expect(result.statusConsistent).toBe(false);
    expect(result.valid).toBe(false);
  });

  it("is deterministic: same input builds a byte-identical bundle", () => {
    const { engine, alert } = confirmedAlertEngine();
    const input = {
      kycCase: engine.cases.get(alert.caseId),
      watchlistEntries: SAMPLE_WATCHLIST,
      currentListVersion: "sample-v1",
      alerts: engine.txMonitor.alertsForCase(alert.caseId),
      proposals: engine.fourEyes.proposalsFor(alert.caseId),
      clearances: engine.clearances.clearancesFor(alert.caseId),
      identity: null,
      auditEntries: engine.audit.forCase(alert.caseId),
      auditChainValid: engine.audit.verifyChain(),
      exportedBy: "mlro-1",
      exportedAt: T0,
    };
    const a = buildEvidenceBundle(input);
    const b = buildEvidenceBundle(input);
    expect(serializeEvidenceBundle(a)).toBe(serializeEvidenceBundle(b));
    expect(a.seal.digest).toBe(b.seal.digest);
    // Canonical form is key-order independent.
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe(canonicalJson({ a: { c: 3, d: 2 }, b: 1 }));
    // The bundle shares no references with the source records.
    a.transactionMonitoring.alerts[0].transactionIds.push("injected");
    expect(alert.transactionIds).not.toContain("injected");
  });

  it("audits the export itself, and a later export includes the earlier export entry", () => {
    const { engine, alert } = confirmedAlertEngine();
    const first = engine.exportEvidenceBundle(alert.caseId, { exportedBy: "mlro-1", now: T0 });
    const last = engine.audit.forCase(alert.caseId).at(-1)!;
    expect(last.type).toBe("evidence_bundle_exported");
    expect(last.payload).toMatchObject({ exportedBy: "mlro-1", status: "confirmed-suspicious", sealDigest: first.seal.digest });
    expect(engine.audit.verifyChain()).toBe(true);

    const second = engine.exportEvidenceBundle(alert.caseId, { exportedBy: "mlro-1", now: T0 });
    expect(second.audit.entries.some((e) => e.type === "evidence_bundle_exported")).toBe(true);
    expect(second.seal.digest).not.toBe(first.seal.digest);
    expect(verifyEvidenceBundle(second).valid).toBe(true);
  });

  it("fails closed on unknown case and unnamed exporter", () => {
    const { engine, alert } = confirmedAlertEngine();
    expect(() => engine.exportEvidenceBundle("case_999", { exportedBy: "mlro-1", now: T0 })).toThrow(/unknown case/);
    expect(() => engine.exportEvidenceBundle(alert.caseId, { exportedBy: "  ", now: T0 })).toThrow(/named exporter/);
    expect(() =>
      buildEvidenceBundle({
        kycCase: engine.cases.get(alert.caseId),
        watchlistEntries: [],
        currentListVersion: "v",
        alerts: [],
        proposals: [],
        clearances: [],
        identity: null,
        auditEntries: [],
        auditChainValid: true,
        exportedBy: "mlro-1",
        exportedAt: new Date(Number.NaN),
      }),
    ).toThrow(/valid exportedAt/);
  });

  it("rejects a non-bundle object in verification", () => {
    const result = verifyEvidenceBundle({ kind: "OTHER" } as unknown as EvidenceBundle);
    expect(result.valid).toBe(false);
    expect(result.problems[0]).toContain("not a SAR_EVIDENCE_BUNDLE");
  });
});
