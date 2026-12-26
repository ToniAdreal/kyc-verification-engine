import { describe, expect, it } from "vitest";
import {
  SharedDeviceIndex,
  hashDeviceFingerprint,
  normalizeDeviceFingerprint,
} from "../src/device.js";
import { personKeyFor } from "../src/duplicates.js";
import { KycEngine } from "../src/engine.js";
import { computeCheckDigit } from "../src/mrz.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const NOW = new Date(Date.UTC(2011, 0, 1));
const HOUR = 60 * 60 * 1000;
const DEVICE = "device-fingerprint-abc123";

/** Build a valid TD3 line 2 with a different document number. */
function line2WithDoc(doc: string): string {
  const docField = doc.padEnd(9, "<").slice(0, 9);
  const personal = "ZE184226B<<<<<".slice(0, 14);
  const head =
    docField + computeCheckDigit(docField) +
    "UTO" + "740812" + computeCheckDigit("740812") +
    "F" + "120415" + computeCheckDigit("120415") +
    personal + computeCheckDigit(personal);
  const composite = head.slice(0, 10) + head.slice(13, 20) + head.slice(21, 28) + head.slice(28, 43);
  return head + computeCheckDigit(composite);
}

function engine(opts?: ConstructorParameters<typeof KycEngine>[2]): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET, opts);
}

function applyAnna(eng: KycEngine, deviceFingerprint?: string, now = NOW) {
  return eng.verify(
    {
      declaredName: "Anna Maria Eriksson",
      declaredDob: "1974-08-12",
      mrzLine1: LINE1,
      mrzLine2: LINE2,
      ...(deviceFingerprint !== undefined ? { deviceFingerprint } : {}),
    },
    now,
  );
}

/** A different identity (different name + document) on the same device. */
function applyJonas(eng: KycEngine, deviceFingerprint?: string, now = NOW) {
  const line1 = "P<UTOLINDQVIST<<JONAS<<<<<<<<<<<<<<<<<<<<<<<<<".slice(0, 44).padEnd(44, "<");
  return eng.verify(
    {
      declaredName: "Jonas Lindqvist",
      declaredDob: "1974-08-12",
      mrzLine1: line1,
      mrzLine2: line2WithDoc("X1234567"),
      ...(deviceFingerprint !== undefined ? { deviceFingerprint } : {}),
    },
    now,
  );
}

describe("device fingerprint normalization and hashing", () => {
  it("trims padding, preserves case, rejects unusable values", () => {
    expect(normalizeDeviceFingerprint(`  ${DEVICE}  `)).toBe(DEVICE);
    expect(hashDeviceFingerprint(` ${DEVICE} `)).toBe(hashDeviceFingerprint(DEVICE));
    expect(hashDeviceFingerprint(DEVICE.toUpperCase())).not.toBe(hashDeviceFingerprint(DEVICE));
    expect(normalizeDeviceFingerprint("")).toBeNull();
    expect(normalizeDeviceFingerprint("short")).toBeNull();
    expect(normalizeDeviceFingerprint("x".repeat(257))).toBeNull();
    expect(normalizeDeviceFingerprint("device\u0001fingerprint")).toBeNull();
    expect(hashDeviceFingerprint(DEVICE, "pepper-a")).not.toBe(
      hashDeviceFingerprint(DEVICE, "pepper-b"),
    );
  });

  it("index snapshot and audit hold hash prefixes only, never the raw fingerprint", () => {
    const eng = engine();
    const outcome = applyAnna(eng, DEVICE);
    expect(outcome.device?.usable).toBe(true);
    expect(outcome.device?.deviceHashPrefix).toHaveLength(12);
    expect(JSON.stringify(eng.devices.snapshot())).not.toContain(DEVICE);
    expect(JSON.stringify(eng.audit.all)).not.toContain(DEVICE);
    expect(JSON.stringify(outcome.case.device)).not.toContain(DEVICE);
  });

  it("rejects invalid index options", () => {
    expect(() => new SharedDeviceIndex({ velocityThreshold: 1 })).toThrow(RangeError);
    expect(() => new SharedDeviceIndex({ velocityWindowMs: 0 })).toThrow(RangeError);
    expect(() => new SharedDeviceIndex({ maxEntries: 0 })).toThrow(RangeError);
  });
});

describe("shared-device detection in the engine", () => {
  it("no fingerprint supplied means a null verdict and zero points", () => {
    const eng = engine();
    const outcome = applyAnna(eng);
    expect(outcome.device).toBeNull();
    expect(outcome.case.device).toBeNull();
    expect(outcome.case.state).toBe("APPROVED");
    expect(eng.devices.size).toBe(0);
  });

  it("first identity on a device is clean; a second identity scores SHARED_DEVICE below review band alone", () => {
    const eng = engine();
    const first = applyAnna(eng, DEVICE);
    expect(first.device?.signals).toEqual([]);
    expect(first.case.state).toBe("APPROVED");

    const second = applyJonas(eng, DEVICE);
    expect(second.device?.distinctOtherIdentityCount).toBe(1);
    expect(second.device?.signals.map((s) => s.code)).toEqual(["SHARED_DEVICE"]);
    expect(second.device?.points).toBe(20);
    expect(second.risk.reasons).toContainEqual({ code: "SHARED_DEVICE", points: 20 });
    // One household member sharing a device must not route to review alone.
    expect(second.risk.band).toBe("low");
    expect(second.case.state).toBe("APPROVED");
  });

  it("same person reapplying from their own device never fires SHARED_DEVICE", () => {
    const eng = engine();
    applyAnna(eng, DEVICE);
    const again = applyAnna(eng, DEVICE, new Date(NOW.getTime() + HOUR));
    expect(again.device?.distinctOtherIdentityCount).toBe(0);
    expect(again.device?.signals.map((s) => s.code)).not.toContain("SHARED_DEVICE");
  });

  it("points scale with distinct other identities and cap at 40", () => {
    const idx = new SharedDeviceIndex();
    const person = (n: string) => personKeyFor(n, "1990-01-01");
    for (let i = 0; i < 5; i++) {
      idx.record(
        { caseId: `case_${i}`, deviceFingerprint: DEVICE, personKey: person(["Alpha One","Bravo Two","Charlie Three","Delta Four","Echo Five"][i]), state: "APPROVED" },
        NOW,
      );
    }
    const check = idx.check({ deviceFingerprint: DEVICE, personKey: person("New Person") }, NOW);
    expect(check.distinctOtherIdentityCount).toBe(5);
    const shared = check.signals.find((s) => s.code === "SHARED_DEVICE");
    expect(shared?.points).toBe(40); // 20 + 10*4 = 60, capped
    expect(shared?.matchedCaseIds).toHaveLength(5);
  });

  it("a rejected identity on the device links the next identity at 40 points into review", () => {
    const eng = engine();
    // Jonas applies with a tampered check digit and a mismatched
    // declared DOB on the shared device: 50 + 20 rejects the case.
    const line1 = "P<UTOLINDQVIST<<JONAS<<<<<<<<<<<<<<<<<<<<<<<<<".slice(0, 44).padEnd(44, "<");
    const tampered = line2WithDoc("X1234567").slice(0, 43) + "0";
    const bad = eng.verify(
      {
        declaredName: "Jonas Lindqvist",
        declaredDob: "1974-08-13",
        mrzLine1: line1,
        mrzLine2: tampered,
        deviceFingerprint: DEVICE,
      },
      NOW,
    );
    // If the tampered digit happened to be correct the case would not be
    // rejected; pin the precondition so the linkage assertion is honest.
    expect(bad.documentValid).toBe(false);
    expect(bad.case.state).toBe("REJECTED");

    const next = applyAnna(eng, DEVICE, new Date(NOW.getTime() + HOUR));
    expect(next.device?.signals.map((s) => s.code)).toEqual([
      "SHARED_DEVICE",
      "SHARED_DEVICE_REJECTED_IDENTITY",
    ]);
    expect(next.device?.points).toBe(60);
    expect(next.risk.band).toBe("high");
    expect(next.case.state).toBe("REJECTED");
  });

  it("device velocity fires at the threshold counting the current application", () => {
    const idx = new SharedDeviceIndex({ velocityThreshold: 3 });
    const person = personKeyFor("Anna Maria Eriksson", "1974-08-12");
    for (let i = 0; i < 2; i++) {
      idx.record(
        { caseId: `case_${i}`, deviceFingerprint: DEVICE, personKey: person, state: "APPROVED" },
        new Date(NOW.getTime() + i * HOUR),
      );
    }
    const third = idx.check(
      { deviceFingerprint: DEVICE, personKey: person },
      new Date(NOW.getTime() + 2 * HOUR),
    );
    expect(third.applicationCountInWindow).toBe(3);
    expect(third.signals.map((s) => s.code)).toEqual(["DEVICE_VELOCITY_HIGH"]);
    // Outside the window the burst no longer counts.
    const later = idx.check(
      { deviceFingerprint: DEVICE, personKey: person },
      new Date(NOW.getTime() + 25 * HOUR),
    );
    expect(later.signals.map((s) => s.code)).not.toContain("DEVICE_VELOCITY_HIGH");
  });

  it("supplied-but-unusable fingerprint fails closed and is not recorded", () => {
    const eng = engine();
    const outcome = applyAnna(eng, "   ");
    expect(outcome.device?.usable).toBe(false);
    expect(outcome.device?.signals.map((s) => s.code)).toEqual([
      "DEVICE_FINGERPRINT_UNVERIFIABLE",
    ]);
    expect(outcome.risk.reasons).toContainEqual({
      code: "DEVICE_FINGERPRINT_UNVERIFIABLE",
      points: 10,
    });
    expect(eng.devices.size).toBe(0);
    // The blank value must not become a shared bucket for the next case.
    const next = applyJonas(eng, "", new Date(NOW.getTime() + HOUR));
    expect(next.device?.signals.map((s) => s.code)).toEqual([
      "DEVICE_FINGERPRINT_UNVERIFIABLE",
    ]);
  });

  it("household resolution stops SHARED_DEVICE but not rejected linkage or velocity", () => {
    const eng = engine({ device: { velocityThreshold: 3 } });
    const first = applyAnna(eng, DEVICE);
    expect(eng.markSharedDeviceHousehold(first.case.id, "reviewer-7", NOW)).toBe(true);
    expect(eng.markSharedDeviceHousehold("case_999", "reviewer-7", NOW)).toBe(false);

    const second = applyJonas(eng, DEVICE, new Date(NOW.getTime() + HOUR));
    expect(second.device?.distinctOtherIdentityCount).toBe(1);
    expect(second.device?.signals).toEqual([]);
    expect(
      eng.audit.all.some((e) => e.type === "device_shared_resolved"),
    ).toBe(true);

    // Velocity still counts on a resolved device: third application in
    // the window trips it even though sharing is resolved.
    const third = applyAnna(eng, DEVICE, new Date(NOW.getTime() + 2 * HOUR));
    expect(third.device?.signals.map((s) => s.code)).toContain("DEVICE_VELOCITY_HIGH");
    expect(third.device?.signals.map((s) => s.code)).not.toContain("SHARED_DEVICE");
  });

  it("report counts shared devices with hash prefixes only", () => {
    const eng = engine();
    applyAnna(eng, DEVICE);
    applyJonas(eng, DEVICE, new Date(NOW.getTime() + HOUR));
    applyAnna(eng, "another-device-xyz789", new Date(NOW.getTime() + 2 * HOUR));
    const report = eng.devices.report(new Date(NOW.getTime() + 3 * HOUR));
    expect(report.trackedDeviceCount).toBe(2);
    expect(report.sharedDeviceCount).toBe(1);
    expect(report.topSharedDevices[0].distinctIdentityCount).toBe(2);
    expect(JSON.stringify(report)).not.toContain(DEVICE);
  });

  it("retention prunes old device records so stale sharing stops firing", () => {
    const idx = new SharedDeviceIndex({ retentionMs: 24 * HOUR });
    idx.record(
      {
        caseId: "case_1",
        deviceFingerprint: DEVICE,
        personKey: personKeyFor("Anna Maria Eriksson", "1974-08-12"),
        state: "APPROVED",
      },
      NOW,
    );
    const check = idx.check(
      { deviceFingerprint: DEVICE, personKey: personKeyFor("Jonas Lindqvist", "1974-08-12") },
      new Date(NOW.getTime() + 25 * HOUR),
    );
    expect(check.signals).toEqual([]);
    expect(idx.size).toBe(0);
  });
});
