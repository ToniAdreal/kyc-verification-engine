import { describe, expect, it } from "vitest";
import {
  DuplicateIndex,
  fingerprintDocument,
  normalizeDocumentNumber,
  personKeyFor,
} from "../src/duplicates.js";
import { KycEngine } from "../src/engine.js";
import { computeCheckDigit } from "../src/mrz.js";
import { assessRisk, RISK_WEIGHTS } from "../src/risk.js";
import { Watchlist, SAMPLE_WATCHLIST } from "../src/screening.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const NOW = new Date(Date.UTC(2011, 0, 1));
const HOUR = 60 * 60 * 1000;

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

function apply(eng: KycEngine, line2 = LINE2, now = NOW) {
  return eng.verify(
    { declaredName: "Anna Maria Eriksson", declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: line2 },
    now,
  );
}

describe("fingerprints and person keys", () => {
  it("normalizes formatting variants to the same fingerprint", () => {
    expect(normalizeDocumentNumber("l898902c3")).toBe("L898902C3");
    expect(fingerprintDocument("UTO", "L898902C3")).toBe(fingerprintDocument("uto", "l898-902 c3<"));
    expect(fingerprintDocument("UTO", "L898902C3")).not.toBe(fingerprintDocument("SWE", "L898902C3"));
    expect(fingerprintDocument("UTO", "L898902C3", "pepper-a")).not.toBe(
      fingerprintDocument("UTO", "L898902C3", "pepper-b"),
    );
  });

  it("person key is name-order and diacritic insensitive, DOB sensitive", () => {
    expect(personKeyFor("Anna Maria Eriksson", "1974-08-12")).toBe(
      personKeyFor("Eriksson, Anna María", "1974-08-12"),
    );
    expect(personKeyFor("Anna Maria Eriksson", "1974-08-12")).not.toBe(
      personKeyFor("Anna Maria Eriksson", "1974-08-13"),
    );
  });

  it("index snapshot holds fingerprints only, never the document number", () => {
    const eng = engine();
    apply(eng);
    const snap = JSON.stringify(eng.duplicates.snapshot());
    expect(snap).not.toContain("L898902C3");
    expect(snap).not.toContain("Eriksson");
    expect(JSON.stringify(eng.audit.all)).not.toContain("L898902C3");
  });
});

describe("duplicate detection in the engine", () => {
  it("second application with the same document hits DUPLICATE_DOCUMENT and goes to review", () => {
    const eng = engine();
    const first = apply(eng);
    expect(first.case.state).toBe("APPROVED");
    expect(first.duplicates.signals).toEqual([]);

    const second = apply(eng, LINE2, new Date(NOW.getTime() + HOUR));
    const signal = second.duplicates.signals.find((s) => s.code === "DUPLICATE_DOCUMENT");
    expect(signal?.matchedCaseIds).toEqual([first.case.id]);
    expect(second.risk.reasons).toContainEqual({
      code: "DUPLICATE_DOCUMENT",
      points: RISK_WEIGHTS.duplicateDocument,
    });
    expect(second.case.state).toBe("MANUAL_REVIEW");
    expect(second.webhook.payload.reasonCodes).toContain("DUPLICATE_DOCUMENT");
  });

  it("same person under a different document hits POSSIBLE_DUPLICATE_PERSON", () => {
    const eng = engine();
    const first = apply(eng);
    const second = apply(eng, line2WithDoc("X12345678"), new Date(NOW.getTime() + HOUR));
    const codes = second.duplicates.signals.map((s) => s.code);
    expect(codes).toContain("POSSIBLE_DUPLICATE_PERSON");
    expect(codes).not.toContain("DUPLICATE_DOCUMENT");
    expect(second.duplicates.signals[0].matchedCaseIds).toEqual([first.case.id]);
    expect(second.case.state).toBe("MANUAL_REVIEW");
  });

  it("a rejected first case does not make the retry a duplicate", () => {
    const idx = new DuplicateIndex();
    const fp = idx.fingerprint("UTO", "L898902C4");
    const pk = idx.personKey("Anna Maria Eriksson", "1974-08-12");
    idx.record({ caseId: "case_x", documentFingerprint: fp, personKey: pk, state: "REJECTED" }, NOW);
    const report = idx.check({ documentFingerprint: fp, personKey: pk }, NOW);
    expect(report.signals.map((s) => s.code)).not.toContain("DUPLICATE_DOCUMENT");
  });

  it("velocity trips exactly at the threshold, counting the current application", () => {
    const eng = engine({ duplicates: { velocityThreshold: 3 } });
    const a = apply(eng, line2WithDoc("A11111111"), NOW);
    const b = apply(eng, line2WithDoc("B22222222"), new Date(NOW.getTime() + HOUR));
    expect(a.duplicates.velocityCount).toBe(1);
    expect(b.duplicates.velocityCount).toBe(2);
    expect(b.duplicates.signals.map((s) => s.code)).not.toContain("VELOCITY_HIGH");

    const c = apply(eng, line2WithDoc("C33333333"), new Date(NOW.getTime() + 2 * HOUR));
    expect(c.duplicates.velocityCount).toBe(3);
    const velocity = c.duplicates.signals.find((s) => s.code === "VELOCITY_HIGH");
    expect(velocity?.matchedCaseIds).toEqual([a.case.id, b.case.id]);
    expect(c.risk.reasons.map((r) => r.code)).toContain("VELOCITY_HIGH");
  });

  it("applications outside the velocity window do not count", () => {
    const idx = new DuplicateIndex({ velocityWindowMs: 24 * HOUR, velocityThreshold: 2 });
    const fp = idx.fingerprint("UTO", "L898902C3");
    const pk = idx.personKey("Anna Maria Eriksson", "1974-08-12");
    idx.record({ caseId: "case_1", documentFingerprint: fp, personKey: pk, state: "APPROVED" }, NOW);
    const report = idx.check(
      { documentFingerprint: fp, personKey: pk },
      new Date(NOW.getTime() + 24 * HOUR),
    );
    expect(report.velocityCount).toBe(1);
    expect(report.signals.map((s) => s.code)).not.toContain("VELOCITY_HIGH");
    const inside = idx.check(
      { documentFingerprint: fp, personKey: pk },
      new Date(NOW.getTime() + 24 * HOUR - 1),
    );
    expect(inside.velocityCount).toBe(2);
    expect(inside.signals.map((s) => s.code)).toContain("VELOCITY_HIGH");
  });

  it("marking a legitimate reapplication clears duplicate signals and is audited", () => {
    const eng = engine({ duplicates: { velocityThreshold: 10 } });
    apply(eng);
    const second = apply(eng, LINE2, new Date(NOW.getTime() + HOUR));
    expect(second.duplicates.signals.map((s) => s.code)).toContain("DUPLICATE_DOCUMENT");

    expect(eng.markLegitimateReapplication(second.case.id, "reviewer-7", NOW)).toBe(true);
    expect(eng.markLegitimateReapplication("case_nope", "reviewer-7", NOW)).toBe(false);

    const third = apply(eng, LINE2, new Date(NOW.getTime() + 2 * HOUR));
    expect(third.duplicates.signals).toEqual([]);
    expect(third.case.state).toBe("APPROVED");
    const resolved = eng.audit.forCase(second.case.id).find((e) => e.type === "duplicate_resolved");
    expect(resolved?.payload.reviewer).toBe("reviewer-7");
    expect(eng.audit.verifyChain()).toBe(true);
  });
});

describe("index bounds and risk integration", () => {
  it("retention prunes old records and maxEntries bounds the index", () => {
    const idx = new DuplicateIndex({ retentionMs: 7 * 24 * HOUR, maxEntries: 2 });
    const rec = (id: string, at: Date) =>
      idx.record(
        { caseId: id, documentFingerprint: `fp-${id}`, personKey: `pk-${id}`, state: "APPROVED" },
        at,
      );
    rec("case_1", NOW);
    rec("case_2", new Date(NOW.getTime() + HOUR));
    rec("case_3", new Date(NOW.getTime() + 2 * HOUR));
    expect(idx.size).toBe(2);
    expect(idx.snapshot().map((r) => r.caseId)).toEqual(["case_2", "case_3"]);

    idx.check({ documentFingerprint: "fp-new", personKey: "pk-new" },
      new Date(NOW.getTime() + 8 * 24 * HOUR));
    expect(idx.size).toBe(0);
  });

  it("rejects invalid index options", () => {
    expect(() => new DuplicateIndex({ velocityThreshold: 1 })).toThrow(RangeError);
    expect(() => new DuplicateIndex({ velocityWindowMs: 0 })).toThrow(RangeError);
    expect(() => new DuplicateIndex({ maxEntries: 0 })).toThrow(RangeError);
  });

  it("risk score is the exact sum of duplicate-signal weights", () => {
    const clean = {
      documentValid: true,
      documentExpired: false,
      daysToExpiry: 365,
      screeningScore: 0,
      ageYears: 36,
      nameConsistency: 1,
      dobConsistent: true,
    };
    expect(assessRisk(clean).score).toBe(0);
    const dup = assessRisk({ ...clean, duplicateDocument: true, velocityHigh: true });
    expect(dup.score).toBe(RISK_WEIGHTS.duplicateDocument + RISK_WEIGHTS.velocityHigh);
    expect(dup.band).toBe("high");
    const person = assessRisk({ ...clean, possibleDuplicatePerson: true });
    expect(person.score).toBe(RISK_WEIGHTS.possibleDuplicatePerson);
    expect(person.band).toBe("medium");
  });
});
