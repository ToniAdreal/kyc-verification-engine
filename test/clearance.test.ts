import { describe, expect, it } from "vitest";
import {
  ScreeningClearanceRegistry,
  entryFingerprint,
} from "../src/clearance.js";
import { AuditLog } from "../src/audit.js";
import { personKeyFor } from "../src/duplicates.js";
import { KycEngine } from "../src/engine.js";
import { computeCheckDigit } from "../src/mrz.js";
import { Watchlist, type WatchlistEntry } from "../src/screening.js";

const SECRET = "test-secret";
const NOW = new Date(Date.UTC(2026, 0, 1));
const DAY = 24 * 60 * 60 * 1000;

const ENTRY: WatchlistEntry = {
  id: "WL-100",
  name: "Anna Maria Eriksson",
  category: "sanctions",
  program: "SAMPLE",
};
const OTHER_ENTRY: WatchlistEntry = {
  id: "WL-200",
  name: "Anna Maria Eriksson",
  category: "pep",
  program: "SAMPLE",
};

const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";

/** Build a valid TD3 line 2 with a chosen document number and DOB (YYMMDD). */
function line2With(doc: string, dob = "740812"): string {
  const docField = doc.padEnd(9, "<").slice(0, 9);
  const personal = "ZE184226B<<<<<".slice(0, 14);
  const head =
    docField + computeCheckDigit(docField) +
    "UTO" + dob + computeCheckDigit(dob) +
    "F" + "300415" + computeCheckDigit("300415") +
    personal + computeCheckDigit(personal);
  const composite = head.slice(0, 10) + head.slice(13, 20) + head.slice(21, 28) + head.slice(28, 43);
  return head + computeCheckDigit(composite);
}

function engineWith(entries: WatchlistEntry[], version = "v1"): KycEngine {
  return engineAndList(entries, version).eng;
}

function engineAndList(entries: WatchlistEntry[], version = "v1"): { eng: KycEngine; wl: Watchlist } {
  const wl = new Watchlist();
  wl.load(entries, version);
  return { eng: new KycEngine(wl, SECRET), wl };
}

function applyAnna(eng: KycEngine, doc = "L898902C3", dobIso = "1974-08-12", now = NOW) {
  const dob = dobIso.slice(2).replaceAll("-", "");
  return eng.verify(
    { declaredName: "Anna Maria Eriksson", declaredDob: dobIso, mrzLine1: LINE1, mrzLine2: line2With(doc, dob) },
    now,
  );
}

describe("clearance registry scoping", () => {
  const personA = personKeyFor("Anna Maria Eriksson", "1974-08-12");
  const personB = personKeyFor("Anna Maria Eriksson", "1990-03-04");
  const hit = {
    entryId: "WL-100",
    matchedName: "Anna Maria Eriksson",
    category: "sanctions" as const,
    score: 1,
    matchedTokens: ["anna"],
    editDistance: 0,
  };
  const byId = new Map([[ENTRY.id, ENTRY]]);

  it("suppresses the cleared (person, entry) hit and names it", () => {
    const reg = new ScreeningClearanceRegistry();
    const rec = reg.clearHit({
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "NAMESAKE_DIFFERENT_PERSON", now: NOW,
    });
    expect(rec.expiresAt).toBe(new Date(NOW.getTime() + 180 * DAY).toISOString());
    const part = reg.partition(personA, [hit], byId, NOW);
    expect(part.activeHits).toHaveLength(0);
    expect(part.suppressedHits).toHaveLength(1);
    expect(part.suppressedHits[0].clearanceId).toBe(rec.id);
    expect(part.suppressedHits[0].reviewer).toBe("rev-1");
  });

  it("never suppresses a different person with the same name", () => {
    const reg = new ScreeningClearanceRegistry();
    reg.clearHit({
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "DOB_MISMATCH", now: NOW,
    });
    const part = reg.partition(personB, [hit], byId, NOW);
    expect(part.activeHits).toHaveLength(1);
    expect(part.suppressedHits).toHaveLength(0);
  });

  it("never suppresses a new entry that also matches", () => {
    const reg = new ScreeningClearanceRegistry();
    reg.clearHit({
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "NAMESAKE_DIFFERENT_PERSON", now: NOW,
    });
    const newHit = { ...hit, entryId: "WL-200", category: "pep" as const };
    const part = reg.partition(personA, [hit, newHit], new Map([[ENTRY.id, ENTRY], [OTHER_ENTRY.id, OTHER_ENTRY]]), NOW);
    expect(part.suppressedHits.map((s) => s.hit.entryId)).toEqual(["WL-100"]);
    expect(part.activeHits.map((h) => h.entryId)).toEqual(["WL-200"]);
  });

  it("stops suppressing when the entry content changes", () => {
    const reg = new ScreeningClearanceRegistry();
    reg.clearHit({
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "NAMESAKE_DIFFERENT_PERSON", now: NOW,
    });
    const changed: WatchlistEntry = { ...ENTRY, aliases: ["Anna Eriksson"] };
    expect(entryFingerprint(changed)).not.toBe(entryFingerprint(ENTRY));
    const part = reg.partition(personA, [hit], new Map([[changed.id, changed]]), NOW);
    expect(part.activeHits).toHaveLength(1);
    expect(part.suppressedHits).toHaveLength(0);
    expect(part.contentChangedEntryIds).toEqual(["WL-100"]);
  });

  it("expiry is void at the exact expiry instant and audited once", () => {
    const audit = new AuditLog();
    const reg = new ScreeningClearanceRegistry({ audit });
    const rec = reg.clearHit({
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "DOCUMENT_EVIDENCE", ttlDays: 30, now: NOW,
    });
    const justBefore = new Date(Date.parse(rec.expiresAt) - 1);
    expect(reg.partition(personA, [hit], byId, justBefore).suppressedHits).toHaveLength(1);
    const atExpiry = new Date(Date.parse(rec.expiresAt));
    const part = reg.partition(personA, [hit], byId, atExpiry);
    expect(part.activeHits).toHaveLength(1);
    expect(part.expiredClearanceIds).toEqual([rec.id]);
    reg.partition(personA, [hit], byId, atExpiry);
    const types = audit.all.map((e) => e.type);
    expect(types).toEqual(["screening_hit_cleared", "screening_clearance_expired"]);
    expect(audit.verifyChain()).toBe(true);
  });

  it("report counts active, expired, expiring soon, and by reviewer", () => {
    const reg = new ScreeningClearanceRegistry();
    reg.clearHit({
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "NAMESAKE_DIFFERENT_PERSON", ttlDays: 10, now: NOW,
    });
    reg.clearHit({
      caseId: "case-2", personKey: personB, entry: OTHER_ENTRY, listVersion: "v1",
      reviewer: "rev-2", reasonCode: "DOB_MISMATCH", ttlDays: 5, now: NOW,
    });
    const later = new Date(NOW.getTime() + 6 * DAY);
    const report = reg.report(later, 30);
    expect(report.totalCount).toBe(2);
    expect(report.activeCount).toBe(1);
    expect(report.expiredCount).toBe(1);
    expect(report.expiringSoon.map((e) => e.entryId)).toEqual(["WL-100"]);
    expect(report.activeByReviewer).toEqual({ "rev-1": 1 });
  });

  it("fails closed on malformed clearance input", () => {
    const reg = new ScreeningClearanceRegistry();
    const base = {
      caseId: "case-1", personKey: personA, entry: ENTRY, listVersion: "v1",
      reviewer: "rev-1", reasonCode: "NAMESAKE_DIFFERENT_PERSON" as const, now: NOW,
    };
    expect(() => reg.clearHit({ ...base, reviewer: "  " })).toThrow(/reviewer/);
    expect(() => reg.clearHit({ ...base, personKey: "" })).toThrow(/personKey/);
    expect(() => reg.clearHit({ ...base, ttlDays: 0 })).toThrow(/ttlDays/);
    expect(() => new ScreeningClearanceRegistry({ defaultTtlDays: -1 })).toThrow(/defaultTtlDays/);
  });
});

describe("engine false-positive clearance flow", () => {
  it("cleared namesake re-applies without the hit scoring, hit stays named", () => {
    const eng = engineWith([ENTRY]);
    const first = applyAnna(eng);
    expect(first.screening.hits.map((h) => h.entryId)).toEqual(["WL-100"]);
    expect(first.risk.reasons.map((r) => r.code)).toContain("SCREENING_HIT_HIGH");
    expect(first.suppressedScreeningHits).toHaveLength(0);

    const rec = eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "NAMESAKE_DIFFERENT_PERSON", { now: NOW });
    expect(rec.reviewer).toBe("rev-1");
    expect(eng.cases.get(first.case.id).screeningHitEntryIds).toEqual([]);

    const second = applyAnna(eng, "X7654321", "1974-08-12", new Date(NOW.getTime() + DAY));
    expect(second.suppressedScreeningHits.map((s) => s.hit.entryId)).toEqual(["WL-100"]);
    expect(second.suppressedScreeningHits[0].clearanceId).toBe(rec.id);
    expect(second.risk.reasons.map((r) => r.code)).not.toContain("SCREENING_HIT_HIGH");
    expect(second.risk.reasons.map((r) => r.code)).not.toContain("SCREENING_HIT_MEDIUM");
    expect(second.case.screeningHitEntryIds).toEqual([]);
    expect(eng.audit.verifyChain()).toBe(true);
    expect(eng.audit.all.map((e) => e.type)).toContain("screening_hit_cleared");
  });

  it("a same-name different-DOB applicant still scores the hit", () => {
    const eng = engineWith([ENTRY]);
    const first = applyAnna(eng);
    eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "DOB_MISMATCH", { now: NOW });
    const namesake = applyAnna(eng, "X7654321", "1990-03-04", new Date(NOW.getTime() + DAY));
    expect(namesake.suppressedScreeningHits).toHaveLength(0);
    expect(namesake.risk.reasons.map((r) => r.code)).toContain("SCREENING_HIT_HIGH");
  });

  it("a new matching entry added later still hits the cleared person", () => {
    const eng = engineWith([ENTRY]);
    const first = applyAnna(eng);
    eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "NAMESAKE_DIFFERENT_PERSON", { now: NOW });
    eng.updateWatchlistAndRescreen([ENTRY, OTHER_ENTRY], "v2", new Date(NOW.getTime() + DAY));
    const second = applyAnna(eng, "X7654321", "1974-08-12", new Date(NOW.getTime() + 2 * DAY));
    expect(second.suppressedScreeningHits.map((s) => s.hit.entryId)).toEqual(["WL-100"]);
    expect(second.case.screeningHitEntryIds).toEqual(["WL-200"]);
    expect(second.risk.reasons.map((r) => r.code)).toContain("SCREENING_HIT_HIGH");
  });

  it("expired clearance scores again at the next screening", () => {
    const eng = engineWith([ENTRY]);
    const first = applyAnna(eng);
    eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "NAMESAKE_DIFFERENT_PERSON", {
      ttlDays: 30, now: NOW,
    });
    const atExpiry = new Date(NOW.getTime() + 30 * DAY);
    const second = applyAnna(eng, "X7654321", "1974-08-12", atExpiry);
    expect(second.suppressedScreeningHits).toHaveLength(0);
    expect(second.risk.reasons.map((r) => r.code)).toContain("SCREENING_HIT_HIGH");
    expect(eng.audit.all.map((e) => e.type)).toContain("screening_clearance_expired");
    expect(eng.clearanceReport(atExpiry).expiredCount).toBe(1);
  });

  it("refuses to clear a hit the case does not carry", () => {
    const eng = engineWith([ENTRY]);
    const first = applyAnna(eng);
    expect(() =>
      eng.clearScreeningHit(first.case.id, "WL-999", "rev-1", "NAMESAKE_DIFFERENT_PERSON", { now: NOW }),
    ).toThrow(/no recorded screening hit/);
    eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "NAMESAKE_DIFFERENT_PERSON", { now: NOW });
    expect(() =>
      eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "NAMESAKE_DIFFERENT_PERSON", { now: NOW }),
    ).toThrow(/no recorded screening hit/);
  });

  // Medium-score namesake entry: routes to MANUAL_REVIEW, where a
  // reviewer can clear the hit and approve the case into the
  // monitored book that ongoing re-screening watches.
  const MEDIUM_ENTRY: WatchlistEntry = {
    id: "WL-100",
    name: "Anna Marie Erikson",
    category: "sanctions",
    program: "SAMPLE",
  };

  function approvedClearedCase(eng: KycEngine): string {
    const first = applyAnna(eng);
    expect(first.case.state).toBe("MANUAL_REVIEW");
    expect(first.risk.reasons.map((r) => r.code)).toContain("SCREENING_HIT_MEDIUM");
    eng.clearScreeningHit(first.case.id, "WL-100", "rev-1", "NAMESAKE_DIFFERENT_PERSON", { now: NOW });
    eng.cases.transition(first.case.id, "APPROVED", { reason: "manual: namesake cleared", now: NOW });
    return first.case.id;
  }

  it("changed entry content voids the clearance at re-screen and reopens", () => {
    const eng = engineWith([MEDIUM_ENTRY]);
    const caseId = approvedClearedCase(eng);
    const report = eng.updateWatchlistAndRescreen(
      [{ ...MEDIUM_ENTRY, aliases: ["Anna Eriksson"] }],
      "v2",
      new Date(NOW.getTime() + DAY),
    );
    const result = report.results.find((r) => r.caseId === caseId);
    expect(result?.resultingHitEntryIds).toEqual(["WL-100"]);
    expect(result?.suppressedHitEntryIds ?? []).toEqual([]);
    expect(report.suppressedHitCaseCount).toBe(0);
    expect(eng.cases.get(caseId).state).toBe("REVIEW_REQUIRED");
  });

  it("unchanged cleared entry does not reopen the approved case", () => {
    const eng = engineWith([MEDIUM_ENTRY]);
    const caseId = approvedClearedCase(eng);
    const report = eng.updateWatchlistAndRescreen(
      [MEDIUM_ENTRY, { id: "WL-300", name: "Unrelated Person", category: "pep" }],
      "v2",
      new Date(NOW.getTime() + DAY),
    );
    const result = report.results.find((r) => r.caseId === caseId);
    expect(result?.resultingHitEntryIds).toEqual([]);
    expect(result?.newHitEntryIds).toEqual([]);
    expect(eng.cases.get(caseId).state).toBe("APPROVED");
  });

  it("stale-record full re-screen suppresses the cleared entry by name", () => {
    const { eng, wl } = engineAndList([MEDIUM_ENTRY]);
    const caseId = approvedClearedCase(eng);
    // List hot-reloaded outside the engine: the case record is stale,
    // so the next update falls back to a full screen for this case.
    wl.load([MEDIUM_ENTRY, OTHER_ENTRY], "hotfix");
    const report = eng.updateWatchlistAndRescreen(
      [MEDIUM_ENTRY, OTHER_ENTRY],
      "v2",
      new Date(NOW.getTime() + DAY),
    );
    const result = report.results.find((r) => r.caseId === caseId);
    expect(result?.suppressedHitEntryIds).toEqual(["WL-100"]);
    expect(result?.resultingHitEntryIds).toEqual(["WL-200"]);
    expect(report.suppressedHitCaseCount).toBe(1);
  });
});
