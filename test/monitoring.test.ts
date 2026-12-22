import { describe, expect, it } from "vitest";
import { KycEngine } from "../src/engine.js";
import {
  deltaRescreen,
  diffWatchlists,
  makeWatchlistVersion,
  screenAgainstVersion,
} from "../src/monitoring.js";
import { SAMPLE_WATCHLIST, Watchlist, type WatchlistEntry } from "../src/screening.js";
import { idempotencyKeyFor, verifyDecisionWebhook } from "../src/webhook.js";

const SECRET = "test-secret";
const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const NOW = new Date(Date.UTC(2011, 0, 1));
const ANNA_ENTRY: WatchlistEntry = {
  id: "SMP-101",
  name: "Anna Maria Eriksson",
  category: "sanctions",
  program: "SAMPLE",
};

function engine(): KycEngine {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return new KycEngine(wl, SECRET);
}

function approveAnna(eng: KycEngine) {
  const out = eng.verify(
    { declaredName: "Anna Maria Eriksson", declaredDob: "1974-08-12", mrzLine1: LINE1, mrzLine2: LINE2 },
    NOW,
  );
  expect(out.case.state).toBe("APPROVED");
  return out;
}

describe("watchlist version diffing", () => {
  it("counts added, removed, changed and unchanged entries by id", () => {
    const prev = makeWatchlistVersion(SAMPLE_WATCHLIST, "v1");
    const next = makeWatchlistVersion(
      [
        SAMPLE_WATCHLIST[0],
        { ...SAMPLE_WATCHLIST[1], category: "sanctions" as const },
        SAMPLE_WATCHLIST[3],
        ANNA_ENTRY,
      ],
      "v2",
    );
    const diff = diffWatchlists(prev, next);
    expect(diff.added.map((e) => e.id)).toEqual(["SMP-101"]);
    expect(diff.removed.map((e) => e.id)).toEqual(["SMP-003"]);
    expect(diff.changed.map((c) => c.id)).toEqual(["SMP-002"]);
    expect(diff.changed[0].before.category).toBe("pep");
    expect(diff.changed[0].after.category).toBe("sanctions");
    expect(diff.unchangedCount).toBe(2);
    expect(diff.fromVersion).toBe("v1");
    expect(diff.toVersion).toBe("v2");
  });

  it("treats alias reordering as unchanged but alias addition as changed", () => {
    const base: WatchlistEntry = { id: "E1", name: "A B", aliases: ["X Y", "P Q"], category: "pep" };
    const reordered = makeWatchlistVersion([{ ...base, aliases: ["P Q", "X Y"] }], "v2");
    const extended = makeWatchlistVersion([{ ...base, aliases: ["X Y", "P Q", "R S"] }], "v3");
    const prev = makeWatchlistVersion([base], "v1");
    expect(diffWatchlists(prev, reordered).changed).toHaveLength(0);
    expect(diffWatchlists(prev, extended).changed.map((c) => c.id)).toEqual(["E1"]);
  });

  it("fails closed on duplicate entry ids and empty versions", () => {
    expect(() => makeWatchlistVersion([ANNA_ENTRY, ANNA_ENTRY], "v1")).toThrow(/duplicate/);
    expect(() => makeWatchlistVersion([], "  ")).toThrow(/non-empty/);
    const wl = new Watchlist();
    expect(() => wl.load([ANNA_ENTRY, ANNA_ENTRY], "v1")).toThrow(/duplicate/);
  });
});

describe("delta re-screening", () => {
  it("is equivalent to a full re-screen across added/changed/removed/unchanged hits", () => {
    const prevEntries: WatchlistEntry[] = [
      { id: "KEEP-HIT", name: "Viktor Petrov", category: "sanctions" },
      { id: "REMOVE-HIT", name: "Maria Garcia Lopez", category: "pep" },
      { id: "CHANGE-STOPS", name: "John Smith", category: "adverse-media" },
      { id: "CHANGE-STARTS", name: "Unrelated Person", category: "pep" },
      { id: "KEEP-MISS", name: "Ahmed Al Rashid", category: "sanctions" },
    ];
    const nextEntries: WatchlistEntry[] = [
      prevEntries[0],
      { id: "CHANGE-STOPS", name: "Completely Different", category: "adverse-media" },
      { id: "CHANGE-STARTS", name: "Anna Maria Eriksson", category: "pep" },
      prevEntries[4],
      ANNA_ENTRY,
    ];
    const prev = makeWatchlistVersion(prevEntries, "v1");
    const next = makeWatchlistVersion(nextEntries, "v2");
    const names = ["Viktor Petrov", "Maria Garcia Lopez", "John Smith", "Anna Maria Eriksson", "Nobody Here"];
    const subjects = names.map((name, i) => ({
      caseId: `case_${i + 1}`,
      name,
      previousHitEntryIds: screenAgainstVersion(name, prev).map((h) => h.entryId),
    }));

    const { results, newHitCaseCount, clearedCaseCount } = deltaRescreen(subjects, prev, next);
    for (const [i, name] of names.entries()) {
      const full = screenAgainstVersion(name, next).map((h) => h.entryId).sort();
      expect([...results[i].resultingHitEntryIds].sort()).toEqual(full);
    }
    // Anna: changed entry starts hitting + added entry hits, both new.
    expect(results[3].newHitEntryIds.sort()).toEqual(["CHANGE-STARTS", "SMP-101"]);
    // Maria's only hit was removed; John's changed away.
    expect(results[1].clearedHitEntryIds).toEqual(["REMOVE-HIT"]);
    expect(results[2].clearedHitEntryIds).toEqual(["CHANGE-STOPS"]);
    // Viktor's unchanged hit is retained without being re-reported as new.
    expect(results[0].resultingHitEntryIds).toEqual(["KEEP-HIT"]);
    expect(results[0].newHitEntryIds).toEqual([]);
    expect(newHitCaseCount).toBe(1);
    expect(clearedCaseCount).toBe(2);
  });

  it("reports zero new hits for an unchanged list version", () => {
    const prev = makeWatchlistVersion(SAMPLE_WATCHLIST, "v1");
    const same = makeWatchlistVersion(SAMPLE_WATCHLIST, "v1");
    const { results, newHitCaseCount, diff } = deltaRescreen(
      [{ caseId: "case_1", name: "Anna Maria Eriksson", previousHitEntryIds: [] }],
      prev,
      same,
    );
    expect(diff.added).toHaveLength(0);
    expect(diff.removed).toHaveLength(0);
    expect(diff.changed).toHaveLength(0);
    expect(newHitCaseCount).toBe(0);
    expect(results[0].resultingHitEntryIds).toEqual([]);
  });
});

describe("ongoing monitoring in the engine", () => {
  it("reopens an approved case on a new hit and signs a version-keyed webhook", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const report = eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v2", NOW);

    expect(report.fromVersion).toBe("sample-v1");
    expect(report.toVersion).toBe("sample-v2");
    expect(report.screenedCaseCount).toBe(1);
    expect(report.newHitCaseCount).toBe(1);
    expect(report.reopenedCaseCount).toBe(1);
    expect(report.diff.added.map((e) => e.id)).toEqual(["SMP-101"]);
    expect(report.durationMs).toBeGreaterThanOrEqual(0);

    const c = eng.cases.get(out.case.id);
    expect(c.state).toBe("REVIEW_REQUIRED");
    expect(c.screeningHitEntryIds).toEqual(["SMP-101"]);
    expect(c.screeningListVersion).toBe("sample-v2");
    expect(eng.cases.reviewQueue().map((x) => x.id)).toContain(out.case.id);

    expect(report.webhooks).toHaveLength(1);
    const hook = report.webhooks[0];
    expect(hook.payload.event).toBe("kyc.review_required");
    expect(hook.payload.listVersion).toBe("sample-v2");
    expect(hook.payload.decisionVersion).toBe(2);
    expect(hook.payload.idempotencyKey).toBe(idempotencyKeyFor(out.case.id, 2, "sample-v2"));
    expect(hook.payload.idempotencyKey).not.toBe(idempotencyKeyFor(out.case.id, 2, "sample-v3"));
    expect(verifyDecisionWebhook(SECRET, hook.body, hook.signature)).toBe(true);
    expect(eng.audit.verifyChain()).toBe(true);
    expect(eng.audit.replayState(out.case.id)).toBe("REVIEW_REQUIRED");
  });

  it("re-running the identical version is a no-op with no second webhook", () => {
    const eng = engine();
    const out = approveAnna(eng);
    eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v2", NOW);
    const again = eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v2", NOW);
    expect(again.newHitCaseCount).toBe(0);
    expect(again.reopenedCaseCount).toBe(0);
    expect(again.webhooks).toHaveLength(0);
    expect(eng.cases.get(out.case.id).state).toBe("REVIEW_REQUIRED");
  });

  it("refuses to reuse a version string for different content", () => {
    const eng = engine();
    approveAnna(eng);
    expect(() =>
      eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v1", NOW),
    ).toThrow(/refusing to reuse/);
    // List untouched: a clean screening still records sample-v1 with no Anna hit.
    const report = eng.updateWatchlistAndRescreen(SAMPLE_WATCHLIST, "sample-v1", NOW);
    expect(report.newHitCaseCount).toBe(0);
  });

  it("a changed entry that starts matching also reopens the case", () => {
    const eng = engine();
    const out = approveAnna(eng);
    const renamed = SAMPLE_WATCHLIST.map((e) =>
      e.id === "SMP-004" ? { ...e, name: "Anna Maria Eriksson" } : e,
    );
    const report = eng.updateWatchlistAndRescreen(renamed, "sample-v2", NOW);
    expect(report.diff.changed.map((c) => c.id)).toEqual(["SMP-004"]);
    expect(report.reopenedCaseCount).toBe(1);
    expect(eng.cases.get(out.case.id).state).toBe("REVIEW_REQUIRED");
  });

  it("cleared hits never auto-restore; reviewer confirmation restores with audit", () => {
    const eng = engine();
    const out = approveAnna(eng);
    eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v2", NOW);

    // Restore is refused while the hit is still on the list.
    expect(() => eng.confirmRescreenRestore(out.case.id, "reviewer-7", NOW)).toThrow(/still has/);

    const cleared = eng.updateWatchlistAndRescreen(SAMPLE_WATCHLIST, "sample-v3", NOW);
    expect(cleared.clearedCaseCount).toBe(1);
    expect(cleared.webhooks).toHaveLength(0);
    const c = eng.cases.get(out.case.id);
    expect(c.state).toBe("REVIEW_REQUIRED"); // recorded, not auto-restored
    expect(c.screeningHitEntryIds).toEqual([]);
    expect(c.clearedHitEntryIds).toEqual(["SMP-101"]);

    const hook = eng.confirmRescreenRestore(out.case.id, "reviewer-7", NOW);
    expect(eng.cases.get(out.case.id).state).toBe("APPROVED");
    expect(hook.payload.event).toBe("kyc.approved");
    expect(hook.payload.listVersion).toBe("sample-v3");
    expect(verifyDecisionWebhook(SECRET, hook.body, hook.signature)).toBe(true);
    const restoreEntry = eng.audit.forCase(out.case.id).find((e) => e.type === "rescreen_restore_confirmed");
    expect(restoreEntry?.payload.reviewer).toBe("reviewer-7");
    expect(restoreEntry?.payload.clearedHitEntryIds).toEqual(["SMP-101"]);
    expect(eng.audit.verifyChain()).toBe(true);

    // Nothing left to restore a second time.
    expect(() => eng.confirmRescreenRestore(out.case.id, "reviewer-7", NOW)).toThrow(/not REVIEW_REQUIRED/);
  });

  it("only the approved book is re-screened; rejected cases are untouched", () => {
    const eng = engine();
    const anna = approveAnna(eng);
    const viktorLine1 = "P<UTOPETROV<<VIKTOR<<<<<<<<<<<<<<<<<<<<<<<<<";
    const viktor = eng.verify(
      { declaredName: "Viktor Petrov", declaredDob: "1974-08-12", mrzLine1: viktorLine1, mrzLine2: LINE2 },
      NOW,
    );
    expect(viktor.case.state).toBe("REJECTED");

    const report = eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v2", NOW);
    expect(report.screenedCaseCount).toBe(1);
    expect(report.monitoredCaseCount).toBe(1);
    expect(report.results.map((r) => r.caseId)).toEqual([anna.case.id]);
    expect(eng.cases.get(viktor.case.id).state).toBe("REJECTED");
  });

  it("falls back to a full screen when a case's recorded version is stale", () => {
    const wl = new Watchlist();
    wl.load(SAMPLE_WATCHLIST, "sample-v1");
    const eng = new KycEngine(wl, SECRET);
    const out = approveAnna(eng);
    // List hot-reloaded outside the engine: recorded hits no longer
    // correspond to the version being diffed from.
    wl.load([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v1b");
    const report = eng.updateWatchlistAndRescreen([...SAMPLE_WATCHLIST, ANNA_ENTRY], "sample-v2", NOW);
    expect(report.fullRescreenCaseCount).toBe(1);
    expect(report.reopenedCaseCount).toBe(1);
    expect(eng.cases.get(out.case.id).state).toBe("REVIEW_REQUIRED");
  });
});
