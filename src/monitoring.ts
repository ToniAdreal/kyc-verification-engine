/**
 * Ongoing monitoring: watchlist versioning and delta re-screening.
 *
 * When a sanctions/PEP list updates, already-approved customers must be
 * re-screened against the new list. Screening every customer against the
 * full list on every update is wasteful; this module diffs two list
 * versions and screens only the added/changed entries, deriving each
 * case's resulting hit set from its previously recorded hits:
 *
 *   resulting = (previous - removed - changed) union deltaHits
 *
 * Provided `previousHitEntryIds` came from a full screening against the
 * previous version at the same threshold, the resulting set is exactly
 * the hit set a full re-screen against the new version would produce
 * (pinned by an equivalence test). Hits that disappear because an entry
 * was removed or changed are reported as cleared; clearing never
 * auto-restores a reopened case (see KycEngine.confirmRescreenRestore).
 *
 * The lists handled here are local, versioned samples. Production use
 * requires a licensed list feed; this module is the versioning,
 * diffing, and re-screening machinery around such a feed.
 */

import { Watchlist, type ScreeningHit, type WatchlistEntry } from "./screening.js";

export interface WatchlistVersion {
  version: string;
  entries: readonly WatchlistEntry[];
}

export interface ChangedEntry {
  id: string;
  before: WatchlistEntry;
  after: WatchlistEntry;
}

export interface WatchlistDiff {
  fromVersion: string;
  toVersion: string;
  added: WatchlistEntry[];
  removed: WatchlistEntry[];
  changed: ChangedEntry[];
  unchangedCount: number;
}

export interface RescreenSubject {
  caseId: string;
  /** Name as screened originally (document name, not declared name). */
  name: string;
  /** Entry ids that hit in the full screening against the old version. */
  previousHitEntryIds: readonly string[];
}

export interface RescreenCaseResult {
  caseId: string;
  /** Hits among the added/changed entries only. */
  deltaHits: ScreeningHit[];
  /** Delta hit ids that were not already known for this case. */
  newHitEntryIds: string[];
  /** Previously known hit ids that no longer hit under the new version. */
  clearedHitEntryIds: string[];
  /** Full hit set under the new version, derived incrementally. */
  resultingHitEntryIds: string[];
  /**
   * Resulting hits suppressed by a reviewer false-positive clearance
   * (set by the engine; deltaRescreen itself never suppresses).
   */
  suppressedHitEntryIds?: string[];
}

export interface DeltaRescreenResult {
  diff: WatchlistDiff;
  results: RescreenCaseResult[];
  screenedCaseCount: number;
  newHitCaseCount: number;
  clearedCaseCount: number;
  durationMs: number;
}

function cloneEntry(e: WatchlistEntry): WatchlistEntry {
  return { ...e, aliases: e.aliases ? [...e.aliases] : undefined };
}

/** Validate and freeze a watchlist version. Duplicate ids fail closed. */
export function makeWatchlistVersion(
  entries: readonly WatchlistEntry[],
  version: string,
): WatchlistVersion {
  if (!version.trim()) throw new Error("watchlist version must be non-empty");
  const seen = new Set<string>();
  for (const e of entries) {
    if (!e.id.trim()) throw new Error("watchlist entry id must be non-empty");
    if (seen.has(e.id)) throw new Error(`duplicate watchlist entry id ${e.id}`);
    seen.add(e.id);
  }
  return { version, entries: entries.map(cloneEntry) };
}

function canonicalEntry(e: WatchlistEntry): string {
  return JSON.stringify({
    name: e.name,
    // Alias order does not change screening outcomes, so it is not a change.
    aliases: [...(e.aliases ?? [])].sort(),
    category: e.category,
    program: e.program ?? null,
  });
}

/** Diff two list versions by entry id into added / removed / changed. */
export function diffWatchlists(prev: WatchlistVersion, next: WatchlistVersion): WatchlistDiff {
  const prevById = new Map(prev.entries.map((e) => [e.id, e]));
  const nextById = new Map(next.entries.map((e) => [e.id, e]));
  const added: WatchlistEntry[] = [];
  const removed: WatchlistEntry[] = [];
  const changed: ChangedEntry[] = [];
  let unchangedCount = 0;

  for (const after of next.entries) {
    const before = prevById.get(after.id);
    if (!before) added.push(cloneEntry(after));
    else if (canonicalEntry(before) !== canonicalEntry(after)) {
      changed.push({ id: after.id, before: cloneEntry(before), after: cloneEntry(after) });
    } else unchangedCount++;
  }
  for (const before of prev.entries) {
    if (!nextById.has(before.id)) removed.push(cloneEntry(before));
  }
  return { fromVersion: prev.version, toVersion: next.version, added, removed, changed, unchangedCount };
}

/** Full screening of one name against a whole list version. */
export function screenAgainstVersion(
  name: string,
  version: WatchlistVersion,
  threshold = 0.85,
): ScreeningHit[] {
  const wl = new Watchlist();
  wl.load(version.entries.map(cloneEntry), version.version);
  return wl.screen(name, threshold).hits;
}

/**
 * Delta re-screen: screen each subject only against added/changed
 * entries and derive the resulting hit set from the recorded previous
 * hits. Equivalent to a full re-screen under the precondition in the
 * module header.
 */
export function deltaRescreen(
  subjects: readonly RescreenSubject[],
  prev: WatchlistVersion,
  next: WatchlistVersion,
  threshold = 0.85,
): DeltaRescreenResult {
  const started = performance.now();
  const diff = diffWatchlists(prev, next);
  const candidates = [...diff.added, ...diff.changed.map((c) => c.after)];
  const deltaList = new Watchlist();
  deltaList.load(candidates, next.version);
  const removedIds = new Set(diff.removed.map((e) => e.id));
  const changedIds = new Set(diff.changed.map((c) => c.id));

  const results: RescreenCaseResult[] = subjects.map((subject) => {
    const deltaHits = deltaList.screen(subject.name, threshold).hits;
    const deltaIds = deltaHits.map((h) => h.entryId);
    const previous = [...new Set(subject.previousHitEntryIds)];
    const retained = previous.filter((id) => !removedIds.has(id) && !changedIds.has(id));
    const resultingHitEntryIds = [...new Set([...retained, ...deltaIds])];
    const newHitEntryIds = deltaIds.filter((id) => !previous.includes(id));
    const clearedHitEntryIds = previous.filter((id) => !resultingHitEntryIds.includes(id));
    return { caseId: subject.caseId, deltaHits, newHitEntryIds, clearedHitEntryIds, resultingHitEntryIds };
  });

  return {
    diff,
    results,
    screenedCaseCount: subjects.length,
    newHitCaseCount: results.filter((r) => r.newHitEntryIds.length > 0).length,
    clearedCaseCount: results.filter((r) => r.clearedHitEntryIds.length > 0).length,
    durationMs: performance.now() - started,
  };
}
