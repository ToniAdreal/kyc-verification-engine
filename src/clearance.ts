/**
 * Screening false-positive clearance: reviewer disposition memory for
 * watchlist hits.
 *
 * Name screening produces namesake hits — a customer who shares a name
 * with a listed person but is demonstrably someone else. Without a
 * disposition record, every re-screen (list update, periodic re-KYC,
 * reapplication) re-fires the same hit and reopens a case a reviewer
 * already cleared. This registry records the clearance and suppresses
 * exactly that hit on later screenings.
 *
 * Suppression scope is pinned to the (personKey, entryId) pair plus a
 * fingerprint of the entry's content at clearance time:
 *  - a different person with the same name (different personKey) is
 *    never suppressed;
 *  - a new list entry that also matches is never suppressed;
 *  - if the cleared entry's content changes (name, aliases, category,
 *    program), the clearance no longer applies and the hit counts
 *    again — the reviewer cleared a specific listing, not whatever
 *    the entry later becomes.
 *
 * Suppressed hits stay visible by name in the screening outcome
 * (suppressedHits) and simply do not score; they never silently
 * disappear. Clearances expire (default 180 days, configurable): at
 * or after the expiry instant the suppression is void and the hit
 * scores again at the next screening. Registration and expiry are
 * written to the hash-chained audit log when one is supplied.
 *
 * Honest boundary: a clearance is an operations disposition record,
 * not a modification of the watchlist itself, and it asserts only
 * that a named reviewer judged this person not to be this entry.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";
import type { ScreeningHit, WatchlistEntry } from "./screening.js";

export type ClearanceReasonCode =
  | "NAMESAKE_DIFFERENT_PERSON"
  | "DOB_MISMATCH"
  | "DOCUMENT_EVIDENCE"
  | "LIST_ENTRY_ERROR";

export interface ScreeningClearance {
  id: string;
  /** Case on which the reviewer dispositioned the hit. */
  caseId: string;
  /** Hashed identity key (duplicates.ts); never a raw name/DOB. */
  personKey: string;
  entryId: string;
  /** SHA-256 of the entry content the reviewer actually cleared. */
  entryFingerprint: string;
  /** Watchlist version in force at clearance time. */
  listVersion: string;
  reviewer: string;
  reasonCode: ClearanceReasonCode;
  clearedAt: string;
  /** Suppression is void at and after this instant. */
  expiresAt: string;
}

export interface SuppressedHit {
  hit: ScreeningHit;
  clearanceId: string;
  reviewer: string;
  reasonCode: ClearanceReasonCode;
  expiresAt: string;
}

export interface HitPartition {
  /** Hits that still count toward risk scoring. */
  activeHits: ScreeningHit[];
  /** Cleared hits, named and visible, excluded from scoring. */
  suppressedHits: SuppressedHit[];
  /**
   * Entry ids whose clearance exists for this person but no longer
   * applies because the entry content changed since clearance.
   */
  contentChangedEntryIds: string[];
  /** Clearance ids observed expired during this partition. */
  expiredClearanceIds: string[];
}

export interface ClearanceReport {
  asOf: string;
  totalCount: number;
  activeCount: number;
  expiredCount: number;
  /** Active clearances expiring within the look-ahead window. */
  expiringSoon: { clearanceId: string; entryId: string; reviewer: string; expiresAt: string }[];
  /** Active clearances per reviewer. */
  activeByReviewer: Record<string, number>;
}

export interface ClearanceOptions {
  /** Default suppression lifetime in days; default 180. */
  defaultTtlDays?: number;
  /** When supplied, registration and expiry enter the audit chain. */
  audit?: AuditLog;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Content fingerprint of a watchlist entry (identity of the listing). */
export function entryFingerprint(entry: WatchlistEntry): string {
  const canonical = JSON.stringify({
    id: entry.id,
    name: entry.name,
    aliases: [...(entry.aliases ?? [])].sort(),
    category: entry.category,
    program: entry.program ?? null,
  });
  return createHash("sha256").update(canonical).digest("hex");
}

export class ScreeningClearanceRegistry {
  private clearances: ScreeningClearance[] = [];
  private expiryAudited = new Set<string>();
  private seq = 0;
  private readonly defaultTtlDays: number;
  private readonly audit?: AuditLog;

  constructor(opts: ClearanceOptions = {}) {
    const ttl = opts.defaultTtlDays ?? 180;
    if (!Number.isFinite(ttl) || ttl <= 0) {
      throw new Error(`defaultTtlDays must be a positive number, got ${ttl}`);
    }
    this.defaultTtlDays = ttl;
    this.audit = opts.audit;
  }

  /**
   * Record a reviewer's false-positive disposition for one hit.
   * Re-clearing the same (personKey, entryId) replaces the prior
   * record (fresh expiry, fresh reviewer); the replaced record stays
   * in the audit chain. Malformed input fails closed.
   */
  clearHit(input: {
    caseId: string;
    personKey: string;
    entry: WatchlistEntry;
    listVersion: string;
    reviewer: string;
    reasonCode: ClearanceReasonCode;
    ttlDays?: number;
    now?: Date;
  }): ScreeningClearance {
    const now = input.now ?? new Date();
    if (!input.caseId) throw new Error("clearance requires a caseId");
    if (!input.personKey) throw new Error("clearance requires a personKey");
    if (!input.entry?.id) throw new Error("clearance requires a watchlist entry");
    if (!input.reviewer?.trim()) throw new Error("clearance requires a named reviewer");
    const ttlDays = input.ttlDays ?? this.defaultTtlDays;
    if (!Number.isFinite(ttlDays) || ttlDays <= 0) {
      throw new Error(`ttlDays must be a positive number, got ${ttlDays}`);
    }
    this.clearances = this.clearances.filter(
      (c) => !(c.personKey === input.personKey && c.entryId === input.entry.id),
    );
    const record: ScreeningClearance = {
      id: `CLR-${++this.seq}`,
      caseId: input.caseId,
      personKey: input.personKey,
      entryId: input.entry.id,
      entryFingerprint: entryFingerprint(input.entry),
      listVersion: input.listVersion,
      reviewer: input.reviewer,
      reasonCode: input.reasonCode,
      clearedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + ttlDays * DAY_MS).toISOString(),
    };
    this.clearances.push(record);
    this.audit?.append(
      input.caseId,
      "screening_hit_cleared",
      {
        clearanceId: record.id,
        entryId: record.entryId,
        listVersion: record.listVersion,
        reviewer: record.reviewer,
        reasonCode: record.reasonCode,
        expiresAt: record.expiresAt,
      },
      now,
    );
    return { ...record };
  }

  /**
   * Split one person's screening hits into active vs suppressed.
   * `entriesById` supplies current entry content for the fingerprint
   * check; a hit whose entry is absent from the map is never
   * suppressed (fail closed).
   */
  partition(
    personKey: string,
    hits: readonly ScreeningHit[],
    entriesById: ReadonlyMap<string, WatchlistEntry>,
    now = new Date(),
  ): HitPartition {
    const activeHits: ScreeningHit[] = [];
    const suppressedHits: SuppressedHit[] = [];
    const contentChangedEntryIds: string[] = [];
    const expiredClearanceIds: string[] = [];
    for (const hit of hits) {
      const clearance = this.clearances.find(
        (c) => c.personKey === personKey && c.entryId === hit.entryId,
      );
      if (!clearance) {
        activeHits.push(hit);
        continue;
      }
      if (now.getTime() >= Date.parse(clearance.expiresAt)) {
        expiredClearanceIds.push(clearance.id);
        if (!this.expiryAudited.has(clearance.id)) {
          this.expiryAudited.add(clearance.id);
          this.audit?.append(
            clearance.caseId,
            "screening_clearance_expired",
            { clearanceId: clearance.id, entryId: clearance.entryId, expiresAt: clearance.expiresAt },
            now,
          );
        }
        activeHits.push(hit);
        continue;
      }
      const entry = entriesById.get(hit.entryId);
      if (!entry || entryFingerprint(entry) !== clearance.entryFingerprint) {
        contentChangedEntryIds.push(hit.entryId);
        activeHits.push(hit);
        continue;
      }
      suppressedHits.push({
        hit,
        clearanceId: clearance.id,
        reviewer: clearance.reviewer,
        reasonCode: clearance.reasonCode,
        expiresAt: clearance.expiresAt,
      });
    }
    return { activeHits, suppressedHits, contentChangedEntryIds, expiredClearanceIds };
  }

  /** Active clearances for one person (unexpired at `now`). */
  activeFor(personKey: string, now = new Date()): ScreeningClearance[] {
    return this.clearances
      .filter((c) => c.personKey === personKey && now.getTime() < Date.parse(c.expiresAt))
      .map((c) => ({ ...c }));
  }

  /** All clearances dispositioned on one case, oldest first (evidence export). */
  clearancesFor(caseId: string): ScreeningClearance[] {
    return this.clearances.filter((c) => c.caseId === caseId).map((c) => ({ ...c }));
  }

  /** Operations report: active / expired / expiring-soon / by reviewer. */
  report(now = new Date(), expiringWithinDays = 30): ClearanceReport {
    const horizon = now.getTime() + expiringWithinDays * DAY_MS;
    const active = this.clearances.filter((c) => now.getTime() < Date.parse(c.expiresAt));
    const activeByReviewer: Record<string, number> = {};
    for (const c of active) activeByReviewer[c.reviewer] = (activeByReviewer[c.reviewer] ?? 0) + 1;
    return {
      asOf: now.toISOString(),
      totalCount: this.clearances.length,
      activeCount: active.length,
      expiredCount: this.clearances.length - active.length,
      expiringSoon: active
        .filter((c) => Date.parse(c.expiresAt) <= horizon)
        .sort((a, b) => a.expiresAt.localeCompare(b.expiresAt))
        .map((c) => ({
          clearanceId: c.id,
          entryId: c.entryId,
          reviewer: c.reviewer,
          expiresAt: c.expiresAt,
        })),
      activeByReviewer,
    };
  }
}
