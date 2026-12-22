/**
 * Cross-case duplicate-identity and application-velocity detection.
 *
 * A per-case engine cannot see the classic bulk-account-opening pattern:
 * the same document (or the same person with a fresh document) applying
 * again and again in a short window. This module keeps a bounded,
 * in-memory index over past applications keyed by one-way fingerprints —
 * document numbers are HMAC-hashed with a caller-supplied pepper and are
 * never stored in plaintext — and reports three signals for a new case:
 *
 * - DUPLICATE_DOCUMENT: the same document fingerprint already has an
 *   approved or in-review case.
 * - POSSIBLE_DUPLICATE_PERSON: the same normalized name + date-of-birth
 *   key already has a non-rejected case under a different document.
 * - VELOCITY_HIGH: applications for the same document or person inside
 *   the velocity window (counting the current one) reach the threshold.
 *
 * A reviewer who confirms a legitimate reapplication resolves the
 * identity cluster: duplicate/person signals for that cluster stop
 * firing (velocity still counts, so a resolved identity cannot burst).
 *
 * Honest boundaries: fingerprints are hash equality, and the person key
 * is rule-based name normalization — neither is biometric deduplication.
 */

import { createHmac } from "node:crypto";
import type { CaseState } from "./case.js";

export type DuplicateSignalCode =
  | "DUPLICATE_DOCUMENT"
  | "POSSIBLE_DUPLICATE_PERSON"
  | "VELOCITY_HIGH";

export interface DuplicateSignal {
  code: DuplicateSignalCode;
  /** Desensitized references: case ids only, never document numbers. */
  matchedCaseIds: string[];
  detail: string;
}

export interface DuplicateReport {
  signals: DuplicateSignal[];
  /** Applications in the velocity window for this identity, current included. */
  velocityCount: number;
}

export interface DuplicateIndexOptions {
  /** HMAC pepper for fingerprints. Use a deployment secret in production. */
  pepper?: string;
  /** Velocity counting window. Default 24h. */
  velocityWindowMs?: number;
  /** Applications inside the window (current included) that trip VELOCITY_HIGH. Default 3. */
  velocityThreshold?: number;
  /** Records older than this are pruned. Default 90 days. */
  retentionMs?: number;
  /** Hard bound on stored records; oldest evicted first. Default 10000. */
  maxEntries?: number;
}

interface IndexRecord {
  caseId: string;
  documentFingerprint: string;
  personKey: string;
  atMs: number;
  state: CaseState;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Uppercase, strip fillers/separators so formatting variants collide. */
export function normalizeDocumentNumber(documentNumber: string): string {
  return documentNumber.toUpperCase().replace(/[<>\s-]/g, "");
}

/**
 * One-way document fingerprint. The issuing state is part of the input so
 * identical numbers from different issuers do not collide.
 */
export function fingerprintDocument(
  issuingState: string,
  documentNumber: string,
  pepper = "",
): string {
  const material = `${issuingState.toUpperCase()}|${normalizeDocumentNumber(documentNumber)}`;
  return createHmac("sha256", pepper).update(`kyc-doc-fingerprint/v1|${material}`).digest("hex");
}

/**
 * Rule-based person key: diacritic-stripped, token-sorted name plus ISO
 * date of birth, HMAC-hashed so the index never holds name+DOB in clear.
 */
export function personKeyFor(name: string, dobIso: string, pepper = ""): string {
  const tokens = name
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .toUpperCase()
    .split(/[^A-Z]+/)
    .filter(Boolean)
    .sort();
  const material = `${tokens.join(" ")}|${dobIso}`;
  return createHmac("sha256", pepper).update(`kyc-person-key/v1|${material}`).digest("hex");
}

export class DuplicateIndex {
  private records: IndexRecord[] = [];
  private resolvedDocuments = new Set<string>();
  private resolvedPersons = new Set<string>();
  private readonly pepper: string;
  private readonly velocityWindowMs: number;
  private readonly velocityThreshold: number;
  private readonly retentionMs: number;
  private readonly maxEntries: number;

  constructor(opts: DuplicateIndexOptions = {}) {
    this.pepper = opts.pepper ?? "";
    this.velocityWindowMs = opts.velocityWindowMs ?? DAY_MS;
    this.velocityThreshold = opts.velocityThreshold ?? 3;
    this.retentionMs = opts.retentionMs ?? 90 * DAY_MS;
    this.maxEntries = opts.maxEntries ?? 10_000;
    if (!(this.velocityWindowMs > 0)) throw new RangeError("velocityWindowMs must be positive");
    if (!Number.isInteger(this.velocityThreshold) || this.velocityThreshold < 2) {
      throw new RangeError("velocityThreshold must be an integer >= 2");
    }
    if (!(this.retentionMs > 0)) throw new RangeError("retentionMs must be positive");
    if (!Number.isInteger(this.maxEntries) || this.maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer");
    }
  }

  fingerprint(issuingState: string, documentNumber: string): string {
    return fingerprintDocument(issuingState, documentNumber, this.pepper);
  }

  personKey(name: string, dobIso: string): string {
    return personKeyFor(name, dobIso, this.pepper);
  }

  private prune(nowMs: number): void {
    const cutoff = nowMs - this.retentionMs;
    this.records = this.records.filter((r) => r.atMs >= cutoff);
    while (this.records.length > this.maxEntries) this.records.shift();
  }

  /**
   * Evaluate a new application against the index. Call before record():
   * the current application is counted for velocity but is not yet a
   * match candidate for the duplicate signals.
   */
  check(
    input: { documentFingerprint: string; personKey: string; excludeCaseId?: string },
    now = new Date(),
  ): DuplicateReport {
    const nowMs = now.getTime();
    this.prune(nowMs);
    const signals: DuplicateSignal[] = [];
    // A re-KYC refresh re-verifies the same case: its own prior record
    // is not a duplicate of itself and does not count for velocity.
    const candidates = this.records.filter((r) => r.caseId !== input.excludeCaseId);

    if (!this.resolvedDocuments.has(input.documentFingerprint)) {
      const matched = candidates.filter(
        (r) =>
          r.documentFingerprint === input.documentFingerprint &&
          (r.state === "APPROVED" ||
            r.state === "MANUAL_REVIEW" ||
            r.state === "REVIEW_REQUIRED" ||
            r.state === "REFRESH_DUE"),
      );
      if (matched.length > 0) {
        signals.push({
          code: "DUPLICATE_DOCUMENT",
          matchedCaseIds: matched.map((r) => r.caseId),
          detail: `document already verified in ${matched.length} approved/in-review case(s)`,
        });
      }
    }

    if (!this.resolvedPersons.has(input.personKey)) {
      const matched = candidates.filter(
        (r) =>
          r.personKey === input.personKey &&
          r.documentFingerprint !== input.documentFingerprint &&
          r.state !== "REJECTED",
      );
      if (matched.length > 0) {
        signals.push({
          code: "POSSIBLE_DUPLICATE_PERSON",
          matchedCaseIds: matched.map((r) => r.caseId),
          detail: `same name + date of birth seen under a different document in ${matched.length} case(s)`,
        });
      }
    }

    const windowStart = nowMs - this.velocityWindowMs;
    const inWindow = candidates.filter(
      (r) =>
        r.atMs > windowStart &&
        r.atMs <= nowMs &&
        (r.documentFingerprint === input.documentFingerprint || r.personKey === input.personKey),
    );
    const velocityCount = inWindow.length + 1; // current application included
    if (velocityCount >= this.velocityThreshold) {
      signals.push({
        code: "VELOCITY_HIGH",
        matchedCaseIds: inWindow.map((r) => r.caseId),
        detail: `${velocityCount} applications for this identity within ${this.velocityWindowMs}ms (threshold ${this.velocityThreshold})`,
      });
    }

    return { signals, velocityCount };
  }

  record(input: {
    caseId: string;
    documentFingerprint: string;
    personKey: string;
    state: CaseState;
  }, now = new Date()): void {
    this.prune(now.getTime());
    this.records.push({ ...input, atMs: now.getTime() });
    this.prune(now.getTime());
  }

  /**
   * Record a refresh re-verification against the case's existing index
   * entry (document fingerprint may have changed with a renewed
   * document), or record it fresh when the entry aged out of retention.
   */
  recordOrUpdate(
    input: {
      caseId: string;
      documentFingerprint: string;
      personKey: string;
      state: CaseState;
    },
    now = new Date(),
  ): void {
    this.prune(now.getTime());
    const existing = this.records.find((r) => r.caseId === input.caseId);
    if (existing) {
      existing.documentFingerprint = input.documentFingerprint;
      existing.personKey = input.personKey;
      existing.state = input.state;
      existing.atMs = now.getTime();
    } else {
      this.records.push({ ...input, atMs: now.getTime() });
    }
    this.prune(now.getTime());
  }

  updateState(caseId: string, state: CaseState): void {
    const record = this.records.find((r) => r.caseId === caseId);
    if (record) record.state = state;
  }

  /**
   * Mark a case's identity cluster as a confirmed legitimate
   * reapplication: duplicate/person signals stop firing for it.
   * Returns false when the case is not in the index.
   */
  resolveCase(caseId: string): boolean {
    const record = this.records.find((r) => r.caseId === caseId);
    if (!record) return false;
    this.resolvedDocuments.add(record.documentFingerprint);
    this.resolvedPersons.add(record.personKey);
    return true;
  }

  get size(): number {
    return this.records.length;
  }

  /** Stored records for inspection — fingerprints and case ids only. */
  snapshot(): readonly { caseId: string; documentFingerprint: string; personKey: string; state: CaseState; at: string }[] {
    return this.records.map((r) => ({
      caseId: r.caseId,
      documentFingerprint: r.documentFingerprint,
      personKey: r.personKey,
      state: r.state,
      at: new Date(r.atMs).toISOString(),
    }));
  }
}
