/**
 * Append-only, hash-chained audit trail. Each entry commits to the previous
 * entry's hash, so tampering with any historical record breaks verification.
 * Entries can be replayed to reconstruct a case's state history.
 */

import { createHash } from "node:crypto";

export interface AuditEntry {
  seq: number;
  caseId: string;
  type: string;
  payload: Record<string, unknown>;
  at: string;
  prevHash: string;
  hash: string;
}

const GENESIS = "0".repeat(64);

function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
}

export function hashEntry(prevHash: string, body: Omit<AuditEntry, "hash" | "prevHash">): string {
  return createHash("sha256").update(prevHash).update(canonical(body)).digest("hex");
}

export class AuditLog {
  private entries: AuditEntry[] = [];

  append(caseId: string, type: string, payload: Record<string, unknown>, at = new Date()): AuditEntry {
    const prevHash = this.entries.length === 0 ? GENESIS : this.entries[this.entries.length - 1].hash;
    const body = { seq: this.entries.length, caseId, type, payload, at: at.toISOString() };
    const entry: AuditEntry = { ...body, prevHash, hash: hashEntry(prevHash, body) };
    this.entries.push(entry);
    return entry;
  }

  get all(): readonly AuditEntry[] {
    return this.entries;
  }

  forCase(caseId: string): AuditEntry[] {
    return this.entries.filter((e) => e.caseId === caseId);
  }

  verifyChain(): boolean {
    let prev = GENESIS;
    for (const e of this.entries) {
      if (e.prevHash !== prev) return false;
      const { hash, prevHash: _p, ...body } = e;
      if (hashEntry(prev, body) !== hash) return false;
      prev = hash;
    }
    return true;
  }

  /** Replay a case's transitions to its final recorded state. */
  replayState(caseId: string): string | null {
    let state: string | null = null;
    for (const e of this.forCase(caseId)) {
      if (e.type === "transition" && typeof e.payload.to === "string") state = e.payload.to;
    }
    return state;
  }
}
