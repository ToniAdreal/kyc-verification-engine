/**
 * Shared-device fingerprint signal for KYC onboarding.
 *
 * Document and person deduplication (duplicates.ts) cannot see the
 * account-farm pattern where many *different* identities apply from one
 * device. This module keeps a bounded, in-memory index keyed by an
 * HMAC hash of the caller-supplied device fingerprint (the opaque id a
 * device-intelligence SDK returns) joined to the same hashed person key
 * the duplicate index uses. The raw fingerprint is never stored or
 * audited; only a short hash prefix is exposed for reviewer correlation.
 *
 * Signals for a new application on a device:
 *
 * - SHARED_DEVICE: at least one *different* identity already applied
 *   from this device. Points scale with the number of distinct other
 *   identities (20 for the first, +10 each, capped at 40), so one
 *   household member sharing a tablet stacks with other evidence while
 *   a farm of identities routes to manual review on its own. The same
 *   person reapplying from their own device never fires it.
 * - SHARED_DEVICE_REJECTED_IDENTITY: a different identity on this
 *   device was rejected — the strongest linkage, scored 40.
 * - DEVICE_VELOCITY_HIGH: applications from this device inside the
 *   velocity window (current included, any identity) reach the
 *   threshold — a burst from one device even before identities differ.
 * - DEVICE_FINGERPRINT_UNVERIFIABLE: a fingerprint was supplied but is
 *   unusable (blank, too short/long, control characters). Fail-closed
 *   at 10 points rather than silently treating it as "no device";
 *   supplying no fingerprint at all stays a null verdict upstream.
 *
 * A reviewer who confirms a legitimate shared household resolves the
 * device: SHARED_DEVICE stops firing for it, but rejected-identity
 * linkage and velocity still count, so resolution cannot launder a
 * farm or a rejected identity's device.
 *
 * Honest boundaries: this is hash equality over an opaque caller-
 * supplied fingerprint, not device fingerprinting itself — collecting
 * canvas/WebGL/font signals, bot detection, and emulator detection
 * belong to the caller's SDK. A shared device is a risk signal, never
 * proof of fraud: households, workplaces, and carrier-grade NAT all
 * share devices legitimately, which is why the first other identity
 * scores below the manual-review band on its own.
 */

import { createHmac } from "node:crypto";
import type { CaseState } from "./case.js";

export type DeviceSignalCode =
  | "SHARED_DEVICE"
  | "SHARED_DEVICE_REJECTED_IDENTITY"
  | "DEVICE_VELOCITY_HIGH"
  | "DEVICE_FINGERPRINT_UNVERIFIABLE";

export interface DeviceSignal {
  code: DeviceSignalCode;
  /** Pre-weighted points; risk scoring adds them verbatim. */
  points: number;
  /** Desensitized references: case ids only, never the fingerprint. */
  matchedCaseIds: string[];
  detail: string;
}

export interface DeviceAssessment {
  /** False when a fingerprint was supplied but unusable (fail-closed). */
  usable: boolean;
  /** First 12 hex chars of the device hash; null when unusable. */
  deviceHashPrefix: string | null;
  /** Distinct other identities seen on this device (retention window). */
  distinctOtherIdentityCount: number;
  /** Applications from this device in the velocity window, current included. */
  applicationCountInWindow: number;
  signals: DeviceSignal[];
  /** Sum of signal points. */
  points: number;
}

export interface SharedDeviceOptions {
  /** HMAC pepper for device hashes. Use a deployment secret in production. */
  pepper?: string;
  /** Velocity counting window. Default 24h. */
  velocityWindowMs?: number;
  /** Applications inside the window (current included) that trip DEVICE_VELOCITY_HIGH. Default 5. */
  velocityThreshold?: number;
  /** Records older than this are pruned. Default 90 days. */
  retentionMs?: number;
  /** Hard bound on stored records; oldest evicted first. Default 10000. */
  maxEntries?: number;
}

export const DEVICE_WEIGHTS = {
  /** First distinct other identity on the device. */
  sharedFirstOther: 20,
  /** Each additional distinct other identity. */
  sharedPerAdditionalOther: 10,
  /** Cap for the SHARED_DEVICE signal alone. */
  sharedCap: 40,
  rejectedIdentity: 40,
  velocityHigh: 30,
  unverifiable: 10,
} as const;

interface DeviceRecord {
  caseId: string;
  deviceHash: string;
  personKey: string;
  atMs: number;
  state: CaseState;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const MIN_FINGERPRINT_LENGTH = 8;
const MAX_FINGERPRINT_LENGTH = 256;

/**
 * Normalize a caller-supplied fingerprint, or return null when it is
 * unusable. Surrounding whitespace is trimmed (SDKs pad inconsistently);
 * case is preserved because the id is opaque and case variants may be
 * distinct devices. Blank, too-short, over-long, or control-character
 * values are rejected so they cannot collide into one giant "device".
 */
export function normalizeDeviceFingerprint(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length < MIN_FINGERPRINT_LENGTH) return null;
  if (trimmed.length > MAX_FINGERPRINT_LENGTH) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  return trimmed;
}

/** One-way device hash; the raw fingerprint never enters the index. */
export function hashDeviceFingerprint(raw: string, pepper = ""): string | null {
  const normalized = normalizeDeviceFingerprint(raw);
  if (normalized === null) return null;
  return createHmac("sha256", pepper)
    .update(`kyc-device-fingerprint/v1|${normalized}`)
    .digest("hex");
}

export class SharedDeviceIndex {
  private records: DeviceRecord[] = [];
  private resolvedDevices = new Set<string>();
  private readonly pepper: string;
  private readonly velocityWindowMs: number;
  private readonly velocityThreshold: number;
  private readonly retentionMs: number;
  private readonly maxEntries: number;

  constructor(opts: SharedDeviceOptions = {}) {
    this.pepper = opts.pepper ?? "";
    this.velocityWindowMs = opts.velocityWindowMs ?? DAY_MS;
    this.velocityThreshold = opts.velocityThreshold ?? 5;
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

  hash(raw: string): string | null {
    return hashDeviceFingerprint(raw, this.pepper);
  }

  private prune(nowMs: number): void {
    const cutoff = nowMs - this.retentionMs;
    this.records = this.records.filter((r) => r.atMs >= cutoff);
    while (this.records.length > this.maxEntries) this.records.shift();
  }

  /**
   * Evaluate a new application against the index. Call before record():
   * the current application counts for velocity but is not yet a match
   * candidate. `personKey` is the hashed key from duplicates.ts.
   */
  check(
    input: { deviceFingerprint: string; personKey: string; excludeCaseId?: string },
    now = new Date(),
  ): DeviceAssessment {
    const deviceHash = this.hash(input.deviceFingerprint);
    if (deviceHash === null) {
      const signal: DeviceSignal = {
        code: "DEVICE_FINGERPRINT_UNVERIFIABLE",
        points: DEVICE_WEIGHTS.unverifiable,
        matchedCaseIds: [],
        detail: "device fingerprint supplied but unusable (blank, malformed, or out of length bounds)",
      };
      return {
        usable: false,
        deviceHashPrefix: null,
        distinctOtherIdentityCount: 0,
        applicationCountInWindow: 0,
        signals: [signal],
        points: signal.points,
      };
    }

    const nowMs = now.getTime();
    this.prune(nowMs);
    // A re-KYC refresh re-verifies the same case on (usually) the same
    // device: its own prior record is not sharing and not velocity.
    const candidates = this.records.filter(
      (r) => r.deviceHash === deviceHash && r.caseId !== input.excludeCaseId,
    );
    const others = candidates.filter((r) => r.personKey !== input.personKey);
    const distinctOtherIdentityCount = new Set(others.map((r) => r.personKey)).size;

    const signals: DeviceSignal[] = [];
    if (distinctOtherIdentityCount > 0 && !this.resolvedDevices.has(deviceHash)) {
      const points = Math.min(
        DEVICE_WEIGHTS.sharedCap,
        DEVICE_WEIGHTS.sharedFirstOther +
          DEVICE_WEIGHTS.sharedPerAdditionalOther * (distinctOtherIdentityCount - 1),
      );
      signals.push({
        code: "SHARED_DEVICE",
        points,
        matchedCaseIds: others.map((r) => r.caseId),
        detail: `device already used by ${distinctOtherIdentityCount} other identit${distinctOtherIdentityCount === 1 ? "y" : "ies"}`,
      });
    }

    const rejectedOthers = others.filter((r) => r.state === "REJECTED");
    if (rejectedOthers.length > 0) {
      signals.push({
        code: "SHARED_DEVICE_REJECTED_IDENTITY",
        points: DEVICE_WEIGHTS.rejectedIdentity,
        matchedCaseIds: rejectedOthers.map((r) => r.caseId),
        detail: `device previously used by ${rejectedOthers.length} rejected case(s) under a different identity`,
      });
    }

    const windowStart = nowMs - this.velocityWindowMs;
    const inWindow = candidates.filter((r) => r.atMs > windowStart && r.atMs <= nowMs);
    const applicationCountInWindow = inWindow.length + 1; // current included
    if (applicationCountInWindow >= this.velocityThreshold) {
      signals.push({
        code: "DEVICE_VELOCITY_HIGH",
        points: DEVICE_WEIGHTS.velocityHigh,
        matchedCaseIds: inWindow.map((r) => r.caseId),
        detail: `${applicationCountInWindow} applications from this device within ${this.velocityWindowMs}ms (threshold ${this.velocityThreshold})`,
      });
    }

    return {
      usable: true,
      deviceHashPrefix: deviceHash.slice(0, 12),
      distinctOtherIdentityCount,
      applicationCountInWindow,
      signals,
      points: signals.reduce((s, sig) => s + sig.points, 0),
    };
  }

  record(
    input: { caseId: string; deviceFingerprint: string; personKey: string; state: CaseState },
    now = new Date(),
  ): boolean {
    const deviceHash = this.hash(input.deviceFingerprint);
    if (deviceHash === null) return false;
    this.prune(now.getTime());
    this.records.push({
      caseId: input.caseId,
      deviceHash,
      personKey: input.personKey,
      state: input.state,
      atMs: now.getTime(),
    });
    this.prune(now.getTime());
    return true;
  }

  /**
   * Record a refresh re-verification against the case's existing entry
   * (the device may have changed since onboarding), or record it fresh
   * when the entry aged out of retention. An unusable fingerprint
   * leaves the prior entry untouched rather than erasing linkage.
   */
  recordOrUpdate(
    input: { caseId: string; deviceFingerprint: string; personKey: string; state: CaseState },
    now = new Date(),
  ): boolean {
    const deviceHash = this.hash(input.deviceFingerprint);
    if (deviceHash === null) return false;
    this.prune(now.getTime());
    const existing = this.records.find((r) => r.caseId === input.caseId);
    if (existing) {
      existing.deviceHash = deviceHash;
      existing.personKey = input.personKey;
      existing.state = input.state;
      existing.atMs = now.getTime();
    } else {
      this.records.push({
        caseId: input.caseId,
        deviceHash,
        personKey: input.personKey,
        state: input.state,
        atMs: now.getTime(),
      });
    }
    this.prune(now.getTime());
    return true;
  }

  updateState(caseId: string, state: CaseState): void {
    const record = this.records.find((r) => r.caseId === caseId);
    if (record) record.state = state;
  }

  /**
   * Mark a case's device as a confirmed legitimate shared household:
   * SHARED_DEVICE stops firing for it (rejected-identity linkage and
   * velocity still count). Returns false when the case has no record.
   */
  resolveCase(caseId: string): boolean {
    const record = this.records.find((r) => r.caseId === caseId);
    if (!record) return false;
    this.resolvedDevices.add(record.deviceHash);
    return true;
  }

  get size(): number {
    return this.records.length;
  }

  /** Stored records for inspection — hash prefixes and case ids only. */
  snapshot(): readonly {
    caseId: string;
    deviceHashPrefix: string;
    state: CaseState;
    at: string;
  }[] {
    return this.records.map((r) => ({
      caseId: r.caseId,
      deviceHashPrefix: r.deviceHash.slice(0, 12),
      state: r.state,
      at: new Date(r.atMs).toISOString(),
    }));
  }

  /** Fleet view: how many tracked devices are shared, and the worst. */
  report(now = new Date()): {
    recordCount: number;
    trackedDeviceCount: number;
    sharedDeviceCount: number;
    resolvedDeviceCount: number;
    topSharedDevices: {
      deviceHashPrefix: string;
      distinctIdentityCount: number;
      caseCount: number;
    }[];
  } {
    this.prune(now.getTime());
    const byDevice = new Map<string, DeviceRecord[]>();
    for (const r of this.records) {
      const list = byDevice.get(r.deviceHash) ?? [];
      list.push(r);
      byDevice.set(r.deviceHash, list);
    }
    const shared = [...byDevice.entries()]
      .map(([hash, list]) => ({
        deviceHashPrefix: hash.slice(0, 12),
        distinctIdentityCount: new Set(list.map((r) => r.personKey)).size,
        caseCount: list.length,
      }))
      .filter((d) => d.distinctIdentityCount >= 2)
      .sort(
        (a, b) =>
          b.distinctIdentityCount - a.distinctIdentityCount || b.caseCount - a.caseCount,
      );
    return {
      recordCount: this.records.length,
      trackedDeviceCount: byDevice.size,
      sharedDeviceCount: shared.length,
      resolvedDeviceCount: this.resolvedDevices.size,
      topSharedDevices: shared.slice(0, 10),
    };
  }
}
