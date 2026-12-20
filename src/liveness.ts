/**
 * Liveness challenge-response INTERFACE LAYER.
 *
 * This module defines the protocol a real liveness provider plugs into:
 * the server issues a random action sequence, the client (camera SDK)
 * reports each performed action with a timestamp, and the server verifies
 * order, per-step timing, and challenge freshness. It performs NO biometric
 * analysis itself; face detection / anti-spoofing verdicts come from the
 * provider behind this interface.
 */

export type LivenessAction = "blink" | "turn_left" | "turn_right" | "smile" | "nod" | "open_mouth";

const ACTION_POOL: LivenessAction[] = ["blink", "turn_left", "turn_right", "smile", "nod", "open_mouth"];

export interface LivenessChallenge {
  id: string;
  actions: LivenessAction[];
  issuedAt: number;
  expiresAt: number;
}

export interface LivenessStep {
  action: LivenessAction;
  /** Client-reported completion time, epoch ms. */
  at: number;
  /** Provider-side confidence for this action, in [0,1]. */
  confidence: number;
}

export interface LivenessVerdict {
  ok: boolean;
  failures: string[];
}

export function createChallenge(
  opts: { steps?: number; ttlMs?: number; now?: number; random?: () => number } = {},
): LivenessChallenge {
  const steps = opts.steps ?? 3;
  const ttlMs = opts.ttlMs ?? 60_000;
  const now = opts.now ?? Date.now();
  const random = opts.random ?? Math.random;
  const actions: LivenessAction[] = [];
  for (let i = 0; i < steps; i++) {
    let idx = Math.floor(random() * ACTION_POOL.length);
    // Avoid immediate repeats so a static photo cannot satisfy two steps.
    // Bounded retries: a degenerate RNG falls back to the next pool action.
    for (let attempt = 0; attempt < 10 && actions.length > 0 && ACTION_POOL[idx] === actions[actions.length - 1]; attempt++) {
      idx = Math.floor(random() * ACTION_POOL.length);
    }
    if (actions.length > 0 && ACTION_POOL[idx] === actions[actions.length - 1]) {
      idx = (idx + 1) % ACTION_POOL.length;
    }
    actions.push(ACTION_POOL[idx]);
  }
  return {
    id: `lv_${now.toString(36)}_${Math.floor(random() * 1e9).toString(36)}`,
    actions,
    issuedAt: now,
    expiresAt: now + ttlMs,
  };
}

export function verifyLivenessResponse(
  challenge: LivenessChallenge,
  steps: LivenessStep[],
  opts: { minStepMs?: number; maxStepMs?: number; minConfidence?: number } = {},
): LivenessVerdict {
  const minStepMs = opts.minStepMs ?? 300;
  const maxStepMs = opts.maxStepMs ?? 5_000;
  const minConfidence = opts.minConfidence ?? 0.7;
  const failures: string[] = [];

  if (steps.length !== challenge.actions.length) {
    failures.push("STEP_COUNT_MISMATCH");
    return { ok: false, failures };
  }
  let prevAt = challenge.issuedAt;
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    if (step.action !== challenge.actions[i]) failures.push(`WRONG_ACTION_AT_${i}`);
    if (step.at > challenge.expiresAt) failures.push("CHALLENGE_EXPIRED");
    const delta = step.at - prevAt;
    if (delta < minStepMs) failures.push(`STEP_TOO_FAST_AT_${i}`);
    if (delta > maxStepMs) failures.push(`STEP_TOO_SLOW_AT_${i}`);
    if (step.confidence < minConfidence) failures.push(`LOW_CONFIDENCE_AT_${i}`);
    prevAt = step.at;
  }
  return { ok: failures.length === 0, failures };
}
