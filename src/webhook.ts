/**
 * HMAC-SHA256 signed decision webhooks. The idempotency key is derived from
 * the case id and decision version, so redeliveries of the same decision
 * carry the same key and receivers can dedupe safely.
 */

import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export type DecisionEvent =
  | "kyc.approved"
  | "kyc.rejected"
  | "kyc.review_required"
  | "kyc.refresh_due"
  | "kyc.perpetual_review_opened"
  | "kyc.perpetual_review_resolved";

export interface DecisionWebhook {
  event: DecisionEvent;
  caseId: string;
  decisionVersion: number;
  occurredAt: string;
  riskBand: string;
  reasonCodes: string[];
  /** Watchlist version behind a monitoring decision, when applicable. */
  listVersion?: string;
  /** Validity expiry behind a kyc.refresh_due event, when applicable. */
  refreshDueAt?: string;
  /** Perpetual-KYC review behind a kyc.perpetual_review_* event. */
  perpetualReviewId?: string;
  perpetualTriggerType?: string;
  perpetualScope?: string;
  perpetualSlaDueAt?: string;
  /** CDD tier behind the decision, when a CDD policy is configured. */
  cddTier?: string;
  /** EDD gate status (e.g. EDD_EVIDENCE_REQUIRED), when configured. */
  cddGateStatus?: string;
  idempotencyKey: string;
}

export interface SignedWebhook {
  payload: DecisionWebhook;
  body: string;
  signature: string;
  headers: Record<string, string>;
}

export function idempotencyKeyFor(
  caseId: string,
  decisionVersion: number,
  listVersion?: string,
  refreshDueAt?: string,
  perpetualReviewId?: string,
): string {
  // Monitoring decisions fold the watchlist version into the key, so the
  // same case reopened by two different list versions never dedupes
  // against itself, while redelivery of one version's decision does.
  // Refresh-due events likewise fold in the due instant, so successive
  // validity windows of one case never dedupe against each other.
  let material = `${caseId}:${decisionVersion}`;
  if (listVersion) material += `:${listVersion}`;
  if (refreshDueAt) material += `:refresh:${refreshDueAt}`;
  // Perpetual-review events fold in the review id, so two reviews on
  // one case never dedupe against each other at the same version.
  if (perpetualReviewId) material += `:perpetual:${perpetualReviewId}`;
  return createHash("sha256").update(material).digest("hex").slice(0, 32);
}

export function signDecisionWebhook(
  secret: string,
  input: Omit<DecisionWebhook, "idempotencyKey">,
): SignedWebhook {
  const payload: DecisionWebhook = {
    ...input,
    idempotencyKey: idempotencyKeyFor(input.caseId, input.decisionVersion, input.listVersion, input.refreshDueAt, input.perpetualReviewId),
  };
  const body = JSON.stringify(payload);
  const signature = createHmac("sha256", secret).update(body).digest("hex");
  return {
    payload,
    body,
    signature,
    headers: {
      "content-type": "application/json",
      "x-kyc-signature": `sha256=${signature}`,
      "x-kyc-idempotency-key": payload.idempotencyKey,
    },
  };
}

export function verifyDecisionWebhook(secret: string, body: string, signatureHeader: string): boolean {
  const expected = createHmac("sha256", secret).update(body).digest("hex");
  const provided = signatureHeader.startsWith("sha256=") ? signatureHeader.slice(7) : signatureHeader;
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(provided, "hex");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
