/**
 * End-to-end KYC verification flow: document checks -> name screening ->
 * risk scoring -> case decision (auto-approve / manual review / reject),
 * with every step recorded in the hash-chained audit log and the decision
 * emitted as an HMAC-signed webhook.
 */

import { AuditLog } from "./audit.js";
import { CaseStore, type KycCase } from "./case.js";
import { ageInYears } from "./idcard.js";
import { daysUntilExpiry, expandMrzDate, isDocumentExpired, parseTd3Mrz } from "./mrz.js";
import { assessRisk, type RiskAssessment } from "./risk.js";
import { Watchlist, nameSimilarity, type ScreeningResult } from "./screening.js";
import { signDecisionWebhook, type DecisionEvent, type SignedWebhook } from "./webhook.js";

export interface ApplicantInput {
  declaredName: string;
  declaredDob: string; // YYYY-MM-DD
  mrzLine1: string;
  mrzLine2: string;
}

export interface VerificationOutcome {
  case: KycCase;
  documentValid: boolean;
  screening: ScreeningResult;
  risk: RiskAssessment;
  webhook: SignedWebhook;
}

export class KycEngine {
  readonly audit = new AuditLog();
  readonly cases: CaseStore;
  private decisionVersions = new Map<string, number>();

  constructor(
    private readonly watchlist: Watchlist,
    private readonly webhookSecret: string,
    opts: { reviewSlaMs?: number } = {},
  ) {
    this.cases = new CaseStore(this.audit, opts.reviewSlaMs);
  }

  verify(input: ApplicantInput, now = new Date()): VerificationOutcome {
    const kycCase = this.cases.create(input.declaredName, now);
    this.cases.transition(kycCase.id, "DOCUMENT_CHECK", { now });

    const mrz = parseTd3Mrz(input.mrzLine1, input.mrzLine2);
    const birthDate = expandMrzDate(mrz.dateOfBirth, "birth", now);
    const expiry = expandMrzDate(mrz.expiryDate, "expiry", now);
    const expired = isDocumentExpired(expiry, now);
    this.audit.append(
      kycCase.id,
      "document_checked",
      {
        documentValid: mrz.valid,
        failedChecks: mrz.checks.filter((c) => !c.ok).map((c) => c.field),
        expired,
      },
      now,
    );

    this.cases.transition(kycCase.id, "SCREENING", { now });
    const docName = `${mrz.givenNames} ${mrz.surname}`.trim();
    const screening = this.watchlist.screen(docName);
    const topHit = screening.hits[0];
    this.audit.append(
      kycCase.id,
      "screening_completed",
      { listVersion: screening.listVersion, hits: screening.hits.map((h) => h.entryId) },
      now,
    );

    const dobIso = birthDate.toISOString().slice(0, 10);
    const risk = assessRisk({
      documentValid: mrz.valid,
      documentExpired: expired,
      daysToExpiry: daysUntilExpiry(expiry, now),
      screeningScore: topHit?.score ?? 0,
      ageYears: ageInYears(birthDate, now),
      nameConsistency: nameSimilarity(input.declaredName, docName).score,
      dobConsistent: dobIso === input.declaredDob,
    });
    this.cases.recordRisk(kycCase.id, risk, now);

    let event: DecisionEvent;
    if (risk.band === "low") {
      this.cases.transition(kycCase.id, "APPROVED", { reason: "auto: low risk", now });
      event = "kyc.approved";
    } else if (risk.band === "medium") {
      this.cases.transition(kycCase.id, "MANUAL_REVIEW", { reason: "auto: medium risk", now });
      event = "kyc.review_required";
    } else {
      this.cases.transition(kycCase.id, "REJECTED", { reason: "auto: high risk", now });
      event = "kyc.rejected";
    }

    const version = (this.decisionVersions.get(kycCase.id) ?? 0) + 1;
    this.decisionVersions.set(kycCase.id, version);
    const webhook = signDecisionWebhook(this.webhookSecret, {
      event,
      caseId: kycCase.id,
      decisionVersion: version,
      occurredAt: now.toISOString(),
      riskBand: risk.band,
      reasonCodes: risk.reasons.map((r) => r.code),
    });
    this.audit.append(kycCase.id, "webhook_signed", { event, idempotencyKey: webhook.payload.idempotencyKey }, now);

    return { case: this.cases.get(kycCase.id), documentValid: mrz.valid, screening, risk, webhook };
  }
}
