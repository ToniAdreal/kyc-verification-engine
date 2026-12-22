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
import { assessKybRisk, assessRisk, type RiskAssessment } from "./risk.js";
import {
  Watchlist,
  nameSimilarity,
  normalizeName,
  type ScreeningResult,
  type WatchlistEntry,
} from "./screening.js";
import {
  MIN_COMPANY_AGE_DAYS,
  aggregateOwnership,
  companyAgeDays,
  isValidRegistrationNumber,
  parseIncorporationDate,
  type AggregatedOwner,
  type BusinessApplicationInput,
} from "./kyb.js";
import type { CaseState } from "./case.js";
import {
  deltaRescreen,
  diffWatchlists,
  makeWatchlistVersion,
  screenAgainstVersion,
  type RescreenCaseResult,
  type WatchlistDiff,
} from "./monitoring.js";
import { signDecisionWebhook, type DecisionEvent, type SignedWebhook } from "./webhook.js";
import { DuplicateIndex, type DuplicateIndexOptions, type DuplicateReport } from "./duplicates.js";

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
  /** Cross-case duplicate/velocity signals for this application. */
  duplicates: DuplicateReport;
  risk: RiskAssessment;
  webhook: SignedWebhook;
}

/** An identified UBO joined with the state of their individual KYC case. */
export interface UboRecord extends AggregatedOwner {
  /** State of the linked individual case; null when unlinked or unknown. */
  kycState: CaseState | null;
  /**
   * True only when the linked individual case is APPROVED and its
   * applicant name matches the UBO. Anything else blocks business
   * auto-approval via UBO_UNVERIFIED.
   */
  verified: boolean;
}

export interface BusinessVerificationOutcome {
  case: KycCase;
  registrationNumberValid: boolean;
  companyAgeDays: number;
  /** Every natural person in the structure, effective ownership desc. */
  owners: AggregatedOwner[];
  /** Owners at or above the UBO threshold, with KYC linkage resolved. */
  ubos: UboRecord[];
  directorScreening: { name: string; screening: ScreeningResult }[];
  uboScreening: { name: string; screening: ScreeningResult }[];
  risk: RiskAssessment;
  webhook: SignedWebhook;
}

export interface WatchlistRescreenReport {
  fromVersion: string;
  toVersion: string;
  diff: WatchlistDiff;
  /** Approved cases delta re-screened against added/changed entries. */
  screenedCaseCount: number;
  /** Approved + monitoring-reopened cases considered in total. */
  monitoredCaseCount: number;
  /** Cases whose recorded screening version was stale and fell back to a full screen. */
  fullRescreenCaseCount: number;
  newHitCaseCount: number;
  reopenedCaseCount: number;
  clearedCaseCount: number;
  durationMs: number;
  results: RescreenCaseResult[];
  /** Signed kyc.review_required webhooks for reopened / newly-hit cases. */
  webhooks: SignedWebhook[];
}

export class KycEngine {
  readonly audit = new AuditLog();
  readonly cases: CaseStore;
  readonly duplicates: DuplicateIndex;
  private decisionVersions = new Map<string, number>();

  constructor(
    private readonly watchlist: Watchlist,
    private readonly webhookSecret: string,
    opts: { reviewSlaMs?: number; duplicates?: DuplicateIndexOptions } = {},
  ) {
    this.cases = new CaseStore(this.audit, opts.reviewSlaMs);
    this.duplicates = new DuplicateIndex(opts.duplicates);
  }

  /**
   * Reviewer confirms a case is a legitimate reapplication by the same
   * person: duplicate/person signals for that identity cluster stop
   * firing (velocity still counts). Written to the audit log.
   */
  markLegitimateReapplication(caseId: string, reviewer: string, now = new Date()): boolean {
    const resolved = this.duplicates.resolveCase(caseId);
    if (resolved) {
      this.audit.append(caseId, "duplicate_resolved", { reviewer }, now);
    }
    return resolved;
  }

  private emitDecision(
    caseId: string,
    event: DecisionEvent,
    riskBand: string,
    reasonCodes: string[],
    now: Date,
    listVersion?: string,
  ): SignedWebhook {
    const version = (this.decisionVersions.get(caseId) ?? 0) + 1;
    this.decisionVersions.set(caseId, version);
    const webhook = signDecisionWebhook(this.webhookSecret, {
      event,
      caseId,
      decisionVersion: version,
      occurredAt: now.toISOString(),
      riskBand,
      reasonCodes,
      ...(listVersion ? { listVersion } : {}),
    });
    this.audit.append(caseId, "webhook_signed", { event, idempotencyKey: webhook.payload.idempotencyKey }, now);
    return webhook;
  }

  /**
   * Ongoing monitoring: install a new watchlist version and delta
   * re-screen the approved book against its added/changed entries.
   * A new hit reopens the case (APPROVED -> REVIEW_REQUIRED), writes
   * audit entries, and emits a signed kyc.review_required webhook whose
   * idempotency key folds in the list version. A hit cleared by an
   * entry removal/change is recorded but never auto-restores a reopened
   * case; see confirmRescreenRestore. Re-running the identical version
   * is a no-op report with zero new hits; reusing a version string for
   * different content fails closed and leaves the list untouched.
   */
  updateWatchlistAndRescreen(
    entries: readonly WatchlistEntry[],
    version: string,
    now = new Date(),
  ): WatchlistRescreenReport {
    const started = performance.now();
    const prev = makeWatchlistVersion(this.watchlist.snapshotEntries(), this.watchlist.version);
    const next = makeWatchlistVersion(entries, version);
    const diff = diffWatchlists(prev, next);
    const diffSize = diff.added.length + diff.removed.length + diff.changed.length;
    if (version === prev.version && diffSize > 0) {
      throw new Error(
        `watchlist version ${version} already loaded with different content; refusing to reuse the version string`,
      );
    }

    const monitored = this.cases
      .all()
      .filter((c) => c.state === "APPROVED" || c.state === "REVIEW_REQUIRED");
    const approved = monitored.filter((c) => c.state === "APPROVED");

    // Delta path is only valid when the case's recorded hits came from
    // the version being diffed from. A stale record (list hot-reloaded
    // outside the engine) falls back to a full screen for that case.
    const deltaSubjects = monitored.filter((c) => c.screeningListVersion === prev.version);
    const staleSubjects = monitored.filter((c) => c.screeningListVersion !== prev.version);
    const delta = deltaRescreen(
      deltaSubjects.map((c) => ({
        caseId: c.id,
        name: c.screenedName ?? c.applicantName,
        previousHitEntryIds: c.screeningHitEntryIds,
      })),
      prev,
      next,
    );
    const results: RescreenCaseResult[] = [...delta.results];
    for (const c of staleSubjects) {
      const hits = screenAgainstVersion(c.screenedName ?? c.applicantName, next);
      const resulting = hits.map((h) => h.entryId);
      results.push({
        caseId: c.id,
        deltaHits: hits,
        newHitEntryIds: resulting.filter((id) => !c.screeningHitEntryIds.includes(id)),
        clearedHitEntryIds: c.screeningHitEntryIds.filter((id) => !resulting.includes(id)),
        resultingHitEntryIds: resulting,
      });
    }
    results.sort((a, b) => a.caseId.localeCompare(b.caseId, undefined, { numeric: true }));

    this.watchlist.load(next.entries.map((e) => ({ ...e })), next.version);

    const webhooks: SignedWebhook[] = [];
    let reopenedCaseCount = 0;
    for (const result of results) {
      const c = this.cases.get(result.caseId);
      const wasApproved = c.state === "APPROVED";
      const cleared =
        result.resultingHitEntryIds.length === 0
          ? [...new Set([...c.clearedHitEntryIds, ...result.clearedHitEntryIds])]
          : [];
      this.cases.recordScreening(c.id, {
        screenedName: c.screenedName ?? c.applicantName,
        hitEntryIds: result.resultingHitEntryIds,
        listVersion: next.version,
        clearedHitEntryIds: cleared,
      });
      this.audit.append(
        c.id,
        "watchlist_rescreened",
        {
          fromVersion: prev.version,
          toVersion: next.version,
          newHitEntryIds: result.newHitEntryIds,
          clearedHitEntryIds: result.clearedHitEntryIds,
          resultingHitEntryIds: result.resultingHitEntryIds,
        },
        now,
      );
      if (result.newHitEntryIds.length > 0 && (wasApproved || c.state === "REVIEW_REQUIRED")) {
        if (wasApproved) {
          this.cases.transition(c.id, "REVIEW_REQUIRED", {
            reason: `ongoing monitoring: new hit under watchlist ${next.version} (${result.newHitEntryIds.join(", ")})`,
            now,
          });
          reopenedCaseCount++;
          this.duplicates.updateState(c.id, "REVIEW_REQUIRED");
        }
        const topScore = Math.max(0, ...result.deltaHits.map((h) => h.score));
        webhooks.push(
          this.emitDecision(
            c.id,
            "kyc.review_required",
            topScore >= 0.95 ? "high" : "medium",
            [topScore >= 0.95 ? "SCREENING_HIT_HIGH" : "SCREENING_HIT_MEDIUM"],
            now,
            next.version,
          ),
        );
      }
    }

    return {
      fromVersion: prev.version,
      toVersion: next.version,
      diff,
      screenedCaseCount: approved.length,
      monitoredCaseCount: monitored.length,
      fullRescreenCaseCount: staleSubjects.length,
      newHitCaseCount: results.filter((r) => r.newHitEntryIds.length > 0).length,
      reopenedCaseCount,
      clearedCaseCount: results.filter((r) => r.clearedHitEntryIds.length > 0).length,
      durationMs: performance.now() - started,
      results,
      webhooks,
    };
  }

  /**
   * Reviewer-confirmed restoration of a monitoring-reopened case whose
   * hits were cleared by a later list version. Refused while any hit
   * remains or when nothing was ever cleared; the confirmation, the
   * reviewer, and the cleared entry ids are written to the audit log
   * and a signed kyc.approved webhook (keyed by the current list
   * version) is returned.
   */
  confirmRescreenRestore(caseId: string, reviewer: string, now = new Date()): SignedWebhook {
    const c = this.cases.get(caseId);
    if (c.state !== "REVIEW_REQUIRED") {
      throw new Error(`case ${caseId} is ${c.state}, not REVIEW_REQUIRED; nothing to restore`);
    }
    if (c.screeningHitEntryIds.length > 0) {
      throw new Error(
        `case ${caseId} still has screening hits (${c.screeningHitEntryIds.join(", ")}); restore refused`,
      );
    }
    if (c.clearedHitEntryIds.length === 0) {
      throw new Error(`case ${caseId} has no cleared hits on record; restore refused`);
    }
    const cleared = [...c.clearedHitEntryIds];
    this.cases.transition(caseId, "APPROVED", {
      reason: `ongoing monitoring: hits cleared under watchlist ${this.watchlist.version}, restore confirmed by ${reviewer}`,
      now,
    });
    this.cases.recordScreening(caseId, {
      screenedName: c.screenedName ?? c.applicantName,
      hitEntryIds: [],
      listVersion: this.watchlist.version,
      clearedHitEntryIds: [],
    });
    this.duplicates.updateState(caseId, "APPROVED");
    this.audit.append(
      caseId,
      "rescreen_restore_confirmed",
      { reviewer, clearedHitEntryIds: cleared, listVersion: this.watchlist.version },
      now,
    );
    return this.emitDecision(caseId, "kyc.approved", "low", [], now, this.watchlist.version);
  }

  /**
   * KYB business verification: registration-number format and company-age
   * checks, UBO aggregation over direct/indirect shareholdings, watchlist
   * screening of every director and identified UBO, and linkage to each
   * UBO's individual KYC case. The business case runs on the same
   * CaseStore state machine and audit chain as individual cases. A
   * shareholding table that does not sum to 100% (at any level), a
   * malformed/future incorporation date, or ambiguous UBO case linkage
   * fails closed with KybValidationError before any case is created.
   * Declared registry data is caller-supplied sample data; no real
   * company-registry API is consulted.
   */
  verifyBusiness(input: BusinessApplicationInput, now = new Date()): BusinessVerificationOutcome {
    if (input.companyName.trim() === "") throw new Error("companyName must not be empty");
    if (input.jurisdiction.trim() === "") throw new Error("jurisdiction must not be empty");
    if (input.directors.length === 0) throw new Error("at least one director is required");
    const incorporation = parseIncorporationDate(input.incorporationDate, now);
    const ageDays = companyAgeDays(incorporation, now);
    const owners = aggregateOwnership(input.shareholders);
    const registrationNumberValid = isValidRegistrationNumber(input.registrationNumber);

    const ubos: UboRecord[] = owners
      .filter((o) => o.isUbo)
      .map((owner) => {
        let kycState: CaseState | null = null;
        let verified = false;
        if (owner.kycCaseId) {
          const linked = this.cases.all().find((c) => c.id === owner.kycCaseId);
          if (linked) {
            kycState = linked.state;
            verified =
              linked.state === "APPROVED" &&
              normalizeName(linked.applicantName) === normalizeName(owner.name);
          }
        }
        return { ...owner, kycState, verified };
      });

    const kycCase = this.cases.create(input.companyName, now);
    this.cases.transition(kycCase.id, "DOCUMENT_CHECK", { now });
    this.audit.append(
      kycCase.id,
      "kyb_business_checked",
      {
        registrationNumberValid,
        incorporationDate: input.incorporationDate,
        companyAgeDays: ageDays,
        jurisdiction: input.jurisdiction,
        directorCount: input.directors.length,
      },
      now,
    );
    this.audit.append(
      kycCase.id,
      "kyb_ownership_aggregated",
      {
        owners: owners.map((o) => ({
          name: o.name,
          effectivePercent: o.effectivePercent,
          isUbo: o.isUbo,
        })),
        ubos: ubos.map((u) => ({
          name: u.name,
          effectivePercent: u.effectivePercent,
          kycCaseId: u.kycCaseId,
          kycState: u.kycState,
          verified: u.verified,
        })),
      },
      now,
    );

    this.cases.transition(kycCase.id, "SCREENING", { now });
    const directorScreening = input.directors.map((d) => ({
      name: d.name,
      screening: this.watchlist.screen(d.name),
    }));
    const uboScreening = ubos.map((u) => ({ name: u.name, screening: this.watchlist.screen(u.name) }));
    const directorHit = directorScreening.some((s) => s.screening.hits.length > 0);
    const uboHit = uboScreening.some((s) => s.screening.hits.length > 0);
    this.audit.append(
      kycCase.id,
      "kyb_screening_completed",
      {
        listVersion: this.watchlist.version,
        directorHits: directorScreening.flatMap((s) =>
          s.screening.hits.map((h) => ({ name: s.name, entryId: h.entryId })),
        ),
        uboHits: uboScreening.flatMap((s) =>
          s.screening.hits.map((h) => ({ name: s.name, entryId: h.entryId })),
        ),
      },
      now,
    );
    this.cases.recordScreening(kycCase.id, {
      screenedName: input.companyName,
      hitEntryIds: [
        ...directorScreening.flatMap((s) => s.screening.hits.map((h) => h.entryId)),
        ...uboScreening.flatMap((s) => s.screening.hits.map((h) => h.entryId)),
      ],
      listVersion: this.watchlist.version,
    });

    const risk = assessKybRisk({
      registrationNumberValid,
      companyTooNew: ageDays < MIN_COMPANY_AGE_DAYS,
      directorScreeningHit: directorHit,
      uboScreeningHit: uboHit,
      uboUnverified: ubos.some((u) => !u.verified),
      noUboIdentified: ubos.length === 0,
    });
    this.cases.recordRisk(kycCase.id, risk, now);

    let event: DecisionEvent;
    if (risk.band === "low") {
      this.cases.transition(kycCase.id, "APPROVED", { reason: "auto: low KYB risk", now });
      event = "kyc.approved";
    } else if (risk.band === "medium") {
      this.cases.transition(kycCase.id, "MANUAL_REVIEW", { reason: "auto: medium KYB risk", now });
      event = "kyc.review_required";
    } else {
      this.cases.transition(kycCase.id, "REJECTED", { reason: "auto: high KYB risk", now });
      event = "kyc.rejected";
    }

    const webhook = this.emitDecision(
      kycCase.id,
      event,
      risk.band,
      risk.reasons.map((r) => r.code),
      now,
      this.watchlist.version,
    );

    return {
      case: this.cases.get(kycCase.id),
      registrationNumberValid,
      companyAgeDays: ageDays,
      owners,
      ubos,
      directorScreening,
      uboScreening,
      risk,
      webhook,
    };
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

    this.cases.recordScreening(kycCase.id, {
      screenedName: docName,
      hitEntryIds: screening.hits.map((h) => h.entryId),
      listVersion: screening.listVersion,
    });

    const dobIso = birthDate.toISOString().slice(0, 10);

    // Cross-case duplicate/velocity check. Only fingerprints enter the
    // index; the document number itself is never stored or audited.
    const documentFingerprint = this.duplicates.fingerprint(mrz.issuingState, mrz.documentNumber);
    const personKey = this.duplicates.personKey(docName, dobIso);
    const duplicates = this.duplicates.check({ documentFingerprint, personKey }, now);
    this.duplicates.record(
      { caseId: kycCase.id, documentFingerprint, personKey, state: "SCREENING" },
      now,
    );
    this.audit.append(
      kycCase.id,
      "duplicate_checked",
      {
        signals: duplicates.signals.map((s) => s.code),
        matchedCaseIds: duplicates.signals.flatMap((s) => s.matchedCaseIds),
        velocityCount: duplicates.velocityCount,
      },
      now,
    );
    const hasSignal = (code: string) => duplicates.signals.some((s) => s.code === code);

    const risk = assessRisk({
      documentValid: mrz.valid,
      documentExpired: expired,
      daysToExpiry: daysUntilExpiry(expiry, now),
      screeningScore: topHit?.score ?? 0,
      ageYears: ageInYears(birthDate, now),
      nameConsistency: nameSimilarity(input.declaredName, docName).score,
      dobConsistent: dobIso === input.declaredDob,
      duplicateDocument: hasSignal("DUPLICATE_DOCUMENT"),
      possibleDuplicatePerson: hasSignal("POSSIBLE_DUPLICATE_PERSON"),
      velocityHigh: hasSignal("VELOCITY_HIGH"),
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

    this.duplicates.updateState(kycCase.id, this.cases.get(kycCase.id).state);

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

    return { case: this.cases.get(kycCase.id), documentValid: mrz.valid, screening, duplicates, risk, webhook };
  }
}
