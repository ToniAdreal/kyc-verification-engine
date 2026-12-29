/**
 * End-to-end KYC verification flow: document checks -> name screening ->
 * risk scoring -> case decision (auto-approve / manual review / reject),
 * with every step recorded in the hash-chained audit log and the decision
 * emitted as an HMAC-signed webhook.
 */

import { AuditLog } from "./audit.js";
import { CaseStore, type KycCase } from "./case.js";
import { expandMrzDate, parseTd3Mrz } from "./mrz.js";
import {
  evaluateMrzEligibility,
  resolveAgeGatePolicy,
  type AgeGatePolicy,
  type AgeGatePolicyInput,
  type DocumentEligibility,
} from "./eligibility.js";
import { assessKybRisk, assessRisk, type RiskAssessment, type RiskBand } from "./risk.js";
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
import {
  TransactionMonitor,
  type AlertDispositionOutcome,
  type AlertDispositionReason,
  type TransactionEventInput,
  type TxAlert,
  type TxIngestResult,
  type TxMonitoringPolicyInput,
  type TxMonitoringReport,
} from "./txmonitoring.js";
import {
  AdverseMediaIndex,
  assessSourceOfFunds,
  type AdverseMediaEntry,
  type AmlAssessment,
  type SourceOfFundsDeclaration,
} from "./aml.js";
import {
  assessProofOfAddress,
  resolveProofOfAddressPolicy,
  type ProofOfAddressAssessment,
  type ProofOfAddressDocument,
  type ProofOfAddressPolicy,
  type ProofOfAddressPolicyInput,
} from "./proof-of-address.js";
import {
  MakerCheckerReview,
  type FourEyesPolicyInput,
} from "./four-eyes.js";
import {
  ScreeningClearanceRegistry,
  type ClearanceReasonCode,
  type ClearanceReport,
  type ScreeningClearance,
  type SuppressedHit,
} from "./clearance.js";
import {
  SharedDeviceIndex,
  type DeviceAssessment,
  type SharedDeviceOptions,
} from "./device.js";
import { buildEvidenceBundle, type EvidenceBundle } from "./evidence.js";
import {
  PerpetualReviewRegistry,
  PerpetualTriggerError,
  type PerpetualPolicyInput,
  type PerpetualReport,
  type PerpetualReview,
  type PerpetualTriggerEvent,
} from "./perpetual.js";
import {
  assessCountryRisk,
  resolveCountryRiskTable,
  type CountryRiskAssessment,
  type CountryRiskTable,
  type CountryRiskTableInput,
} from "./country-risk.js";
import {
  assessCddTier,
  resolveCddPolicy,
  withCddEvidence,
  type CddAssessment,
  type CddEvidence,
  type CddPolicy,
  type CddPolicyInput,
} from "./cdd.js";
import {
  DataRetentionRegistry,
  type RetentionScheduleInput,
} from "./retention.js";
import {
  ConsentRegistry,
  type ConsentPolicyInput,
} from "./consent.js";
import {
  AdverseActionRegistry,
  AdverseActionError,
  type AdverseActionNotice,
  type AdverseActionPolicyInput,
  type AdverseDecisionType,
} from "./adverse-action.js";
import {
  StaleVerificationError,
  riskBandRank,
  type RefreshPolicy,
  type VerificationStatus,
} from "./refresh.js";

export interface ApplicantInput {
  declaredName: string;
  declaredDob: string; // YYYY-MM-DD
  mrzLine1: string;
  mrzLine2: string;
  /**
   * Market whose minimum-age rule applies (age-gate policy lookup).
   * Omit for the policy default; an unconfigured jurisdiction fails
   * closed to the default and is named in the eligibility verdict.
   */
  jurisdiction?: string;
  /**
   * Declared source of funds; when present it is consistency-checked
   * against declared income and scored (see aml.ts). Omit when the
   * product does not collect it yet: no declaration, no signal.
   */
  sourceOfFunds?: SourceOfFundsDeclaration;
  /**
   * Proof-of-address document (utility bill, bank statement, ...). When
   * present it is checked for recency, holder-name consistency against
   * the identity document, and country fit against `jurisdiction`
   * (see proof-of-address.ts). Omit when the product does not collect
   * it yet: no document, no signal.
   */
  proofOfAddress?: ProofOfAddressDocument;
  /**
   * Opaque device fingerprint from the caller's device-intelligence
   * SDK. When present it is HMAC-hashed and checked for shared-device
   * linkage against other identities (see device.ts); the raw value is
   * never stored or audited. Omit when the product does not collect
   * it yet: no fingerprint, no signal. A supplied-but-unusable value
   * fails closed as DEVICE_FINGERPRINT_UNVERIFIABLE.
   */
  deviceFingerprint?: string;
  /**
   * Declared residence country for country-risk scoring (see
   * country-risk.ts). Falls back to `jurisdiction` when omitted.
   * Nationality and document-issuing country come from the MRZ.
   * Only scored when the engine has a country-risk table configured.
   */
  residenceCountry?: string;
  /**
   * Enhanced-due-diligence evidence supplied up front (source-of-wealth
   * declaration, named senior approver). Only consulted when the
   * engine has a CDD policy configured and the case tiers enhanced;
   * missing items can be supplied later via submitEddEvidence().
   */
  cddEvidence?: Pick<CddEvidence, "sourceOfWealthDeclared" | "seniorApprovalBy">;
}

/** What a refresh re-verification did to the previous validity window. */
export interface RefreshOutcomeInfo {
  previousBand: RiskBand;
  newBand: RiskBand;
  /** New band ranks above the band the expiring window was granted at. */
  escalated: boolean;
  /** True when the refresh passed and a fresh validity window was granted. */
  renewed: boolean;
}

export interface VerificationOutcome {
  case: KycCase;
  documentValid: boolean;
  /** Document-expiry and jurisdiction age-gate verdict for this check. */
  eligibility: DocumentEligibility;
  screening: ScreeningResult;
  /**
   * Watchlist hits suppressed by a reviewer's false-positive
   * clearance for this person: named and visible, excluded from
   * risk scoring (see clearance.ts).
   */
  suppressedScreeningHits: SuppressedHit[];
  /** Adverse-media hits + source-of-funds verdict for this application. */
  aml: AmlAssessment;
  /** Proof-of-address verdict; null when none was supplied. */
  proofOfAddress: ProofOfAddressAssessment | null;
  /** Cross-case duplicate/velocity signals for this application. */
  duplicates: DuplicateReport;
  /** Shared-device verdict; null when no fingerprint was supplied. */
  device: DeviceAssessment | null;
  /**
   * Country/jurisdiction risk verdict; null when the engine has no
   * country-risk table configured (no table, no signal).
   */
  countryRisk: CountryRiskAssessment | null;
  /** CDD tier + EDD gate verdict; null when no CDD policy configured. */
  cdd: CddAssessment | null;
  risk: RiskAssessment;
  webhook: SignedWebhook;
  /** Present only when this outcome came from refreshCase(). */
  refresh?: RefreshOutcomeInfo;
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
  /** Present only when this outcome came from refreshBusinessCase(). */
  refresh?: RefreshOutcomeInfo;
}

export interface RefreshReport {
  asOf: string;
  /** Cases currently REFRESH_DUE awaiting re-verification. */
  dueCaseCount: number;
  dueCaseIds: string[];
  /** Cases past their refresh-due instant (due, or approved but not yet ticked). */
  overdueCaseCount: number;
  overdueCaseIds: string[];
  /** Cases whose verification a dependent party must treat as stale. */
  staleCaseCount: number;
  /** Refresh re-verifications completed with renewal, lifetime of this engine. */
  refreshedCaseCount: number;
  /** Refreshes whose risk band escalated, lifetime of this engine. */
  escalatedCaseCount: number;
  /** Band migrations at refresh, keyed "low->medium" etc.; same-band excluded. */
  riskMigrations: Record<string, number>;
}

export interface RefreshTickReport {
  now: string;
  /** Cases this tick moved APPROVED -> REFRESH_DUE (due instant reached). */
  newlyDueCaseIds: string[];
  /** Signed kyc.refresh_due webhooks, idempotency-keyed by due instant. */
  webhooks: SignedWebhook[];
  report: RefreshReport;
}

export interface PerpetualTriggerOutcome {
  review: PerpetualReview;
  /** True when the event folded into an already-open same-type review. */
  merged: boolean;
  /** True when this exact eventId was already delivered for the case. */
  duplicate: boolean;
  caseState: CaseState;
  /** Signed kyc.perpetual_review_opened webhook; null on merge/duplicate. */
  webhook: SignedWebhook | null;
}

export interface PerpetualDispositionOutcome {
  review: PerpetualReview;
  caseState: CaseState;
  /** Open perpetual reviews remaining on the case after this disposition. */
  remainingOpenCount: number;
  /** True when the case still awaits full re-verification (REFRESH_DUE). */
  refreshStillRequired: boolean;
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
  /** Cases whose resulting hits included clearance-suppressed entries. */
  suppressedHitCaseCount: number;
  clearedCaseCount: number;
  durationMs: number;
  results: RescreenCaseResult[];
  /** Signed kyc.review_required webhooks for reopened / newly-hit cases. */
  webhooks: SignedWebhook[];
}

export interface EddEvidenceOutcome {
  cdd: CddAssessment;
  caseState: CaseState;
  /** True when this submission satisfied the EDD gate. */
  gateSatisfied: boolean;
  /**
   * Signed approval webhook when satisfying the gate resumed a
   * low-band case straight to APPROVED; null while evidence is still
   * missing or the case remains in manual review for a reviewer.
   */
  webhook: SignedWebhook | null;
}

export class KycEngine {
  readonly audit = new AuditLog();
  readonly cases: CaseStore;
  readonly duplicates: DuplicateIndex;
  /** Resolved document-expiry / age-gate policy for this engine. */
  readonly ageGatePolicy: AgeGatePolicy;
  /** Rule-based transaction monitoring over post-onboarding activity. */
  readonly txMonitor: TransactionMonitor;
  /** Injected adverse-media feed; empty until entries are supplied. */
  readonly adverseMedia: AdverseMediaIndex;
  /** Resolved proof-of-address recency / accepted-type policy. */
  readonly proofOfAddressPolicy: ProofOfAddressPolicy;
  /**
   * Maker-checker (four-eyes) control over manual decisions: medium/
   * high-band cases need a second reviewer to confirm a proposed
   * approval/rejection (see four-eyes.ts).
   */
  readonly fourEyes: MakerCheckerReview;
  /** Shared-device fingerprint index (hashed fingerprints only). */
  readonly devices: SharedDeviceIndex;
  /**
   * False-positive clearance registry: reviewer dispositions that
   * suppress a cleared namesake hit on later screenings (scoped to
   * person + entry content, expiring; see clearance.ts).
   */
  readonly clearances: ScreeningClearanceRegistry;
  /**
   * Perpetual-KYC registry: event-driven material-change triggers
   * opening scoped re-reviews between periodic refreshes
   * (see perpetual.ts).
   */
  readonly perpetualReviews: PerpetualReviewRegistry;
  /**
   * Resolved country/jurisdiction risk table; null when unconfigured,
   * in which case geography contributes no signal (backward compat).
   */
  readonly countryRiskTable: CountryRiskTable | null;
  /**
   * Resolved CDD tiering policy; null when unconfigured, in which
   * case no tier is determined and no EDD gate applies.
   */
  readonly cddPolicy: CddPolicy | null;
  /**
   * Data-retention / legal-hold / erasure registry sharing this
   * engine's audit chain (see retention.ts). Records are registered
   * by the caller; the engine does not copy applicant PII into it.
   */
  readonly retention: DataRetentionRegistry;
  /**
   * Consent / lawful-basis registry sharing this engine's audit
   * chain (see consent.ts). Callers capture per purpose and gate
   * screening/monitoring entry points with requirePurpose.
   */
  readonly consent: ConsentRegistry;
  /**
   * Adverse-action notice / appeal registry sharing this engine's
   * audit chain and case store (see adverse-action.ts). Notices are
   * issued from recorded case risk reasons; appeal registration
   * moves the case to APPEAL_OPEN and freezes automatic closure.
   */
  readonly adverseActions: AdverseActionRegistry;
  private readonly adverseMediaThreshold: number;
  private decisionVersions = new Map<string, number>();
  private refreshedCaseCount = 0;
  private escalatedCaseCount = 0;
  private riskMigrations = new Map<string, number>();

  constructor(
    private readonly watchlist: Watchlist,
    private readonly webhookSecret: string,
    opts: {
      reviewSlaMs?: number;
      duplicates?: DuplicateIndexOptions;
      /** Risk-tiered validity windows; partial merges over the defaults. */
      refreshPolicy?: Partial<RefreshPolicy>;
      /** Transaction-monitoring thresholds; partial merges over sample defaults. */
      txMonitoring?: TxMonitoringPolicyInput;
      /** Minimum-age / expiry-warning policy; partial merges over defaults. */
      ageGatePolicy?: AgeGatePolicyInput;
      /** Adverse-media entries from the caller's media feed. */
      adverseMedia?: AdverseMediaEntry[];
      /** Adverse-media name-match threshold in [0,1]; default 0.85. */
      adverseMediaThreshold?: number;
      /** Proof-of-address recency / accepted types; partial merges. */
      proofOfAddressPolicy?: ProofOfAddressPolicyInput;
      /** Maker-checker bands/decisions/proposal TTL; partial merges. */
      fourEyesPolicy?: FourEyesPolicyInput;
      /** Shared-device pepper / velocity / retention options. */
      device?: SharedDeviceOptions;
      /** False-positive clearance default lifetime in days (default 180). */
      clearance?: { defaultTtlDays?: number };
      /** Perpetual-KYC trigger scope/severity/SLA policy; partial merges. */
      perpetualPolicy?: PerpetualPolicyInput;
      /**
       * Caller-supplied country/jurisdiction risk table (version +
       * country tiers). Omit for no country-risk scoring.
       */
      countryRisk?: CountryRiskTableInput;
      /**
       * Risk-based CDD tiering policy (thresholds + version). Omit
       * for no CDD tiering / EDD gate (backward compat).
       */
      cddPolicy?: CddPolicyInput;
      /**
       * Caller-injected data-retention schedule (version + per-class
       * periods); partial merges over sample defaults, malformed
       * schedules throw at construction (fail-closed).
       */
      retention?: RetentionScheduleInput;
      /**
       * Caller-injected consent policy (purpose lawful bases, notice
       * versions, validity windows); partial merges over sample
       * defaults, malformed policies throw at construction.
       */
      consent?: ConsentPolicyInput;
      /**
       * Caller-injected adverse-action policy (reason templates,
       * max reasons shown, appeal window days); partial merges over
       * sample defaults, malformed policies throw at construction.
       */
      adverseAction?: AdverseActionPolicyInput;
    } = {},
  ) {
    this.proofOfAddressPolicy = resolveProofOfAddressPolicy(opts.proofOfAddressPolicy);
    this.adverseMedia = new AdverseMediaIndex(opts.adverseMedia ?? []);
    this.adverseMediaThreshold = opts.adverseMediaThreshold ?? 0.85;
    this.ageGatePolicy = resolveAgeGatePolicy(opts.ageGatePolicy);
    this.cases = new CaseStore(this.audit, opts.reviewSlaMs, opts.refreshPolicy);
    this.duplicates = new DuplicateIndex(opts.duplicates);
    this.txMonitor = new TransactionMonitor(this.cases, this.audit, opts.txMonitoring);
    this.fourEyes = new MakerCheckerReview(this.cases, this.audit, opts.fourEyesPolicy);
    this.devices = new SharedDeviceIndex(opts.device);
    this.clearances = new ScreeningClearanceRegistry({
      defaultTtlDays: opts.clearance?.defaultTtlDays,
      audit: this.audit,
    });
    this.perpetualReviews = new PerpetualReviewRegistry({
      policy: opts.perpetualPolicy,
      audit: this.audit,
    });
    this.countryRiskTable = opts.countryRisk
      ? resolveCountryRiskTable(opts.countryRisk)
      : null;
    this.cddPolicy = opts.cddPolicy ? resolveCddPolicy(opts.cddPolicy) : null;
    this.retention = new DataRetentionRegistry({
      schedule: opts.retention,
      audit: this.audit,
    });
    this.consent = new ConsentRegistry({
      policy: opts.consent,
      audit: this.audit,
    });
    this.adverseActions = new AdverseActionRegistry({
      policy: opts.adverseAction,
      audit: this.audit,
      cases: this.cases,
    });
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

  /**
   * Reviewer confirms a case's device is a legitimate shared household:
   * SHARED_DEVICE stops firing for that device (rejected-identity
   * linkage and device velocity still count). Written to the audit log.
   */
  markSharedDeviceHousehold(caseId: string, reviewer: string, now = new Date()): boolean {
    const resolved = this.devices.resolveCase(caseId);
    if (resolved) {
      this.audit.append(caseId, "device_shared_resolved", { reviewer }, now);
    }
    return resolved;
  }

  /**
   * Reviewer dispositions a screening hit as a false positive (e.g. a
   * namesake): the clearance is registered against this case's hashed
   * identity and the entry's current content, the hit leaves the
   * case's recorded hit set, and later screenings of the same person
   * suppress exactly this entry until the clearance expires or the
   * entry content changes. Refused (fail closed) when the case has no
   * such recorded hit, the entry is not on the current list, or the
   * case has no identity record to scope the clearance to.
   */
  clearScreeningHit(
    caseId: string,
    entryId: string,
    reviewer: string,
    reasonCode: ClearanceReasonCode,
    opts: { ttlDays?: number; now?: Date } = {},
  ): ScreeningClearance {
    const now = opts.now ?? new Date();
    const c = this.cases.get(caseId);
    if (!c.screeningHitEntryIds.includes(entryId)) {
      throw new Error(
        `case ${caseId} has no recorded screening hit ${entryId}; clearance refused`,
      );
    }
    const entry = this.watchlist.snapshotEntries().find((e) => e.id === entryId);
    if (!entry) {
      throw new Error(`watchlist entry ${entryId} is not on the current list; clearance refused`);
    }
    const personKey = this.duplicates.snapshot().find((r) => r.caseId === caseId)?.personKey;
    if (!personKey) {
      throw new Error(`case ${caseId} has no identity record; clearance refused`);
    }
    const record = this.clearances.clearHit({
      caseId,
      personKey,
      entry,
      listVersion: this.watchlist.version,
      reviewer,
      reasonCode,
      ttlDays: opts.ttlDays,
      now,
    });
    this.cases.recordScreening(caseId, {
      screenedName: c.screenedName ?? c.applicantName,
      hitEntryIds: c.screeningHitEntryIds.filter((id) => id !== entryId),
      listVersion: c.screeningListVersion ?? this.watchlist.version,
      clearedHitEntryIds: [...new Set([...c.clearedHitEntryIds, entryId])],
    });
    return record;
  }

  /**
   * Export a hash-sealed suspicious-activity evidence bundle for one
   * case: case state and risk reasons, screening hits with the list
   * version, transaction-monitoring alerts and dispositions,
   * maker-checker proposals, clearances, and the case's audit slice
   * with its chain-verification result. A case with no
   * confirmed-suspicious disposition exports marked `preliminary`.
   * The export itself is audited (exporter, status, seal digest), so
   * a later export's audit slice includes this one. Unknown case or
   * an unnamed exporter fails closed. See evidence.ts for the
   * redaction discipline and honest boundaries.
   */
  exportEvidenceBundle(
    caseId: string,
    opts: { exportedBy: string; now?: Date },
  ): EvidenceBundle {
    const kycCase = this.cases.get(caseId);
    const now = opts.now ?? new Date();
    const identity = this.duplicates
      .snapshot()
      .find((r) => r.caseId === caseId);
    const bundle = buildEvidenceBundle({
      kycCase,
      watchlistEntries: this.watchlist.snapshotEntries(),
      currentListVersion: this.watchlist.version,
      alerts: this.txMonitor.alertsForCase(caseId),
      proposals: this.fourEyes.proposalsFor(caseId),
      clearances: this.clearances.clearancesFor(caseId),
      identity: identity
        ? { documentFingerprint: identity.documentFingerprint, personKey: identity.personKey }
        : null,
      auditEntries: this.audit.forCase(caseId),
      auditChainValid: this.audit.verifyChain(),
      exportedBy: opts.exportedBy,
      exportedAt: now,
    });
    this.audit.append(
      caseId,
      "evidence_bundle_exported",
      { exportedBy: bundle.exportedBy, status: bundle.status, sealDigest: bundle.seal.digest },
      now,
    );
    return bundle;
  }

  /**
   * Issue the customer-facing adverse-action notice for a decided
   * case from its recorded risk reasons. Internal signal detail on
   * the case (screening hit entry ids, device hash prefix) is handed
   * to the registry as internalSignals and dropped there — it never
   * enters the notice. Fails closed when the case has no recorded
   * risk assessment to explain, and an "approve" decision is refused
   * by name in the registry.
   */
  issueAdverseActionNotice(
    caseId: string,
    decision: AdverseDecisionType | "approve",
    now = new Date(),
  ): AdverseActionNotice {
    const c = this.cases.get(caseId);
    if (!c.risk || c.risk.reasons.length === 0) {
      throw new AdverseActionError(
        "ADVERSE_ACTION_INVALID_INPUT",
        `case ${caseId} has no recorded risk reasons; adverse-action notice refused`,
      );
    }
    return this.adverseActions.issueNotice(
      {
        caseId,
        decision,
        reasons: c.risk.reasons,
        internalSignals: {
          screeningHitEntryIds: c.screeningHitEntryIds,
          screeningListVersion: c.screeningListVersion,
          deviceHashPrefix: c.device?.deviceHashPrefix ?? null,
          riskScore: c.risk.score,
          riskBand: c.risk.band,
        },
      },
      now,
    );
  }

  /** False-positive clearance book: active / expired / expiring soon. */
  clearanceReport(now = new Date(), expiringWithinDays = 30): ClearanceReport {
    return this.clearances.report(now, expiringWithinDays);
  }

  /**
   * Ingest one post-onboarding transaction into transaction
   * monitoring. Rule hits open (or merge into) alert review cases in
   * the shared case store / audit chain. Malformed input fails closed.
   */
  ingestTransaction(input: TransactionEventInput): TxIngestResult {
    return this.txMonitor.ingest(input);
  }

  /** Dispose an open transaction-monitoring alert with a reason code (audited). */
  disposeTxAlert(
    alertId: string,
    outcome: AlertDispositionOutcome,
    reasonCode: AlertDispositionReason,
    reviewer: string,
    now = new Date(),
  ): TxAlert {
    return this.txMonitor.disposeAlert(alertId, outcome, reasonCode, reviewer, now);
  }

  /** Transaction-monitoring book: per-rule hits, disposition rate, mean disposition time. */
  txMonitoringReport(now = new Date()): TxMonitoringReport {
    return this.txMonitor.report(now);
  }

  /**
   * Periodic re-KYC scheduler tick (caller-advanced logical clock).
   * Every APPROVED case whose risk-tiered validity has run out
   * (now >= refreshDueAt; the due instant itself triggers) moves to
   * REFRESH_DUE with an audit entry and a signed kyc.refresh_due
   * webhook whose idempotency key folds in the due instant. Ticking
   * again never re-fires for a case already due.
   */
  tickRefresh(now = new Date()): RefreshTickReport {
    const due = this.cases
      .all()
      .filter(
        (c) =>
          c.state === "APPROVED" &&
          c.refreshDueAt !== null &&
          now.getTime() >= c.refreshDueAt.getTime(),
      )
      .sort(
        (a, b) =>
          (a.refreshDueAt?.getTime() ?? 0) - (b.refreshDueAt?.getTime() ?? 0) ||
          a.id.localeCompare(b.id, undefined, { numeric: true }),
      );
    const webhooks: SignedWebhook[] = [];
    for (const c of due) {
      const refreshDueAt = c.refreshDueAt!.toISOString();
      this.cases.transition(c.id, "REFRESH_DUE", {
        reason: `periodic re-KYC: ${c.verifiedRiskBand ?? "low"}-risk validity expired at ${refreshDueAt}`,
        now,
      });
      this.duplicates.updateState(c.id, "REFRESH_DUE");
      this.audit.append(
        c.id,
        "refresh_due",
        {
          verifiedAt: c.verifiedAt?.toISOString() ?? null,
          refreshDueAt,
          riskBand: c.verifiedRiskBand,
        },
        now,
      );
      webhooks.push(
        this.emitDecision(c.id, "kyc.refresh_due", c.verifiedRiskBand ?? "low", ["REFRESH_DUE"], now, {
          refreshDueAt,
        }),
      );
    }
    return {
      now: now.toISOString(),
      newlyDueCaseIds: due.map((c) => c.id),
      webhooks,
      report: this.refreshReport(now),
    };
  }

  /**
   * Named verdict for dependent parties: is this case's verification
   * still current? An approved case at/past its due instant is STALE
   * even before the scheduler tick runs — never silently valid.
   */
  verificationStatus(caseId: string, now = new Date()): VerificationStatus {
    const c = this.cases.get(caseId);
    const overdueMs =
      c.refreshDueAt !== null ? Math.max(0, now.getTime() - c.refreshDueAt.getTime()) : 0;
    const pastDue = c.refreshDueAt !== null && now.getTime() >= c.refreshDueAt.getTime();
    let status: VerificationStatus["status"];
    if (c.state === "APPROVED") status = pastDue ? "STALE" : "VALID";
    else if (c.state === "REFRESH_DUE") status = "STALE";
    else if (c.state === "REVIEW_REQUIRED") status = "REVIEW_REQUIRED";
    else status = "NOT_VERIFIED";
    const openReviews = this.perpetualReviews.openForCase(caseId);
    const earliestSla =
      openReviews.length === 0
        ? null
        : openReviews.map((r) => r.slaDueAt).sort()[0];
    const nextReviewDueAt =
      c.refreshDueAt !== null && earliestSla !== null
        ? c.refreshDueAt.toISOString() < earliestSla
          ? c.refreshDueAt.toISOString()
          : earliestSla
        : (c.refreshDueAt?.toISOString() ?? earliestSla);
    return {
      caseId,
      status,
      state: c.state,
      riskBand: c.verifiedRiskBand,
      verifiedAt: c.verifiedAt?.toISOString() ?? null,
      refreshDueAt: c.refreshDueAt?.toISOString() ?? null,
      overdueMs,
      openPerpetualReviewCount: openReviews.length,
      earliestPerpetualSlaDueAt: earliestSla,
      nextReviewDueAt,
    };
  }

  /**
   * Gate for dependent parties (e.g. UBO linkage, account actions):
   * returns the status when VALID, throws StaleVerificationError when
   * the validity window has run out, and a plain Error naming the
   * state when the case was never (or is no longer) verified.
   */
  assertVerificationCurrent(caseId: string, now = new Date()): VerificationStatus {
    const status = this.verificationStatus(caseId, now);
    if (status.status === "VALID") return status;
    if (status.status === "STALE") throw new StaleVerificationError(caseId, status.refreshDueAt);
    throw new Error(
      `case ${caseId} is not currently verified (state ${status.state}, status ${status.status})`,
    );
  }

  /** Refresh book: due / overdue / stale counts plus lifetime refresh outcomes. */
  refreshReport(now = new Date()): RefreshReport {
    const dueCases = this.cases.all().filter((c) => c.state === "REFRESH_DUE");
    const overdueCases = this.cases
      .all()
      .filter(
        (c) =>
          (c.state === "REFRESH_DUE" || c.state === "APPROVED") &&
          c.refreshDueAt !== null &&
          now.getTime() > c.refreshDueAt.getTime(),
      );
    const staleCaseCount = this.cases
      .all()
      .filter((c) => this.verificationStatus(c.id, now).status === "STALE").length;
    return {
      asOf: now.toISOString(),
      dueCaseCount: dueCases.length,
      dueCaseIds: dueCases.map((c) => c.id),
      overdueCaseCount: overdueCases.length,
      overdueCaseIds: overdueCases.map((c) => c.id),
      staleCaseCount,
      refreshedCaseCount: this.refreshedCaseCount,
      escalatedCaseCount: this.escalatedCaseCount,
      riskMigrations: Object.fromEntries(this.riskMigrations),
    };
  }

  /**
   * Perpetual KYC: register a material-change trigger event against
   * a case. On an APPROVED case a targeted trigger opens a scoped
   * re-review (REVIEW_REQUIRED) and a full-scope trigger demands
   * re-verification (REFRESH_DUE, the refreshCase path) immediately,
   * without waiting for the periodic refresh date, which stays on
   * the case untouched. A case already under review keeps its state
   * (a full-scope trigger escalates REVIEW_REQUIRED to REFRESH_DUE).
   * Repeat same-type events merge into the open review and a
   * redelivered eventId is a named duplicate; neither moves the
   * case nor re-fires the webhook. Cases that were never approved
   * (or alert cases) fail closed: there is no verification to
   * re-review.
   */
  ingestPerpetualTrigger(
    caseId: string,
    event: PerpetualTriggerEvent,
    now = new Date(),
  ): PerpetualTriggerOutcome {
    const c = this.cases.get(caseId);
    // A redelivery is answered from the registry even if the case
    // has since moved on; it must never reopen anything.
    const isRedelivery =
      event?.eventId !== undefined &&
      this.perpetualReviews.findByEventId(caseId, event.eventId) !== null;
    if (!isRedelivery) {
      const reviewable: CaseState[] = ["APPROVED", "REVIEW_REQUIRED", "REFRESH_DUE", "MANUAL_REVIEW"];
      if (c.kind === "alert" || !reviewable.includes(c.state)) {
        throw new PerpetualTriggerError(
          "CASE_NOT_REVIEWABLE",
          `case ${caseId} is ${c.state} (${c.kind}); perpetual-KYC triggers apply only to approved cases under or awaiting review`,
        );
      }
    }
    const { review, merged, duplicate } = this.perpetualReviews.ingest(caseId, event, now);
    if (merged || duplicate) {
      return { review, merged, duplicate, caseState: c.state, webhook: null };
    }
    if (c.state === "APPROVED") {
      const to = review.scope === "full" ? "REFRESH_DUE" : "REVIEW_REQUIRED";
      this.cases.transition(caseId, to, {
        reason: `perpetual KYC: ${review.triggerType} trigger (${review.scope} review ${review.id}, SLA due ${review.slaDueAt})`,
        now,
      });
      this.duplicates.updateState(caseId, to);
    } else if (c.state === "REVIEW_REQUIRED" && review.scope === "full") {
      this.cases.transition(caseId, "REFRESH_DUE", {
        reason: `perpetual KYC: full-scope ${review.triggerType} trigger (${review.id}) escalates scoped review to re-verification`,
        now,
      });
      this.duplicates.updateState(caseId, "REFRESH_DUE");
    }
    const webhook = this.emitDecision(
      caseId,
      "kyc.perpetual_review_opened",
      c.verifiedRiskBand ?? c.risk?.band ?? "low",
      [`PERPETUAL_TRIGGER_${review.triggerType.toUpperCase().replaceAll("-", "_")}`],
      now,
      { perpetualReview: review },
    );
    return { review, merged, duplicate, caseState: c.state, webhook };
  }

  /**
   * Disposition an open perpetual-KYC review. Cleared with no other
   * open review restores an APPROVED verification (original
   * periodic window preserved) — unless that window already ran
   * out, in which case the case goes REFRESH_DUE instead of being
   * waved back to valid. Clearing a full-scope review never waives
   * the re-verification it demanded: a REFRESH_DUE case stays due
   * until refreshCase renews it. Escalated routes to MANUAL_REVIEW.
   */
  resolvePerpetualReview(
    reviewId: string,
    input: { outcome: "cleared" | "escalated"; reviewer: string; reason: string },
    now = new Date(),
  ): PerpetualDispositionOutcome {
    const before = this.perpetualReviews.get(reviewId);
    const c = this.cases.get(before.caseId);
    const review = this.perpetualReviews.resolve(reviewId, input, now);
    const remaining = this.perpetualReviews.openForCase(c.id);
    if (input.outcome === "escalated") {
      if (c.state === "REVIEW_REQUIRED" || c.state === "REFRESH_DUE") {
        this.cases.transition(c.id, "MANUAL_REVIEW", {
          reason: `perpetual KYC: ${review.triggerType} review ${review.id} escalated by ${input.reviewer}`,
          now,
        });
        this.duplicates.updateState(c.id, "MANUAL_REVIEW");
      } else if (c.state === "APPROVED") {
        this.cases.transition(c.id, "REVIEW_REQUIRED", {
          reason: `perpetual KYC: ${review.triggerType} review ${review.id} escalated by ${input.reviewer}`,
          now,
        });
        this.duplicates.updateState(c.id, "REVIEW_REQUIRED");
      }
    } else if (remaining.length === 0 && c.state === "REVIEW_REQUIRED") {
      const periodicDue = c.refreshDueAt !== null && now.getTime() >= c.refreshDueAt.getTime();
      const to = periodicDue ? "REFRESH_DUE" : "APPROVED";
      this.cases.transition(c.id, to, {
        reason: periodicDue
          ? `perpetual KYC: review ${review.id} cleared by ${input.reviewer}, but periodic validity already ran out`
          : `perpetual KYC: review ${review.id} cleared by ${input.reviewer}; verification restored`,
        now,
      });
      this.duplicates.updateState(c.id, to);
    }
    const webhook = this.emitDecision(
      c.id,
      "kyc.perpetual_review_resolved",
      c.verifiedRiskBand ?? c.risk?.band ?? "low",
      [
        `PERPETUAL_TRIGGER_${review.triggerType.toUpperCase().replaceAll("-", "_")}`,
        `PERPETUAL_REVIEW_${input.outcome.toUpperCase()}`,
      ],
      now,
      { perpetualReview: review },
    );
    return {
      review,
      caseState: c.state,
      remainingOpenCount: remaining.length,
      refreshStillRequired: c.state === "REFRESH_DUE",
      webhook,
    };
  }

  /** Perpetual-KYC book: open/overdue reviews by type and scope. */
  perpetualReport(now = new Date()): PerpetualReport {
    return this.perpetualReviews.report(now);
  }

  /**
   * Supply missing enhanced-due-diligence evidence for a case parked
   * by the EDD gate. The tier is recomputed from the original score,
   * hard signals, and policy (evidence cannot re-tier the case).
   * When the gate is satisfied and the case is low band, review
   * resumes automatically to APPROVED with a signed webhook; a
   * medium-band case stays in manual review for a reviewer, now
   * approvable through the four-eyes paths.
   */
  submitEddEvidence(
    caseId: string,
    evidence: CddEvidence,
    now = new Date(),
  ): EddEvidenceOutcome {
    const c = this.cases.get(caseId);
    if (!c.cdd) {
      throw new Error(
        `case ${caseId} has no CDD assessment; submitEddEvidence applies only when a CDD policy is configured`,
      );
    }
    if (c.cdd.tier !== "enhanced") {
      throw new Error(
        `case ${caseId} is ${c.cdd.tier} CDD, not enhanced; no EDD gate applies`,
      );
    }
    if (c.state !== "MANUAL_REVIEW") {
      throw new Error(
        `case ${caseId} is ${c.state}, not MANUAL_REVIEW; EDD evidence is accepted only while the case awaits review`,
      );
    }
    const updated = withCddEvidence(c.cdd, evidence);
    this.cases.recordCdd(caseId, updated);
    this.audit.append(
      caseId,
      "edd_evidence_submitted",
      {
        tier: updated.tier,
        gateStatus: updated.gateStatus,
        missingEvidence: updated.missingEvidence,
        seniorApprovalBy: updated.evidence.seniorApprovalBy,
      },
      now,
    );
    const gateSatisfied = !updated.approvalBlocked;
    let webhook: SignedWebhook | null = null;
    if (gateSatisfied && c.risk?.band === "low") {
      this.cases.transition(caseId, "APPROVED", {
        reason: "auto: EDD evidence satisfied, low risk review resumed",
        now,
      });
      this.duplicates.updateState(caseId, "APPROVED");
      this.devices.updateState(caseId, "APPROVED");
      webhook = this.emitDecision(
        caseId,
        "kyc.approved",
        c.risk.band,
        [...c.risk.reasons.map((r) => r.code), ...updated.reasonCodes, updated.gateStatus],
        now,
        { cdd: updated },
      );
    }
    return { cdd: updated, caseState: this.cases.get(caseId).state, gateSatisfied, webhook };
  }

  /**
   * Decision routing shared by onboarding and refresh. Onboarding:
   * low approves, medium reviews, high rejects. Refresh never
   * auto-rejects an existing customer and never auto-renews above
   * low: medium/high at refresh (escalated or not) goes to manual
   * review, where a reviewer approval grants the new tier's window.
   */
  private decide(
    caseId: string,
    risk: RiskAssessment,
    now: Date,
    opts: {
      refresh: boolean;
      label: string;
      hardRejectReason?: string;
      /** Enhanced CDD with EDD evidence missing: never auto-approve. */
      eddBlockedReason?: string;
    },
  ): DecisionEvent {
    // A prohibited jurisdiction is a hard gate, not a risk band: it
    // rejects outright on onboarding and at refresh alike, never
    // routing to manual review as if a reviewer could approve it.
    if (opts.hardRejectReason) {
      this.cases.transition(caseId, "REJECTED", { reason: opts.hardRejectReason, now });
      return "kyc.rejected";
    }
    if (opts.eddBlockedReason && risk.band !== "high") {
      // EDD gate: the case parks in manual review under the named
      // EDD_EVIDENCE_REQUIRED status until submitEddEvidence()
      // satisfies the gate; a reviewer cannot approve around it
      // (four-eyes paths enforce the same gate).
      this.cases.transition(caseId, "MANUAL_REVIEW", {
        reason: opts.eddBlockedReason,
        now,
      });
      return "kyc.review_required";
    }
    if (risk.band === "low") {
      this.cases.transition(caseId, "APPROVED", { reason: `auto: low ${opts.label}risk`, now });
      return "kyc.approved";
    }
    if (risk.band === "medium" || opts.refresh) {
      this.cases.transition(caseId, "MANUAL_REVIEW", {
        reason: `auto: ${risk.band} ${opts.label}risk${opts.refresh ? " at re-KYC refresh" : ""}`,
        now,
      });
      return "kyc.review_required";
    }
    this.cases.transition(caseId, "REJECTED", { reason: `auto: high ${opts.label}risk`, now });
    return "kyc.rejected";
  }

  /** Bookkeeping + audit for a completed refresh re-verification. */
  private completeRefresh(
    caseId: string,
    previousBand: RiskBand,
    risk: RiskAssessment,
    now: Date,
  ): RefreshOutcomeInfo {
    const c = this.cases.get(caseId);
    const escalated = riskBandRank(risk.band) > riskBandRank(previousBand);
    const renewed = c.state === "APPROVED";
    if (renewed) this.refreshedCaseCount++;
    if (escalated) this.escalatedCaseCount++;
    if (risk.band !== previousBand) {
      const key = `${previousBand}->${risk.band}`;
      this.riskMigrations.set(key, (this.riskMigrations.get(key) ?? 0) + 1);
    }
    if (renewed) {
      // The re-verification a full-scope perpetual trigger demanded
      // has happened; close those reviews as superseded. A targeted
      // review still open afterwards reopens the case for its
      // single-issue disposition instead of riding the renewal.
      this.perpetualReviews.closeSupersededByRefresh(caseId, now);
      if (this.perpetualReviews.openForCase(caseId).length > 0 && c.state === "APPROVED") {
        this.cases.transition(caseId, "REVIEW_REQUIRED", {
          reason: "perpetual-KYC targeted review still open after refresh renewal",
          now,
        });
        this.duplicates.updateState(caseId, "REVIEW_REQUIRED");
      }
    }
    this.audit.append(
      caseId,
      "refresh_completed",
      {
        previousBand,
        newBand: risk.band,
        escalated,
        renewed,
        verifiedAt: c.verifiedAt?.toISOString() ?? null,
        refreshDueAt: c.refreshDueAt?.toISOString() ?? null,
      },
      now,
    );
    return { previousBand, newBand: risk.band, escalated, renewed };
  }

  private requireRefreshDue(caseId: string, kind: "individual" | "business"): RiskBand {
    const c = this.cases.get(caseId);
    if (c.kind !== kind) {
      throw new Error(`case ${caseId} is a ${c.kind} case, not ${kind}; use the matching refresh path`);
    }
    if (c.state !== "REFRESH_DUE") {
      throw new Error(
        `case ${caseId} is ${c.state}, not REFRESH_DUE; refresh runs only once validity has run out (tickRefresh)`,
      );
    }
    return c.verifiedRiskBand ?? c.risk?.band ?? "low";
  }

  private emitDecision(
    caseId: string,
    event: DecisionEvent,
    riskBand: string,
    reasonCodes: string[],
    now: Date,
    opts: {
      listVersion?: string;
      refreshDueAt?: string;
      perpetualReview?: PerpetualReview;
      cdd?: CddAssessment | null;
    } = {},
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
      ...(opts.listVersion ? { listVersion: opts.listVersion } : {}),
      ...(opts.refreshDueAt ? { refreshDueAt: opts.refreshDueAt } : {}),
      ...(opts.perpetualReview
        ? {
            perpetualReviewId: opts.perpetualReview.id,
            perpetualTriggerType: opts.perpetualReview.triggerType,
            perpetualScope: opts.perpetualReview.scope,
            perpetualSlaDueAt: opts.perpetualReview.slaDueAt,
          }
        : {}),
      ...(opts.cdd
        ? { cddTier: opts.cdd.tier, cddGateStatus: opts.cdd.gateStatus }
        : {}),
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
      .filter(
        (c) =>
          c.kind !== "alert" &&
          (c.state === "APPROVED" || c.state === "REVIEW_REQUIRED" || c.state === "REFRESH_DUE"),
      );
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

    // False-positive clearances apply to re-screening too: a cleared
    // namesake hit whose entry content is unchanged under the new
    // version is suppressed (named on the result, never reopening the
    // case); a changed entry or a new entry still counts.
    const nextEntriesById = new Map(next.entries.map((e) => [e.id, e]));
    const personKeyByCase = new Map(
      this.duplicates.snapshot().map((r) => [r.caseId, r.personKey]),
    );
    for (const result of results) {
      const personKey = personKeyByCase.get(result.caseId);
      if (!personKey || result.resultingHitEntryIds.length === 0) continue;
      const hits = result.resultingHitEntryIds.map((entryId) => {
        const deltaHit = result.deltaHits.find((h) => h.entryId === entryId);
        return (
          deltaHit ?? {
            entryId,
            matchedName: nextEntriesById.get(entryId)?.name ?? entryId,
            category: nextEntriesById.get(entryId)?.category ?? "sanctions",
            score: 0,
            matchedTokens: [],
            editDistance: 0,
          }
        );
      });
      const partitioned = this.clearances.partition(personKey, hits, nextEntriesById, now);
      if (partitioned.suppressedHits.length === 0) continue;
      const suppressedIds = partitioned.suppressedHits.map((s) => s.hit.entryId);
      result.suppressedHitEntryIds = suppressedIds;
      result.resultingHitEntryIds = result.resultingHitEntryIds.filter(
        (id) => !suppressedIds.includes(id),
      );
      result.newHitEntryIds = result.newHitEntryIds.filter((id) => !suppressedIds.includes(id));
    }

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
          suppressedHitEntryIds: result.suppressedHitEntryIds ?? [],
        },
        now,
      );
      if (
        result.newHitEntryIds.length > 0 &&
        (wasApproved || c.state === "REVIEW_REQUIRED" || c.state === "REFRESH_DUE")
      ) {
        if (wasApproved || c.state === "REFRESH_DUE") {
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
            { listVersion: next.version },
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
      suppressedHitCaseCount: results.filter((r) => (r.suppressedHitEntryIds?.length ?? 0) > 0)
        .length,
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
    const openPerpetual = this.perpetualReviews.openForCase(caseId);
    if (openPerpetual.length > 0) {
      throw new Error(
        `case ${caseId} has open perpetual-KYC reviews (${openPerpetual.map((r) => r.id).join(", ")}); restore refused until they are dispositioned`,
      );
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
    return this.emitDecision(caseId, "kyc.approved", "low", [], now, { listVersion: this.watchlist.version });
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
    const prepared = this.prepareBusiness(input, now);
    const kycCase = this.cases.create(input.companyName, now, "business");
    return this.runBusinessVerification(kycCase, input, prepared, now, null);
  }

  /**
   * Periodic KYB refresh: re-run the full business verification on a
   * REFRESH_DUE business case (same case id, continuous audit chain).
   * Input validation and ownership aggregation fail closed before the
   * case is touched, so a malformed refresh submission leaves it
   * REFRESH_DUE. A low-risk pass renews validity; medium/high routes
   * to manual review (escalation flagged when the band rose) — an
   * existing business customer is never auto-rejected at refresh.
   * UBOs whose individual KYC is stale count as unverified.
   */
  refreshBusinessCase(
    caseId: string,
    input: BusinessApplicationInput,
    now = new Date(),
  ): BusinessVerificationOutcome {
    const previousBand = this.requireRefreshDue(caseId, "business");
    const prepared = this.prepareBusiness(input, now);
    const c = this.cases.get(caseId);
    this.audit.append(
      caseId,
      "refresh_started",
      {
        previousBand,
        verifiedAt: c.verifiedAt?.toISOString() ?? null,
        refreshDueAt: c.refreshDueAt?.toISOString() ?? null,
      },
      now,
    );
    return this.runBusinessVerification(c, input, prepared, now, previousBand);
  }

  private prepareBusiness(input: BusinessApplicationInput, now: Date) {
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
            // A stale (past-due) individual verification does not
            // verify a UBO, even before the refresh tick has run.
            verified =
              this.verificationStatus(linked.id, now).status === "VALID" &&
              normalizeName(linked.applicantName) === normalizeName(owner.name);
          }
        }
        return { ...owner, kycState, verified };
      });

    return { registrationNumberValid, ageDays, owners, ubos };
  }

  private runBusinessVerification(
    kycCase: KycCase,
    input: BusinessApplicationInput,
    prepared: ReturnType<KycEngine["prepareBusiness"]>,
    now: Date,
    previousBand: RiskBand | null,
  ): BusinessVerificationOutcome {
    const { registrationNumberValid, ageDays, owners, ubos } = prepared;
    kycCase.applicantName = input.companyName;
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

    const event = this.decide(kycCase.id, risk, now, {
      refresh: previousBand !== null,
      label: "KYB ",
    });

    const webhook = this.emitDecision(kycCase.id, event, risk.band, risk.reasons.map((r) => r.code), now, {
      listVersion: this.watchlist.version,
    });
    const refresh =
      previousBand !== null ? this.completeRefresh(kycCase.id, previousBand, risk, now) : undefined;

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
      ...(refresh ? { refresh } : {}),
    };
  }

  verify(input: ApplicantInput, now = new Date()): VerificationOutcome {
    const kycCase = this.cases.create(input.declaredName, now);
    return this.runVerification(kycCase, input, now, null);
  }

  /**
   * Periodic re-KYC refresh: re-run the full verification flow
   * (document checks, screening, duplicate/velocity, risk scoring) on
   * a REFRESH_DUE case — same case id, continuous audit chain, and
   * the case's own prior record excluded from duplicate detection so
   * a customer is never flagged as a duplicate of themselves. A
   * low-risk pass renews validity at the new band's tier; medium/high
   * routes to manual review (escalation flagged when the band rose
   * above the expiring window's band) and the old window stays stale
   * until a reviewer approves.
   */
  refreshCase(caseId: string, input: ApplicantInput, now = new Date()): VerificationOutcome {
    const previousBand = this.requireRefreshDue(caseId, "individual");
    const c = this.cases.get(caseId);
    this.audit.append(
      caseId,
      "refresh_started",
      {
        previousBand,
        verifiedAt: c.verifiedAt?.toISOString() ?? null,
        refreshDueAt: c.refreshDueAt?.toISOString() ?? null,
      },
      now,
    );
    return this.runVerification(c, input, now, previousBand);
  }

  private runVerification(
    kycCase: KycCase,
    input: ApplicantInput,
    now: Date,
    previousBand: RiskBand | null,
  ): VerificationOutcome {
    kycCase.applicantName = input.declaredName;
    this.cases.transition(kycCase.id, "DOCUMENT_CHECK", { now });

    const mrz = parseTd3Mrz(input.mrzLine1, input.mrzLine2);
    const birthDate = expandMrzDate(mrz.dateOfBirth, "birth", now);
    const eligibility = evaluateMrzEligibility(mrz, {
      now,
      policy: this.ageGatePolicy,
      jurisdiction: input.jurisdiction,
    });
    const expired = eligibility.documentStatus === "expired";
    this.cases.recordEligibility(kycCase.id, eligibility);
    this.audit.append(
      kycCase.id,
      "document_checked",
      {
        documentValid: mrz.valid,
        failedChecks: mrz.checks.filter((c) => !c.ok).map((c) => c.field),
        expired,
        eligibility: {
          eligible: eligibility.eligible,
          ageYears: eligibility.ageYears,
          minimumAgeYears: eligibility.minimumAgeYears,
          jurisdiction: eligibility.jurisdiction,
          minimumAgeSource: eligibility.minimumAgeSource,
          documentStatus: eligibility.documentStatus,
          daysToExpiry: eligibility.daysToExpiry,
          documentValidThrough: eligibility.documentValidThrough,
          reasonCodes: eligibility.reasonCodes,
        },
      },
      now,
    );

    this.cases.transition(kycCase.id, "SCREENING", { now });
    const docName = `${mrz.givenNames} ${mrz.surname}`.trim();
    const dobIso = birthDate.toISOString().slice(0, 10);
    const personKey = this.duplicates.personKey(docName, dobIso);
    const screening = this.watchlist.screen(docName);
    // Reviewer false-positive clearances suppress exactly the cleared
    // (person, entry-content) hits: visible by name, never scored.
    const entriesById = new Map(this.watchlist.snapshotEntries().map((e) => [e.id, e]));
    const partitioned = this.clearances.partition(personKey, screening.hits, entriesById, now);
    const topHit = partitioned.activeHits[0];
    this.audit.append(
      kycCase.id,
      "screening_completed",
      {
        listVersion: screening.listVersion,
        hits: partitioned.activeHits.map((h) => h.entryId),
        suppressedHits: partitioned.suppressedHits.map((s) => ({
          entryId: s.hit.entryId,
          clearanceId: s.clearanceId,
        })),
      },
      now,
    );

    this.cases.recordScreening(kycCase.id, {
      screenedName: docName,
      hitEntryIds: partitioned.activeHits.map((h) => h.entryId),
      listVersion: screening.listVersion,
    });

    // AML surfaces beside the watchlist: categorized adverse-media
    // screening over the injected feed, and source-of-funds consistency
    // when the applicant declared one. Both land on the case, in the
    // audit chain, in risk scoring, and (via reason codes) in the
    // decision webhook.
    const aml: AmlAssessment = {
      adverseMedia: this.adverseMedia.screen(docName, this.adverseMediaThreshold),
      sourceOfFunds: input.sourceOfFunds ? assessSourceOfFunds(input.sourceOfFunds) : null,
    };
    this.cases.recordAml(kycCase.id, aml);
    this.audit.append(
      kycCase.id,
      "aml_screening_completed",
      {
        adverseMediaHits: aml.adverseMedia.hits.map((h) => ({
          entryId: h.entryId,
          category: h.category,
          severity: h.severity,
          points: h.points,
        })),
        adverseMediaPoints: aml.adverseMedia.points,
        sourceOfFunds: aml.sourceOfFunds
          ? {
              category: aml.sourceOfFunds.category,
              consistent: aml.sourceOfFunds.consistent,
              signals: aml.sourceOfFunds.signals.map((s) => s.code),
              amountToIncomeRatio: aml.sourceOfFunds.amountToIncomeRatio,
            }
          : null,
      },
      now,
    );

    // Proof of address: recency, holder-name consistency against the
    // identity document, and country fit against the declared
    // jurisdiction. The verdict lands on the case and in risk scoring;
    // the audit entry carries the verdict, never the street address.
    const proofOfAddress = input.proofOfAddress
      ? assessProofOfAddress(input.proofOfAddress, {
          identityName: docName,
          jurisdiction: input.jurisdiction,
          now,
          policy: this.proofOfAddressPolicy,
        })
      : null;
    if (proofOfAddress) {
      this.cases.recordProofOfAddress(kycCase.id, proofOfAddress);
      this.audit.append(
        kycCase.id,
        "proof_of_address_checked",
        {
          documentType: proofOfAddress.documentType,
          accepted: proofOfAddress.accepted,
          ageDays: proofOfAddress.ageDays,
          maxAgeDays: proofOfAddress.maxAgeDays,
          maxAgeSource: proofOfAddress.maxAgeSource,
          nameSimilarity: proofOfAddress.nameSimilarity,
          country: proofOfAddress.country,
          jurisdiction: proofOfAddress.jurisdiction,
          signals: proofOfAddress.signals.map((s) => s.code),
          points: proofOfAddress.points,
        },
        now,
      );
    }

    // Cross-case duplicate/velocity check. Only fingerprints enter the
    // index; the document number itself is never stored or audited.
    const documentFingerprint = this.duplicates.fingerprint(mrz.issuingState, mrz.documentNumber);
    const duplicates = this.duplicates.check(
      {
        documentFingerprint,
        personKey,
        // Refresh re-verifies the same case; it is not its own duplicate.
        ...(previousBand !== null ? { excludeCaseId: kycCase.id } : {}),
      },
      now,
    );
    if (previousBand !== null) {
      this.duplicates.recordOrUpdate(
        { caseId: kycCase.id, documentFingerprint, personKey, state: "SCREENING" },
        now,
      );
    } else {
      this.duplicates.record(
        { caseId: kycCase.id, documentFingerprint, personKey, state: "SCREENING" },
        now,
      );
    }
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
    // Shared-device check, keyed by the same hashed person key so the
    // same person on their own device never counts as sharing. Only
    // the hash prefix is audited; the raw fingerprint never is.
    let device: DeviceAssessment | null = null;
    if (input.deviceFingerprint !== undefined) {
      device = this.devices.check(
        {
          deviceFingerprint: input.deviceFingerprint,
          personKey,
          ...(previousBand !== null ? { excludeCaseId: kycCase.id } : {}),
        },
        now,
      );
      if (device.usable) {
        const recordInput = {
          caseId: kycCase.id,
          deviceFingerprint: input.deviceFingerprint,
          personKey,
          state: "SCREENING" as const,
        };
        if (previousBand !== null) this.devices.recordOrUpdate(recordInput, now);
        else this.devices.record(recordInput, now);
      }
      this.cases.recordDevice(kycCase.id, device);
      this.audit.append(
        kycCase.id,
        "device_checked",
        {
          usable: device.usable,
          deviceHashPrefix: device.deviceHashPrefix,
          distinctOtherIdentityCount: device.distinctOtherIdentityCount,
          applicationCountInWindow: device.applicationCountInWindow,
          signals: device.signals.map((s) => s.code),
          matchedCaseIds: device.signals.flatMap((s) => s.matchedCaseIds),
          points: device.points,
        },
        now,
      );
    }
    // Country/jurisdiction risk: residence (declared, jurisdiction
    // fallback), nationality and issuing state from the MRZ, scored
    // against the injected table. No table configured = null verdict
    // and zero points, so existing deployments are unchanged.
    const countryRisk = this.countryRiskTable
      ? assessCountryRisk(
          {
            residenceCountry: input.residenceCountry ?? input.jurisdiction,
            nationalityCountry: mrz.nationality,
            issuingCountry: mrz.issuingState,
          },
          this.countryRiskTable,
        )
      : null;
    if (countryRisk) {
      this.cases.recordCountryRisk(kycCase.id, countryRisk);
      this.audit.append(
        kycCase.id,
        "country_risk_checked",
        {
          tableVersion: countryRisk.tableVersion,
          evaluations: countryRisk.evaluations.map((e) => ({
            country: e.country,
            roles: e.roles,
            tier: e.tier,
            chargedRole: e.chargedRole,
            rawPoints: e.rawPoints,
            points: e.points,
          })),
          signals: countryRisk.signals.map((s) => s.code),
          rawPoints: countryRisk.rawPoints,
          points: countryRisk.points,
          capped: countryRisk.capped,
          hardReject: countryRisk.hardReject,
          prohibitedCountries: countryRisk.prohibitedCountries,
          unknownCountries: countryRisk.unknownCountries,
        },
        now,
      );
    }
    const hasSignal = (code: string) => duplicates.signals.some((s) => s.code === code);

    const risk = assessRisk({
      documentValid: mrz.valid,
      documentExpired: expired,
      daysToExpiry: eligibility.daysToExpiry,
      expiringSoonDays: this.ageGatePolicy.expiringSoonDays,
      screeningScore: topHit?.score ?? 0,
      ageYears: eligibility.ageYears,
      minimumAgeYears: eligibility.minimumAgeYears,
      unknownJurisdiction:
        eligibility.minimumAgeSource === "unknown_jurisdiction_default",
      nameConsistency: nameSimilarity(input.declaredName, docName).score,
      dobConsistent: dobIso === input.declaredDob,
      duplicateDocument: hasSignal("DUPLICATE_DOCUMENT"),
      possibleDuplicatePerson: hasSignal("POSSIBLE_DUPLICATE_PERSON"),
      velocityHigh: hasSignal("VELOCITY_HIGH"),
      adverseMediaPoints: aml.adverseMedia.points,
      adverseMediaTopSeverity: aml.adverseMedia.topSeverity,
      sourceOfFundsSignals: aml.sourceOfFunds?.signals,
      proofOfAddressSignals: proofOfAddress?.signals,
      deviceSignals: device?.signals,
      countryRiskSignals: countryRisk?.signals,
    });
    this.cases.recordRisk(kycCase.id, risk, now);

    // CDD tiering: risk score + hard signals (PEP hit, high-risk
    // jurisdiction, high-severity adverse media) decide diligence
    // depth; enhanced cases carry the EDD evidence gate. No policy
    // configured = null verdict and no gate.
    const cdd = this.cddPolicy
      ? assessCddTier(
          {
            riskScore: risk.score,
            hardSignals: {
              pep: partitioned.activeHits.some((h) => h.category === "pep"),
              highRiskJurisdiction:
                countryRisk?.signals.some(
                  (sig) =>
                    sig.code === "COUNTRY_RISK_HIGH" ||
                    sig.code === "PROHIBITED_JURISDICTION",
                ) ?? false,
              adverseMedia: aml.adverseMedia.topSeverity === "high",
            },
            evidence: {
              identityDocumentVerified: mrz.valid && !expired,
              proofOfAddressVerified: proofOfAddress?.accepted ?? false,
              sourceOfFundsConsistent: aml.sourceOfFunds?.consistent ?? false,
              sourceOfWealthDeclared: input.cddEvidence?.sourceOfWealthDeclared,
              seniorApprovalBy: input.cddEvidence?.seniorApprovalBy,
            },
          },
          this.cddPolicy,
        )
      : null;
    if (cdd) {
      this.cases.recordCdd(kycCase.id, cdd);
      this.audit.append(
        kycCase.id,
        "cdd_tier_determined",
        {
          tier: cdd.tier,
          policyVersion: cdd.policyVersion,
          riskScore: cdd.riskScore,
          hardSignals: cdd.hardSignals,
          reasonCodes: cdd.reasonCodes,
          requiredEvidence: cdd.requiredEvidence,
          missingEvidence: cdd.missingEvidence,
          gateStatus: cdd.gateStatus,
          approvalBlocked: cdd.approvalBlocked,
        },
        now,
      );
    }

    const event = this.decide(kycCase.id, risk, now, {
      refresh: previousBand !== null,
      label: "",
      ...(countryRisk?.hardReject
        ? {
            hardRejectReason: `auto: prohibited jurisdiction ${countryRisk.prohibitedCountries.join(", ")} (country-risk table ${countryRisk.tableVersion})`,
          }
        : {}),
      ...(cdd?.approvalBlocked
        ? {
            eddBlockedReason: `auto: EDD_EVIDENCE_REQUIRED (enhanced CDD, missing ${cdd.missingEvidence.join(", ")})`,
          }
        : {}),
    });

    this.duplicates.updateState(kycCase.id, this.cases.get(kycCase.id).state);
    this.devices.updateState(kycCase.id, this.cases.get(kycCase.id).state);

    const webhook = this.emitDecision(
      kycCase.id,
      event,
      risk.band,
      [
        ...risk.reasons.map((r) => r.code),
        ...(cdd ? [...cdd.reasonCodes, cdd.gateStatus] : []),
      ],
      now,
      { cdd },
    );
    const refresh =
      previousBand !== null ? this.completeRefresh(kycCase.id, previousBand, risk, now) : undefined;

    return {
      case: this.cases.get(kycCase.id),
      documentValid: mrz.valid,
      eligibility,
      screening,
      suppressedScreeningHits: partitioned.suppressedHits,
      aml,
      proofOfAddress,
      duplicates,
      device,
      countryRisk,
      cdd,
      risk,
      webhook,
      ...(refresh ? { refresh } : {}),
    };
  }
}
