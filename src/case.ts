/**
 * KYC case state machine with a manual-review queue and SLA tracking.
 * Illegal transitions are rejected loudly; every transition is written to
 * the hash-chained audit log.
 */

import { AuditLog } from "./audit.js";
import {
  refreshDueAtFor,
  resolveRefreshPolicy,
  type RefreshPolicy,
} from "./refresh.js";
import { capRefreshDueAt, type DocumentEligibility } from "./eligibility.js";
import type { RiskAssessment, RiskBand } from "./risk.js";
import type { AmlAssessment } from "./aml.js";
import type { DeviceAssessment } from "./device.js";
import type { ProofOfAddressAssessment } from "./proof-of-address.js";
import type { CountryRiskAssessment } from "./country-risk.js";
import type { CddAssessment } from "./cdd.js";

export type CaseState =
  | "PENDING"
  | "DOCUMENT_CHECK"
  | "SCREENING"
  | "MANUAL_REVIEW"
  /** Approved case reopened by ongoing-monitoring re-screening. */
  | "REVIEW_REQUIRED"
  /** Approved case whose risk-tiered validity ran out; re-KYC refresh due. */
  | "REFRESH_DUE"
  | "APPROVED"
  | "REJECTED"
  /** Adverse decision under customer appeal (see adverse-action.ts). */
  | "APPEAL_OPEN";

const TRANSITIONS: Record<CaseState, CaseState[]> = {
  PENDING: ["DOCUMENT_CHECK"],
  DOCUMENT_CHECK: ["SCREENING", "REJECTED"],
  SCREENING: ["APPROVED", "MANUAL_REVIEW", "REJECTED"],
  MANUAL_REVIEW: ["APPROVED", "REJECTED", "APPEAL_OPEN"],
  // APPROVED is terminal for the onboarding flow, but ongoing monitoring
  // may reopen it when a watchlist update produces a new hit, and the
  // periodic-refresh scheduler may move it to REFRESH_DUE when its
  // risk-tiered validity runs out. Clearing a monitoring hit never
  // auto-restores: REVIEW_REQUIRED -> APPROVED requires an explicit
  // reviewer confirmation (see KycEngine).
  // APPROVED -> APPEAL_OPEN is a restriction/step-up appeal on an
  // approved case; the appeal decision restores APPROVED without
  // granting a fresh validity window (see transition()).
  APPROVED: ["REVIEW_REQUIRED", "REFRESH_DUE", "APPEAL_OPEN"],
  REVIEW_REQUIRED: ["APPROVED", "REJECTED", "MANUAL_REVIEW", "REFRESH_DUE"],
  // Refresh re-runs the full flow on the same case
  // (REFRESH_DUE -> DOCUMENT_CHECK -> SCREENING -> decision); there is
  // deliberately no direct REFRESH_DUE -> APPROVED edge, so a stale
  // verification cannot be renewed without re-verification. A watchlist
  // hit landing while refresh is pending escalates to REVIEW_REQUIRED.
  REFRESH_DUE: ["DOCUMENT_CHECK", "REVIEW_REQUIRED", "MANUAL_REVIEW", "REJECTED"],
  // REJECTED is terminal for the onboarding flow, but the customer
  // may appeal the adverse decision inside its appeal window.
  REJECTED: ["APPEAL_OPEN"],
  // Appeal decision: uphold restores the pre-appeal state, overturn
  // routes to MANUAL_REVIEW (or back to APPROVED for an overturned
  // restriction). There is deliberately no APPEAL_OPEN -> SCREENING
  // edge: an overturned rejection is re-decided, not re-screened
  // silently.
  APPEAL_OPEN: ["APPROVED", "REJECTED", "MANUAL_REVIEW"],
};

export class IllegalTransitionError extends Error {
  constructor(from: CaseState, to: CaseState) {
    super(`illegal case transition ${from} -> ${to}`);
    this.name = "IllegalTransitionError";
  }
}

export interface KycCase {
  id: string;
  /**
   * Individual KYC vs KYB business vs transaction-monitoring alert
   * case; refresh paths differ by kind and alert cases never carry a
   * verification validity window.
   */
  kind: "individual" | "business" | "alert";
  applicantName: string;
  state: CaseState;
  createdAt: Date;
  enteredReviewAt: Date | null;
  risk: RiskAssessment | null;
  decisionReason: string | null;
  /** Document name as screened; the ongoing-monitoring re-screen key. */
  screenedName: string | null;
  /** Watchlist entry ids that hit at the last screening / re-screen. */
  screeningHitEntryIds: string[];
  screeningListVersion: string | null;
  /**
   * Hit ids cleared by a watchlist update while this case sat in
   * REVIEW_REQUIRED with no remaining hits. Non-empty means a reviewer
   * may confirm restoration to APPROVED; it never happens automatically.
   */
  clearedHitEntryIds: string[];
  /** When the current validity window was granted; null until first approval. */
  verifiedAt: Date | null;
  /** verifiedAt + the approved band's validity tier; null until first approval. */
  refreshDueAt: Date | null;
  /** Risk band the current validity window was granted at. */
  verifiedRiskBand: RiskBand | null;
  /** Expiry/age-gate verdict from the last document check; null if none. */
  eligibility: DocumentEligibility | null;
  /**
   * Exclusive instant the checked document stops being valid; caps the
   * refresh-due instant so validity never outlives the document.
   */
  documentValidThrough: Date | null;
  /**
   * Adverse-media hits + source-of-funds verdict from the last
   * verification; null until an individual verification runs.
   */
  aml: AmlAssessment | null;
  /**
   * Proof-of-address verdict from the last verification; null when the
   * applicant supplied no proof of address.
   */
  proofOfAddress: ProofOfAddressAssessment | null;
  /**
   * Shared-device verdict from the last verification; null when the
   * applicant supplied no device fingerprint.
   */
  device: DeviceAssessment | null;
  /**
   * Country/jurisdiction risk verdict from the last verification
   * (table version included); null when the engine has no country-risk
   * table configured.
   */
  countryRisk: CountryRiskAssessment | null;
  /**
   * CDD tier + EDD gate verdict from the last verification; null when
   * the engine has no CDD policy configured.
   */
  cdd: CddAssessment | null;
}

export class CaseStore {
  private cases = new Map<string, KycCase>();
  private counter = 0;

  readonly refreshPolicy: RefreshPolicy;

  constructor(
    private readonly audit: AuditLog,
    private readonly reviewSlaMs = 24 * 60 * 60 * 1000,
    refreshPolicy: Partial<RefreshPolicy> = {},
  ) {
    this.refreshPolicy = resolveRefreshPolicy(refreshPolicy);
  }

  create(applicantName: string, now = new Date(), kind: "individual" | "business" | "alert" = "individual"): KycCase {
    const id = `case_${++this.counter}`;
    const c: KycCase = {
      id,
      kind,
      applicantName,
      state: "PENDING",
      createdAt: now,
      enteredReviewAt: null,
      risk: null,
      decisionReason: null,
      screenedName: null,
      screeningHitEntryIds: [],
      screeningListVersion: null,
      clearedHitEntryIds: [],
      verifiedAt: null,
      refreshDueAt: null,
      verifiedRiskBand: null,
      eligibility: null,
      documentValidThrough: null,
      aml: null,
      proofOfAddress: null,
      device: null,
      countryRisk: null,
      cdd: null,
    };
    this.cases.set(id, c);
    this.audit.append(id, "transition", { from: null, to: "PENDING" }, now);
    return c;
  }

  get(id: string): KycCase {
    const c = this.cases.get(id);
    if (!c) throw new Error(`unknown case ${id}`);
    return c;
  }

  transition(id: string, to: CaseState, opts: { reason?: string; now?: Date } = {}): KycCase {
    const c = this.get(id);
    if (!TRANSITIONS[c.state].includes(to)) throw new IllegalTransitionError(c.state, to);
    const from = c.state;
    c.state = to;
    const now = opts.now ?? new Date();
    if (
      to === "MANUAL_REVIEW" ||
      to === "REVIEW_REQUIRED" ||
      to === "REFRESH_DUE" ||
      to === "APPEAL_OPEN"
    ) {
      c.enteredReviewAt = now;
    }
    if (to === "APPROVED" || to === "REJECTED" || to === "MANUAL_REVIEW")
      c.decisionReason = opts.reason ?? null;
    if (
      to === "APPROVED" &&
      from !== "REVIEW_REQUIRED" &&
      from !== "APPEAL_OPEN" &&
      c.kind !== "alert"
    ) {
      // Grant a fresh validity window at the band this approval carries
      // (recorded risk; "low" when a bare CaseStore approval has none).
      // REVIEW_REQUIRED -> APPROVED is a monitoring restore, not a fresh
      // verification, so it preserves the original window: if that
      // window already ran out, the next refresh tick still fires.
      // APPEAL_OPEN -> APPROVED likewise preserves the window: an
      // appeal outcome is not a re-verification.
      const band = c.risk?.band ?? "low";
      c.verifiedAt = now;
      c.verifiedRiskBand = band;
      // Re-KYC linkage: when the document expires before the risk tier
      // runs out, the document date governs the refresh-due instant.
      c.refreshDueAt = capRefreshDueAt(
        refreshDueAtFor(now, band, this.refreshPolicy),
        c.documentValidThrough,
      ).refreshDueAt;
    }
    this.audit.append(id, "transition", { from, to, reason: opts.reason ?? null }, now);
    return c;
  }

  /** Record the screening surface ongoing monitoring re-screens against. */
  recordScreening(
    id: string,
    data: {
      screenedName: string;
      hitEntryIds: readonly string[];
      listVersion: string;
      clearedHitEntryIds?: readonly string[];
    },
  ): void {
    const c = this.get(id);
    c.screenedName = data.screenedName;
    c.screeningHitEntryIds = [...data.hitEntryIds];
    c.screeningListVersion = data.listVersion;
    if (data.clearedHitEntryIds !== undefined) {
      c.clearedHitEntryIds = [...data.clearedHitEntryIds];
    }
  }

  all(): KycCase[] {
    return [...this.cases.values()];
  }

  /** Record the expiry/age-gate verdict (case detail + validity cap). */
  recordEligibility(id: string, eligibility: DocumentEligibility): void {
    const c = this.get(id);
    c.eligibility = eligibility;
    c.documentValidThrough = new Date(eligibility.documentValidThrough);
  }

  /** Record the adverse-media / source-of-funds verdict on the case. */
  recordAml(id: string, aml: AmlAssessment): void {
    this.get(id).aml = aml;
  }

  /** Record the proof-of-address verdict on the case. */
  recordProofOfAddress(id: string, proofOfAddress: ProofOfAddressAssessment): void {
    this.get(id).proofOfAddress = proofOfAddress;
  }

  /** Record the shared-device verdict on the case. */
  recordDevice(id: string, device: DeviceAssessment): void {
    this.get(id).device = device;
  }

  /** Record the country-risk verdict on the case. */
  recordCountryRisk(id: string, countryRisk: CountryRiskAssessment): void {
    this.get(id).countryRisk = countryRisk;
  }

  /** Record the CDD tier / EDD gate verdict on the case. */
  recordCdd(id: string, cdd: CddAssessment): void {
    this.get(id).cdd = cdd;
  }

  recordRisk(id: string, risk: RiskAssessment, now = new Date()): void {
    const c = this.get(id);
    c.risk = risk;
    this.audit.append(id, "risk_scored", { score: risk.score, band: risk.band, reasons: risk.reasons.map((r) => r.code) }, now);
  }

  /**
   * Manual-review queue (incl. monitoring-reopened and refresh-due
   * cases awaiting action), oldest first.
   */
  reviewQueue(): KycCase[] {
    return [...this.cases.values()]
      .filter(
        (c) =>
          c.state === "MANUAL_REVIEW" ||
          c.state === "REVIEW_REQUIRED" ||
          c.state === "REFRESH_DUE" ||
          c.state === "APPEAL_OPEN",
      )
      .sort((a, b) => (a.enteredReviewAt?.getTime() ?? 0) - (b.enteredReviewAt?.getTime() ?? 0));
  }

  isSlaBreached(id: string, now = new Date()): boolean {
    const c = this.get(id);
    if (
      (c.state !== "MANUAL_REVIEW" &&
        c.state !== "REVIEW_REQUIRED" &&
        c.state !== "REFRESH_DUE" &&
        c.state !== "APPEAL_OPEN") ||
      !c.enteredReviewAt
    )
      return false;
    return now.getTime() - c.enteredReviewAt.getTime() > this.reviewSlaMs;
  }

  slaBreaches(now = new Date()): KycCase[] {
    return this.reviewQueue().filter((c) => this.isSlaBreached(c.id, now));
  }
}
