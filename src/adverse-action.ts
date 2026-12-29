/**
 * Adverse-action notices and appeal windows.
 *
 * Risk reason codes (risk.ts) explain a decision to reviewers and
 * auditors; a rejected or restricted customer needs the same decision
 * in customer-readable form, with a window to appeal it. This
 * registry renders that notice from the top contributing reason
 * codes and runs the appeal lifecycle:
 *
 * - Notice generation takes the case outcome's reason codes, ranks
 *   them by contributed points (ties broken by code, so the ranking
 *   is deterministic), truncates to the policy's `maxReasons`, and
 *   maps each surviving code through a customer-readable template.
 *   Points themselves never enter the notice — the customer sees the
 *   ranked reasons, not the scoring weights. Internal signal detail
 *   (watchlist entry ids, device fingerprints or hash prefixes,
 *   screening scores) is accepted on the input only so callers can
 *   hand over the whole outcome; it is dropped, never stored, and
 *   never rendered. Screening templates deliberately say nothing
 *   about watchlists: a hit is explained as an inability to verify,
 *   not as a list membership.
 * - Decision types covered: `reject`, `restrict`, and
 *   `step_up_failed` (a step-up verification the customer did not
 *   complete or pass). An `approve` decision has no adverse action
 *   to explain and is refused by name
 *   (`ADVERSE_ACTION_NOT_APPLICABLE`) rather than rendering an empty
 *   notice.
 * - The appeal window is `[issuedAt, issuedAt + appealWindowDays)`:
 *   an appeal registered exactly at the deadline instant is already
 *   too late (`APPEAL_WINDOW_CLOSED`). Registering an appeal moves
 *   the case to the named `APPEAL_OPEN` state and freezes automatic
 *   closure — `sweepAutoClose` closes notices whose window expired
 *   unappealed but never touches a notice with an open appeal, even
 *   past its deadline. An appeal decision either upholds the
 *   original decision (case returns to its pre-appeal state) or
 *   overturns it (case returns to `MANUAL_REVIEW` for a fresh
 *   decision, or to `APPROVED` when the overturned action was a
 *   restriction on an approved case; overturning never auto-approves
 *   a rejection).
 * - The issued notice is hash-sealed (SHA-256 over a canonical
 *   serialization of its immutable issuance fields) and the seal
 *   digest is appended to the hash-chained audit log, so the exact
 *   customer-facing copy can be re-verified against the chain
 *   without the copy itself living in the chain. Same input at the
 *   same instant produces a byte-identical notice and digest.
 *   Composition with the SAR evidence bundle (evidence.ts): the
 *   bundle embeds the case's audit slice, so it carries the notice
 *   id and seal digest, but the customer-facing notice text never
 *   enters the bundle — the bundle names this in its `redactions`.
 *
 * Honest boundary: the customer templates, headlines, `maxReasons`,
 * and the appeal window length are caller-injected sample policy,
 * not regulator-prescribed wording and not legal advice. The
 * registry renders and records; it does not deliver the notice
 * (email/post/in-app delivery is the caller's channel) and it does
 * not decide appeals — a named reviewer supplies uphold/overturn.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";
import type { CaseState, CaseStore } from "./case.js";
import { canonicalJson } from "./evidence.js";
import type { ReasonCode } from "./risk.js";

export type AdverseDecisionType = "reject" | "restrict" | "step_up_failed";

export const ADVERSE_DECISION_TYPES: readonly AdverseDecisionType[] = [
  "reject",
  "restrict",
  "step_up_failed",
];

export type AppealChannel = "web" | "mobile" | "email" | "phone" | "branch" | "paper";

export const APPEAL_CHANNELS: readonly AppealChannel[] = [
  "web",
  "mobile",
  "email",
  "phone",
  "branch",
  "paper",
];

/**
 * Sample customer-readable wording per reason code. Screening and
 * device codes are deliberately generic: they must not reveal
 * watchlist membership, entry identity, or fingerprint linkage.
 * Callers override any entry through the policy; the defaults are
 * illustrative, not regulator-prescribed text.
 */
export const DEFAULT_REASON_TEMPLATES: Record<ReasonCode, string> = {
  DOC_CHECK_FAILED:
    "The identity document you provided could not be verified as genuine and readable.",
  DOC_EXPIRED: "The identity document you provided has expired.",
  DOC_EXPIRING_SOON:
    "The identity document you provided expires soon, so we cannot rely on it for the full account term.",
  SCREENING_HIT_HIGH:
    "We were unable to verify your identity against the information available to us.",
  SCREENING_HIT_MEDIUM:
    "We were unable to complete verification of your identity against the information available to us.",
  UNDERAGE: "You do not meet the minimum age required for this account.",
  UNKNOWN_JURISDICTION_DEFAULT_APPLIED:
    "We could not confirm the eligibility requirements that apply in your jurisdiction.",
  NAME_MISMATCH:
    "The name you provided does not match the name on your identity document.",
  DOB_MISMATCH:
    "The date of birth you provided does not match your identity document.",
  DUPLICATE_DOCUMENT:
    "The identity document you provided is already associated with another account.",
  POSSIBLE_DUPLICATE_PERSON:
    "Our records suggest an account may already exist for you.",
  VELOCITY_HIGH:
    "We received an unusual number of applications in a short period.",
  REGISTRATION_NUMBER_INVALID:
    "The business registration number you provided could not be validated.",
  COMPANY_TOO_NEW:
    "The business was incorporated too recently for us to complete verification.",
  DIRECTOR_SCREENING_HIT:
    "We were unable to verify the identity of one or more company directors.",
  UBO_SCREENING_HIT:
    "We were unable to verify the identity of one or more beneficial owners.",
  UBO_UNVERIFIED:
    "Verification is incomplete for one or more beneficial owners of the business.",
  NO_UBO_IDENTIFIED:
    "We could not identify the beneficial owners of the business from the information provided.",
  ADVERSE_MEDIA_HIGH:
    "Information available to us raised serious concerns that we could not resolve.",
  ADVERSE_MEDIA_MEDIUM:
    "Information available to us raised concerns that we could not resolve.",
  ADVERSE_MEDIA_LOW:
    "Information available to us raised concerns that we could not fully resolve.",
  SOURCE_OF_FUNDS_INCONSISTENT:
    "The source of funds you described is not consistent with the information provided.",
  SOURCE_OF_FUNDS_UNVERIFIABLE:
    "We could not verify the source of funds from the information provided.",
  PROOF_OF_ADDRESS_EXPIRED:
    "The proof of address you provided is older than we can accept.",
  PROOF_OF_ADDRESS_NAME_MISMATCH:
    "The name on your proof of address does not match your identity document.",
  PROOF_OF_ADDRESS_COUNTRY_MISMATCH:
    "Your proof of address does not confirm residence in the country you declared.",
  PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED:
    "The type of proof of address you provided is not one we can accept.",
  PROOF_OF_ADDRESS_UNVERIFIABLE:
    "We could not verify the proof of address you provided.",
  SHARED_DEVICE:
    "We detected account activity patterns that we could not verify as yours.",
  SHARED_DEVICE_REJECTED_IDENTITY:
    "We detected account activity patterns associated with a previously declined application.",
  DEVICE_VELOCITY_HIGH:
    "We received an unusual number of applications in a short period.",
  DEVICE_FINGERPRINT_UNVERIFIABLE:
    "We could not complete the security checks for this application.",
  COUNTRY_RISK_ELEVATED:
    "Additional verification requirements apply to your country of residence or nationality.",
  COUNTRY_RISK_HIGH:
    "We are unable to complete verification for your country of residence or nationality at this time.",
  COUNTRY_RISK_UNKNOWN:
    "We could not confirm the verification requirements that apply to your country.",
  PROHIBITED_JURISDICTION:
    "We are unable to offer accounts in your jurisdiction.",
};

export const DEFAULT_DECISION_HEADLINES: Record<AdverseDecisionType, string> = {
  reject: "We are unable to open your account",
  restrict: "Your account has been restricted",
  step_up_failed: "We could not complete the additional verification for your account",
};

export interface AdverseActionPolicy {
  version: string;
  /** Top contributing reasons shown to the customer; whole number 1..10. */
  maxReasons: number;
  /** Appeal window length in whole days from issuance; 1..365. */
  appealWindowDays: number;
  templates: Record<ReasonCode, string>;
  headlines: Record<AdverseDecisionType, string>;
}

export interface AdverseActionPolicyInput {
  version?: string;
  maxReasons?: number;
  appealWindowDays?: number;
  templates?: Partial<Record<ReasonCode, string>>;
  headlines?: Partial<Record<AdverseDecisionType, string>>;
}

/** Sample policy only: top 4 reasons, 30-day appeal window. */
export const DEFAULT_ADVERSE_ACTION_POLICY: AdverseActionPolicy = {
  version: "sample-v1",
  maxReasons: 4,
  appealWindowDays: 30,
  templates: { ...DEFAULT_REASON_TEMPLATES },
  headlines: { ...DEFAULT_DECISION_HEADLINES },
};

const DAY_MS = 24 * 60 * 60 * 1000;
const REASON_CODES = Object.keys(DEFAULT_REASON_TEMPLATES) as ReasonCode[];

function requirePolicyText(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.trim().length > 500) {
    throw new RangeError(`adverse-action ${field} must be 1-500 characters`);
  }
  return value.trim();
}

/**
 * Validate a caller-supplied policy fail-closed over a base policy:
 * unknown reason codes or decision types in template overrides,
 * blank wording, and out-of-range window/reason counts are operator
 * errors and throw at construction.
 */
export function resolveAdverseActionPolicy(
  input: AdverseActionPolicyInput = {},
  base: AdverseActionPolicy = DEFAULT_ADVERSE_ACTION_POLICY,
): AdverseActionPolicy {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("adverse-action policy must be an object");
  }
  const version =
    input.version === undefined ? base.version : requirePolicyText(input.version, "policy version");
  const maxReasons = input.maxReasons === undefined ? base.maxReasons : input.maxReasons;
  if (!Number.isInteger(maxReasons) || maxReasons < 1 || maxReasons > 10) {
    throw new RangeError("adverse-action maxReasons must be a whole number in 1..10");
  }
  const appealWindowDays =
    input.appealWindowDays === undefined ? base.appealWindowDays : input.appealWindowDays;
  if (!Number.isInteger(appealWindowDays) || appealWindowDays < 1 || appealWindowDays > 365) {
    throw new RangeError("adverse-action appealWindowDays must be a whole number in 1..365");
  }
  const templatesInput = input.templates ?? {};
  if (typeof templatesInput !== "object" || Array.isArray(templatesInput)) {
    throw new RangeError("adverse-action templates must be an object");
  }
  for (const key of Object.keys(templatesInput)) {
    if (!REASON_CODES.includes(key as ReasonCode)) {
      throw new RangeError(`unknown adverse-action reason code in templates: ${key}`);
    }
  }
  const templates = { ...base.templates };
  for (const code of REASON_CODES) {
    if (templatesInput[code] !== undefined) {
      templates[code] = requirePolicyText(templatesInput[code], `template for ${code}`);
    }
  }
  const headlinesInput = input.headlines ?? {};
  if (typeof headlinesInput !== "object" || Array.isArray(headlinesInput)) {
    throw new RangeError("adverse-action headlines must be an object");
  }
  for (const key of Object.keys(headlinesInput)) {
    if (!ADVERSE_DECISION_TYPES.includes(key as AdverseDecisionType)) {
      throw new RangeError(`unknown adverse-action decision type in headlines: ${key}`);
    }
  }
  const headlines = { ...base.headlines };
  for (const decision of ADVERSE_DECISION_TYPES) {
    if (headlinesInput[decision] !== undefined) {
      headlines[decision] = requirePolicyText(
        headlinesInput[decision],
        `headline for ${decision}`,
      );
    }
  }
  return { version, maxReasons, appealWindowDays, templates, headlines };
}

export type AdverseActionErrorCode =
  | "ADVERSE_ACTION_NOT_APPLICABLE"
  | "ADVERSE_ACTION_INVALID_INPUT"
  | "ADVERSE_ACTION_NOTICE_NOT_FOUND"
  | "APPEAL_WINDOW_CLOSED"
  | "APPEAL_ALREADY_OPEN"
  | "APPEAL_NOT_OPEN"
  | "APPEAL_CASE_STATE_INVALID";

export class AdverseActionError extends Error {
  readonly code: AdverseActionErrorCode;
  constructor(code: AdverseActionErrorCode, message: string) {
    super(message);
    this.name = "AdverseActionError";
    this.code = code;
  }
}

export type AdverseNoticeStatus =
  | "issued"
  | "appeal_open"
  | "upheld"
  | "overturned"
  | "closed";

export interface AdverseNoticeReason {
  code: ReasonCode;
  /** Customer-readable wording; scoring points never enter the notice. */
  text: string;
}

export interface AdverseActionNotice {
  id: string;
  caseId: string;
  decision: AdverseDecisionType;
  headline: string;
  /** Top contributing reasons, points-descending, truncated to policy. */
  reasons: AdverseNoticeReason[];
  /** Contributing reasons beyond the truncation; named, not hidden. */
  additionalReasonCount: number;
  issuedAt: string;
  /** Appeal window is [issuedAt, appealDeadline); deadline instant is closed. */
  appealDeadline: string;
  appealWindowDays: number;
  policyVersion: string;
  status: AdverseNoticeStatus;
  appeal: {
    channel: AppealChannel;
    registeredAt: string;
    /** Case state before APPEAL_OPEN; uphold returns the case here. */
    preAppealCaseState: CaseState | null;
    decidedAt: string | null;
    outcome: "uphold" | "overturn" | null;
    reviewer: string | null;
    decisionReason: string | null;
    /** Case state the appeal decision left the case in. */
    resultingCaseState: CaseState | null;
  } | null;
  closedAt: string | null;
  seal: {
    algorithm: "SHA-256";
    canonicalization: "sorted-keys-json-v1";
    /** SHA-256 of the canonical issuance fields (status/appeal excluded). */
    digest: string;
  };
}

export interface IssueNoticeInput {
  caseId: string;
  /** "approve" is accepted in the type so it can be refused by name. */
  decision: AdverseDecisionType | "approve";
  /** Outcome reason codes with contributed points (risk.ts shape). */
  reasons: readonly { code: ReasonCode; points: number }[];
  /**
   * Internal signal detail from the outcome (watchlist entry ids,
   * device fingerprint/hash, screening scores, ...). Accepted so
   * callers can pass the whole outcome; dropped unread beyond this
   * boundary — never stored, rendered, or audited.
   */
  internalSignals?: Record<string, unknown>;
}

export interface AdverseActionReport {
  asOf: string;
  policyVersion: string;
  totalNotices: number;
  byDecision: Record<AdverseDecisionType, number>;
  byStatus: Record<AdverseNoticeStatus, number>;
  /** Notices whose appeal window is still open at `asOf`. */
  appealWindowOpenCount: number;
  appealsRegistered: number;
  appealsUpheld: number;
  appealsOverturned: number;
  /** Overturned / decided appeals; null when no appeal has been decided. */
  overturnRate: number | null;
}

export interface AdverseActionRegistryOptions {
  policy?: AdverseActionPolicyInput;
  audit?: AuditLog;
  /** When wired, appeal registration/decisions move the case. */
  cases?: CaseStore;
}

function requireText(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new AdverseActionError(
      "ADVERSE_ACTION_INVALID_INPUT",
      `adverse-action ${field} must be a non-empty string`,
    );
  }
  return value.trim();
}

function requireValidDate(value: Date, field: string): Date {
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new AdverseActionError(
      "ADVERSE_ACTION_INVALID_INPUT",
      `adverse-action ${field} must be a valid date`,
    );
  }
  return value;
}

/** Immutable issuance fields the seal commits to. */
function issuanceFields(notice: AdverseActionNotice): Record<string, unknown> {
  return {
    id: notice.id,
    caseId: notice.caseId,
    decision: notice.decision,
    headline: notice.headline,
    reasons: notice.reasons,
    additionalReasonCount: notice.additionalReasonCount,
    issuedAt: notice.issuedAt,
    appealDeadline: notice.appealDeadline,
    appealWindowDays: notice.appealWindowDays,
    policyVersion: notice.policyVersion,
  };
}

export function adverseNoticeSealDigest(notice: AdverseActionNotice): string {
  return createHash("sha256").update(canonicalJson(issuanceFields(notice))).digest("hex");
}

/** Recompute the seal over the issuance fields; status changes do not break it. */
export function verifyAdverseNoticeSeal(notice: AdverseActionNotice): boolean {
  return (
    !!notice &&
    typeof notice === "object" &&
    notice.seal?.algorithm === "SHA-256" &&
    notice.seal?.canonicalization === "sorted-keys-json-v1" &&
    typeof notice.seal?.digest === "string" &&
    adverseNoticeSealDigest(notice) === notice.seal.digest
  );
}

/**
 * Deterministic customer-facing rendering of a notice. Contains only
 * the headline, ranked reason wording, and the appeal deadline —
 * no points, no reason-code internals beyond the wording, no signal
 * detail.
 */
export function renderAdverseNoticeText(notice: AdverseActionNotice): string {
  const lines = [notice.headline, "", "Reasons for this decision:"];
  for (const reason of notice.reasons) lines.push(`- ${reason.text}`);
  if (notice.additionalReasonCount > 0) {
    lines.push(
      `- Additional factors also contributed to this decision (${notice.additionalReasonCount} more).`,
    );
  }
  lines.push(
    "",
    `You may appeal this decision until ${notice.appealDeadline}. ` +
      `Please reference notice ${notice.id} when you contact us.`,
  );
  return lines.join("\n");
}

export class AdverseActionRegistry {
  private policy: AdverseActionPolicy;
  private notices: AdverseActionNotice[] = [];
  private seq = 0;
  private readonly audit?: AuditLog;
  private readonly cases?: CaseStore;

  constructor(opts: AdverseActionRegistryOptions = {}) {
    this.policy = resolveAdverseActionPolicy(opts.policy);
    this.audit = opts.audit;
    this.cases = opts.cases;
  }

  get currentPolicy(): AdverseActionPolicy {
    return structuredClone(this.policy);
  }

  /**
   * Issue a customer-facing notice for an adverse decision. Reasons
   * are merged by code (points summed), ranked points-descending
   * with code-ascending tie-break, and truncated to the policy's
   * `maxReasons`. The seal digest — not the customer text — is
   * appended to the audit chain.
   */
  issueNotice(input: IssueNoticeInput, now = new Date()): AdverseActionNotice {
    requireValidDate(now, "issuedAt");
    const caseId = requireText(input?.caseId, "caseId");
    if (input?.decision === "approve") {
      throw new AdverseActionError(
        "ADVERSE_ACTION_NOT_APPLICABLE",
        `case ${caseId} was approved; there is no adverse action to notice`,
      );
    }
    if (!ADVERSE_DECISION_TYPES.includes(input?.decision as AdverseDecisionType)) {
      throw new AdverseActionError(
        "ADVERSE_ACTION_INVALID_INPUT",
        `unknown adverse-action decision: ${String(input?.decision)}`,
      );
    }
    const decision = input.decision as AdverseDecisionType;
    if (!Array.isArray(input.reasons) || input.reasons.length === 0) {
      throw new AdverseActionError(
        "ADVERSE_ACTION_INVALID_INPUT",
        "adverse-action notice requires at least one reason code",
      );
    }
    const pointsByCode = new Map<ReasonCode, number>();
    for (const reason of input.reasons) {
      if (!reason || !REASON_CODES.includes(reason.code)) {
        throw new AdverseActionError(
          "ADVERSE_ACTION_INVALID_INPUT",
          `unknown adverse-action reason code: ${String(reason?.code)}`,
        );
      }
      if (typeof reason.points !== "number" || !Number.isFinite(reason.points) || reason.points < 0) {
        throw new AdverseActionError(
          "ADVERSE_ACTION_INVALID_INPUT",
          `adverse-action reason ${reason.code} points must be a finite number >= 0`,
        );
      }
      pointsByCode.set(reason.code, (pointsByCode.get(reason.code) ?? 0) + reason.points);
    }
    // Fail closed on an unknown case when the store is wired, before
    // anything is recorded.
    if (this.cases) this.cases.get(caseId);

    const ranked = [...pointsByCode.entries()]
      .map(([code, points]) => ({ code, points }))
      .sort((a, b) => b.points - a.points || (a.code < b.code ? -1 : 1));
    const shown = ranked.slice(0, this.policy.maxReasons);
    const notice: AdverseActionNotice = {
      id: `NOTICE-${++this.seq}`,
      caseId,
      decision,
      headline: this.policy.headlines[decision],
      reasons: shown.map((r) => ({ code: r.code, text: this.policy.templates[r.code] })),
      additionalReasonCount: ranked.length - shown.length,
      issuedAt: now.toISOString(),
      appealDeadline: new Date(
        now.getTime() + this.policy.appealWindowDays * DAY_MS,
      ).toISOString(),
      appealWindowDays: this.policy.appealWindowDays,
      policyVersion: this.policy.version,
      status: "issued",
      appeal: null,
      closedAt: null,
      seal: {
        algorithm: "SHA-256",
        canonicalization: "sorted-keys-json-v1",
        digest: "",
      },
    };
    notice.seal.digest = adverseNoticeSealDigest(notice);
    this.notices.push(notice);
    this.audit?.append(
      caseId,
      "adverse_action_notice_issued",
      {
        noticeId: notice.id,
        decision,
        reasonCodes: notice.reasons.map((r) => r.code),
        additionalReasonCount: notice.additionalReasonCount,
        appealDeadline: notice.appealDeadline,
        policyVersion: notice.policyVersion,
        sealDigest: notice.seal.digest,
      },
      now,
    );
    return structuredClone(notice);
  }

  getNotice(noticeId: string): AdverseActionNotice {
    return structuredClone(this.find(noticeId));
  }

  noticesForCase(caseId: string): AdverseActionNotice[] {
    return this.notices.filter((n) => n.caseId === caseId).map((n) => structuredClone(n));
  }

  /** True while the appeal window [issuedAt, appealDeadline) contains `now`. */
  appealWindowOpen(noticeId: string, now = new Date()): boolean {
    const notice = this.find(noticeId);
    requireValidDate(now, "now");
    return (
      notice.status === "issued" &&
      now.getTime() >= Date.parse(notice.issuedAt) &&
      now.getTime() < Date.parse(notice.appealDeadline)
    );
  }

  /**
   * Register a customer appeal. The window is
   * [issuedAt, appealDeadline): exactly at the deadline is closed.
   * The case moves to APPEAL_OPEN and automatic closure freezes
   * until the appeal is decided.
   */
  registerAppeal(
    noticeId: string,
    input: { channel: AppealChannel },
    now = new Date(),
  ): AdverseActionNotice {
    requireValidDate(now, "registeredAt");
    const notice = this.find(noticeId);
    if (!APPEAL_CHANNELS.includes(input?.channel)) {
      throw new AdverseActionError(
        "ADVERSE_ACTION_INVALID_INPUT",
        `unknown appeal channel: ${String(input?.channel)}`,
      );
    }
    if (notice.status === "appeal_open") {
      throw new AdverseActionError(
        "APPEAL_ALREADY_OPEN",
        `notice ${notice.id} already has an open appeal`,
      );
    }
    if (notice.status !== "issued") {
      throw new AdverseActionError(
        "APPEAL_NOT_OPEN",
        `notice ${notice.id} is ${notice.status}; no appeal can be registered`,
      );
    }
    if (now.getTime() < Date.parse(notice.issuedAt)) {
      throw new AdverseActionError(
        "ADVERSE_ACTION_INVALID_INPUT",
        `appeal for notice ${notice.id} predates its issuance`,
      );
    }
    if (now.getTime() >= Date.parse(notice.appealDeadline)) {
      throw new AdverseActionError(
        "APPEAL_WINDOW_CLOSED",
        `appeal window for notice ${notice.id} closed at ${notice.appealDeadline}`,
      );
    }
    let preAppealCaseState: CaseState | null = null;
    if (this.cases) {
      const c = this.cases.get(notice.caseId);
      if (c.state === "APPEAL_OPEN") {
        throw new AdverseActionError(
          "APPEAL_ALREADY_OPEN",
          `case ${notice.caseId} already has an open appeal`,
        );
      }
      if (c.state !== "REJECTED" && c.state !== "MANUAL_REVIEW" && c.state !== "APPROVED") {
        throw new AdverseActionError(
          "APPEAL_CASE_STATE_INVALID",
          `case ${notice.caseId} is ${c.state}; an appeal cannot open from this state`,
        );
      }
      preAppealCaseState = c.state;
      this.cases.transition(notice.caseId, "APPEAL_OPEN", {
        reason: `appeal opened on ${notice.id} (${notice.decision})`,
        now,
      });
    }
    notice.status = "appeal_open";
    notice.appeal = {
      channel: input.channel,
      registeredAt: now.toISOString(),
      preAppealCaseState,
      decidedAt: null,
      outcome: null,
      reviewer: null,
      decisionReason: null,
      resultingCaseState: null,
    };
    this.audit?.append(
      notice.caseId,
      "adverse_action_appeal_opened",
      {
        noticeId: notice.id,
        decision: notice.decision,
        channel: input.channel,
        preAppealCaseState,
        appealDeadline: notice.appealDeadline,
        autoCloseFrozen: true,
      },
      now,
    );
    return structuredClone(notice);
  }

  /**
   * Decide an open appeal. Uphold restores the pre-appeal case
   * state; overturn sends the case to MANUAL_REVIEW for a fresh
   * decision (or back to APPROVED when a restriction on an approved
   * case is overturned — overturning never auto-approves).
   */
  decideAppeal(
    noticeId: string,
    input: { outcome: "uphold" | "overturn"; reviewer: string; reason: string },
    now = new Date(),
  ): AdverseActionNotice {
    requireValidDate(now, "decidedAt");
    const notice = this.find(noticeId);
    if (input?.outcome !== "uphold" && input?.outcome !== "overturn") {
      throw new AdverseActionError(
        "ADVERSE_ACTION_INVALID_INPUT",
        `unknown appeal outcome: ${String(input?.outcome)}`,
      );
    }
    const reviewer = requireText(input.reviewer, "reviewer");
    const reason = requireText(input.reason, "reason");
    if (notice.status !== "appeal_open" || !notice.appeal) {
      throw new AdverseActionError(
        "APPEAL_NOT_OPEN",
        `notice ${notice.id} is ${notice.status}; there is no open appeal to decide`,
      );
    }
    let resultingCaseState: CaseState | null = null;
    if (this.cases) {
      const pre = notice.appeal.preAppealCaseState;
      resultingCaseState =
        input.outcome === "uphold"
          ? (pre ?? "REJECTED")
          : pre === "APPROVED"
            ? "APPROVED"
            : "MANUAL_REVIEW";
      this.cases.transition(notice.caseId, resultingCaseState, {
        reason: `appeal ${input.outcome === "uphold" ? "upheld" : "overturned"} on ${notice.id} by ${reviewer}: ${reason}`,
        now,
      });
    }
    notice.status = input.outcome === "uphold" ? "upheld" : "overturned";
    notice.appeal.decidedAt = now.toISOString();
    notice.appeal.outcome = input.outcome;
    notice.appeal.reviewer = reviewer;
    notice.appeal.decisionReason = reason;
    notice.appeal.resultingCaseState = resultingCaseState;
    this.audit?.append(
      notice.caseId,
      "adverse_action_appeal_decided",
      {
        noticeId: notice.id,
        decision: notice.decision,
        outcome: input.outcome,
        reviewer,
        reason,
        preAppealCaseState: notice.appeal.preAppealCaseState,
        resultingCaseState,
        sealDigest: notice.seal.digest,
      },
      now,
    );
    return structuredClone(notice);
  }

  /**
   * Automatic closure sweep: notices whose appeal window expired
   * unappealed close; notices with an open appeal are frozen and
   * never auto-close, even past their deadline.
   */
  sweepAutoClose(now = new Date()): {
    closedNoticeIds: string[];
    frozenAppealNoticeIds: string[];
  } {
    requireValidDate(now, "now");
    const closedNoticeIds: string[] = [];
    const frozenAppealNoticeIds: string[] = [];
    for (const notice of this.notices) {
      if (notice.status === "appeal_open") {
        frozenAppealNoticeIds.push(notice.id);
        continue;
      }
      if (notice.status !== "issued") continue;
      if (now.getTime() >= Date.parse(notice.appealDeadline)) {
        notice.status = "closed";
        notice.closedAt = now.toISOString();
        closedNoticeIds.push(notice.id);
        this.audit?.append(
          notice.caseId,
          "adverse_action_notice_closed",
          {
            noticeId: notice.id,
            decision: notice.decision,
            reason: "appeal_window_expired",
            appealDeadline: notice.appealDeadline,
            sealDigest: notice.seal.digest,
          },
          now,
        );
      }
    }
    return { closedNoticeIds, frozenAppealNoticeIds };
  }

  /** True when an open appeal freezes automatic closure for the case. */
  isAutoCloseFrozen(caseId: string): boolean {
    return this.notices.some((n) => n.caseId === caseId && n.status === "appeal_open");
  }

  report(now = new Date()): AdverseActionReport {
    requireValidDate(now, "now");
    const byDecision: Record<AdverseDecisionType, number> = {
      reject: 0,
      restrict: 0,
      step_up_failed: 0,
    };
    const byStatus: Record<AdverseNoticeStatus, number> = {
      issued: 0,
      appeal_open: 0,
      upheld: 0,
      overturned: 0,
      closed: 0,
    };
    let appealWindowOpenCount = 0;
    let appealsRegistered = 0;
    for (const notice of this.notices) {
      byDecision[notice.decision]++;
      byStatus[notice.status]++;
      if (notice.appeal) appealsRegistered++;
      if (
        notice.status === "issued" &&
        now.getTime() >= Date.parse(notice.issuedAt) &&
        now.getTime() < Date.parse(notice.appealDeadline)
      ) {
        appealWindowOpenCount++;
      }
    }
    const decided = byStatus.upheld + byStatus.overturned;
    return {
      asOf: now.toISOString(),
      policyVersion: this.policy.version,
      totalNotices: this.notices.length,
      byDecision,
      byStatus,
      appealWindowOpenCount,
      appealsRegistered,
      appealsUpheld: byStatus.upheld,
      appealsOverturned: byStatus.overturned,
      overturnRate: decided === 0 ? null : byStatus.overturned / decided,
    };
  }

  private find(noticeId: string): AdverseActionNotice {
    const id = requireText(noticeId, "noticeId");
    const notice = this.notices.find((n) => n.id === id);
    if (!notice) {
      throw new AdverseActionError(
        "ADVERSE_ACTION_NOTICE_NOT_FOUND",
        `unknown adverse-action notice ${id}`,
      );
    }
    return notice;
  }
}
