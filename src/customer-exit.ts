/**
 * Customer-exit (offboarding) orchestration.
 *
 * Onboarding review, ongoing monitoring, and adverse-action notices
 * cover how a customer gets in and how a decision is explained, but
 * a regulated operator also needs an orderly way out: when risk
 * appetite is breached, fraud is confirmed, or a sanctions hit lands,
 * the relationship must end without silently stranding open cases,
 * funds in transit, or unresolved disputes — and the AML retention
 * duty must survive the closure. This registry makes that lifecycle
 * explicit and mechanical:
 *
 * - Exit decisions carry a named reason (`risk_appetite_breach`,
 *   `sanctions_hit`, `fraud_confirmed`, `voluntary`). Involuntary
 *   exits require maker-checker four-eyes approval: the approver
 *   must be present and different from the proposer, refused by name
 *   otherwise. A sanctions hit freezes the account immediately and
 *   never enters a notice period; other reasons carry a graded
 *   notice period from caller-injected policy, with named
 *   transaction restrictions while notice runs.
 * - Closure is guarded. Before the notice period ends (the exact
 *   expiry instant is closable) closure is refused as
 *   `EXIT_NOTICE_ACTIVE`. Open cases, funds in transit, or open
 *   disputes refuse closure as `EXIT_BLOCKED` with every blocker
 *   named and counted — the account is never silently closed over
 *   unresolved obligations, and a blocked attempt changes nothing.
 * - Closure starts the retention clock instead of ending the
 *   record: an erasure request inside the retention window is
 *   refused as `AML_RETENTION_ACTIVE` with the date it lifts, and
 *   once the window expires (exact instant included) the customer
 *   enters the erasure queue via `sweepErasureQueue`, composing
 *   with the retention/erasure module rather than bypassing it.
 * - Every transition is appended to the hash-chained audit log when
 *   one is supplied. Audit payloads carry reasons, statuses, dates,
 *   and blocker names under a hashed customer key — never customer
 *   identifiers or balances.
 *
 * Honest boundary: notice periods, restrictions, and the retention
 * length are sample policy supplied by the caller, not regulatory
 * text, and this registry closes no real account — it records and
 * guards the decision so the operator's account system can act on
 * a closure that has passed every guard.
 */

import { createHash } from "node:crypto";
import type { AuditLog } from "./audit.js";

export type ExitReason =
  | "risk_appetite_breach"
  | "sanctions_hit"
  | "fraud_confirmed"
  | "voluntary";

export const EXIT_REASONS: readonly ExitReason[] = [
  "risk_appetite_breach",
  "sanctions_hit",
  "fraud_confirmed",
  "voluntary",
];

export type ExitStatus = "notice" | "frozen" | "closed" | "cancelled";

export type ExitBlocker = "open_cases" | "funds_in_transit" | "open_disputes";

export interface CustomerExitPolicy {
  version: string;
  /** Notice period per reason, whole days. Sanctions must be 0. */
  noticeDays: Record<ExitReason, number>;
  /** AML retention after closure, whole days. */
  retentionDays: number;
}

export interface CustomerExitPolicyInput {
  version?: string;
  noticeDays?: Partial<Record<ExitReason, number>>;
  retentionDays?: number;
}

/** Sample policy only — not regulatory text. */
export const DEFAULT_CUSTOMER_EXIT_POLICY: CustomerExitPolicy = {
  version: "sample-v1",
  noticeDays: {
    risk_appetite_breach: 30,
    sanctions_hit: 0,
    fraud_confirmed: 7,
    voluntary: 0,
  },
  retentionDays: 1825,
};

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_DAYS = 36500;

/** Restrictions in force while an exit is in each state. */
const RESTRICTIONS: Record<ExitStatus, readonly string[]> = {
  notice: ["no_new_products", "no_new_credit", "outbound_only"],
  frozen: ["account_frozen", "no_inbound", "no_outbound"],
  closed: ["account_closed"],
  cancelled: [],
};

export type CustomerExitErrorCode =
  | "EXIT_INVALID_INPUT"
  | "EXIT_ALREADY_ACTIVE"
  | "EXIT_NOT_FOUND"
  | "EXIT_FOUR_EYES_REQUIRED"
  | "EXIT_SELF_APPROVAL"
  | "EXIT_NOTICE_ACTIVE"
  | "EXIT_ALREADY_CLOSED"
  | "EXIT_NOT_CANCELLABLE";

export class CustomerExitError extends Error {
  readonly code: CustomerExitErrorCode;
  constructor(code: CustomerExitErrorCode, message: string) {
    super(message);
    this.name = "CustomerExitError";
    this.code = code;
  }
}

/**
 * Validate caller policy fail-closed. A sanctions notice period
 * other than zero is refused outright: a confirmed sanctions hit
 * freezes immediately, and a policy that quietly reintroduces a
 * grace period for it is an operator error, not a preference.
 */
export function resolveCustomerExitPolicy(
  input: CustomerExitPolicyInput = {},
): CustomerExitPolicy {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("customer-exit policy must be an object");
  }
  const version =
    input.version === undefined
      ? DEFAULT_CUSTOMER_EXIT_POLICY.version
      : String(input.version).trim();
  if (version.length === 0 || version.length > 128) {
    throw new RangeError("customer-exit policy version must be 1-128 characters");
  }
  const notice = input.noticeDays ?? {};
  if (typeof notice !== "object" || Array.isArray(notice)) {
    throw new RangeError("customer-exit noticeDays must be an object");
  }
  for (const key of Object.keys(notice)) {
    if (!EXIT_REASONS.includes(key as ExitReason)) {
      throw new RangeError(`unknown exit reason: ${key}`);
    }
  }
  const noticeDays = { ...DEFAULT_CUSTOMER_EXIT_POLICY.noticeDays };
  for (const reason of EXIT_REASONS) {
    const value = notice[reason];
    if (value === undefined) continue;
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < 0 ||
      value > MAX_DAYS
    ) {
      throw new RangeError(
        `notice period for ${reason} must be a whole number of days in 0..${MAX_DAYS}`,
      );
    }
    noticeDays[reason] = value;
  }
  if (noticeDays.sanctions_hit !== 0) {
    throw new RangeError(
      "sanctions_hit notice period must be 0: a sanctions hit freezes immediately",
    );
  }
  const retentionDays =
    input.retentionDays === undefined
      ? DEFAULT_CUSTOMER_EXIT_POLICY.retentionDays
      : input.retentionDays;
  if (
    typeof retentionDays !== "number" ||
    !Number.isInteger(retentionDays) ||
    retentionDays <= 0 ||
    retentionDays > MAX_DAYS
  ) {
    throw new RangeError(
      `retentionDays must be a whole number of days in 1..${MAX_DAYS}`,
    );
  }
  return { version, noticeDays, retentionDays };
}

export interface CustomerExit {
  customerId: string;
  reason: ExitReason;
  status: ExitStatus;
  proposedBy: string;
  approvedBy: string | null;
  policyVersion: string;
  initiatedAt: string;
  /** End of the notice period; closure is allowed at this instant. */
  noticeEndsAt: string;
  restrictions: string[];
  closedAt: string | null;
  /** AML retention lifts at this instant; null until closed. */
  retentionUntil: string | null;
  erasureQueuedAt: string | null;
  lastBlockers: ExitBlocker[];
}

export interface InitiateExitInput {
  customerId: string;
  reason: ExitReason;
  proposedBy: string;
  /** Required (and must differ from proposer) for involuntary exits. */
  approvedBy?: string;
  at?: Date;
}

export interface CloseExitInput {
  openCases?: number;
  /** Minor units still moving; any positive amount blocks closure. */
  fundsInTransitMinor?: number;
  openDisputes?: number;
  at?: Date;
}

export type CloseExitResult =
  | { status: "closed"; exit: CustomerExit }
  | {
      status: "blocked";
      code: "EXIT_BLOCKED";
      blockers: ExitBlocker[];
      exit: CustomerExit;
    };

export type ErasureRequestResult =
  | { status: "refused"; code: "AML_RETENTION_ACTIVE"; retentionUntil: string }
  | { status: "queued"; queuedAt: string }
  | { status: "not_closed"; code: "EXIT_NOT_CLOSED" };

export interface CustomerExitReport {
  policyVersion: string;
  total: number;
  byStatus: Record<ExitStatus, number>;
  byReason: Record<ExitReason, number>;
  erasureQueued: number;
}

function requireText(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new CustomerExitError(
      "EXIT_INVALID_INPUT",
      `${field} must be a non-blank string`,
    );
  }
  return value.trim();
}

function requireCount(value: number | undefined, field: string): number {
  if (value === undefined) return 0;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new CustomerExitError(
      "EXIT_INVALID_INPUT",
      `${field} must be a non-negative whole number`,
    );
  }
  return value;
}

function customerKey(customerId: string): string {
  return createHash("sha256").update(customerId).digest("hex").slice(0, 16);
}

export class CustomerExitRegistry {
  private readonly policy: CustomerExitPolicy;
  private readonly audit?: AuditLog;
  private readonly exits = new Map<string, CustomerExit>();

  constructor(options: { policy?: CustomerExitPolicyInput; audit?: AuditLog } = {}) {
    this.policy = resolveCustomerExitPolicy(options.policy ?? {});
    this.audit = options.audit;
  }

  private record(exit: CustomerExit, type: string, at: Date, extra: Record<string, unknown> = {}): void {
    this.audit?.append(
      customerKey(exit.customerId),
      type,
      {
        reason: exit.reason,
        status: exit.status,
        policyVersion: exit.policyVersion,
        ...extra,
      },
      at,
    );
  }

  private snapshot(exit: CustomerExit): CustomerExit {
    return { ...exit, restrictions: [...exit.restrictions], lastBlockers: [...exit.lastBlockers] };
  }

  private mustFind(customerId: string): CustomerExit {
    const exit = this.exits.get(requireText(customerId, "customerId"));
    if (!exit) {
      throw new CustomerExitError("EXIT_NOT_FOUND", "no exit recorded for this customer");
    }
    return exit;
  }

  /**
   * Open an exit. Sanctions hits land directly in `frozen`; other
   * reasons enter `notice` (a zero-day notice is closable at once,
   * subject to the closure guards). One active exit per customer.
   */
  initiateExit(input: InitiateExitInput): CustomerExit {
    if (!input || typeof input !== "object") {
      throw new CustomerExitError("EXIT_INVALID_INPUT", "exit input must be an object");
    }
    const customerId = requireText(input.customerId, "customerId");
    if (!EXIT_REASONS.includes(input.reason)) {
      throw new CustomerExitError("EXIT_INVALID_INPUT", `unknown exit reason: ${String(input.reason)}`);
    }
    const proposedBy = requireText(input.proposedBy, "proposedBy");
    let approvedBy: string | null = null;
    if (input.reason !== "voluntary") {
      if (input.approvedBy === undefined) {
        throw new CustomerExitError(
          "EXIT_FOUR_EYES_REQUIRED",
          "involuntary exits require a checker approval (four-eyes)",
        );
      }
      approvedBy = requireText(input.approvedBy, "approvedBy");
      if (approvedBy === proposedBy) {
        throw new CustomerExitError(
          "EXIT_SELF_APPROVAL",
          "the checker must differ from the proposer",
        );
      }
    } else if (input.approvedBy !== undefined) {
      approvedBy = requireText(input.approvedBy, "approvedBy");
    }
    const existing = this.exits.get(customerId);
    if (existing && existing.status !== "cancelled") {
      throw new CustomerExitError(
        "EXIT_ALREADY_ACTIVE",
        `customer already has an exit in state ${existing.status}`,
      );
    }
    const at = input.at ?? new Date();
    const noticeEndsAt = new Date(
      at.getTime() + this.policy.noticeDays[input.reason] * DAY_MS,
    );
    const status: ExitStatus = input.reason === "sanctions_hit" ? "frozen" : "notice";
    const exit: CustomerExit = {
      customerId,
      reason: input.reason,
      status,
      proposedBy,
      approvedBy,
      policyVersion: this.policy.version,
      initiatedAt: at.toISOString(),
      noticeEndsAt: noticeEndsAt.toISOString(),
      restrictions: [...RESTRICTIONS[status]],
      closedAt: null,
      retentionUntil: null,
      erasureQueuedAt: null,
      lastBlockers: [],
    };
    this.exits.set(customerId, exit);
    this.record(exit, "customer_exit_initiated", at, {
      noticeEndsAt: exit.noticeEndsAt,
    });
    return this.snapshot(exit);
  }

  getExit(customerId: string): CustomerExit {
    return this.snapshot(this.mustFind(customerId));
  }

  /** Restrictions currently in force; empty when no exit is active. */
  restrictionsFor(customerId: string): string[] {
    const exit = this.exits.get(requireText(customerId, "customerId"));
    if (!exit || exit.status === "cancelled") return [];
    return [...exit.restrictions];
  }

  /**
   * Attempt closure. Notice still running refuses by name; open
   * obligations return `EXIT_BLOCKED` naming every blocker and
   * leave the exit untouched, so operations can clear them and
   * retry. A clean closure stamps the retention window.
   */
  closeExit(customerId: string, input: CloseExitInput = {}): CloseExitResult {
    const exit = this.mustFind(customerId);
    if (exit.status === "closed") {
      throw new CustomerExitError("EXIT_ALREADY_CLOSED", "customer exit is already closed");
    }
    if (exit.status === "cancelled") {
      throw new CustomerExitError("EXIT_NOT_FOUND", "customer exit was cancelled");
    }
    const at = input.at ?? new Date();
    if (at.getTime() < Date.parse(exit.noticeEndsAt)) {
      throw new CustomerExitError(
        "EXIT_NOTICE_ACTIVE",
        `notice period runs until ${exit.noticeEndsAt}`,
      );
    }
    const openCases = requireCount(input.openCases, "openCases");
    const fundsInTransitMinor = requireCount(
      input.fundsInTransitMinor,
      "fundsInTransitMinor",
    );
    const openDisputes = requireCount(input.openDisputes, "openDisputes");
    const blockers: ExitBlocker[] = [];
    if (openCases > 0) blockers.push("open_cases");
    if (fundsInTransitMinor > 0) blockers.push("funds_in_transit");
    if (openDisputes > 0) blockers.push("open_disputes");
    exit.lastBlockers = blockers;
    if (blockers.length > 0) {
      this.record(exit, "customer_exit_blocked", at, { blockers });
      return {
        status: "blocked",
        code: "EXIT_BLOCKED",
        blockers: [...blockers],
        exit: this.snapshot(exit),
      };
    }
    exit.status = "closed";
    exit.closedAt = at.toISOString();
    exit.retentionUntil = new Date(
      at.getTime() + this.policy.retentionDays * DAY_MS,
    ).toISOString();
    exit.restrictions = [...RESTRICTIONS.closed];
    this.record(exit, "customer_exit_closed", at, {
      retentionUntil: exit.retentionUntil,
    });
    return { status: "closed", exit: this.snapshot(exit) };
  }

  /**
   * Cancel an exit still in notice (e.g. the customer remediates,
   * or a voluntary request is withdrawn). A sanctions freeze is
   * never cancellable through this path, and a closed exit is
   * final.
   */
  cancelExit(customerId: string, at = new Date()): CustomerExit {
    const exit = this.mustFind(customerId);
    if (exit.status !== "notice") {
      throw new CustomerExitError(
        "EXIT_NOT_CANCELLABLE",
        `an exit in state ${exit.status} cannot be cancelled`,
      );
    }
    exit.status = "cancelled";
    exit.restrictions = [];
    this.record(exit, "customer_exit_cancelled", at);
    return this.snapshot(exit);
  }

  /**
   * Erasure after closure. Inside the retention window the request
   * is refused by name with the lift date; at or after that
   * instant the customer joins the erasure queue (idempotently).
   */
  requestErasure(customerId: string, at = new Date()): ErasureRequestResult {
    const exit = this.mustFind(customerId);
    if (exit.status !== "closed" || exit.retentionUntil === null) {
      return { status: "not_closed", code: "EXIT_NOT_CLOSED" };
    }
    if (at.getTime() < Date.parse(exit.retentionUntil)) {
      this.record(exit, "customer_exit_erasure_refused", at, {
        retentionUntil: exit.retentionUntil,
      });
      return {
        status: "refused",
        code: "AML_RETENTION_ACTIVE",
        retentionUntil: exit.retentionUntil,
      };
    }
    if (exit.erasureQueuedAt === null) {
      exit.erasureQueuedAt = at.toISOString();
      this.record(exit, "customer_exit_erasure_queued", at);
    }
    return { status: "queued", queuedAt: exit.erasureQueuedAt };
  }

  /**
   * Move every closed customer whose retention window has expired
   * (exact instant included) into the erasure queue. Returns the
   * hashed customer keys newly queued; repeat sweeps queue nobody
   * twice.
   */
  sweepErasureQueue(at = new Date()): string[] {
    const queued: string[] = [];
    for (const exit of this.exits.values()) {
      if (
        exit.status === "closed" &&
        exit.retentionUntil !== null &&
        exit.erasureQueuedAt === null &&
        at.getTime() >= Date.parse(exit.retentionUntil)
      ) {
        exit.erasureQueuedAt = at.toISOString();
        this.record(exit, "customer_exit_erasure_queued", at);
        queued.push(customerKey(exit.customerId));
      }
    }
    return queued;
  }

  report(): CustomerExitReport {
    const byStatus: Record<ExitStatus, number> = {
      notice: 0,
      frozen: 0,
      closed: 0,
      cancelled: 0,
    };
    const byReason: Record<ExitReason, number> = {
      risk_appetite_breach: 0,
      sanctions_hit: 0,
      fraud_confirmed: 0,
      voluntary: 0,
    };
    let erasureQueued = 0;
    for (const exit of this.exits.values()) {
      byStatus[exit.status] += 1;
      byReason[exit.reason] += 1;
      if (exit.erasureQueuedAt !== null) erasureQueued += 1;
    }
    return {
      policyVersion: this.policy.version,
      total: this.exits.size,
      byStatus,
      byReason,
      erasureQueued,
    };
  }
}
