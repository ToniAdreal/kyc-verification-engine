/**
 * Portfolio concentration limits (risk-appetite caps).
 *
 * Single-case scoring decides whether one applicant is acceptable,
 * but every case can pass individually while the book as a whole
 * drifts past the operator's risk appetite — too much of one
 * country, one industry, or the high risk band. This module adds
 * the portfolio layer: segment caps declared per dimension, checked
 * before an approval is recorded, with headroom reported before a
 * segment breaches rather than after.
 *
 * - Caps are declared per segment on three dimensions (`country`,
 *   `industry`, `risk_band`). Each cap is exactly one of a case
 *   count (`maxCount`) or a share of the book (`maxShareBps`, basis
 *   points). Malformed declarations — both forms at once, neither,
 *   a share outside 1..10000, a duplicate segment, an unknown
 *   dimension or risk band — fail closed at construction.
 * - `check` is pure: it recomputes every segment the candidate
 *   falls into as if the candidate were admitted and reports
 *   projected occupancy and remaining headroom per segment.
 *   Landing exactly on a cap is allowed; only exceeding it
 *   breaches. Share comparisons are integer cross-multiplication,
 *   so an exactly-at-cap share never flips on float rounding.
 * - `admit` is check-and-record in one step. A breaching candidate
 *   is refused by name (`CONCENTRATION_LIMIT`) with every breached
 *   segment and the tightest one (highest projected utilization)
 *   identified, and nothing is recorded — a refused approval never
 *   occupies the book. Candidates carry segment attributes only,
 *   no customer identifier, so nothing personal enters the ledger
 *   or the audit chain.
 * - `report` gives per-segment occupancy, share, utilization
 *   against the cap, headroom (how many more approvals that segment
 *   could take), a warning status once utilization reaches the
 *   warning threshold, and recent-approval trend over a caller
 *   window. Segments at warning or breached produce a back-book
 *   review sampling suggestion, composing with perpetual-KYC
 *   re-review: as a segment nears its cap, sample the existing
 *   members rather than only gating new ones.
 * - `updateLimits` replaces the caps for future admissions and is
 *   audited. It never retroactively removes admitted members: a
 *   tightened cap can leave a segment breached in the report while
 *   new admissions into it are refused until withdrawals (customer
 *   exits) bring it back under the cap.
 *
 * Honest boundary: caps, the warning threshold, and the sampling
 * fraction are caller-declared sample policy, not regulatory
 * concentration requirements. The ledger is in-process counts of
 * segment attributes supplied by the caller; it verifies no
 * customer's country, industry, or band itself.
 */

import type { AuditLog } from "./audit.js";
import type { RiskBand } from "./risk.js";

export type ConcentrationDimension = "country" | "industry" | "risk_band";

export const CONCENTRATION_DIMENSIONS: readonly ConcentrationDimension[] = [
  "country",
  "industry",
  "risk_band",
];

const RISK_BANDS: readonly RiskBand[] = ["low", "medium", "high"];
const DAY_MS = 24 * 60 * 60 * 1000;

export interface SegmentLimit {
  dimension: ConcentrationDimension;
  /** Country code (ISO alpha-2), industry label, or risk band. */
  key: string;
  /** Cap as an absolute case count. Exactly one of the two forms. */
  maxCount?: number;
  /** Cap as a share of the book, basis points 1..10000. */
  maxShareBps?: number;
}

export interface PortfolioMember {
  country: string;
  industry: string;
  riskBand: RiskBand;
  approvedAt?: Date;
}

interface NormalizedLimit {
  dimension: ConcentrationDimension;
  key: string;
  maxCount: number | null;
  maxShareBps: number | null;
}

interface MemberRecord {
  country: string;
  industry: string;
  riskBand: RiskBand;
  approvedAtMs: number;
}

export type ConcentrationErrorCode =
  | "CONCENTRATION_INVALID_INPUT"
  | "CONCENTRATION_MEMBER_NOT_FOUND";

export class ConcentrationError extends Error {
  readonly code: ConcentrationErrorCode;
  constructor(code: ConcentrationErrorCode, message: string) {
    super(message);
    this.name = "ConcentrationError";
    this.code = code;
  }
}

function invalid(message: string): ConcentrationError {
  return new ConcentrationError("CONCENTRATION_INVALID_INPUT", message);
}

function normalizeKey(dimension: ConcentrationDimension, key: unknown): string {
  if (typeof key !== "string" || key.trim().length === 0) {
    throw invalid(`segment key for ${dimension} must be a non-blank string`);
  }
  const trimmed = key.trim();
  if (dimension === "country") {
    const code = trimmed.toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) {
      throw invalid(`country segment key must be an ISO alpha-2 code: ${key}`);
    }
    return code;
  }
  if (dimension === "risk_band") {
    const band = trimmed.toLowerCase();
    if (!RISK_BANDS.includes(band as RiskBand)) {
      throw invalid(`unknown risk band segment key: ${key}`);
    }
    return band;
  }
  return trimmed.toLowerCase();
}

function normalizeLimit(limit: SegmentLimit): NormalizedLimit {
  if (!limit || typeof limit !== "object" || Array.isArray(limit)) {
    throw invalid("segment limit must be an object");
  }
  if (!CONCENTRATION_DIMENSIONS.includes(limit.dimension)) {
    throw invalid(`unknown concentration dimension: ${String(limit.dimension)}`);
  }
  const key = normalizeKey(limit.dimension, limit.key);
  const hasCount = limit.maxCount !== undefined;
  const hasShare = limit.maxShareBps !== undefined;
  if (hasCount === hasShare) {
    throw invalid(
      `segment ${limit.dimension}:${key} must declare exactly one of maxCount / maxShareBps`,
    );
  }
  if (hasCount) {
    if (
      typeof limit.maxCount !== "number" ||
      !Number.isInteger(limit.maxCount) ||
      limit.maxCount <= 0
    ) {
      throw invalid(`maxCount for ${limit.dimension}:${key} must be a positive whole number`);
    }
    return { dimension: limit.dimension, key, maxCount: limit.maxCount, maxShareBps: null };
  }
  if (
    typeof limit.maxShareBps !== "number" ||
    !Number.isInteger(limit.maxShareBps) ||
    limit.maxShareBps <= 0 ||
    limit.maxShareBps > 10000
  ) {
    throw invalid(
      `maxShareBps for ${limit.dimension}:${key} must be a whole number in 1..10000`,
    );
  }
  return { dimension: limit.dimension, key, maxCount: null, maxShareBps: limit.maxShareBps };
}

function normalizeLimits(limits: SegmentLimit[]): NormalizedLimit[] {
  if (!Array.isArray(limits)) {
    throw invalid("segment limits must be an array");
  }
  const normalized = limits.map(normalizeLimit);
  const seen = new Set<string>();
  for (const limit of normalized) {
    const id = `${limit.dimension}:${limit.key}`;
    if (seen.has(id)) {
      throw invalid(`duplicate segment limit: ${id}`);
    }
    seen.add(id);
  }
  return normalized;
}

function normalizeMember(member: PortfolioMember): Omit<MemberRecord, "approvedAtMs"> {
  if (!member || typeof member !== "object") {
    throw invalid("portfolio member must be an object");
  }
  return {
    country: normalizeKey("country", member.country),
    industry: normalizeKey("industry", member.industry),
    riskBand: normalizeKey("risk_band", member.riskBand) as RiskBand,
  };
}

function segmentOf(member: Omit<MemberRecord, "approvedAtMs">, dimension: ConcentrationDimension): string {
  if (dimension === "country") return member.country;
  if (dimension === "industry") return member.industry;
  return member.riskBand;
}

export interface SegmentOccupancy {
  dimension: ConcentrationDimension;
  key: string;
  /** Members currently in the segment. */
  count: number;
  /** Members if the candidate were admitted (check/admit only). */
  projectedCount: number;
  /** Share of the book after admission, basis points (floored). */
  projectedShareBps: number;
  maxCount: number | null;
  maxShareBps: number | null;
  /**
   * Further approvals this segment could still take after the
   * candidate; negative when already over the cap, null when a
   * 100% share cap never binds.
   */
  headroom: number | null;
  /** Projected occupancy as a fraction of the cap (1 = exactly at cap). */
  utilization: number;
  breached: boolean;
}

export interface ConcentrationCheck {
  allowed: boolean;
  /** Every declared segment the candidate falls into. */
  segments: SegmentOccupancy[];
  breaches: SegmentOccupancy[];
  /** Highest-utilization segment, breached or not; null if none apply. */
  tightest: SegmentOccupancy | null;
  totalMembers: number;
}

export type AdmitResult =
  | { status: "admitted"; check: ConcentrationCheck }
  | {
      status: "refused";
      code: "CONCENTRATION_LIMIT";
      breaches: SegmentOccupancy[];
      tightest: SegmentOccupancy;
      check: ConcentrationCheck;
    };

export interface SegmentReport extends Omit<SegmentOccupancy, "projectedCount" | "projectedShareBps"> {
  shareBps: number;
  status: "ok" | "warning" | "breached";
  /** Approvals into this segment inside the trend window. */
  recentApprovals: number;
}

export interface ConcentrationReport {
  policyVersion: string;
  totalMembers: number;
  trendWindowDays: number;
  recentApprovals: number;
  segments: SegmentReport[];
  /** Back-book sampling suggestions for warning/breached segments. */
  reviewSampling: Array<{
    dimension: ConcentrationDimension;
    key: string;
    status: "warning" | "breached";
    suggestedSampleSize: number;
  }>;
}

export interface ConcentrationOptions {
  limits: SegmentLimit[];
  policyVersion?: string;
  /** Utilization fraction (0..1] at which a segment warns. Default 0.8. */
  warningThreshold?: number;
  /** Existing book imported without cap checks. */
  seed?: PortfolioMember[];
  audit?: AuditLog;
}

export class PortfolioConcentration {
  private limits: NormalizedLimit[];
  private policyVersion: string;
  private readonly warningThreshold: number;
  private readonly audit?: AuditLog;
  private readonly members: MemberRecord[] = [];

  constructor(options: ConcentrationOptions) {
    if (!options || typeof options !== "object") {
      throw invalid("concentration options must be an object");
    }
    this.limits = normalizeLimits(options.limits);
    this.policyVersion = this.requireVersion(options.policyVersion ?? "sample-v1");
    const threshold = options.warningThreshold ?? 0.8;
    if (typeof threshold !== "number" || !(threshold > 0) || threshold > 1) {
      throw invalid("warningThreshold must be a fraction in (0, 1]");
    }
    this.warningThreshold = threshold;
    this.audit = options.audit;
    for (const member of options.seed ?? []) {
      this.members.push({
        ...normalizeMember(member),
        approvedAtMs: (member.approvedAt ?? new Date()).getTime(),
      });
    }
  }

  private requireVersion(version: unknown): string {
    if (typeof version !== "string" || version.trim().length === 0 || version.trim().length > 128) {
      throw invalid("policy version must be 1-128 characters");
    }
    return version.trim();
  }

  private countIn(limit: NormalizedLimit): number {
    let count = 0;
    for (const member of this.members) {
      if (segmentOf(member, limit.dimension) === limit.key) count += 1;
    }
    return count;
  }

  /**
   * Occupancy of one segment after hypothetically adding `adding`
   * members to it (and to the book). Exactly at the cap is allowed;
   * only exceeding it breaches.
   */
  private occupancy(limit: NormalizedLimit, adding: number): SegmentOccupancy {
    const count = this.countIn(limit);
    const projectedCount = count + adding;
    const projectedTotal = this.members.length + adding;
    const projectedShareBps =
      projectedTotal === 0 ? 0 : Math.floor((projectedCount * 10000) / projectedTotal);
    let breached: boolean;
    let utilization: number;
    let headroom: number | null;
    if (limit.maxCount !== null) {
      breached = projectedCount > limit.maxCount;
      utilization = projectedCount / limit.maxCount;
      headroom = limit.maxCount - projectedCount;
    } else {
      const cap = limit.maxShareBps as number;
      // Integer cross-multiplication: projected share vs cap, exact
      // at the boundary.
      breached = projectedCount * 10000 > cap * projectedTotal;
      utilization =
        projectedTotal === 0 ? 0 : (projectedCount * 10000) / (cap * projectedTotal);
      // Largest x with (projectedCount + x) * 10000 <= cap * (projectedTotal + x).
      headroom =
        cap === 10000
          ? null
          : Math.floor(
              (cap * projectedTotal - projectedCount * 10000) / (10000 - cap),
            );
    }
    return {
      dimension: limit.dimension,
      key: limit.key,
      count,
      projectedCount,
      projectedShareBps,
      maxCount: limit.maxCount,
      maxShareBps: limit.maxShareBps,
      headroom,
      utilization,
      breached,
    };
  }

  private static tightestOf(segments: SegmentOccupancy[]): SegmentOccupancy | null {
    let tightest: SegmentOccupancy | null = null;
    for (const segment of segments) {
      if (tightest === null || segment.utilization > tightest.utilization) {
        tightest = segment;
      }
    }
    return tightest;
  }

  /** Pure pre-approval check; records nothing. */
  check(candidate: PortfolioMember): ConcentrationCheck {
    const normalized = normalizeMember(candidate);
    const segments = this.limits
      .filter((limit) => segmentOf(normalized, limit.dimension) === limit.key)
      .map((limit) => this.occupancy(limit, 1));
    const breaches = segments.filter((segment) => segment.breached);
    return {
      allowed: breaches.length === 0,
      segments,
      breaches,
      tightest: PortfolioConcentration.tightestOf(segments),
      totalMembers: this.members.length,
    };
  }

  /**
   * Check and record an approval atomically. A breaching candidate
   * is refused by name and occupies nothing.
   */
  admit(candidate: PortfolioMember, at = new Date()): AdmitResult {
    const check = this.check(candidate);
    if (!check.allowed) {
      const tightest = PortfolioConcentration.tightestOf(check.breaches) as SegmentOccupancy;
      this.audit?.append(
        "portfolio-concentration",
        "concentration_admission_refused",
        {
          policyVersion: this.policyVersion,
          code: "CONCENTRATION_LIMIT",
          breaches: check.breaches.map((b) => `${b.dimension}:${b.key}`),
          tightest: `${tightest.dimension}:${tightest.key}`,
        },
        at,
      );
      return { status: "refused", code: "CONCENTRATION_LIMIT", breaches: check.breaches, tightest, check };
    }
    this.members.push({
      ...normalizeMember(candidate),
      approvedAtMs: (candidate.approvedAt ?? at).getTime(),
    });
    this.audit?.append(
      "portfolio-concentration",
      "concentration_admission_recorded",
      {
        policyVersion: this.policyVersion,
        totalMembers: this.members.length,
        tightest:
          check.tightest === null
            ? null
            : `${check.tightest.dimension}:${check.tightest.key}`,
      },
      at,
    );
    return { status: "admitted", check };
  }

  /**
   * Remove one member matching the segment attributes (e.g. a
   * customer exit shrinking the book). Refused by name when no such
   * member exists, so counts never silently go negative.
   */
  withdraw(member: PortfolioMember, at = new Date()): { totalMembers: number } {
    const normalized = normalizeMember(member);
    const index = this.members.findIndex(
      (existing) =>
        existing.country === normalized.country &&
        existing.industry === normalized.industry &&
        existing.riskBand === normalized.riskBand,
    );
    if (index === -1) {
      throw new ConcentrationError(
        "CONCENTRATION_MEMBER_NOT_FOUND",
        "no portfolio member matches these segment attributes",
      );
    }
    this.members.splice(index, 1);
    this.audit?.append(
      "portfolio-concentration",
      "concentration_member_withdrawn",
      { policyVersion: this.policyVersion, totalMembers: this.members.length },
      at,
    );
    return { totalMembers: this.members.length };
  }

  /**
   * Replace the caps for future admissions. Admitted members are
   * never removed retroactively; a tightened cap shows as breached
   * in the report until withdrawals bring the segment back under.
   */
  updateLimits(
    limits: SegmentLimit[],
    input: { policyVersion: string; changedBy: string; at?: Date },
  ): void {
    if (!input || typeof input !== "object") {
      throw invalid("limit update must name a policy version and changer");
    }
    const version = this.requireVersion(input.policyVersion);
    if (typeof input.changedBy !== "string" || input.changedBy.trim().length === 0) {
      throw invalid("changedBy must be a non-blank string");
    }
    const normalized = normalizeLimits(limits);
    const previousVersion = this.policyVersion;
    this.limits = normalized;
    this.policyVersion = version;
    this.audit?.append(
      "portfolio-concentration",
      "concentration_limits_updated",
      {
        policyVersion: version,
        previousVersion,
        changedBy: input.changedBy.trim(),
        segments: normalized.map((limit) => `${limit.dimension}:${limit.key}`),
      },
      input.at ?? new Date(),
    );
  }

  report(at = new Date(), trendWindowDays = 30): ConcentrationReport {
    if (!Number.isInteger(trendWindowDays) || trendWindowDays <= 0) {
      throw invalid("trendWindowDays must be a positive whole number");
    }
    const windowStart = at.getTime() - trendWindowDays * DAY_MS;
    const recent = (predicate: (member: MemberRecord) => boolean) =>
      this.members.filter(
        (member) => member.approvedAtMs > windowStart && member.approvedAtMs <= at.getTime() && predicate(member),
      ).length;
    const segments: SegmentReport[] = this.limits.map((limit) => {
      const occupancy = this.occupancy(limit, 0);
      const status: SegmentReport["status"] = occupancy.breached
        ? "breached"
        : occupancy.utilization >= this.warningThreshold
          ? "warning"
          : "ok";
      return {
        dimension: occupancy.dimension,
        key: occupancy.key,
        count: occupancy.count,
        shareBps: occupancy.projectedShareBps,
        maxCount: occupancy.maxCount,
        maxShareBps: occupancy.maxShareBps,
        headroom: occupancy.headroom,
        utilization: occupancy.utilization,
        breached: occupancy.breached,
        status,
        recentApprovals: recent(
          (member) => segmentOf(member, limit.dimension) === limit.key,
        ),
      };
    });
    return {
      policyVersion: this.policyVersion,
      totalMembers: this.members.length,
      trendWindowDays,
      recentApprovals: recent(() => true),
      segments,
      reviewSampling: segments
        .filter((segment) => segment.status !== "ok" && segment.count > 0)
        .map((segment) => ({
          dimension: segment.dimension,
          key: segment.key,
          status: segment.status as "warning" | "breached",
          // Sample policy: review a tenth of the segment, at least one.
          suggestedSampleSize: Math.max(1, Math.ceil(segment.count / 10)),
        })),
    };
  }
}
