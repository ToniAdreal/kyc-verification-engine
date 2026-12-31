/**
 * PEP family and close-associate handling (relationship graph).
 *
 * Screening the politically exposed person alone leaves the obvious
 * gap: a spouse, child, or close business associate onboarding as an
 * ordinary customer while the PEP link sits in a declaration nobody
 * propagated. This module makes the declared relationship graph the
 * unit of diligence:
 *
 * - Relationships are declared between named persons with a named
 *   type (`spouse`, `child`, `parent`, `business_associate`, ...).
 *   Edges traverse both ways (a declared `child` edge reads back as
 *   `parent`), traversal is cycle-safe, and malformed declarations —
 *   unknown endpoints, self-relationships, duplicate edges, unknown
 *   types, impossible office dates — fail closed at construction.
 * - Risk propagates along the strongest path to a PEP. Path strength
 *   is the weakest link on the path (a spouse's business associate
 *   is only as linked as the associate edge), graded by relation
 *   type. Strength at or above the policy threshold inherits the
 *   PEP-associated flag *and* the enhanced-due-diligence evidence
 *   gate from CDD tiering; below it the person is flagged for
 *   enhanced monitoring but not gated. Exactly at the threshold
 *   gates — the boundary is pinned, not approximate.
 * - `screenAll` watchlist-screens every declared person, not only
 *   the PEP, and each hit names the relationship chain that links
 *   the hit person to a PEP, so a reviewer sees *why* this person
 *   is in scope.
 * - Leaving office does not end diligence on the spot. During the
 *   caller-declared cooling-off period the PEP and their related
 *   parties keep EDD; after it expires they still do not downgrade
 *   automatically — the assessment flips to
 *   `downgrade_review_required` and EDD stays until a named
 *   reviewer clears the downgrade. A clearance is keyed to the
 *   specific term of office, so a later term re-arms the gate.
 *   `downgradeReviewEvent` renders the expiry as a targeted
 *   perpetual-KYC style review descriptor for the caller's queue.
 *
 * Honest boundary: who counts as a PEP, which relationships count,
 * the strength grades, and the cooling-off length are all
 * caller-declared sample policy, not any jurisdiction's PEP
 * definition. Relationships are taken as declared; this module
 * verifies no family or business tie itself, and screening runs
 * over the caller's (sample) watchlist.
 */

import type { AuditLog } from "./audit.js";
import {
  CDD_REQUIRED_EVIDENCE,
  type CddEvidence,
  type CddEvidenceItem,
} from "./cdd.js";
import type { ScreeningHit, Watchlist } from "./screening.js";

export type PepRelationType =
  | "spouse"
  | "partner"
  | "child"
  | "parent"
  | "sibling"
  | "household_member"
  | "close_associate"
  | "business_associate";

export const PEP_RELATION_TYPES: readonly PepRelationType[] = [
  "spouse",
  "partner",
  "child",
  "parent",
  "sibling",
  "household_member",
  "close_associate",
  "business_associate",
];

/**
 * Sample propagation strength per relation type, 0-100. Family
 * grades above close/business associates; the policy threshold
 * decides which grades inherit the EDD gate.
 */
export const PEP_RELATION_STRENGTH: Record<PepRelationType, number> = {
  spouse: 100,
  partner: 90,
  child: 80,
  parent: 70,
  sibling: 60,
  household_member: 50,
  close_associate: 40,
  business_associate: 30,
};

const INVERSE_RELATION: Record<PepRelationType, PepRelationType> = {
  spouse: "spouse",
  partner: "partner",
  child: "parent",
  parent: "child",
  sibling: "sibling",
  household_member: "household_member",
  close_associate: "close_associate",
  business_associate: "business_associate",
};

const FAMILY_RELATIONS: ReadonlySet<PepRelationType> = new Set([
  "spouse",
  "partner",
  "child",
  "parent",
  "sibling",
]);

export interface PepPerson {
  /** Caller-supplied opaque identifier. */
  id: string;
  /** Declared name, used for watchlist screening. */
  name: string;
  /** True when the caller declares this person a PEP. */
  isPep?: boolean;
  /** Declared public function, recorded verbatim (e.g. "minister"). */
  pepRole?: string;
  /** When the term of office started, if declared. */
  pepSince?: Date | string;
  /** When the PEP left office; starts the cooling-off clock. */
  pepLeftOfficeAt?: Date | string;
}

export interface PepRelationship {
  fromId: string;
  toId: string;
  /** `toId` is the `type` of `fromId` (e.g. to is the child of from). */
  type: PepRelationType;
}

export interface PepAssociatePolicy {
  version: string;
  /**
   * Path strength at or above this inherits the EDD evidence gate.
   * Default 50: household members and closer family gate, close and
   * business associates are monitoring-flagged only.
   */
  eddStrengthThreshold: number;
  /** Days EDD continues after the PEP leaves office. Default 365. */
  coolingOffDays: number;
  /** Review cadence while EDD applies, days. Default 180. */
  eddReviewCadenceDays: number;
  /** Review cadence for monitoring-flagged associates. Default 365. */
  monitoringReviewCadenceDays: number;
}

export const DEFAULT_PEP_ASSOCIATE_POLICY: PepAssociatePolicy = {
  version: "sample-v1",
  eddStrengthThreshold: 50,
  coolingOffDays: 365,
  eddReviewCadenceDays: 180,
  monitoringReviewCadenceDays: 365,
};

export type PepAssociateErrorCode =
  | "PEP_ASSOCIATE_INVALID_INPUT"
  | "PEP_PERSON_NOT_FOUND"
  | "PEP_COOLING_OFF_ACTIVE"
  | "PEP_DOWNGRADE_REVIEW_NOT_REQUIRED";

export class PepAssociateError extends Error {
  readonly code: PepAssociateErrorCode;
  constructor(code: PepAssociateErrorCode, message: string) {
    super(message);
    this.name = "PepAssociateError";
    this.code = code;
  }
}

function invalid(message: string): PepAssociateError {
  return new PepAssociateError("PEP_ASSOCIATE_INVALID_INPUT", message);
}

const DAY_MS = 24 * 60 * 60 * 1000;

export function resolvePepAssociatePolicy(
  input: Partial<PepAssociatePolicy> = {},
): PepAssociatePolicy {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw invalid("PEP associate policy must be an object");
  }
  const policy = { ...DEFAULT_PEP_ASSOCIATE_POLICY, ...input };
  if (
    typeof policy.version !== "string" ||
    policy.version.trim().length === 0 ||
    policy.version.length > 128
  ) {
    throw invalid("PEP associate policy version must be 1-128 characters");
  }
  if (
    typeof policy.eddStrengthThreshold !== "number" ||
    !Number.isFinite(policy.eddStrengthThreshold) ||
    policy.eddStrengthThreshold <= 0 ||
    policy.eddStrengthThreshold > 100
  ) {
    throw invalid("eddStrengthThreshold must be in (0, 100]");
  }
  for (const field of [
    "coolingOffDays",
    "eddReviewCadenceDays",
    "monitoringReviewCadenceDays",
  ] as const) {
    const value = policy[field];
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
      throw invalid(`${field} must be a non-negative whole number of days`);
    }
  }
  if (policy.eddReviewCadenceDays === 0 || policy.monitoringReviewCadenceDays === 0) {
    throw invalid("review cadences must be at least one day");
  }
  return policy;
}

interface PersonRecord {
  id: string;
  name: string;
  isPep: boolean;
  pepRole: string | null;
  pepSinceMs: number | null;
  pepLeftOfficeMs: number | null;
}

interface Edge {
  toId: string;
  /** Relation of `toId` seen from the node this edge hangs off. */
  type: PepRelationType;
  strength: number;
}

function parseInstant(value: Date | string, field: string): number {
  const ms = value instanceof Date ? value.getTime() : Date.parse(value);
  if (typeof value !== "string" && !(value instanceof Date)) {
    throw invalid(`${field} must be a Date or ISO string`);
  }
  if (!Number.isFinite(ms)) throw invalid(`${field} is not a valid instant`);
  return ms;
}

export interface PepPathStep {
  fromId: string;
  toId: string;
  /** `toId` is the `relationType` of `fromId` along this step. */
  relationType: PepRelationType;
  strength: number;
}

export type PepLinkStatus =
  | "active_pep"
  | "cooling_off"
  | "downgrade_review_required"
  | "cleared"
  | "not_associated";

export type PepDiligence = "edd" | "enhanced_monitoring" | "standard";

export type PepReasonCode =
  | "PEP_SELF"
  | "PEP_FAMILY_EDD"
  | "PEP_CLOSE_ASSOCIATE_EDD"
  | "PEP_ASSOCIATED_MONITORING"
  | "PEP_COOLING_OFF_EDD"
  | "PEP_DOWNGRADE_REVIEW_REQUIRED";

export interface PepLink {
  pepId: string;
  /** Weakest-link strength of the strongest path to this PEP. */
  strength: number;
  /** Steps from the assessed person to the PEP; empty for self. */
  path: PepPathStep[];
  status: Exclude<PepLinkStatus, "not_associated">;
  /** Cooling-off end for this PEP's term, when they have left office. */
  coolingOffEndsAt: string | null;
}

export interface PepAssociateAssessment {
  personId: string;
  isPep: boolean;
  pepAssociated: boolean;
  /** Strongest live link strength; 100 for a PEP, 0 when unlinked. */
  associationStrength: number;
  status: PepLinkStatus;
  diligence: PepDiligence;
  eddRequired: boolean;
  /** True while a cooling-off expiry awaits a named reviewer. */
  downgradeReviewRequired: boolean;
  reasonCodes: PepReasonCode[];
  /** Every PEP this person links to, strongest first. */
  links: PepLink[];
  /** The link that drives the assessment, when any. */
  strongestLink: PepLink | null;
  requiredEvidence: CddEvidenceItem[];
  missingEvidence: CddEvidenceItem[];
  /** EDD gate: approval blocked while required evidence is missing. */
  approvalBlocked: boolean;
  reviewCadenceDays: number | null;
  nextReviewDueAt: string | null;
  policyVersion: string;
}

export interface PepScreeningEntry {
  personId: string;
  isPep: boolean;
  hits: ScreeningHit[];
  /** Chain from this person to the driving PEP; empty for the PEP. */
  pepChain: PepPathStep[];
  linkedPepId: string | null;
  diligence: PepDiligence;
}

export interface PepScreeningReport {
  listVersion: string;
  threshold: number;
  screenedCount: number;
  hitPersonIds: string[];
  entries: PepScreeningEntry[];
}

export interface PepAssociateReport {
  totalPersons: number;
  pepCount: number;
  eddPersonIds: string[];
  monitoringPersonIds: string[];
  downgradeReviewQueue: Array<{
    personId: string;
    pepId: string;
    coolingOffEndsAt: string;
  }>;
  policyVersion: string;
}

export class PepAssociateGraph {
  private readonly persons = new Map<string, PersonRecord>();
  private readonly adjacency = new Map<string, Edge[]>();
  private readonly policy: PepAssociatePolicy;
  private readonly audit: AuditLog | null;
  /** personId|pepId|leftOfficeMs keys a reviewer has cleared. */
  private readonly clearedDowngrades = new Set<string>();

  constructor(opts: {
    persons: PepPerson[];
    relationships: PepRelationship[];
    policy?: Partial<PepAssociatePolicy>;
    audit?: AuditLog;
  }) {
    if (!opts || typeof opts !== "object") throw invalid("options must be an object");
    this.policy = resolvePepAssociatePolicy(opts.policy ?? {});
    this.audit = opts.audit ?? null;
    if (!Array.isArray(opts.persons) || opts.persons.length === 0) {
      throw invalid("persons must be a non-empty array");
    }
    for (const person of opts.persons) {
      if (!person || typeof person !== "object") throw invalid("person must be an object");
      if (typeof person.id !== "string" || person.id.trim().length === 0) {
        throw invalid("person id must be a non-blank string");
      }
      const id = person.id.trim();
      if (this.persons.has(id)) throw invalid(`duplicate person id: ${id}`);
      if (typeof person.name !== "string" || person.name.trim().length === 0) {
        throw invalid(`person ${id} name must be a non-blank string`);
      }
      const isPep = person.isPep === true;
      if (!isPep && (person.pepSince !== undefined || person.pepLeftOfficeAt !== undefined)) {
        throw invalid(`person ${id} declares office dates but is not a PEP`);
      }
      const pepSinceMs =
        person.pepSince === undefined ? null : parseInstant(person.pepSince, "pepSince");
      const pepLeftOfficeMs =
        person.pepLeftOfficeAt === undefined
          ? null
          : parseInstant(person.pepLeftOfficeAt, "pepLeftOfficeAt");
      if (pepSinceMs !== null && pepLeftOfficeMs !== null && pepLeftOfficeMs < pepSinceMs) {
        throw invalid(`person ${id} left office before taking it`);
      }
      this.persons.set(id, {
        id,
        name: person.name.trim(),
        isPep,
        pepRole:
          typeof person.pepRole === "string" && person.pepRole.trim().length > 0
            ? person.pepRole.trim()
            : null,
        pepSinceMs,
        pepLeftOfficeMs,
      });
      this.adjacency.set(id, []);
    }
    if (!Array.isArray(opts.relationships)) {
      throw invalid("relationships must be an array");
    }
    const seenEdges = new Set<string>();
    for (const rel of opts.relationships) {
      if (!rel || typeof rel !== "object") throw invalid("relationship must be an object");
      if (!PEP_RELATION_TYPES.includes(rel.type)) {
        throw invalid(`unknown relationship type: ${String(rel.type)}`);
      }
      const fromId = typeof rel.fromId === "string" ? rel.fromId.trim() : "";
      const toId = typeof rel.toId === "string" ? rel.toId.trim() : "";
      if (!this.persons.has(fromId)) {
        throw invalid(`relationship references unknown person: ${String(rel.fromId)}`);
      }
      if (!this.persons.has(toId)) {
        throw invalid(`relationship references unknown person: ${String(rel.toId)}`);
      }
      if (fromId === toId) throw invalid(`self-relationship is not declarable: ${fromId}`);
      const key = [fromId, toId].sort().join("|") + "|" + rel.type;
      const inverseKey =
        [fromId, toId].sort().join("|") + "|" + INVERSE_RELATION[rel.type];
      if (seenEdges.has(key) || seenEdges.has(inverseKey)) {
        throw invalid(`duplicate relationship: ${fromId} ${rel.type} ${toId}`);
      }
      seenEdges.add(key);
      const strength = PEP_RELATION_STRENGTH[rel.type];
      this.adjacency.get(fromId)!.push({ toId, type: rel.type, strength });
      this.adjacency
        .get(toId)!
        .push({ toId: fromId, type: INVERSE_RELATION[rel.type], strength });
    }
  }

  private requirePerson(personId: string): PersonRecord {
    const person = this.persons.get(personId);
    if (!person) {
      throw new PepAssociateError("PEP_PERSON_NOT_FOUND", `unknown person: ${personId}`);
    }
    return person;
  }

  private linkStatus(personId: string, pep: PersonRecord, nowMs: number): PepLink["status"] {
    if (pep.pepLeftOfficeMs === null) return "active_pep";
    const coolingEnds = pep.pepLeftOfficeMs + this.policy.coolingOffDays * DAY_MS;
    // Exactly at the cooling-off end the period has expired.
    if (nowMs < coolingEnds) return "cooling_off";
    const key = `${personId}|${pep.id}|${pep.pepLeftOfficeMs}`;
    return this.clearedDowngrades.has(key) ? "cleared" : "downgrade_review_required";
  }

  /**
   * Strongest (maximin) path from `startId` to every reachable PEP.
   * Each node's best-known weakest-link strength only improves, so
   * cycles terminate instead of looping.
   */
  private strongestPathsToPeps(startId: string): Map<string, { strength: number; path: PepPathStep[] }> {
    const best = new Map<string, { strength: number; path: PepPathStep[] }>();
    best.set(startId, { strength: 100, path: [] });
    // Simple priority walk: graphs here are declaration-sized.
    const queue: string[] = [startId];
    while (queue.length > 0) {
      // Visit the currently strongest frontier node first.
      queue.sort((a, b) => (best.get(b)?.strength ?? 0) - (best.get(a)?.strength ?? 0));
      const current = queue.shift()!;
      const currentBest = best.get(current)!;
      for (const edge of this.adjacency.get(current) ?? []) {
        const strength = Math.min(currentBest.strength, edge.strength);
        const known = best.get(edge.toId);
        if (known && known.strength >= strength) continue;
        best.set(edge.toId, {
          strength,
          path: [
            ...currentBest.path,
            {
              fromId: current,
              toId: edge.toId,
              relationType: edge.type,
              strength: edge.strength,
            },
          ],
        });
        queue.push(edge.toId);
      }
    }
    const toPeps = new Map<string, { strength: number; path: PepPathStep[] }>();
    for (const [id, value] of best) {
      if (this.persons.get(id)?.isPep) toPeps.set(id, value);
    }
    return toPeps;
  }

  assess(
    personId: string,
    opts: { now?: Date; evidence?: CddEvidence } = {},
  ): PepAssociateAssessment {
    const person = this.requirePerson(personId);
    const now = opts.now ?? new Date();
    const nowMs = now.getTime();
    if (!Number.isFinite(nowMs)) throw invalid("now must be a valid Date");

    const links: PepLink[] = [...this.strongestPathsToPeps(personId).entries()]
      .map(([pepId, { strength, path }]) => {
        const pep = this.persons.get(pepId)!;
        return {
          pepId,
          strength: pepId === personId ? 100 : strength,
          path,
          status: this.linkStatus(personId, pep, nowMs),
          coolingOffEndsAt:
            pep.pepLeftOfficeMs === null
              ? null
              : new Date(
                  pep.pepLeftOfficeMs + this.policy.coolingOffDays * DAY_MS,
                ).toISOString(),
        };
      })
      .sort((a, b) => b.strength - a.strength || a.pepId.localeCompare(b.pepId));

    const liveLinks = links.filter((l) => l.status !== "cleared");
    const strongestLink = liveLinks[0] ?? null;
    const pepAssociated = strongestLink !== null;
    const associationStrength = strongestLink?.strength ?? 0;
    const downgradeReviewRequired = liveLinks.some(
      (l) => l.status === "downgrade_review_required",
    );

    const eddRequired =
      pepAssociated && associationStrength >= this.policy.eddStrengthThreshold;
    const diligence: PepDiligence = eddRequired
      ? "edd"
      : pepAssociated
        ? "enhanced_monitoring"
        : "standard";

    const reasonCodes: PepReasonCode[] = [];
    if (person.isPep && strongestLink?.pepId === personId) {
      reasonCodes.push("PEP_SELF");
    } else if (strongestLink) {
      const firstStep = strongestLink.path[0];
      if (eddRequired && firstStep && FAMILY_RELATIONS.has(firstStep.relationType)) {
        reasonCodes.push("PEP_FAMILY_EDD");
      } else if (eddRequired) {
        reasonCodes.push("PEP_CLOSE_ASSOCIATE_EDD");
      } else {
        reasonCodes.push("PEP_ASSOCIATED_MONITORING");
      }
    }
    if (liveLinks.some((l) => l.status === "cooling_off")) {
      reasonCodes.push("PEP_COOLING_OFF_EDD");
    }
    if (downgradeReviewRequired) {
      reasonCodes.push("PEP_DOWNGRADE_REVIEW_REQUIRED");
    }

    const requiredEvidence = [
      ...(eddRequired
        ? CDD_REQUIRED_EVIDENCE.enhanced
        : CDD_REQUIRED_EVIDENCE.standard),
    ];
    const evidence = opts.evidence ?? {};
    const satisfied: Record<CddEvidenceItem, boolean> = {
      identity_document: evidence.identityDocumentVerified === true,
      proof_of_address: evidence.proofOfAddressVerified === true,
      source_of_funds: evidence.sourceOfFundsConsistent === true,
      source_of_wealth: evidence.sourceOfWealthDeclared === true,
      senior_approval:
        typeof evidence.seniorApprovalBy === "string" &&
        evidence.seniorApprovalBy.trim().length > 0,
    };
    const missingEvidence = requiredEvidence.filter((item) => !satisfied[item]);
    const approvalBlocked = eddRequired && missingEvidence.length > 0;

    const reviewCadenceDays = eddRequired
      ? this.policy.eddReviewCadenceDays
      : diligence === "enhanced_monitoring"
        ? this.policy.monitoringReviewCadenceDays
        : null;

    const status: PepLinkStatus = !pepAssociated
      ? links.length > 0
        ? "cleared"
        : "not_associated"
      : downgradeReviewRequired &&
          !liveLinks.some((l) => l.status === "active_pep" || l.status === "cooling_off")
        ? "downgrade_review_required"
        : liveLinks.some((l) => l.status === "active_pep")
          ? "active_pep"
          : "cooling_off";

    return {
      personId,
      isPep: person.isPep,
      pepAssociated,
      associationStrength,
      status,
      diligence,
      eddRequired,
      downgradeReviewRequired,
      reasonCodes,
      links,
      strongestLink,
      requiredEvidence,
      missingEvidence,
      approvalBlocked,
      reviewCadenceDays,
      nextReviewDueAt:
        reviewCadenceDays === null
          ? null
          : new Date(nowMs + reviewCadenceDays * DAY_MS).toISOString(),
      policyVersion: this.policy.version,
    };
  }

  /** Every person linked to a PEP, strongest first, PEP excluded. */
  relatedParties(
    pepId: string,
    now: Date = new Date(),
  ): PepAssociateAssessment[] {
    const pep = this.requirePerson(pepId);
    if (!pep.isPep) throw invalid(`person ${pepId} is not declared a PEP`);
    return [...this.persons.keys()]
      .filter((id) => id !== pepId)
      .map((id) => this.assess(id, { now }))
      .filter((a) => a.links.some((l) => l.pepId === pepId && l.status !== "cleared"))
      .sort(
        (a, b) =>
          b.associationStrength - a.associationStrength ||
          a.personId.localeCompare(b.personId),
      );
  }

  /**
   * Watchlist-screen every declared person. A hit on a related party
   * names the chain to the driving PEP; a hit on the PEP names
   * itself. Nobody is skipped because they are "only family".
   */
  screenAll(watchlist: Watchlist, opts: { now?: Date; threshold?: number } = {}): PepScreeningReport {
    if (!watchlist || typeof watchlist.screen !== "function") {
      throw invalid("watchlist must be a Watchlist");
    }
    const now = opts.now ?? new Date();
    const threshold = opts.threshold ?? 0.85;
    const entries: PepScreeningEntry[] = [...this.persons.values()]
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((person) => {
        const result = watchlist.screen(person.name, threshold);
        const assessment = this.assess(person.id, { now });
        return {
          personId: person.id,
          isPep: person.isPep,
          hits: result.hits,
          pepChain: assessment.strongestLink?.path ?? [],
          linkedPepId: assessment.strongestLink?.pepId ?? null,
          diligence: assessment.diligence,
        };
      });
    return {
      listVersion: watchlist.version,
      threshold,
      screenedCount: entries.length,
      hitPersonIds: entries.filter((e) => e.hits.length > 0).map((e) => e.personId),
      entries,
    };
  }

  /**
   * Clear a downgrade after cooling-off expiry. Refused by name
   * while cooling-off still runs (`PEP_COOLING_OFF_ACTIVE`) and
   * when no expired link awaits review. Until this is called the
   * assessment keeps EDD — expiry alone never downgrades.
   */
  clearDowngradeReview(
    personId: string,
    opts: { reviewer: string; reason: string; now?: Date },
  ): PepAssociateAssessment {
    this.requirePerson(personId);
    if (typeof opts?.reviewer !== "string" || opts.reviewer.trim().length === 0) {
      throw invalid("downgrade clearance requires a named reviewer");
    }
    if (typeof opts?.reason !== "string" || opts.reason.trim().length === 0) {
      throw invalid("downgrade clearance requires a reason");
    }
    const now = opts.now ?? new Date();
    const nowMs = now.getTime();
    if (!Number.isFinite(nowMs)) throw invalid("now must be a valid Date");
    const assessment = this.assess(personId, { now });
    const expired = assessment.links.filter(
      (l) => l.status === "downgrade_review_required",
    );
    if (expired.length === 0) {
      if (assessment.links.some((l) => l.status === "cooling_off")) {
        throw new PepAssociateError(
          "PEP_COOLING_OFF_ACTIVE",
          `cooling-off still running for ${personId}; EDD continues`,
        );
      }
      throw new PepAssociateError(
        "PEP_DOWNGRADE_REVIEW_NOT_REQUIRED",
        `no expired cooling-off link awaits review for ${personId}`,
      );
    }
    for (const link of expired) {
      const pep = this.persons.get(link.pepId)!;
      this.clearedDowngrades.add(`${personId}|${link.pepId}|${pep.pepLeftOfficeMs}`);
    }
    this.audit?.append(
      personId,
      "pep_associate_downgrade_cleared",
      {
        personId,
        pepIds: expired.map((l) => l.pepId),
        reviewer: opts.reviewer.trim(),
        reason: opts.reason.trim(),
        policyVersion: this.policy.version,
      },
      now,
    );
    return this.assess(personId, { now });
  }

  /**
   * Targeted-review descriptor for a cooling-off expiry, shaped for
   * the caller's perpetual-KYC queue. Null when no link is awaiting
   * downgrade review.
   */
  downgradeReviewEvent(
    personId: string,
    now: Date = new Date(),
  ): {
    eventType: "pep_cooling_off_expired";
    scope: "targeted";
    severity: "high";
    personId: string;
    pepIds: string[];
    evidenceRef: string;
    occurredAt: string;
  } | null {
    const assessment = this.assess(personId, { now });
    const expired = assessment.links.filter(
      (l) => l.status === "downgrade_review_required",
    );
    if (expired.length === 0) return null;
    return {
      eventType: "pep_cooling_off_expired",
      scope: "targeted",
      severity: "high",
      personId,
      pepIds: expired.map((l) => l.pepId),
      evidenceRef: `pep-associates:${personId}:${expired.map((l) => l.pepId).join(",")}`,
      occurredAt: expired
        .map((l) => l.coolingOffEndsAt!)
        .sort()[0],
    };
  }

  report(now: Date = new Date()): PepAssociateReport {
    const assessments = [...this.persons.keys()].map((id) => this.assess(id, { now }));
    return {
      totalPersons: this.persons.size,
      pepCount: [...this.persons.values()].filter((p) => p.isPep).length,
      eddPersonIds: assessments.filter((a) => a.eddRequired).map((a) => a.personId),
      monitoringPersonIds: assessments
        .filter((a) => a.diligence === "enhanced_monitoring")
        .map((a) => a.personId),
      downgradeReviewQueue: assessments.flatMap((a) =>
        a.links
          .filter((l) => l.status === "downgrade_review_required")
          .map((l) => ({
            personId: a.personId,
            pepId: l.pepId,
            coolingOffEndsAt: l.coolingOffEndsAt!,
          })),
      ),
      policyVersion: this.policy.version,
    };
  }
}
