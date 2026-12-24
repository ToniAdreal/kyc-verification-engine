/**
 * Adverse-media screening and source-of-funds consistency checks: the two
 * AML onboarding surfaces beside sanctions/PEP watchlist screening.
 *
 * Adverse media: categorized, severity-graded media entries are injected
 * by the caller (a licensed media database in production; synthetic
 * sample entries here). Name matching reuses the watchlist similarity
 * engine, and every hit is scored by category weight x severity
 * multiplier so reviewers can recompute the points exactly.
 *
 * Source of funds: the applicant's declared funds category and amount are
 * checked for consistency against declared income. Income-derived
 * categories (employment, business, investment, savings) must be
 * plausible against annual income; windfall categories (inheritance,
 * gift, loan) are exempt from the income ratio but still recorded.
 * Malformed declarations fail closed as named signals, never silently
 * pass.
 */

import { nameSimilarity } from "./screening.js";

export type AdverseMediaCategory =
  | "financial-crime"
  | "fraud"
  | "corruption"
  | "terrorism-financing"
  | "regulatory-penalty"
  | "other";

export type AdverseMediaSeverity = "low" | "medium" | "high";

export interface AdverseMediaEntry {
  id: string;
  name: string;
  aliases?: string[];
  category: AdverseMediaCategory;
  severity: AdverseMediaSeverity;
  /** ISO date the item was published, when known. */
  publishedAt?: string;
  /** Outlet / feed name, when known. */
  source?: string;
  headline?: string;
}

export interface AdverseMediaHit {
  entryId: string;
  matchedName: string;
  category: AdverseMediaCategory;
  severity: AdverseMediaSeverity;
  /** Name-match similarity in [0,1]. */
  score: number;
  /** Risk points this hit contributes before the aggregate cap. */
  points: number;
}

export interface AdverseMediaResult {
  hits: AdverseMediaHit[];
  screenedName: string;
  threshold: number;
  /** Sum of hit points, capped at ADVERSE_MEDIA_POINTS_CAP. */
  points: number;
  /** Highest severity among hits; null when no hit. */
  topSeverity: AdverseMediaSeverity | null;
}

/** Base risk points per media category (before severity multiplier). */
export const ADVERSE_MEDIA_CATEGORY_WEIGHTS: Record<AdverseMediaCategory, number> = {
  "financial-crime": 30,
  fraud: 30,
  corruption: 25,
  "terrorism-financing": 40,
  "regulatory-penalty": 20,
  other: 10,
};

export const ADVERSE_MEDIA_SEVERITY_MULTIPLIERS: Record<AdverseMediaSeverity, number> = {
  low: 0.5,
  medium: 1,
  high: 1.5,
};

/**
 * Many articles about one event must not stack without bound: the
 * aggregate adverse-media contribution is capped. A single high-severity
 * financial-crime hit (30 x 1.5 = 45) already routes to manual review
 * on its own; the cap keeps media alone from auto-rejecting.
 */
export const ADVERSE_MEDIA_POINTS_CAP = 45;

const SEVERITY_RANK: Record<AdverseMediaSeverity, number> = { low: 1, medium: 2, high: 3 };

export function adverseMediaHitPoints(
  category: AdverseMediaCategory,
  severity: AdverseMediaSeverity,
): number {
  return Math.round(
    ADVERSE_MEDIA_CATEGORY_WEIGHTS[category] * ADVERSE_MEDIA_SEVERITY_MULTIPLIERS[severity],
  );
}

/**
 * Injected adverse-media entry source. Entries are validated on load
 * (duplicate ids and unknown category/severity fail closed) and copied,
 * so caller mutation cannot rewrite a loaded feed mid-flight.
 */
export class AdverseMediaIndex {
  private entries: AdverseMediaEntry[] = [];

  constructor(entries: AdverseMediaEntry[] = []) {
    this.load(entries);
  }

  load(entries: AdverseMediaEntry[]): void {
    const seen = new Set<string>();
    for (const e of entries) {
      if (seen.has(e.id)) throw new Error(`duplicate adverse-media entry id ${e.id}`);
      seen.add(e.id);
      if (!(e.category in ADVERSE_MEDIA_CATEGORY_WEIGHTS)) {
        throw new Error(`unknown adverse-media category ${String(e.category)}`);
      }
      if (!(e.severity in ADVERSE_MEDIA_SEVERITY_MULTIPLIERS)) {
        throw new Error(`unknown adverse-media severity ${String(e.severity)}`);
      }
    }
    this.entries = entries.map((e) => ({ ...e, aliases: e.aliases ? [...e.aliases] : undefined }));
  }

  get size(): number {
    return this.entries.length;
  }

  screen(name: string, threshold = 0.85): AdverseMediaResult {
    const hits: AdverseMediaHit[] = [];
    for (const entry of this.entries) {
      let bestScore = -1;
      let bestName = entry.name;
      for (const cand of [entry.name, ...(entry.aliases ?? [])]) {
        const s = nameSimilarity(name, cand);
        if (s.score > bestScore) {
          bestScore = s.score;
          bestName = cand;
        }
      }
      if (bestScore >= threshold) {
        hits.push({
          entryId: entry.id,
          matchedName: bestName,
          category: entry.category,
          severity: entry.severity,
          score: bestScore,
          points: adverseMediaHitPoints(entry.category, entry.severity),
        });
      }
    }
    hits.sort((x, y) => y.points - x.points || y.score - x.score);
    const points = Math.min(
      ADVERSE_MEDIA_POINTS_CAP,
      hits.reduce((sum, h) => sum + h.points, 0),
    );
    const topSeverity =
      hits.length === 0
        ? null
        : hits.reduce((top, h) =>
            SEVERITY_RANK[h.severity] > SEVERITY_RANK[top.severity] ? h : top,
          ).severity;
    return { hits, screenedName: name, threshold, points, topSeverity };
  }
}

/** Synthetic sample entries. NOT a real adverse-media database. */
export const SAMPLE_ADVERSE_MEDIA: AdverseMediaEntry[] = [
  {
    id: "AM-SMP-001",
    name: "Viktor Petrov",
    category: "financial-crime",
    severity: "high",
    source: "SAMPLE",
    headline: "Sample: charged in a sample money-laundering case",
  },
  {
    id: "AM-SMP-002",
    name: "Maria Garcia Lopez",
    category: "regulatory-penalty",
    severity: "medium",
    source: "SAMPLE",
    headline: "Sample: fined by a sample regulator",
  },
];

export type SourceOfFundsCategory =
  | "employment"
  | "business"
  | "investment"
  | "savings"
  | "inheritance"
  | "gift"
  | "loan"
  | "other";

export interface SourceOfFundsDeclaration {
  category: SourceOfFundsCategory;
  /** Declared amount the funds cover, integer minor units (cents). */
  amountMinor?: number;
  /** Declared annual income, integer minor units (cents). */
  annualIncomeMinor?: number;
  currency?: string;
}

export type SourceOfFundsSignalCode =
  | "SOURCE_OF_FUNDS_INCONSISTENT"
  | "SOURCE_OF_FUNDS_UNVERIFIABLE";

export interface SourceOfFundsAssessment {
  category: SourceOfFundsCategory;
  /** True when no signal fired. */
  consistent: boolean;
  signals: { code: SourceOfFundsSignalCode; points: number; detail: string }[];
  /** amount / annual income when both are declared and income > 0. */
  amountToIncomeRatio: number | null;
  /** Total risk points from source-of-funds signals. */
  points: number;
}

export const SOURCE_OF_FUNDS_WEIGHTS = {
  inconsistent: 30,
  unverifiable: 15,
} as const;

/**
 * Income-derived funds above this multiple of declared annual income are
 * implausible without further evidence (exactly at the multiple passes).
 */
export const SOURCE_OF_FUNDS_MAX_INCOME_MULTIPLE = 5;

const INCOME_DERIVED: ReadonlySet<SourceOfFundsCategory> = new Set([
  "employment",
  "business",
  "investment",
  "savings",
]);

const KNOWN_CATEGORIES: ReadonlySet<string> = new Set([
  "employment",
  "business",
  "investment",
  "savings",
  "inheritance",
  "gift",
  "loan",
  "other",
]);

function isPositiveIntegerMinor(v: number | undefined): v is number {
  return v !== undefined && Number.isInteger(v) && v > 0;
}

/**
 * Consistency-check a source-of-funds declaration. Never throws on
 * malformed input: unknown categories and non-positive / non-integer
 * amounts fail closed as SOURCE_OF_FUNDS_INCONSISTENT so the case routes
 * to manual review instead of auto-approving on garbage data.
 */
export function assessSourceOfFunds(
  declaration: SourceOfFundsDeclaration,
): SourceOfFundsAssessment {
  const signals: SourceOfFundsAssessment["signals"] = [];
  const add = (code: SourceOfFundsSignalCode, points: number, detail: string) =>
    signals.push({ code, points, detail });

  const category = declaration.category;
  const { amountMinor, annualIncomeMinor } = declaration;
  const ratio =
    isPositiveIntegerMinor(amountMinor) && isPositiveIntegerMinor(annualIncomeMinor)
      ? amountMinor / annualIncomeMinor
      : null;

  if (!KNOWN_CATEGORIES.has(category)) {
    add(
      "SOURCE_OF_FUNDS_INCONSISTENT",
      SOURCE_OF_FUNDS_WEIGHTS.inconsistent,
      `unknown source-of-funds category ${String(category)}`,
    );
  } else if (
    (amountMinor !== undefined && !isPositiveIntegerMinor(amountMinor)) ||
    (annualIncomeMinor !== undefined && !isPositiveIntegerMinor(annualIncomeMinor))
  ) {
    add(
      "SOURCE_OF_FUNDS_INCONSISTENT",
      SOURCE_OF_FUNDS_WEIGHTS.inconsistent,
      "amounts must be positive integer minor units",
    );
  } else if (INCOME_DERIVED.has(category)) {
    if (amountMinor === undefined || annualIncomeMinor === undefined) {
      add(
        "SOURCE_OF_FUNDS_UNVERIFIABLE",
        SOURCE_OF_FUNDS_WEIGHTS.unverifiable,
        `${category} funds declared without amount and annual income to check against`,
      );
    } else if (ratio !== null && ratio > SOURCE_OF_FUNDS_MAX_INCOME_MULTIPLE) {
      add(
        "SOURCE_OF_FUNDS_INCONSISTENT",
        SOURCE_OF_FUNDS_WEIGHTS.inconsistent,
        `declared amount is ${ratio.toFixed(2)}x annual income, above the ${SOURCE_OF_FUNDS_MAX_INCOME_MULTIPLE}x plausibility multiple for ${category} funds`,
      );
    }
  } else if (category === "other") {
    add(
      "SOURCE_OF_FUNDS_UNVERIFIABLE",
      SOURCE_OF_FUNDS_WEIGHTS.unverifiable,
      "source of funds declared as other; explanation required",
    );
  }
  // Windfall categories (inheritance / gift / loan) are exempt from the
  // income ratio: a large inheritance against modest income is expected.

  return {
    category,
    consistent: signals.length === 0,
    signals,
    amountToIncomeRatio: ratio,
    points: signals.reduce((sum, s) => sum + s.points, 0),
  };
}

/** Combined AML surface recorded on a case and returned in the outcome. */
export interface AmlAssessment {
  adverseMedia: AdverseMediaResult;
  /** Null when the applicant made no source-of-funds declaration. */
  sourceOfFunds: SourceOfFundsAssessment | null;
}
