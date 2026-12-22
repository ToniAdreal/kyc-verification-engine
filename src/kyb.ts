/**
 * KYB (know-your-business) verification: business application model,
 * registration-number format check, company-age signal, and beneficial
 * ownership (UBO) aggregation over direct and indirect shareholdings.
 *
 * Ownership percentages are caller-declared sample data; there is no
 * company-registry API behind this module. Aggregation is exact: effective
 * ownership is accumulated as a rational number, so a person landing on
 * exactly the 25% UBO threshold is identified, never lost to float error.
 * A shareholding table whose percentages do not sum to 100% at any level
 * fails closed with a named error instead of being silently normalized.
 */

import { normalizeName } from "./screening.js";

/** Beneficial-ownership identification threshold, in percent. */
export const UBO_THRESHOLD_PERCENT = 25;

/** Companies younger than this many days raise COMPANY_TOO_NEW. */
export const MIN_COMPANY_AGE_DAYS = 180;

export class KybValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KybValidationError";
  }
}

export interface PersonShareholder {
  kind: "person";
  name: string;
  /** Percent of the immediate parent entity, at most two decimals. */
  ownershipPercent: number;
  /** Individual KYC case for this person, when one exists. */
  kycCaseId?: string;
}

export interface EntityShareholder {
  kind: "entity";
  name: string;
  /** Percent of the immediate parent entity, at most two decimals. */
  ownershipPercent: number;
  /** Who owns this entity; percentages must sum to 100. */
  shareholders: Shareholder[];
}

export type Shareholder = PersonShareholder | EntityShareholder;

export interface Director {
  name: string;
  /** Individual KYC case for this director, when one exists. */
  kycCaseId?: string;
}

export interface BusinessApplicationInput {
  companyName: string;
  registrationNumber: string;
  /** YYYY-MM-DD */
  incorporationDate: string;
  jurisdiction: string;
  directors: Director[];
  shareholders: Shareholder[];
}

/**
 * Registration-number format check. Jurisdiction-agnostic sample rule:
 * 5-20 characters, alphanumeric with interior hyphens, at least one digit.
 * This proves the declared number is well-formed, not that it exists in
 * any registry.
 */
export function isValidRegistrationNumber(value: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9-]{3,18}[A-Za-z0-9]$/.test(value) && /\d/.test(value);
}

/** Strict YYYY-MM-DD parse; rejects impossible dates and future dates. */
export function parseIncorporationDate(value: string, now: Date): Date {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!m) throw new KybValidationError(`incorporationDate must be YYYY-MM-DD, got ${value}`);
  const date = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (
    date.getUTCFullYear() !== Number(m[1]) ||
    date.getUTCMonth() !== Number(m[2]) - 1 ||
    date.getUTCDate() !== Number(m[3])
  ) {
    throw new KybValidationError(`incorporationDate is not a real calendar date: ${value}`);
  }
  if (date.getTime() > now.getTime()) {
    throw new KybValidationError(`incorporationDate ${value} is in the future`);
  }
  return date;
}

export function companyAgeDays(incorporationDate: Date, now: Date): number {
  return Math.floor((now.getTime() - incorporationDate.getTime()) / 86_400_000);
}

export interface OwnershipContribution {
  /** Entity chain from the applicant company down to the person ([] = direct). */
  via: string[];
  /** Effective percent of the applicant company through this path. */
  effectivePercent: number;
}

export interface AggregatedOwner {
  name: string;
  /** Effective percent of the applicant company, direct + indirect. */
  effectivePercent: number;
  isUbo: boolean;
  contributions: OwnershipContribution[];
  kycCaseId: string | null;
}

interface Rational {
  num: bigint;
  den: bigint;
}

function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) [x, y] = [y, x % y];
  return x === 0n ? 1n : x;
}

function reduce(r: Rational): Rational {
  const g = gcd(r.num, r.den);
  return { num: r.num / g, den: r.den / g };
}

function addRational(a: Rational, b: Rational): Rational {
  return reduce({ num: a.num * b.den + b.num * a.den, den: a.den * b.den });
}

/** Percent (<= 2 decimals) as an exact fraction of 1: 12.5% -> 1250/10000. */
function percentToFraction(percent: number, ownerName: string): Rational {
  if (!Number.isFinite(percent) || percent <= 0 || percent > 100) {
    throw new KybValidationError(
      `ownershipPercent for ${ownerName} must be in (0, 100], got ${percent}`,
    );
  }
  const basisPoints = Math.round(percent * 100);
  if (Math.abs(percent * 100 - basisPoints) > 1e-9) {
    throw new KybValidationError(
      `ownershipPercent for ${ownerName} has more than two decimals: ${percent}`,
    );
  }
  return reduce({ num: BigInt(basisPoints), den: 10_000n });
}

function fractionToPercent(r: Rational): number {
  // Four-decimal display value; threshold decisions never use this float.
  return Math.round((Number(r.num) / Number(r.den)) * 100 * 10_000) / 10_000;
}

interface OwnerAccumulator {
  name: string;
  total: Rational;
  contributions: { via: string[]; fraction: Rational }[];
  kycCaseIds: Set<string>;
}

/**
 * Aggregate effective ownership per natural person, penetrating entity
 * shareholders multiplicatively (50% of a holding company that owns 50%
 * of the applicant is an effective 25%). The same person appearing on
 * several paths is summed. Every level's table must sum to exactly 100%
 * or the whole aggregation fails closed.
 */
export function aggregateOwnership(
  shareholders: readonly Shareholder[],
  thresholdPercent: number = UBO_THRESHOLD_PERCENT,
): AggregatedOwner[] {
  if (shareholders.length === 0) {
    throw new KybValidationError("shareholder table is empty; ownership cannot be established");
  }
  const owners = new Map<string, OwnerAccumulator>();

  const walk = (
    table: readonly Shareholder[],
    factor: Rational,
    via: string[],
    levelName: string,
  ): void => {
    if (table.length === 0) {
      throw new KybValidationError(`shareholder table for ${levelName} is empty`);
    }
    let levelTotal: Rational = { num: 0n, den: 1n };
    for (const holder of table) {
      if (holder.name.trim() === "") {
        throw new KybValidationError(`shareholder with empty name in ${levelName}`);
      }
      const fraction = percentToFraction(holder.ownershipPercent, holder.name);
      levelTotal = addRational(levelTotal, fraction);
      const effective = reduce({ num: factor.num * fraction.num, den: factor.den * fraction.den });
      if (holder.kind === "person") {
        const key = normalizeName(holder.name);
        let acc = owners.get(key);
        if (!acc) {
          acc = { name: holder.name, total: { num: 0n, den: 1n }, contributions: [], kycCaseIds: new Set() };
          owners.set(key, acc);
        }
        acc.total = addRational(acc.total, effective);
        acc.contributions.push({ via: [...via], fraction: effective });
        if (holder.kycCaseId) acc.kycCaseIds.add(holder.kycCaseId);
      } else {
        walk(holder.shareholders, effective, [...via, holder.name], holder.name);
      }
    }
    if (levelTotal.num !== levelTotal.den) {
      throw new KybValidationError(
        `shareholdings in ${levelName} sum to ${fractionToPercent(levelTotal)}%, not 100%; refusing to normalize`,
      );
    }
  };

  walk(shareholders, { num: 1n, den: 1n }, [], "the applicant company");

  const threshold = percentToFraction(thresholdPercent, "UBO threshold");
  const result: AggregatedOwner[] = [];
  for (const acc of owners.values()) {
    if (acc.kycCaseIds.size > 1) {
      throw new KybValidationError(
        `${acc.name} is linked to multiple individual KYC cases (${[...acc.kycCaseIds].join(", ")}); linkage is ambiguous`,
      );
    }
    result.push({
      name: acc.name,
      effectivePercent: fractionToPercent(acc.total),
      // Exact rational comparison: exactly at the threshold counts.
      isUbo: acc.total.num * threshold.den >= threshold.num * acc.total.den,
      contributions: acc.contributions.map((c) => ({
        via: c.via,
        effectivePercent: fractionToPercent(c.fraction),
      })),
      kycCaseId: acc.kycCaseIds.size === 1 ? [...acc.kycCaseIds][0] : null,
    });
  }
  result.sort((a, b) => b.effectivePercent - a.effectivePercent || a.name.localeCompare(b.name));
  return result;
}
