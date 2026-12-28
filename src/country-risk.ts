/**
 * Country / jurisdiction risk scoring: the geographic leg of customer
 * risk assessment beside name screening and document checks. Three
 * jurisdiction signals are scored against a caller-supplied, versioned
 * risk table:
 *
 * - residence country (declared; falls back to the declared
 *   jurisdiction when no explicit residence is supplied),
 * - nationality (from the identity document's MRZ),
 * - document-issuing country (from the MRZ issuing state).
 *
 * Each country maps to a tier — standard / elevated / high /
 * prohibited — and each role carries a pinned weight per tier, so the
 * same high-risk country counts most as residence and least as the
 * document issuer. The same country appearing in several roles is
 * charged once, at its highest role weight, never stacked. Total
 * country-risk points are capped so geography alone cannot swamp every
 * other signal.
 *
 * Fail-closed rules:
 * - A country absent from the table is `COUNTRY_RISK_UNKNOWN` (30
 *   points, manual review on its own), never silently standard. A
 *   malformed or filler-only code is unknown too.
 * - A prohibited country is a hard gate (`PROHIBITED_JURISDICTION`):
 *   the engine rejects outright instead of routing to manual review
 *   as if a reviewer could approve it.
 * - The table version is recorded with every verdict (case + audit),
 *   so a past decision can be recomputed against the exact table
 *   that produced it.
 *
 * Honest boundary: the table is caller-injected sample policy. This
 * module ships no FATF list, no sanctions list, and no country data;
 * which countries sit in which tier is the operator's compliance
 * decision, versioned by the operator. Country codes are compared as
 * normalized strings (trimmed, upper-cased, MRZ fillers stripped), so
 * the caller should key the table in the same code system the signals
 * arrive in — MRZ nationality/issuing state are alpha-3, a declared
 * residence may be alpha-2 or alpha-3 as long as the table matches.
 */

export type CountryRiskTier = "standard" | "elevated" | "high" | "prohibited";

export const COUNTRY_RISK_TIERS: readonly CountryRiskTier[] = [
  "standard",
  "elevated",
  "high",
  "prohibited",
];

export type CountryRiskRole = "residence" | "nationality" | "issuing";

export interface CountryRiskTable {
  /** Operator version string recorded with every verdict. */
  version: string;
  /** Country code (alpha-2 or alpha-3) -> risk tier. */
  tiers: Record<string, CountryRiskTier>;
}

export type CountryRiskTableInput = CountryRiskTable;

/**
 * Pinned role weights per tier. Residence is the strongest geographic
 * signal, nationality next, document issuer weakest. Unknown is a
 * flat 30 in any role: enough to force manual review alone, so an
 * unlisted country can never auto-approve. Prohibited is 60 (high
 * band) and additionally hard-rejects in the engine.
 */
export const COUNTRY_RISK_WEIGHTS = {
  elevated: { residence: 20, nationality: 15, issuing: 10 },
  high: { residence: 40, nationality: 30, issuing: 20 },
  unknown: 30,
  prohibited: 60,
} as const;

/** Geography alone cannot exceed the high-band threshold. */
export const COUNTRY_RISK_POINTS_CAP = 60;

const COUNTRY_CODE = /^[A-Z]{2,3}$/;

/**
 * Normalize a country code for table lookup: trim, upper-case, strip
 * MRZ filler `<`. Returns null when nothing code-shaped remains.
 */
export function normalizeCountryCode(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const code = value.trim().toUpperCase().replace(/</g, "");
  return COUNTRY_CODE.test(code) ? code : null;
}

/**
 * Validate a caller-supplied table fail-closed: a non-empty version,
 * at least one tier entry, code-shaped keys that do not collide once
 * normalized, and known tier values only. Bad table is a programmer /
 * operator error and throws; a bad applicant country is data and
 * returns an unknown signal instead.
 */
export function resolveCountryRiskTable(
  input: CountryRiskTableInput,
): CountryRiskTable {
  if (!input || typeof input !== "object") {
    throw new RangeError("country-risk table must be an object with version and tiers");
  }
  const version = typeof input.version === "string" ? input.version.trim() : "";
  if (version.length === 0 || version.length > 128) {
    throw new RangeError("country-risk table version must be 1-128 characters");
  }
  if (!input.tiers || typeof input.tiers !== "object" || Array.isArray(input.tiers)) {
    throw new RangeError("country-risk table tiers must be an object keyed by country code");
  }
  const tiers: Record<string, CountryRiskTier> = {};
  for (const [rawKey, tier] of Object.entries(input.tiers)) {
    const code = normalizeCountryCode(rawKey);
    if (code === null) {
      throw new RangeError(
        `country-risk table key ${JSON.stringify(rawKey)} is not a two- or three-letter country code`,
      );
    }
    if (code in tiers) {
      throw new RangeError(
        `country-risk table country ${code} is declared more than once after normalization`,
      );
    }
    if (!COUNTRY_RISK_TIERS.includes(tier)) {
      throw new RangeError(
        `country-risk table tier for ${code} must be one of ${COUNTRY_RISK_TIERS.join(", ")}`,
      );
    }
    tiers[code] = tier;
  }
  if (Object.keys(tiers).length === 0) {
    throw new RangeError("country-risk table must list at least one country");
  }
  return { version, tiers };
}

export type CountryRiskSignalCode =
  | "COUNTRY_RISK_ELEVATED"
  | "COUNTRY_RISK_HIGH"
  | "COUNTRY_RISK_UNKNOWN"
  | "PROHIBITED_JURISDICTION";

export interface CountryRiskEvaluation {
  /** Normalized country code; null when the supplied code was malformed. */
  country: string | null;
  /** Every role this country filled (same-country roles merge here). */
  roles: CountryRiskRole[];
  /** Table tier, or "unknown" when absent from the table / malformed. */
  tier: CountryRiskTier | "unknown";
  /** Role whose weight was charged (highest); null for standard. */
  chargedRole: CountryRiskRole | null;
  /** Points before the total cap. */
  rawPoints: number;
  /** Points actually charged after the total cap. */
  points: number;
}

export interface CountryRiskSignal {
  code: CountryRiskSignalCode;
  country: string | null;
  roles: CountryRiskRole[];
  tier: CountryRiskTier | "unknown";
  /** Charged points (after cap); signals sum to the assessment total. */
  points: number;
  detail: string;
}

export interface CountryRiskAssessment {
  /** Version of the table that produced this verdict. */
  tableVersion: string;
  /** One entry per distinct country, in residence/nationality/issuing order. */
  evaluations: CountryRiskEvaluation[];
  signals: CountryRiskSignal[];
  /** Sum of raw points before the cap. */
  rawPoints: number;
  /** Total charged points, capped at COUNTRY_RISK_POINTS_CAP. */
  points: number;
  capped: boolean;
  /** True when any signal country is prohibited: hard reject, no review. */
  hardReject: boolean;
  prohibitedCountries: string[];
  unknownCountries: (string | null)[];
}

export interface CountryRiskInput {
  /** Declared residence country; omit to skip the residence signal. */
  residenceCountry?: string;
  /** Nationality code (MRZ alpha-3 in the engine flow). */
  nationalityCountry?: string;
  /** Document-issuing country code (MRZ issuing state in the engine). */
  issuingCountry?: string;
}

function rawPointsFor(
  tier: CountryRiskTier | "unknown",
  roles: CountryRiskRole[],
): { points: number; chargedRole: CountryRiskRole | null } {
  if (tier === "standard") return { points: 0, chargedRole: null };
  if (tier === "unknown") {
    return { points: COUNTRY_RISK_WEIGHTS.unknown, chargedRole: roles[0] };
  }
  if (tier === "prohibited") {
    return { points: COUNTRY_RISK_WEIGHTS.prohibited, chargedRole: roles[0] };
  }
  let best: CountryRiskRole = roles[0];
  for (const role of roles) {
    if (COUNTRY_RISK_WEIGHTS[tier][role] > COUNTRY_RISK_WEIGHTS[tier][best]) {
      best = role;
    }
  }
  return { points: COUNTRY_RISK_WEIGHTS[tier][best], chargedRole: best };
}

const SIGNAL_CODE: Record<Exclude<CountryRiskTier, "standard"> | "unknown", CountryRiskSignalCode> = {
  elevated: "COUNTRY_RISK_ELEVATED",
  high: "COUNTRY_RISK_HIGH",
  unknown: "COUNTRY_RISK_UNKNOWN",
  prohibited: "PROHIBITED_JURISDICTION",
};

/**
 * Score the three jurisdiction signals against a resolved table.
 * Never throws on malformed applicant codes: they become unknown
 * signals. Distinct countries are evaluated in role order
 * (residence, nationality, issuing); the points cap is allocated in
 * that order with prohibited countries charged first, so a hard gate
 * is never the signal truncated away by the cap.
 */
export function assessCountryRisk(
  input: CountryRiskInput,
  table: CountryRiskTable,
): CountryRiskAssessment {
  const roleInputs: { role: CountryRiskRole; raw: string | undefined }[] = [
    { role: "residence", raw: input.residenceCountry },
    { role: "nationality", raw: input.nationalityCountry },
    { role: "issuing", raw: input.issuingCountry },
  ];

  // Merge roles per distinct country. Malformed codes merge under a
  // single null-country evaluation: one unknown signal, not three.
  const byCountry = new Map<string | null, CountryRiskRole[]>();
  for (const { role, raw } of roleInputs) {
    if (raw === undefined) continue;
    const code = normalizeCountryCode(raw);
    const roles = byCountry.get(code) ?? [];
    roles.push(role);
    byCountry.set(code, roles);
  }

  const evaluations: CountryRiskEvaluation[] = [...byCountry.entries()].map(
    ([country, roles]) => {
      const tier: CountryRiskTier | "unknown" =
        country !== null && country in table.tiers ? table.tiers[country] : "unknown";
      const { points, chargedRole } = rawPointsFor(tier, roles);
      return { country, roles, tier, chargedRole, rawPoints: points, points: 0 };
    },
  );

  // Cap allocation: prohibited first, then evaluation order.
  let remaining = COUNTRY_RISK_POINTS_CAP;
  const allocationOrder = [
    ...evaluations.filter((e) => e.tier === "prohibited"),
    ...evaluations.filter((e) => e.tier !== "prohibited"),
  ];
  for (const evaluation of allocationOrder) {
    evaluation.points = Math.min(evaluation.rawPoints, remaining);
    remaining -= evaluation.points;
  }

  const rawPoints = evaluations.reduce((sum, e) => sum + e.rawPoints, 0);
  const points = evaluations.reduce((sum, e) => sum + e.points, 0);
  const signals: CountryRiskSignal[] = evaluations
    .filter((e) => e.tier !== "standard")
    .map((e) => ({
      code: SIGNAL_CODE[e.tier as Exclude<CountryRiskTier, "standard"> | "unknown"],
      country: e.country,
      roles: e.roles,
      tier: e.tier,
      points: e.points,
      detail:
        e.tier === "unknown"
          ? `${e.country ?? "(malformed code)"} (${e.roles.join(", ")}) is not in country-risk table ${table.version}; fail-closed unknown, not standard`
          : e.tier === "prohibited"
            ? `${e.country} (${e.roles.join(", ")}) is prohibited in country-risk table ${table.version}; hard reject`
            : `${e.country} (${e.roles.join(", ")}) is ${e.tier} risk in country-risk table ${table.version}, charged at the ${e.chargedRole} weight`,
    }));

  return {
    tableVersion: table.version,
    evaluations,
    signals,
    rawPoints,
    points,
    capped: rawPoints > points,
    hardReject: evaluations.some((e) => e.tier === "prohibited"),
    prohibitedCountries: evaluations
      .filter((e) => e.tier === "prohibited")
      .map((e) => e.country as string),
    unknownCountries: evaluations
      .filter((e) => e.tier === "unknown")
      .map((e) => e.country),
  };
}
