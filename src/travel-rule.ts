/**
 * FATF Travel Rule transfer gating with counterparty wallet screening.
 *
 * A verified customer is not a verified transfer. For virtual-asset
 * transfers at or above the Travel Rule threshold, the operator must
 * collect (and, between VASPs, transmit) originator and beneficiary
 * information, screen the counterparty wallet, and decide what to do
 * when the other side cannot play its part. This module is that gate:
 *
 * - Threshold: transfers at or above `thresholdAmount` (FATF's
 *   USD/EUR 1,000 line by default; the exact boundary triggers)
 *   require originator name + account + one of address / date of
 *   birth / ID number, and beneficiary name + account. Missing
 *   fields are named one by one and the transfer is
 *   `hold_for_info`, never silently allowed and never rejected for
 *   a paperwork gap. Below the threshold the information is not
 *   required, but wallet screening still applies at any amount:
 *   sanctions exposure does not become acceptable because a
 *   transfer is small.
 * - Wallet screening: caller-supplied blocked addresses and
 *   exposure signals (category + hop distance from the counterparty
 *   wallet) produce a deterministic risk score: each category has a
 *   base weight, halved per hop. A direct sanctioned exposure or a
 *   blocked address is `reject` at any amount. Indirect sanctioned
 *   exposure within the configured hop distance, or a score at or
 *   above the hold line, is `hold_for_review` with the signal named.
 * - Sunrise problem: a counterparty VASP that is not Travel-Rule
 *   capable, sits in a configured sunrise jurisdiction, or is not
 *   in the registry at all does not get the transfer rejected; it
 *   is `hold_for_review` with a named reason, because the gap is
 *   the counterparty's, not the customer's. An unknown counterparty
 *   type above the threshold is `hold_for_info`.
 * - Unhosted wallets: above the threshold, a transfer to or from a
 *   customer's unhosted wallet requires a current ownership proof.
 *   The registry issues a single-use challenge message; a
 *   caller-injected signature verifier checks the response (this
 *   module implements no chain cryptography). Challenges expire at
 *   an exact boundary, attempts are capped, and a verified wallet
 *   stays verified for a configured validity window, then lapses.
 * - Idempotency: re-assessing the same `transferId` with the same
 *   payload returns the stored decision; the same id with a
 *   different payload fails closed, so a retry can never quietly
 *   change the facts a decision was made on.
 * - Audit: decisions enter the hash-chained audit log by hashed
 *   wallet address, amount, decision, and reason codes only.
 *   Originator/beneficiary names and raw addresses are never
 *   audited.
 *
 * Honest boundary: blocked addresses, exposure signals, VASP
 * capability, and sunrise jurisdictions are caller-supplied sample
 * data — no sanctions list, chain-analytics feed, or VASP directory
 * is bundled or consulted, and nothing is transmitted to a
 * counterparty VASP. Amounts are compared in the policy currency
 * only; a transfer quoted in another currency fails closed instead
 * of inventing an FX rate. Address comparison is case-insensitive
 * sample matching, not any chain's address validation.
 */

import { createHash, randomUUID } from "node:crypto";
import type { AuditLog } from "./audit.js";

export type TravelRuleDirection = "outbound" | "inbound";
export type CounterpartyType = "vasp" | "unhosted" | "unknown";

export type TravelRuleDecision =
  | "allow"
  | "hold_for_info"
  | "hold_for_review"
  | "reject";

export type WalletExposureCategory =
  | "sanctioned"
  | "ransomware"
  | "stolen_funds"
  | "mixer"
  | "darknet_market"
  | "high_risk_exchange"
  | "gambling";

export const WALLET_EXPOSURE_CATEGORIES: readonly WalletExposureCategory[] = [
  "sanctioned",
  "ransomware",
  "stolen_funds",
  "mixer",
  "darknet_market",
  "high_risk_exchange",
  "gambling",
];

/** Base risk weight per category before hop decay. */
export const WALLET_EXPOSURE_WEIGHTS: Readonly<Record<WalletExposureCategory, number>> = {
  sanctioned: 100,
  ransomware: 90,
  stolen_funds: 85,
  mixer: 80,
  darknet_market: 75,
  high_risk_exchange: 40,
  gambling: 30,
};

export type TravelRuleErrorCode =
  | "TRAVEL_RULE_INVALID_POLICY"
  | "TRAVEL_RULE_INVALID_TRANSFER"
  | "TRAVEL_RULE_CURRENCY_MISMATCH"
  | "TRAVEL_RULE_DUPLICATE_TRANSFER"
  | "TRAVEL_RULE_VERIFIER_NOT_CONFIGURED"
  | "TRAVEL_RULE_CHALLENGE_NOT_FOUND"
  | "TRAVEL_RULE_CHALLENGE_EXPIRED"
  | "TRAVEL_RULE_CHALLENGE_EXHAUSTED";

export class TravelRuleError extends Error {
  readonly code: TravelRuleErrorCode;
  constructor(code: TravelRuleErrorCode, message: string) {
    super(message);
    this.name = "TravelRuleError";
    this.code = code;
  }
}

export interface CounterpartyVasp {
  id: string;
  jurisdiction: string;
  /** Whether the VASP can send/receive Travel Rule information. */
  travelRuleCapable: boolean;
}

export interface TravelRulePolicy {
  /** Amount at or above which originator/beneficiary info is required. */
  thresholdAmount?: number;
  /** Currency amounts are quoted in; other currencies fail closed. */
  currency?: string;
  /** Wallet risk score at or above which a transfer is held for review. */
  walletRiskHoldScore?: number;
  /** Indirect sanctioned exposure within this many hops is held. */
  indirectSanctionedHoldHops?: number;
  /** Jurisdictions where the Travel Rule is not yet enforced. */
  sunriseJurisdictions?: string[];
  /** How long an unhosted-wallet ownership proof stays valid. */
  unhostedVerificationValidityDays?: number;
  /** Ownership challenge lifetime in minutes. */
  challengeTtlMinutes?: number;
  /** Signature attempts allowed per ownership challenge. */
  challengeMaxAttempts?: number;
}

export interface PartyInfo {
  name?: string;
  accountId?: string;
  address?: string;
  dateOfBirth?: string;
  idNumber?: string;
}

export interface WalletExposureSignal {
  category: WalletExposureCategory;
  /** 0 = the counterparty wallet itself, 1 = one hop away, ... */
  hops: number;
}

export interface TravelRuleTransferInput {
  transferId: string;
  customerId: string;
  direction: TravelRuleDirection;
  amount: number;
  currency: string;
  asset: string;
  counterparty: {
    type: CounterpartyType;
    walletAddress: string;
    vaspId?: string;
  };
  originator?: PartyInfo;
  beneficiary?: PartyInfo;
  exposure?: WalletExposureSignal[];
}

export interface TravelRuleAssessment {
  transferId: string;
  decision: TravelRuleDecision;
  /** True when the amount is at or above the Travel Rule threshold. */
  travelRuleApplies: boolean;
  /** Named missing information fields, e.g. "beneficiary.name". */
  missingFields: string[];
  /** Deterministic wallet risk score, 0-100. */
  walletRiskScore: number;
  reasonCodes: string[];
  assessedAt: string;
}

export interface OwnershipChallenge {
  challengeId: string;
  customerId: string;
  walletAddress: string;
  message: string;
  expiresAt: string;
  attemptsRemaining: number;
}

export interface TravelRuleReport {
  assessed: number;
  byDecision: Record<TravelRuleDecision, number>;
  sunriseHolds: number;
  unhostedUnverifiedHolds: number;
  verifiedUnhostedWallets: number;
}

type SignatureVerifier = (
  message: string,
  signature: string,
  walletAddress: string,
) => boolean;

const DAY_MS = 24 * 60 * 60 * 1000;

function hashValue(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 16);
}

function normalizeAddress(address: string): string {
  return address.trim().toLowerCase();
}

function nonBlank(value: string | undefined): boolean {
  return typeof value === "string" && value.trim().length > 0;
}

export class TravelRuleRegistry {
  private readonly thresholdAmount: number;
  private readonly currency: string;
  private readonly walletRiskHoldScore: number;
  private readonly indirectSanctionedHoldHops: number;
  private readonly sunriseJurisdictions: Set<string>;
  private readonly unhostedValidityMs: number;
  private readonly challengeTtlMs: number;
  private readonly challengeMaxAttempts: number;
  private readonly vasps = new Map<string, CounterpartyVasp>();
  private readonly blockedAddresses = new Set<string>();
  private readonly assessments = new Map<
    string,
    { payloadHash: string; assessment: TravelRuleAssessment }
  >();
  private readonly challenges = new Map<
    string,
    {
      customerId: string;
      walletAddress: string;
      message: string;
      expiresAtMs: number;
      attemptsRemaining: number;
      consumed: boolean;
    }
  >();
  private readonly verifiedWallets = new Map<string, number>();
  private readonly audit?: AuditLog;
  private readonly verifySignature?: SignatureVerifier;

  constructor(options: {
    policy?: TravelRulePolicy;
    vasps?: CounterpartyVasp[];
    blockedAddresses?: string[];
    audit?: AuditLog;
    verifySignature?: SignatureVerifier;
  } = {}) {
    const policy = options.policy ?? {};
    this.thresholdAmount = policy.thresholdAmount ?? 1000;
    this.currency = (policy.currency ?? "USD").toUpperCase();
    this.walletRiskHoldScore = policy.walletRiskHoldScore ?? 70;
    this.indirectSanctionedHoldHops = policy.indirectSanctionedHoldHops ?? 2;
    this.sunriseJurisdictions = new Set(
      (policy.sunriseJurisdictions ?? []).map((j) => j.toUpperCase()),
    );
    this.unhostedValidityMs =
      (policy.unhostedVerificationValidityDays ?? 365) * DAY_MS;
    this.challengeTtlMs = (policy.challengeTtlMinutes ?? 15) * 60 * 1000;
    this.challengeMaxAttempts = policy.challengeMaxAttempts ?? 3;
    if (
      !(this.thresholdAmount > 0) ||
      !(this.walletRiskHoldScore > 0 && this.walletRiskHoldScore <= 100) ||
      !(this.indirectSanctionedHoldHops >= 0) ||
      !(this.unhostedValidityMs > 0) ||
      !(this.challengeTtlMs > 0) ||
      !(this.challengeMaxAttempts >= 1)
    ) {
      throw new TravelRuleError(
        "TRAVEL_RULE_INVALID_POLICY",
        "travel rule policy values out of range",
      );
    }
    for (const vasp of options.vasps ?? []) {
      if (!nonBlank(vasp.id) || !nonBlank(vasp.jurisdiction)) {
        throw new TravelRuleError(
          "TRAVEL_RULE_INVALID_POLICY",
          "counterparty VASP entries need an id and jurisdiction",
        );
      }
      this.vasps.set(vasp.id, {
        ...vasp,
        jurisdiction: vasp.jurisdiction.toUpperCase(),
      });
    }
    for (const address of options.blockedAddresses ?? []) {
      if (nonBlank(address)) this.blockedAddresses.add(normalizeAddress(address));
    }
    this.audit = options.audit;
    this.verifySignature = options.verifySignature;
  }

  /** Deterministic score: strongest signal wins, halved per hop. */
  static walletRiskScore(signals: WalletExposureSignal[]): number {
    let score = 0;
    for (const signal of signals) {
      const weight = WALLET_EXPOSURE_WEIGHTS[signal.category];
      const decayed = Math.round(weight / 2 ** signal.hops);
      if (decayed > score) score = decayed;
    }
    return Math.min(100, score);
  }

  assessTransfer(
    input: TravelRuleTransferInput,
    now = new Date(),
  ): TravelRuleAssessment {
    this.validateTransfer(input);
    const payloadHash = hashValue(JSON.stringify(input));
    const existing = this.assessments.get(input.transferId);
    if (existing) {
      if (existing.payloadHash !== payloadHash) {
        throw new TravelRuleError(
          "TRAVEL_RULE_DUPLICATE_TRANSFER",
          `transfer ${input.transferId} was already assessed on different facts`,
        );
      }
      return existing.assessment;
    }

    const travelRuleApplies = input.amount >= this.thresholdAmount;
    const signals = input.exposure ?? [];
    const walletRiskScore = TravelRuleRegistry.walletRiskScore(signals);
    const reasonCodes: string[] = [];
    const missingFields = travelRuleApplies
      ? this.missingFields(input)
      : [];
    if (!travelRuleApplies) reasonCodes.push("BELOW_TRAVEL_RULE_THRESHOLD");

    const address = normalizeAddress(input.counterparty.walletAddress);
    const directSanctioned = signals.some(
      (s) => s.category === "sanctioned" && s.hops === 0,
    );
    const indirectSanctioned = signals.some(
      (s) =>
        s.category === "sanctioned" &&
        s.hops > 0 &&
        s.hops <= this.indirectSanctionedHoldHops,
    );

    let decision: TravelRuleDecision = "allow";
    if (this.blockedAddresses.has(address)) {
      decision = "reject";
      reasonCodes.push("WALLET_ADDRESS_BLOCKED");
    }
    if (directSanctioned) {
      decision = "reject";
      reasonCodes.push("DIRECT_SANCTIONED_EXPOSURE");
    }

    if (decision !== "reject") {
      if (travelRuleApplies && missingFields.length > 0) {
        decision = "hold_for_info";
        reasonCodes.push("TRAVEL_RULE_INFO_MISSING");
      }
      if (travelRuleApplies && input.counterparty.type === "unknown") {
        if (decision === "allow") decision = "hold_for_info";
        reasonCodes.push("COUNTERPARTY_TYPE_UNKNOWN");
      }
      const reviewReasons = this.reviewReasons(input, now, {
        travelRuleApplies,
        walletRiskScore,
        indirectSanctioned,
      });
      reasonCodes.push(...reviewReasons);
      if (reviewReasons.length > 0 && decision === "allow") {
        decision = "hold_for_review";
      }
    } else if (indirectSanctioned) {
      reasonCodes.push("INDIRECT_SANCTIONED_EXPOSURE");
    }

    if (decision === "allow") reasonCodes.push("TRAVEL_RULE_CLEAR");

    const assessment: TravelRuleAssessment = {
      transferId: input.transferId,
      decision,
      travelRuleApplies,
      missingFields,
      walletRiskScore,
      reasonCodes,
      assessedAt: now.toISOString(),
    };
    this.assessments.set(input.transferId, { payloadHash, assessment });
    this.audit?.append(
      input.transferId,
      "travel_rule_assessed",
      {
        customerKey: hashValue(input.customerId),
        direction: input.direction,
        amount: input.amount,
        currency: this.currency,
        asset: input.asset,
        counterpartyType: input.counterparty.type,
        walletKey: hashValue(address),
        travelRuleApplies,
        walletRiskScore,
        decision,
        reasonCodes,
        missingFields,
      },
      now,
    );
    return assessment;
  }

  issueOwnershipChallenge(
    customerId: string,
    walletAddress: string,
    now = new Date(),
  ): OwnershipChallenge {
    if (!nonBlank(customerId) || !nonBlank(walletAddress)) {
      throw new TravelRuleError(
        "TRAVEL_RULE_INVALID_TRANSFER",
        "ownership challenge needs a customer and a wallet address",
      );
    }
    const challengeId = randomUUID();
    const message =
      `Verify wallet ownership for transfer compliance. ` +
      `Challenge: ${challengeId}. Issued: ${now.toISOString()}.`;
    const expiresAtMs = now.getTime() + this.challengeTtlMs;
    this.challenges.set(challengeId, {
      customerId,
      walletAddress,
      message,
      expiresAtMs,
      attemptsRemaining: this.challengeMaxAttempts,
      consumed: false,
    });
    this.audit?.append(
      challengeId,
      "unhosted_ownership_challenge_issued",
      {
        customerKey: hashValue(customerId),
        walletKey: hashValue(normalizeAddress(walletAddress)),
      },
      now,
    );
    return {
      challengeId,
      customerId,
      walletAddress,
      message,
      expiresAt: new Date(expiresAtMs).toISOString(),
      attemptsRemaining: this.challengeMaxAttempts,
    };
  }

  verifyOwnership(
    challengeId: string,
    signature: string,
    now = new Date(),
  ): { verified: boolean; attemptsRemaining: number; validUntil: string | null } {
    if (!this.verifySignature) {
      throw new TravelRuleError(
        "TRAVEL_RULE_VERIFIER_NOT_CONFIGURED",
        "no signature verifier configured for unhosted wallet proofs",
      );
    }
    const challenge = this.challenges.get(challengeId);
    if (!challenge || challenge.consumed) {
      throw new TravelRuleError(
        "TRAVEL_RULE_CHALLENGE_NOT_FOUND",
        `ownership challenge ${challengeId} not found or already consumed`,
      );
    }
    if (now.getTime() >= challenge.expiresAtMs) {
      throw new TravelRuleError(
        "TRAVEL_RULE_CHALLENGE_EXPIRED",
        `ownership challenge ${challengeId} expired at ${new Date(challenge.expiresAtMs).toISOString()}`,
      );
    }
    if (challenge.attemptsRemaining <= 0) {
      throw new TravelRuleError(
        "TRAVEL_RULE_CHALLENGE_EXHAUSTED",
        `ownership challenge ${challengeId} has no attempts remaining`,
      );
    }
    const ok = this.verifySignature(
      challenge.message,
      signature,
      challenge.walletAddress,
    );
    if (!ok) {
      challenge.attemptsRemaining -= 1;
      return {
        verified: false,
        attemptsRemaining: challenge.attemptsRemaining,
        validUntil: null,
      };
    }
    challenge.consumed = true;
    const validUntilMs = now.getTime() + this.unhostedValidityMs;
    this.verifiedWallets.set(
      this.walletKey(challenge.customerId, challenge.walletAddress),
      validUntilMs,
    );
    this.audit?.append(
      challengeId,
      "unhosted_ownership_verified",
      {
        customerKey: hashValue(challenge.customerId),
        walletKey: hashValue(normalizeAddress(challenge.walletAddress)),
        validUntil: new Date(validUntilMs).toISOString(),
      },
      now,
    );
    return {
      verified: true,
      attemptsRemaining: challenge.attemptsRemaining,
      validUntil: new Date(validUntilMs).toISOString(),
    };
  }

  isUnhostedWalletVerified(
    customerId: string,
    walletAddress: string,
    now = new Date(),
  ): boolean {
    const validUntil = this.verifiedWallets.get(
      this.walletKey(customerId, walletAddress),
    );
    return validUntil !== undefined && now.getTime() < validUntil;
  }

  report(now = new Date()): TravelRuleReport {
    const byDecision: Record<TravelRuleDecision, number> = {
      allow: 0,
      hold_for_info: 0,
      hold_for_review: 0,
      reject: 0,
    };
    let sunriseHolds = 0;
    let unhostedUnverifiedHolds = 0;
    for (const { assessment } of this.assessments.values()) {
      byDecision[assessment.decision] += 1;
      if (
        assessment.reasonCodes.includes("SUNRISE_COUNTERPARTY") ||
        assessment.reasonCodes.includes("COUNTERPARTY_VASP_NOT_CAPABLE") ||
        assessment.reasonCodes.includes("COUNTERPARTY_VASP_UNKNOWN")
      ) {
        sunriseHolds += 1;
      }
      if (assessment.reasonCodes.includes("UNHOSTED_WALLET_UNVERIFIED")) {
        unhostedUnverifiedHolds += 1;
      }
    }
    let verifiedUnhostedWallets = 0;
    for (const validUntil of this.verifiedWallets.values()) {
      if (now.getTime() < validUntil) verifiedUnhostedWallets += 1;
    }
    return {
      assessed: this.assessments.size,
      byDecision,
      sunriseHolds,
      unhostedUnverifiedHolds,
      verifiedUnhostedWallets,
    };
  }

  private walletKey(customerId: string, walletAddress: string): string {
    return `${hashValue(customerId)}:${hashValue(normalizeAddress(walletAddress))}`;
  }

  private reviewReasons(
    input: TravelRuleTransferInput,
    now: Date,
    facts: {
      travelRuleApplies: boolean;
      walletRiskScore: number;
      indirectSanctioned: boolean;
    },
  ): string[] {
    const reasons: string[] = [];
    if (facts.indirectSanctioned) reasons.push("INDIRECT_SANCTIONED_EXPOSURE");
    if (facts.walletRiskScore >= this.walletRiskHoldScore) {
      reasons.push("WALLET_RISK_SCORE_HIGH");
    }
    if (!facts.travelRuleApplies) return reasons;
    if (input.counterparty.type === "vasp") {
      const vasp = input.counterparty.vaspId
        ? this.vasps.get(input.counterparty.vaspId)
        : undefined;
      if (!vasp) {
        reasons.push("COUNTERPARTY_VASP_UNKNOWN");
      } else if (this.sunriseJurisdictions.has(vasp.jurisdiction)) {
        reasons.push("SUNRISE_COUNTERPARTY");
      } else if (!vasp.travelRuleCapable) {
        reasons.push("COUNTERPARTY_VASP_NOT_CAPABLE");
      }
    }
    if (
      input.counterparty.type === "unhosted" &&
      !this.isUnhostedWalletVerified(
        input.customerId,
        input.counterparty.walletAddress,
        now,
      )
    ) {
      reasons.push("UNHOSTED_WALLET_UNVERIFIED");
    }
    return reasons;
  }

  private missingFields(input: TravelRuleTransferInput): string[] {
    const missing: string[] = [];
    const originator = input.originator ?? {};
    if (!nonBlank(originator.name)) missing.push("originator.name");
    if (!nonBlank(originator.accountId)) missing.push("originator.accountId");
    if (
      !nonBlank(originator.address) &&
      !nonBlank(originator.dateOfBirth) &&
      !nonBlank(originator.idNumber)
    ) {
      missing.push("originator.addressOrDateOfBirthOrIdNumber");
    }
    const beneficiary = input.beneficiary ?? {};
    if (!nonBlank(beneficiary.name)) missing.push("beneficiary.name");
    if (!nonBlank(beneficiary.accountId)) missing.push("beneficiary.accountId");
    return missing;
  }

  private validateTransfer(input: TravelRuleTransferInput): void {
    if (
      !nonBlank(input.transferId) ||
      !nonBlank(input.customerId) ||
      !nonBlank(input.asset) ||
      !nonBlank(input.counterparty?.walletAddress) ||
      (input.direction !== "outbound" && input.direction !== "inbound") ||
      !["vasp", "unhosted", "unknown"].includes(input.counterparty?.type)
    ) {
      throw new TravelRuleError(
        "TRAVEL_RULE_INVALID_TRANSFER",
        "transfer needs id, customer, asset, direction, and counterparty wallet",
      );
    }
    if (!Number.isFinite(input.amount) || input.amount <= 0) {
      throw new TravelRuleError(
        "TRAVEL_RULE_INVALID_TRANSFER",
        "transfer amount must be a positive finite number",
      );
    }
    if ((input.currency ?? "").toUpperCase() !== this.currency) {
      throw new TravelRuleError(
        "TRAVEL_RULE_CURRENCY_MISMATCH",
        `transfer currency ${input.currency} does not match policy currency ${this.currency}; no FX rate is invented`,
      );
    }
    for (const signal of input.exposure ?? []) {
      if (
        !WALLET_EXPOSURE_CATEGORIES.includes(signal.category) ||
        !Number.isInteger(signal.hops) ||
        signal.hops < 0
      ) {
        throw new TravelRuleError(
          "TRAVEL_RULE_INVALID_TRANSFER",
          "exposure signals need a known category and non-negative integer hops",
        );
      }
    }
  }
}
