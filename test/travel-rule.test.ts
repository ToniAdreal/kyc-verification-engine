import { describe, expect, it } from "vitest";
import {
  AuditLog,
  TravelRuleError,
  TravelRuleRegistry,
  type TravelRuleTransferInput,
} from "../src/index.js";

const T0 = new Date("2027-01-01T00:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const plus = (ms: number) => new Date(T0.getTime() + ms);

function registry(extra: ConstructorParameters<typeof TravelRuleRegistry>[0] = {}) {
  return new TravelRuleRegistry({
    policy: { sunriseJurisdictions: ["KY"] },
    vasps: [
      { id: "vasp-de", jurisdiction: "DE", travelRuleCapable: true },
      { id: "vasp-ky", jurisdiction: "KY", travelRuleCapable: false },
      { id: "vasp-us", jurisdiction: "US", travelRuleCapable: false },
    ],
    blockedAddresses: ["0xBlocked00000000000000000000000000000000"],
    verifySignature: (message, signature) =>
      signature === `sig:${message.length}`,
    ...extra,
  });
}

function transfer(
  overrides: Partial<TravelRuleTransferInput> = {},
): TravelRuleTransferInput {
  return {
    transferId: "tx-1",
    customerId: "customer-1",
    direction: "outbound",
    amount: 2500,
    currency: "USD",
    asset: "USDC",
    counterparty: {
      type: "vasp",
      walletAddress: "0xCounterpartyWallet",
      vaspId: "vasp-de",
    },
    originator: {
      name: "Anna Example",
      accountId: "acct-100",
      dateOfBirth: "1990-01-01",
    },
    beneficiary: { name: "Ben Example", accountId: "acct-200" },
    ...overrides,
  };
}

describe("FATF Travel Rule gating with wallet screening", () => {
  it("allows a complete above-threshold transfer to a capable VASP", () => {
    const result = registry().assessTransfer(transfer(), T0);
    expect(result.decision).toBe("allow");
    expect(result.travelRuleApplies).toBe(true);
    expect(result.missingFields).toEqual([]);
    expect(result.walletRiskScore).toBe(0);
    expect(result.reasonCodes).toContain("TRAVEL_RULE_CLEAR");
  });

  it("triggers at the exact threshold boundary, not above it only", () => {
    const at = registry().assessTransfer(
      transfer({ transferId: "tx-at", amount: 1000, beneficiary: {} }),
      T0,
    );
    expect(at.travelRuleApplies).toBe(true);
    expect(at.decision).toBe("hold_for_info");
    const below = registry().assessTransfer(
      transfer({ transferId: "tx-below", amount: 999.99, beneficiary: {} }),
      T0,
    );
    expect(below.travelRuleApplies).toBe(false);
    expect(below.decision).toBe("allow");
    expect(below.reasonCodes).toContain("BELOW_TRAVEL_RULE_THRESHOLD");
  });

  it("names every missing field instead of a generic paperwork hold", () => {
    const result = registry().assessTransfer(
      transfer({ originator: { name: "Anna Example" }, beneficiary: {} }),
      T0,
    );
    expect(result.decision).toBe("hold_for_info");
    expect(result.missingFields).toEqual([
      "originator.accountId",
      "originator.addressOrDateOfBirthOrIdNumber",
      "beneficiary.name",
      "beneficiary.accountId",
    ]);
    expect(result.reasonCodes).toContain("TRAVEL_RULE_INFO_MISSING");
  });

  it("accepts any one of address, date of birth, or ID for the originator", () => {
    for (const extra of [
      { address: "1 Sample Street" },
      { dateOfBirth: "1990-01-01" },
      { idNumber: "ID-123" },
    ]) {
      const result = registry().assessTransfer(
        transfer({
          transferId: `tx-${Object.keys(extra)[0]}`,
          originator: { name: "Anna Example", accountId: "acct-100", ...extra },
        }),
        T0,
      );
      expect(result.decision).toBe("allow");
    }
  });

  it("rejects a blocked wallet address at any amount, case-insensitively", () => {
    const result = registry().assessTransfer(
      transfer({
        amount: 5,
        counterparty: {
          type: "unhosted",
          walletAddress: "0xblocked00000000000000000000000000000000",
        },
      }),
      T0,
    );
    expect(result.decision).toBe("reject");
    expect(result.reasonCodes).toContain("WALLET_ADDRESS_BLOCKED");
  });

  it("rejects direct sanctioned exposure even below the threshold", () => {
    const result = registry().assessTransfer(
      transfer({
        amount: 10,
        exposure: [{ category: "sanctioned", hops: 0 }],
      }),
      T0,
    );
    expect(result.decision).toBe("reject");
    expect(result.walletRiskScore).toBe(100);
    expect(result.reasonCodes).toContain("DIRECT_SANCTIONED_EXPOSURE");
  });

  it("holds indirect sanctioned exposure within the hop distance", () => {
    const near = registry().assessTransfer(
      transfer({ exposure: [{ category: "sanctioned", hops: 2 }] }),
      T0,
    );
    expect(near.decision).toBe("hold_for_review");
    expect(near.walletRiskScore).toBe(25);
    expect(near.reasonCodes).toContain("INDIRECT_SANCTIONED_EXPOSURE");
    const far = registry().assessTransfer(
      transfer({
        transferId: "tx-far",
        exposure: [{ category: "sanctioned", hops: 3 }],
      }),
      T0,
    );
    expect(far.decision).toBe("allow");
    expect(far.walletRiskScore).toBe(13);
  });

  it("scores exposure by strongest signal halved per hop", () => {
    expect(
      TravelRuleRegistry.walletRiskScore([
        { category: "gambling", hops: 0 },
        { category: "mixer", hops: 1 },
      ]),
    ).toBe(40);
    expect(
      TravelRuleRegistry.walletRiskScore([{ category: "mixer", hops: 0 }]),
    ).toBe(80);
  });

  it("holds a high wallet risk score for review at any amount", () => {
    const result = registry().assessTransfer(
      transfer({ amount: 50, exposure: [{ category: "mixer", hops: 0 }] }),
      T0,
    );
    expect(result.decision).toBe("hold_for_review");
    expect(result.reasonCodes).toContain("WALLET_RISK_SCORE_HIGH");
  });

  it("holds sunrise counterparties for review instead of rejecting", () => {
    const result = registry().assessTransfer(
      transfer({
        counterparty: {
          type: "vasp",
          walletAddress: "0xSunriseWallet",
          vaspId: "vasp-ky",
        },
      }),
      T0,
    );
    expect(result.decision).toBe("hold_for_review");
    expect(result.reasonCodes).toContain("SUNRISE_COUNTERPARTY");
  });

  it("names incapable and unknown counterparty VASPs separately", () => {
    const incapable = registry().assessTransfer(
      transfer({
        counterparty: {
          type: "vasp",
          walletAddress: "0xWalletA",
          vaspId: "vasp-us",
        },
      }),
      T0,
    );
    expect(incapable.reasonCodes).toContain("COUNTERPARTY_VASP_NOT_CAPABLE");
    const unknown = registry().assessTransfer(
      transfer({
        transferId: "tx-unknown-vasp",
        counterparty: {
          type: "vasp",
          walletAddress: "0xWalletB",
          vaspId: "vasp-not-registered",
        },
      }),
      T0,
    );
    expect(unknown.decision).toBe("hold_for_review");
    expect(unknown.reasonCodes).toContain("COUNTERPARTY_VASP_UNKNOWN");
  });

  it("does not apply sunrise holds below the threshold", () => {
    const result = registry().assessTransfer(
      transfer({
        amount: 100,
        counterparty: {
          type: "vasp",
          walletAddress: "0xSunriseWallet",
          vaspId: "vasp-ky",
        },
      }),
      T0,
    );
    expect(result.decision).toBe("allow");
  });

  it("holds an unknown counterparty type above the threshold for info", () => {
    const result = registry().assessTransfer(
      transfer({
        counterparty: { type: "unknown", walletAddress: "0xMystery" },
      }),
      T0,
    );
    expect(result.decision).toBe("hold_for_info");
    expect(result.reasonCodes).toContain("COUNTERPARTY_TYPE_UNKNOWN");
  });

  it("holds unverified unhosted wallets above the threshold", () => {
    const result = registry().assessTransfer(
      transfer({
        counterparty: { type: "unhosted", walletAddress: "0xOwnWallet" },
      }),
      T0,
    );
    expect(result.decision).toBe("hold_for_review");
    expect(result.reasonCodes).toContain("UNHOSTED_WALLET_UNVERIFIED");
  });

  it("allows an unhosted wallet after a verified ownership challenge", () => {
    const reg = registry();
    const challenge = reg.issueOwnershipChallenge(
      "customer-1",
      "0xOwnWallet",
      T0,
    );
    const wrong = reg.verifyOwnership(challenge.challengeId, "sig:nope", T0);
    expect(wrong.verified).toBe(false);
    expect(wrong.attemptsRemaining).toBe(2);
    const ok = reg.verifyOwnership(
      challenge.challengeId,
      `sig:${challenge.message.length}`,
      T0,
    );
    expect(ok.verified).toBe(true);
    expect(reg.isUnhostedWalletVerified("customer-1", "0xownwallet", T0)).toBe(
      true,
    );
    const result = reg.assessTransfer(
      transfer({
        counterparty: { type: "unhosted", walletAddress: "0xOwnWallet" },
      }),
      T0,
    );
    expect(result.decision).toBe("allow");
  });

  it("lapses unhosted verification after the validity window", () => {
    const reg = registry({
      policy: { unhostedVerificationValidityDays: 30 },
    });
    const challenge = reg.issueOwnershipChallenge(
      "customer-1",
      "0xOwnWallet",
      T0,
    );
    reg.verifyOwnership(
      challenge.challengeId,
      `sig:${challenge.message.length}`,
      T0,
    );
    expect(
      reg.isUnhostedWalletVerified("customer-1", "0xOwnWallet", plus(29 * DAY)),
    ).toBe(true);
    expect(
      reg.isUnhostedWalletVerified("customer-1", "0xOwnWallet", plus(30 * DAY)),
    ).toBe(false);
  });

  it("expires ownership challenges at the exact boundary", () => {
    const reg = registry();
    const challenge = reg.issueOwnershipChallenge(
      "customer-1",
      "0xOwnWallet",
      T0,
    );
    expect(() =>
      reg.verifyOwnership(
        challenge.challengeId,
        `sig:${challenge.message.length}`,
        plus(15 * 60 * 1000),
      ),
    ).toThrowError(
      expect.objectContaining({ code: "TRAVEL_RULE_CHALLENGE_EXPIRED" }),
    );
  });

  it("caps challenge attempts and consumes a successful challenge", () => {
    const reg = registry();
    const challenge = reg.issueOwnershipChallenge(
      "customer-1",
      "0xOwnWallet",
      T0,
    );
    for (let i = 0; i < 3; i += 1) {
      expect(
        reg.verifyOwnership(challenge.challengeId, "sig:bad", T0).verified,
      ).toBe(false);
    }
    expect(() =>
      reg.verifyOwnership(
        challenge.challengeId,
        `sig:${challenge.message.length}`,
        T0,
      ),
    ).toThrowError(
      expect.objectContaining({ code: "TRAVEL_RULE_CHALLENGE_EXHAUSTED" }),
    );
    const second = reg.issueOwnershipChallenge("customer-1", "0xOwnWallet", T0);
    reg.verifyOwnership(
      second.challengeId,
      `sig:${second.message.length}`,
      T0,
    );
    expect(() =>
      reg.verifyOwnership(
        second.challengeId,
        `sig:${second.message.length}`,
        T0,
      ),
    ).toThrowError(
      expect.objectContaining({ code: "TRAVEL_RULE_CHALLENGE_NOT_FOUND" }),
    );
  });

  it("fails closed without a signature verifier", () => {
    const reg = new TravelRuleRegistry();
    const challenge = reg.issueOwnershipChallenge(
      "customer-1",
      "0xOwnWallet",
      T0,
    );
    expect(() =>
      reg.verifyOwnership(challenge.challengeId, "sig:x", T0),
    ).toThrowError(
      expect.objectContaining({
        code: "TRAVEL_RULE_VERIFIER_NOT_CONFIGURED",
      }),
    );
  });

  it("is idempotent for the same transfer id and facts", () => {
    const reg = registry();
    const first = reg.assessTransfer(transfer(), T0);
    const replay = reg.assessTransfer(transfer(), plus(DAY));
    expect(replay).toBe(first);
    expect(reg.report(T0).assessed).toBe(1);
  });

  it("refuses the same transfer id on different facts", () => {
    const reg = registry();
    reg.assessTransfer(transfer(), T0);
    expect(() =>
      reg.assessTransfer(transfer({ amount: 9999 }), T0),
    ).toThrowError(
      expect.objectContaining({ code: "TRAVEL_RULE_DUPLICATE_TRANSFER" }),
    );
  });

  it("fails closed on a currency mismatch instead of inventing FX", () => {
    expect(() =>
      registry().assessTransfer(transfer({ currency: "EUR" }), T0),
    ).toThrowError(
      expect.objectContaining({ code: "TRAVEL_RULE_CURRENCY_MISMATCH" }),
    );
  });

  it("rejects malformed transfers and exposure signals", () => {
    const reg = registry();
    for (const bad of [
      transfer({ amount: 0 }),
      transfer({ amount: Number.NaN }),
      transfer({ transferId: " " }),
      transfer({
        exposure: [{ category: "mixer", hops: -1 }],
      }),
    ]) {
      expect(() => reg.assessTransfer(bad, T0)).toThrowError(TravelRuleError);
    }
  });

  it("audits decisions by hashed wallet without party names", () => {
    const audit = new AuditLog();
    const reg = registry({ audit });
    reg.assessTransfer(transfer(), T0);
    const serialized = JSON.stringify(audit.all);
    expect(serialized).not.toContain("Anna Example");
    expect(serialized).not.toContain("0xCounterpartyWallet");
    expect(audit.verifyChain()).toBe(true);
    expect(audit.all[0].type).toBe("travel_rule_assessed");
  });

  it("reports decisions, sunrise holds, and verified wallets", () => {
    const reg = registry();
    reg.assessTransfer(transfer(), T0);
    reg.assessTransfer(
      transfer({
        transferId: "tx-sunrise",
        counterparty: {
          type: "vasp",
          walletAddress: "0xSunriseWallet",
          vaspId: "vasp-ky",
        },
      }),
      T0,
    );
    reg.assessTransfer(
      transfer({
        transferId: "tx-unhosted",
        counterparty: { type: "unhosted", walletAddress: "0xOwnWallet" },
      }),
      T0,
    );
    const report = reg.report(T0);
    expect(report.assessed).toBe(3);
    expect(report.byDecision.allow).toBe(1);
    expect(report.byDecision.hold_for_review).toBe(2);
    expect(report.sunriseHolds).toBe(1);
    expect(report.unhostedUnverifiedHolds).toBe(1);
  });
});
