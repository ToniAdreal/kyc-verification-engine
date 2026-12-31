import { describe, expect, it } from "vitest";
import {
  AuditLog,
  PepAssociateError,
  PepAssociateGraph,
  Watchlist,
} from "../src/index.js";

const T0 = new Date("2026-12-31T00:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const plus = (days: number) => new Date(T0.getTime() + days * DAY);

function familyGraph(extra: Partial<ConstructorParameters<typeof PepAssociateGraph>[0]> = {}) {
  return new PepAssociateGraph({
    persons: [
      { id: "pep-1", name: "Maria Garcia Lopez", isPep: true, pepRole: "minister" },
      { id: "spouse-1", name: "Jorge Garcia" },
      { id: "child-1", name: "Lucia Garcia" },
      { id: "household-1", name: "Ana Ruiz" },
      { id: "associate-1", name: "Pavel Orlov" },
      { id: "spouse-associate", name: "Nina Orlova" },
      { id: "outsider-1", name: "Plain Customer" },
    ],
    relationships: [
      { fromId: "pep-1", toId: "spouse-1", type: "spouse" },
      // Declared from the PEP side: child-1 is the child of pep-1.
      { fromId: "pep-1", toId: "child-1", type: "child" },
      { fromId: "pep-1", toId: "household-1", type: "household_member" },
      { fromId: "pep-1", toId: "associate-1", type: "business_associate" },
      { fromId: "spouse-1", toId: "spouse-associate", type: "business_associate" },
    ],
    ...extra,
  });
}

describe("PEP family and close associates", () => {
  it("spouse and child inherit EDD with the family reason and evidence gate", () => {
    const graph = familyGraph();
    const spouse = graph.assess("spouse-1", { now: T0 });
    expect(spouse.pepAssociated).toBe(true);
    expect(spouse.associationStrength).toBe(100);
    expect(spouse.diligence).toBe("edd");
    expect(spouse.eddRequired).toBe(true);
    expect(spouse.reasonCodes).toContain("PEP_FAMILY_EDD");
    expect(spouse.strongestLink?.pepId).toBe("pep-1");
    expect(spouse.strongestLink?.path).toEqual([
      { fromId: "spouse-1", toId: "pep-1", relationType: "spouse", strength: 100 },
    ]);
    // EDD gate blocks approval until source-of-wealth + senior approval.
    expect(spouse.requiredEvidence).toContain("source_of_wealth");
    expect(spouse.approvalBlocked).toBe(true);
    const withEvidence = graph.assess("spouse-1", {
      now: T0,
      evidence: {
        identityDocumentVerified: true,
        proofOfAddressVerified: true,
        sourceOfFundsConsistent: true,
        sourceOfWealthDeclared: true,
        seniorApprovalBy: "cco-1",
      },
    });
    expect(withEvidence.missingEvidence).toEqual([]);
    expect(withEvidence.approvalBlocked).toBe(false);

    const child = graph.assess("child-1", { now: T0 });
    expect(child.associationStrength).toBe(80);
    expect(child.eddRequired).toBe(true);
    // Edge declared pep -> child reads back as parent from the child.
    expect(child.strongestLink?.path[0].relationType).toBe("parent");
    expect(child.reviewCadenceDays).toBe(180);
  });

  it("exactly at the strength threshold gates; below it only monitors", () => {
    const graph = familyGraph();
    // household_member strength 50 == default threshold 50: gates.
    const household = graph.assess("household-1", { now: T0 });
    expect(household.associationStrength).toBe(50);
    expect(household.eddRequired).toBe(true);
    expect(household.reasonCodes).toContain("PEP_CLOSE_ASSOCIATE_EDD");
    // business_associate strength 30 < 50: flagged, not gated.
    const associate = graph.assess("associate-1", { now: T0 });
    expect(associate.pepAssociated).toBe(true);
    expect(associate.associationStrength).toBe(30);
    expect(associate.diligence).toBe("enhanced_monitoring");
    expect(associate.eddRequired).toBe(false);
    expect(associate.approvalBlocked).toBe(false);
    expect(associate.reasonCodes).toContain("PEP_ASSOCIATED_MONITORING");
    expect(associate.reviewCadenceDays).toBe(365);
  });

  it("multi-hop strength is the weakest link, and cycles terminate", () => {
    const graph = new PepAssociateGraph({
      persons: [
        { id: "pep", name: "Pep One", isPep: true },
        { id: "a", name: "A One" },
        { id: "b", name: "B One" },
        { id: "c", name: "C One" },
      ],
      relationships: [
        { fromId: "pep", toId: "a", type: "spouse" },
        { fromId: "a", toId: "b", type: "business_associate" },
        { fromId: "b", toId: "c", type: "spouse" },
        // Cycle back to a: traversal must not loop forever.
        { fromId: "c", toId: "a", type: "sibling" },
      ],
    });
    // c reaches the PEP via a (sibling 60, spouse 100) = 60, stronger
    // than via b (spouse 100, associate 30, spouse 100) = 30.
    const c = graph.assess("c", { now: T0 });
    expect(c.associationStrength).toBe(60);
    expect(c.eddRequired).toBe(true);
    expect(c.strongestLink?.path.map((s) => s.toId)).toEqual(["a", "pep"]);
    // b also reroutes around the weak associate edge via c and a:
    // spouse 100, sibling 60, spouse 100 -> weakest link 60.
    const b = graph.assess("b", { now: T0 });
    expect(b.associationStrength).toBe(60);
    expect(b.strongestLink?.path.map((s) => s.toId)).toEqual(["c", "a", "pep"]);
  });

  it("unlinked persons are standard and the PEP assesses as self", () => {
    const graph = familyGraph();
    const outsider = graph.assess("outsider-1", { now: T0 });
    expect(outsider.pepAssociated).toBe(false);
    expect(outsider.status).toBe("not_associated");
    expect(outsider.diligence).toBe("standard");
    expect(outsider.associationStrength).toBe(0);
    expect(outsider.reviewCadenceDays).toBeNull();

    const pep = graph.assess("pep-1", { now: T0 });
    expect(pep.isPep).toBe(true);
    expect(pep.associationStrength).toBe(100);
    expect(pep.eddRequired).toBe(true);
    expect(pep.reasonCodes).toContain("PEP_SELF");
    expect(pep.status).toBe("active_pep");
  });

  it("screenAll screens every person and names the chain behind a hit", () => {
    const graph = familyGraph();
    const watchlist = new Watchlist();
    watchlist.load(
      [
        { id: "SMP-002", name: "Maria Garcia Lopez", category: "pep", program: "SAMPLE" },
        { id: "SMP-201", name: "Jorge Garcia", category: "sanctions", program: "SAMPLE" },
        { id: "SMP-202", name: "Plain Customer", category: "adverse-media", program: "SAMPLE" },
      ],
      "sample-pep-v1",
    );
    const report = graph.screenAll(watchlist, { now: T0 });
    expect(report.screenedCount).toBe(7);
    expect(report.listVersion).toBe("sample-pep-v1");
    expect(report.hitPersonIds.sort()).toEqual(["outsider-1", "pep-1", "spouse-1"]);
    const spouseEntry = report.entries.find((e) => e.personId === "spouse-1")!;
    expect(spouseEntry.hits[0].entryId).toBe("SMP-201");
    expect(spouseEntry.linkedPepId).toBe("pep-1");
    expect(spouseEntry.pepChain).toEqual([
      { fromId: "spouse-1", toId: "pep-1", relationType: "spouse", strength: 100 },
    ]);
    const outsiderEntry = report.entries.find((e) => e.personId === "outsider-1")!;
    expect(outsiderEntry.hits).toHaveLength(1);
    expect(outsiderEntry.linkedPepId).toBeNull();
    expect(outsiderEntry.pepChain).toEqual([]);
  });

  it("relatedParties lists the PEP's circle strongest first", () => {
    const graph = familyGraph();
    const related = graph.relatedParties("pep-1", T0);
    expect(related.map((a) => a.personId)).toEqual([
      "spouse-1",
      "child-1",
      "household-1",
      "associate-1",
      "spouse-associate",
    ]);
    expect(() => graph.relatedParties("spouse-1", T0)).toThrowError(PepAssociateError);
  });

  it("cooling-off keeps EDD, expiry requires review instead of auto-downgrading", () => {
    const audit = new AuditLog();
    const graph = new PepAssociateGraph({
      persons: [
        {
          id: "pep-1",
          name: "Former Minister",
          isPep: true,
          pepSince: "2020-01-01T00:00:00.000Z",
          pepLeftOfficeAt: T0.toISOString(),
        },
        { id: "spouse-1", name: "Former Spouse" },
      ],
      relationships: [{ fromId: "pep-1", toId: "spouse-1", type: "spouse" }],
      policy: { coolingOffDays: 365 },
      audit,
    });
    // Inside cooling-off: EDD continues, clearance refused by name.
    const during = graph.assess("spouse-1", { now: plus(364) });
    expect(during.status).toBe("cooling_off");
    expect(during.eddRequired).toBe(true);
    expect(during.reasonCodes).toContain("PEP_COOLING_OFF_EDD");
    expect(during.strongestLink?.coolingOffEndsAt).toBe(plus(365).toISOString());
    expect(() =>
      graph.clearDowngradeReview("spouse-1", {
        reviewer: "rev-1",
        reason: "looks fine",
        now: plus(364),
      }),
    ).toThrowError(expect.objectContaining({ code: "PEP_COOLING_OFF_ACTIVE" }));

    // Exactly at expiry: still EDD, now awaiting a named reviewer.
    const expired = graph.assess("spouse-1", { now: plus(365) });
    expect(expired.status).toBe("downgrade_review_required");
    expect(expired.downgradeReviewRequired).toBe(true);
    expect(expired.eddRequired).toBe(true);
    expect(expired.reasonCodes).toContain("PEP_DOWNGRADE_REVIEW_REQUIRED");
    expect(graph.downgradeReviewEvent("spouse-1", plus(365))).toMatchObject({
      eventType: "pep_cooling_off_expired",
      scope: "targeted",
      pepIds: ["pep-1"],
      occurredAt: plus(365).toISOString(),
    });
    expect(graph.report(plus(365)).downgradeReviewQueue).toEqual([
      { personId: "pep-1", pepId: "pep-1", coolingOffEndsAt: plus(365).toISOString() },
      { personId: "spouse-1", pepId: "pep-1", coolingOffEndsAt: plus(365).toISOString() },
    ]);

    // Named clearance downgrades; a second clearance is refused.
    const cleared = graph.clearDowngradeReview("spouse-1", {
      reviewer: "rev-1",
      reason: "no residual influence; source of wealth verified",
      now: plus(366),
    });
    expect(cleared.status).toBe("cleared");
    expect(cleared.eddRequired).toBe(false);
    expect(cleared.diligence).toBe("standard");
    expect(() =>
      graph.clearDowngradeReview("spouse-1", {
        reviewer: "rev-1",
        reason: "again",
        now: plus(367),
      }),
    ).toThrowError(
      expect.objectContaining({ code: "PEP_DOWNGRADE_REVIEW_NOT_REQUIRED" }),
    );
    expect(audit.verifyChain()).toBe(true);
    expect(audit.all.map((e) => e.type)).toEqual(["pep_associate_downgrade_cleared"]);
    // The former PEP still awaits their own downgrade review.
    expect(graph.assess("pep-1", { now: plus(366) }).downgradeReviewRequired).toBe(true);
  });

  it("a second active PEP link keeps EDD after the first is cleared", () => {
    const graph = new PepAssociateGraph({
      persons: [
        {
          id: "pep-old",
          name: "Old Pep",
          isPep: true,
          pepLeftOfficeAt: "2024-01-01T00:00:00.000Z",
        },
        { id: "pep-live", name: "Live Pep", isPep: true },
        { id: "shared", name: "Shared Spouse" },
      ],
      relationships: [
        { fromId: "pep-old", toId: "shared", type: "spouse" },
        { fromId: "pep-live", toId: "shared", type: "partner" },
      ],
    });
    const before = graph.assess("shared", { now: T0 });
    expect(before.links).toHaveLength(2);
    expect(before.downgradeReviewRequired).toBe(true);
    expect(before.status).toBe("active_pep");
    const after = graph.clearDowngradeReview("shared", {
      reviewer: "rev-1",
      reason: "old term cleared",
      now: T0,
    });
    expect(after.eddRequired).toBe(true);
    expect(after.strongestLink?.pepId).toBe("pep-live");
    expect(after.downgradeReviewRequired).toBe(false);
  });

  it("report counts EDD and monitoring circles", () => {
    const report = familyGraph().report(T0);
    expect(report.totalPersons).toBe(7);
    expect(report.pepCount).toBe(1);
    expect(report.eddPersonIds.sort()).toEqual([
      "child-1",
      "household-1",
      "pep-1",
      "spouse-1",
    ]);
    expect(report.monitoringPersonIds.sort()).toEqual([
      "associate-1",
      "spouse-associate",
    ]);
    expect(report.downgradeReviewQueue).toEqual([]);
  });

  it("malformed declarations fail closed at construction", () => {
    const base = {
      persons: [
        { id: "pep", name: "Pep", isPep: true },
        { id: "x", name: "X" },
      ],
      relationships: [{ fromId: "pep", toId: "x", type: "spouse" as const }],
    };
    const bad: Array<() => unknown> = [
      () => new PepAssociateGraph({ persons: [], relationships: [] }),
      () =>
        new PepAssociateGraph({
          persons: [
            { id: "a", name: "A" },
            { id: "a", name: "A Again" },
          ],
          relationships: [],
        }),
      () =>
        new PepAssociateGraph({
          ...base,
          relationships: [{ fromId: "pep", toId: "ghost", type: "spouse" }],
        }),
      () =>
        new PepAssociateGraph({
          ...base,
          relationships: [{ fromId: "pep", toId: "pep", type: "spouse" }],
        }),
      () =>
        new PepAssociateGraph({
          ...base,
          relationships: [
            { fromId: "pep", toId: "x", type: "child" },
            // Same edge declared backwards with the inverse type.
            { fromId: "x", toId: "pep", type: "parent" },
          ],
        }),
      () =>
        new PepAssociateGraph({
          ...base,
          // @ts-expect-error unknown relation type
          relationships: [{ fromId: "pep", toId: "x", type: "cousin" }],
        }),
      () =>
        new PepAssociateGraph({
          persons: [
            {
              id: "pep",
              name: "Pep",
              isPep: true,
              pepSince: "2025-01-01T00:00:00.000Z",
              pepLeftOfficeAt: "2024-01-01T00:00:00.000Z",
            },
          ],
          relationships: [],
        }),
      () =>
        new PepAssociateGraph({
          persons: [{ id: "x", name: "X", pepLeftOfficeAt: T0.toISOString() }],
          relationships: [],
        }),
      () => new PepAssociateGraph({ ...base, policy: { eddStrengthThreshold: 0 } }),
      () => new PepAssociateGraph({ ...base, policy: { coolingOffDays: -1 } }),
    ];
    for (const construct of bad) {
      expect(construct).toThrowError(
        expect.objectContaining({ code: "PEP_ASSOCIATE_INVALID_INPUT" }),
      );
    }
    expect(() => familyGraph().assess("nobody", { now: T0 })).toThrowError(
      expect.objectContaining({ code: "PEP_PERSON_NOT_FOUND" }),
    );
  });

  it("custom threshold re-grades which relations gate", () => {
    const graph = familyGraph({ policy: { eddStrengthThreshold: 80 } });
    // Child at exactly 80 still gates; household at 50 now monitors.
    expect(graph.assess("child-1", { now: T0 }).eddRequired).toBe(true);
    const household = graph.assess("household-1", { now: T0 });
    expect(household.eddRequired).toBe(false);
    expect(household.diligence).toBe("enhanced_monitoring");
  });
});
