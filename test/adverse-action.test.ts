import { describe, expect, it } from "vitest";
import {
  AdverseActionError,
  AdverseActionRegistry,
  renderAdverseNoticeText,
  verifyAdverseNoticeSeal,
} from "../src/adverse-action.js";
import { AuditLog } from "../src/audit.js";
import { CaseStore } from "../src/case.js";
import { KycEngine } from "../src/engine.js";
import {
  canonicalJson,
  serializeEvidenceBundle,
  verifyEvidenceBundle,
} from "../src/evidence.js";
import { SAMPLE_WATCHLIST, Watchlist } from "../src/screening.js";

const T0 = new Date(Date.UTC(2026, 0, 1));
const DAY = 24 * 60 * 60 * 1000;
const at = (days: number, ms = 0) => new Date(T0.getTime() + days * DAY + ms);

function wiredRegistry(policy?: ConstructorParameters<typeof AdverseActionRegistry>[0]["policy"]) {
  const audit = new AuditLog();
  const cases = new CaseStore(audit);
  const registry = new AdverseActionRegistry({ policy, audit, cases });
  return { audit, cases, registry };
}

function rejectedCase(cases: CaseStore, name = "Viktor Petrov") {
  const c = cases.create(name, T0);
  cases.transition(c.id, "DOCUMENT_CHECK", { now: T0 });
  cases.transition(c.id, "SCREENING", { now: T0 });
  cases.transition(c.id, "REJECTED", { reason: "auto: high risk", now: T0 });
  return c;
}

const REJECT_REASONS = [
  { code: "SCREENING_HIT_HIGH", points: 60 },
  { code: "NAME_MISMATCH", points: 25 },
] as const;

describe("adverse-action notice generation", () => {
  it("ranks by contributed points, merges duplicates, breaks ties by code, truncates", () => {
    const { cases, registry } = wiredRegistry({ maxReasons: 3 });
    const c = rejectedCase(cases);
    const notice = registry.issueNotice(
      {
        caseId: c.id,
        decision: "reject",
        reasons: [
          { code: "NAME_MISMATCH", points: 25 },
          { code: "DOC_EXPIRED", points: 50 },
          { code: "SCREENING_HIT_HIGH", points: 60 },
          { code: "NAME_MISMATCH", points: 30 }, // merged: 55, outranks DOC_EXPIRED
          { code: "DOB_MISMATCH", points: 20 },
          { code: "UNDERAGE", points: 20 }, // tie at 20: code order, both truncated
        ],
      },
      T0,
    );
    expect(notice.reasons.map((r) => r.code)).toEqual([
      "SCREENING_HIT_HIGH",
      "NAME_MISMATCH",
      "DOC_EXPIRED",
    ]);
    expect(notice.additionalReasonCount).toBe(2);
    expect(notice.headline).toBe("We are unable to open your account");
    expect(notice.appealDeadline).toBe(at(30).toISOString());
    // Scoring points never enter the customer notice.
    expect(JSON.stringify(notice)).not.toContain("points");
    expect(renderAdverseNoticeText(notice)).toContain("2 more");
  });

  it("keeps internal signal detail out of the notice, rendering, and audit payload", () => {
    const { audit, cases, registry } = wiredRegistry();
    const c = rejectedCase(cases);
    const notice = registry.issueNotice(
      {
        caseId: c.id,
        decision: "reject",
        reasons: [...REJECT_REASONS, { code: "SHARED_DEVICE", points: 15 }],
        internalSignals: {
          screeningHitEntryIds: ["SMP-101"],
          screeningListVersion: "sample-v2",
          deviceFingerprint: "fp-raw-secret-value",
          deviceHashPrefix: "abc123def456",
          screeningScore: 0.97,
          riskScore: 100,
        },
      },
      T0,
    );
    const surfaces = [
      JSON.stringify(notice),
      renderAdverseNoticeText(notice),
      JSON.stringify(audit.forCase(c.id)),
    ];
    for (const surface of surfaces) {
      expect(surface).not.toContain("SMP-101");
      expect(surface).not.toContain("fp-raw-secret-value");
      expect(surface).not.toContain("abc123def456");
      expect(surface).not.toContain("0.97");
    }
    // Screening wording must not reveal watchlist membership.
    expect(renderAdverseNoticeText(notice).toLowerCase()).not.toContain("watchlist");
    expect(renderAdverseNoticeText(notice).toLowerCase()).not.toContain("sanctions");
    // The audit chain carries the seal digest, not the customer text.
    const issued = audit.forCase(c.id).find((e) => e.type === "adverse_action_notice_issued");
    expect(issued?.payload.sealDigest).toBe(notice.seal.digest);
    expect(JSON.stringify(issued)).not.toContain(notice.headline);
    expect(audit.verifyChain()).toBe(true);
  });

  it("covers restrict and step-up failure decisions with their own headlines", () => {
    const registry = new AdverseActionRegistry();
    const restrict = registry.issueNotice(
      { caseId: "case_1", decision: "restrict", reasons: [{ code: "VELOCITY_HIGH", points: 30 }] },
      T0,
    );
    const stepUp = registry.issueNotice(
      {
        caseId: "case_2",
        decision: "step_up_failed",
        reasons: [{ code: "DOC_CHECK_FAILED", points: 50 }],
      },
      T0,
    );
    expect(restrict.headline).toBe("Your account has been restricted");
    expect(stepUp.headline).toContain("additional verification");
    expect(restrict.status).toBe("issued");
  });

  it("refuses approve by name and fails closed on malformed input", () => {
    const registry = new AdverseActionRegistry();
    const approve = () =>
      registry.issueNotice(
        { caseId: "case_1", decision: "approve", reasons: [...REJECT_REASONS] },
        T0,
      );
    expect(approve).toThrowError(AdverseActionError);
    try {
      approve();
    } catch (err) {
      expect((err as AdverseActionError).code).toBe("ADVERSE_ACTION_NOT_APPLICABLE");
    }
    expect(() =>
      registry.issueNotice({ caseId: "case_1", decision: "reject", reasons: [] }, T0),
    ).toThrowError(/at least one reason/);
    expect(() =>
      registry.issueNotice(
        {
          caseId: "case_1",
          decision: "reject",
          reasons: [{ code: "NOPE" as never, points: 10 }],
        },
        T0,
      ),
    ).toThrowError(/unknown adverse-action reason code/);
    expect(() =>
      registry.issueNotice(
        { caseId: "case_1", decision: "reject", reasons: [{ code: "UNDERAGE", points: -1 }] },
        T0,
      ),
    ).toThrowError(/points/);
    expect(() =>
      registry.issueNotice(
        { caseId: " ", decision: "reject", reasons: [...REJECT_REASONS] },
        T0,
      ),
    ).toThrowError(/caseId/);
  });

  it("validates policy fail-closed at construction and applies template overrides", () => {
    expect(() => new AdverseActionRegistry({ policy: { maxReasons: 0 } })).toThrowError(
      RangeError,
    );
    expect(() => new AdverseActionRegistry({ policy: { appealWindowDays: 366 } })).toThrowError(
      RangeError,
    );
    expect(
      () =>
        new AdverseActionRegistry({
          policy: { templates: { NOPE: "x" } as never },
        }),
    ).toThrowError(/unknown adverse-action reason code/);
    expect(
      () =>
        new AdverseActionRegistry({
          policy: { templates: { UNDERAGE: "  " } },
        }),
    ).toThrowError(RangeError);
    const registry = new AdverseActionRegistry({
      policy: {
        version: "operator-v2",
        appealWindowDays: 14,
        templates: { UNDERAGE: "Custom underage wording." },
      },
    });
    const notice = registry.issueNotice(
      { caseId: "case_1", decision: "reject", reasons: [{ code: "UNDERAGE", points: 40 }] },
      T0,
    );
    expect(notice.reasons[0].text).toBe("Custom underage wording.");
    expect(notice.policyVersion).toBe("operator-v2");
    expect(notice.appealDeadline).toBe(at(14).toISOString());
  });

  it("seals the issued copy: same input byte-identical, tamper detected, status-safe", () => {
    const input = {
      caseId: "case_1",
      decision: "reject" as const,
      reasons: [...REJECT_REASONS],
    };
    const a = new AdverseActionRegistry().issueNotice(input, T0);
    const b = new AdverseActionRegistry().issueNotice(input, T0);
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(a.seal.digest).toBe(b.seal.digest);
    expect(verifyAdverseNoticeSeal(a)).toBe(true);

    const tampered = structuredClone(a);
    tampered.reasons[0].text = "A different explanation entirely.";
    expect(verifyAdverseNoticeSeal(tampered)).toBe(false);

    const { cases, registry } = wiredRegistry();
    const c = rejectedCase(cases);
    const notice = registry.issueNotice({ ...input, caseId: c.id }, T0);
    registry.registerAppeal(notice.id, { channel: "web" }, at(1));
    const afterAppeal = registry.getNotice(notice.id);
    expect(afterAppeal.status).toBe("appeal_open");
    expect(verifyAdverseNoticeSeal(afterAppeal)).toBe(true);
  });
});

describe("appeal window and case write-back", () => {
  it("pins the exact deadline boundary: deadline instant is already closed", () => {
    const { cases, registry } = wiredRegistry();
    const c1 = rejectedCase(cases, "A One");
    const c2 = rejectedCase(cases, "B Two");
    const n1 = registry.issueNotice({ caseId: c1.id, decision: "reject", reasons: [...REJECT_REASONS] }, T0);
    const n2 = registry.issueNotice({ caseId: c2.id, decision: "reject", reasons: [...REJECT_REASONS] }, T0);
    expect(registry.appealWindowOpen(n1.id, at(30, -1))).toBe(true);
    expect(registry.appealWindowOpen(n1.id, at(30))).toBe(false);
    // One millisecond before the deadline the appeal still registers.
    registry.registerAppeal(n1.id, { channel: "email" }, at(30, -1));
    expect(cases.get(c1.id).state).toBe("APPEAL_OPEN");
    // Exactly at the deadline it is refused by name.
    try {
      registry.registerAppeal(n2.id, { channel: "email" }, at(30));
      expect.unreachable();
    } catch (err) {
      expect((err as AdverseActionError).code).toBe("APPEAL_WINDOW_CLOSED");
    }
    expect(cases.get(c2.id).state).toBe("REJECTED");
  });

  it("freezes automatic closure while an appeal is open, closes expired unappealed", () => {
    const { audit, cases, registry } = wiredRegistry();
    const c1 = rejectedCase(cases, "A One");
    const c2 = rejectedCase(cases, "B Two");
    const appealed = registry.issueNotice(
      { caseId: c1.id, decision: "reject", reasons: [...REJECT_REASONS] },
      T0,
    );
    const unappealed = registry.issueNotice(
      { caseId: c2.id, decision: "reject", reasons: [...REJECT_REASONS] },
      T0,
    );
    registry.registerAppeal(appealed.id, { channel: "web" }, at(5));
    expect(registry.isAutoCloseFrozen(c1.id)).toBe(true);
    expect(cases.reviewQueue().map((c) => c.id)).toContain(c1.id);

    const sweep = registry.sweepAutoClose(at(45)); // past both deadlines
    expect(sweep.closedNoticeIds).toEqual([unappealed.id]);
    expect(sweep.frozenAppealNoticeIds).toEqual([appealed.id]);
    expect(registry.getNotice(appealed.id).status).toBe("appeal_open");
    expect(registry.getNotice(unappealed.id).status).toBe("closed");
    expect(cases.get(c1.id).state).toBe("APPEAL_OPEN");
    expect(
      audit.forCase(c2.id).some((e) => e.type === "adverse_action_notice_closed"),
    ).toBe(true);

    expect(() => registry.registerAppeal(appealed.id, { channel: "web" }, at(6))).toThrowError(
      /already has an open appeal/,
    );
    expect(() => registry.registerAppeal(unappealed.id, { channel: "web" }, at(46))).toThrowError(
      /no appeal can be registered/,
    );
  });

  it("uphold restores the pre-appeal state and writes case + audit", () => {
    const { audit, cases, registry } = wiredRegistry();
    const c = rejectedCase(cases);
    const notice = registry.issueNotice(
      { caseId: c.id, decision: "reject", reasons: [...REJECT_REASONS] },
      T0,
    );
    registry.registerAppeal(notice.id, { channel: "phone" }, at(2));
    const decided = registry.decideAppeal(
      notice.id,
      { outcome: "uphold", reviewer: "rev-1", reason: "evidence stands" },
      at(4),
    );
    expect(decided.status).toBe("upheld");
    expect(decided.appeal?.resultingCaseState).toBe("REJECTED");
    expect(cases.get(c.id).state).toBe("REJECTED");
    expect(cases.get(c.id).decisionReason).toContain("appeal upheld");
    expect(registry.isAutoCloseFrozen(c.id)).toBe(false);
    const entry = audit.forCase(c.id).find((e) => e.type === "adverse_action_appeal_decided");
    expect(entry?.payload).toMatchObject({ outcome: "uphold", reviewer: "rev-1" });
    expect(audit.verifyChain()).toBe(true);
    expect(() =>
      registry.decideAppeal(
        notice.id,
        { outcome: "uphold", reviewer: "rev-1", reason: "again" },
        at(5),
      ),
    ).toThrowError(/no open appeal/);
  });

  it("overturn of a rejection routes to manual review, never auto-approve", () => {
    const { cases, registry } = wiredRegistry();
    const c = rejectedCase(cases);
    const notice = registry.issueNotice(
      { caseId: c.id, decision: "reject", reasons: [...REJECT_REASONS] },
      T0,
    );
    registry.registerAppeal(notice.id, { channel: "web" }, at(1));
    const decided = registry.decideAppeal(
      notice.id,
      { outcome: "overturn", reviewer: "rev-2", reason: "namesake confirmed" },
      at(3),
    );
    expect(decided.status).toBe("overturned");
    expect(cases.get(c.id).state).toBe("MANUAL_REVIEW");
    expect(decided.appeal?.resultingCaseState).toBe("MANUAL_REVIEW");
  });

  it("overturn/uphold of a restriction restores APPROVED without extending validity", () => {
    const { cases, registry } = wiredRegistry();
    const mkApproved = (name: string) => {
      const c = cases.create(name, T0);
      cases.transition(c.id, "DOCUMENT_CHECK", { now: T0 });
      cases.transition(c.id, "SCREENING", { now: T0 });
      cases.transition(c.id, "APPROVED", { reason: "auto: low risk", now: T0 });
      return c;
    };
    for (const outcome of ["overturn", "uphold"] as const) {
      const c = mkApproved(`Case ${outcome}`);
      const refreshDueAt = cases.get(c.id).refreshDueAt?.toISOString();
      const notice = registry.issueNotice(
        { caseId: c.id, decision: "restrict", reasons: [{ code: "VELOCITY_HIGH", points: 30 }] },
        at(10),
      );
      registry.registerAppeal(notice.id, { channel: "mobile" }, at(11));
      expect(cases.get(c.id).state).toBe("APPEAL_OPEN");
      registry.decideAppeal(
        notice.id,
        { outcome, reviewer: "rev-3", reason: "reviewed" },
        at(12),
      );
      expect(cases.get(c.id).state).toBe("APPROVED");
      // Appeal outcomes are not re-verifications: window preserved.
      expect(cases.get(c.id).refreshDueAt?.toISOString()).toBe(refreshDueAt);
      expect(cases.get(c.id).verifiedAt?.toISOString()).toBe(T0.toISOString());
    }
  });

  it("fails closed on unknown notice, bad channel, and unappealable case state", () => {
    const { cases, registry } = wiredRegistry();
    expect(() => registry.registerAppeal("NOTICE-99", { channel: "web" }, T0)).toThrowError(
      /unknown adverse-action notice/,
    );
    const pending = cases.create("Pending Person", T0);
    const notice = registry.issueNotice(
      { caseId: pending.id, decision: "reject", reasons: [...REJECT_REASONS] },
      T0,
    );
    expect(() =>
      registry.registerAppeal(notice.id, { channel: "carrier-pigeon" as never }, at(1)),
    ).toThrowError(/unknown appeal channel/);
    try {
      registry.registerAppeal(notice.id, { channel: "web" }, at(1));
      expect.unreachable();
    } catch (err) {
      expect((err as AdverseActionError).code).toBe("APPEAL_CASE_STATE_INVALID");
    }
    expect(cases.get(pending.id).state).toBe("PENDING");
    expect(() =>
      registry.issueNotice(
        { caseId: "case_missing", decision: "reject", reasons: [...REJECT_REASONS] },
        T0,
      ),
    ).toThrowError(/unknown case/);
  });

  it("reports counts by decision/status with overturn rate", () => {
    const { cases, registry } = wiredRegistry();
    const c1 = rejectedCase(cases, "A One");
    const c2 = rejectedCase(cases, "B Two");
    const n1 = registry.issueNotice({ caseId: c1.id, decision: "reject", reasons: [...REJECT_REASONS] }, T0);
    registry.issueNotice({ caseId: c2.id, decision: "restrict", reasons: [...REJECT_REASONS] }, T0);
    registry.registerAppeal(n1.id, { channel: "web" }, at(1));
    registry.decideAppeal(n1.id, { outcome: "overturn", reviewer: "rev-1", reason: "ok" }, at(2));
    const report = registry.report(at(3));
    expect(report.totalNotices).toBe(2);
    expect(report.byDecision).toEqual({ reject: 1, restrict: 1, step_up_failed: 0 });
    expect(report.byStatus.overturned).toBe(1);
    expect(report.byStatus.issued).toBe(1);
    expect(report.appealWindowOpenCount).toBe(1);
    expect(report.overturnRate).toBe(1);
  });
});

describe("engine integration and SAR composition", () => {
  const ANNA = {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  };
  const SPECIMEN_NOW = new Date(Date.UTC(2011, 0, 1));

  function engineWithAnnaHit() {
    const watchlist = new Watchlist();
    watchlist.load(
      [
        ...SAMPLE_WATCHLIST,
        { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" },
      ],
      "sample-v2",
    );
    return new KycEngine(watchlist, "test-secret");
  }

  it("issues from recorded case risk without leaking hit entry ids", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(ANNA, SPECIMEN_NOW);
    expect(outcome.case.state).toBe("REJECTED");
    expect(outcome.case.screeningHitEntryIds).toEqual(["SMP-101"]);
    const notice = engine.issueAdverseActionNotice(outcome.case.id, "reject", SPECIMEN_NOW);
    expect(notice.reasons.map((r) => r.code)).toContain("SCREENING_HIT_HIGH");
    expect(JSON.stringify(notice)).not.toContain("SMP-101");
    expect(renderAdverseNoticeText(notice)).not.toContain("SMP-101");
    expect(verifyAdverseNoticeSeal(notice)).toBe(true);
    expect(engine.audit.verifyChain()).toBe(true);
  });

  it("keeps customer notice text out of the SAR evidence bundle", () => {
    const engine = engineWithAnnaHit();
    const outcome = engine.verify(ANNA, SPECIMEN_NOW);
    const notice = engine.issueAdverseActionNotice(outcome.case.id, "reject", SPECIMEN_NOW);
    engine.adverseActions.registerAppeal(notice.id, { channel: "web" }, SPECIMEN_NOW);
    const bundle = engine.exportEvidenceBundle(outcome.case.id, {
      exportedBy: "analyst-1",
      now: SPECIMEN_NOW,
    });
    const serialized = serializeEvidenceBundle(bundle);
    // Customer-facing copy never enters the bundle...
    expect(serialized).not.toContain(notice.headline);
    for (const reason of notice.reasons) {
      expect(serialized).not.toContain(reason.text);
    }
    expect(serialized).not.toContain("You may appeal this decision");
    // ...but the audit slice correlates it by id + seal digest.
    expect(serialized).toContain(notice.id);
    expect(serialized).toContain(notice.seal.digest);
    expect(bundle.redactions.join(" ")).toContain("adverse-action customer notice text");
    expect(verifyEvidenceBundle(bundle).valid).toBe(true);
  });

  it("fails closed issuing for a case with no recorded risk reasons", () => {
    const engine = engineWithAnnaHit();
    const bare = engine.cases.create("No Risk Yet", SPECIMEN_NOW);
    expect(() => engine.issueAdverseActionNotice(bare.id, "reject", SPECIMEN_NOW)).toThrowError(
      /no recorded risk reasons/,
    );
    expect(() => engine.issueAdverseActionNotice("case_missing", "reject", SPECIMEN_NOW)).toThrowError(
      /unknown case/,
    );
  });
});
