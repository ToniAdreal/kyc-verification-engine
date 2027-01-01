import { describe, expect, it } from "vitest";
import {
  AuditLog,
  DormantAccountRegistry,
  DormantError,
  PerpetualReviewRegistry,
  resolveDormantPolicy,
} from "../src/index.js";

const DAY = 24 * 60 * 60 * 1000;
const T0 = new Date("2025-01-01T00:00:00Z");
const daysAfter = (base: Date, days: number) => new Date(base.getTime() + days * DAY);

function registryWithDormant(options: { documentExpiresAt?: Date } = {}) {
  const audit = new AuditLog();
  const registry = new DormantAccountRegistry({ audit });
  registry.registerAccount(
    {
      accountId: "acct-1",
      lastQualifyingActivityAt: T0,
      documentExpiresAt: options.documentExpiresAt,
      standardDailyOutboundLimit: 10_000,
    },
    T0,
  );
  return { registry, audit };
}

describe("dormancy determination", () => {
  it("is active one millisecond before the threshold and dormant exactly at it", () => {
    const { registry } = registryWithDormant();
    const justBefore = new Date(T0.getTime() + 365 * DAY - 1);
    expect(registry.assess("acct-1", justBefore).status).toBe("active");
    const exact = registry.assess("acct-1", daysAfter(T0, 365));
    expect(exact.status).toBe("dormant");
    expect(exact.inactiveDays).toBe(365);
    expect(exact.reasonCodes).toContain("ACCOUNT_DORMANT");
    expect(exact.dailyOutboundLimit).toBe(0);
  });

  it("non-qualifying activity never resets the clock", () => {
    const { registry } = registryWithDormant();
    registry.recordActivity("acct-1", "inbound_credit", daysAfter(T0, 364));
    registry.recordActivity("acct-1", "interest", daysAfter(T0, 364));
    expect(registry.assess("acct-1", daysAfter(T0, 365)).status).toBe("dormant");
  });

  it("qualifying activity on an active account resets the clock", () => {
    const { registry } = registryWithDormant();
    registry.recordActivity("acct-1", "login", daysAfter(T0, 364));
    expect(registry.assess("acct-1", daysAfter(T0, 365)).status).toBe("active");
    expect(registry.assess("acct-1", daysAfter(T0, 364 + 365)).status).toBe("dormant");
  });

  it("rejects malformed policy, duplicate accounts, and future activity", () => {
    expect(() => resolveDormantPolicy({ dormancyThresholdDays: 0 })).toThrowError(DormantError);
    expect(() => resolveDormantPolicy({ stagedDailyOutboundLimit: -1 })).toThrowError(
      DormantError,
    );
    const { registry } = registryWithDormant();
    expect(() =>
      registry.registerAccount(
        { accountId: "acct-1", lastQualifyingActivityAt: T0, standardDailyOutboundLimit: 1 },
        T0,
      ),
    ).toThrowError(/already registered/);
    expect(() =>
      registry.registerAccount(
        {
          accountId: "acct-2",
          lastQualifyingActivityAt: daysAfter(T0, 1),
          standardDailyOutboundLimit: 1,
        },
        T0,
      ),
    ).toThrowError(/future/);
    expect(() => registry.assess("nope", T0)).toThrowError(DormantError);
  });
});

describe("reactivation gate", () => {
  it("first outbound attempt on a dormant account opens the review and blocks", () => {
    const { registry } = registryWithDormant();
    const now = daysAfter(T0, 400);
    const auth = registry.authorizeOutbound("acct-1", 100, now);
    expect(auth.decision).toBe("block");
    expect(auth.reasonCodes).toEqual(["REACTIVATION_REVIEW_PENDING"]);
    expect(auth.review?.trigger).toBe("outbound_attempt");
    expect(auth.review?.requirements.refresh_kyc).toBe("pending");
    expect(auth.review?.requirements.full_rescreening).toBe("pending");
    expect(auth.review?.requirements.document_renewal).toBe("not_required");
    expect(registry.assess("acct-1", now).status).toBe("reactivation_pending");
  });

  it("login-triggered opening is idempotent while pending and refuses active accounts", () => {
    const { registry } = registryWithDormant();
    expect(() => registry.beginReactivation("acct-1", "login", daysAfter(T0, 10))).toThrowError(
      /not dormant/,
    );
    const now = daysAfter(T0, 400);
    const first = registry.beginReactivation("acct-1", "login", now);
    const second = registry.beginReactivation("acct-1", "login", now);
    expect(first.alreadyOpen).toBe(false);
    expect(second.alreadyOpen).toBe(true);
    expect(second.review.reviewId).toBe(first.review.reviewId);
  });

  it("activity during a pending review does not clear it", () => {
    const { registry } = registryWithDormant();
    const now = daysAfter(T0, 400);
    registry.beginReactivation("acct-1", "login", now);
    const after = registry.recordActivity("acct-1", "login", daysAfter(now, 1));
    expect(after.status).toBe("reactivation_pending");
    expect(registry.authorizeOutbound("acct-1", 1, daysAfter(now, 1)).decision).toBe("block");
  });

  it("expired document adds document renewal as a requirement", () => {
    const { registry } = registryWithDormant({ documentExpiresAt: daysAfter(T0, 300) });
    const { review } = registry.beginReactivation("acct-1", "login", daysAfter(T0, 400));
    expect(review.documentExpired).toBe(true);
    expect(review.requirements.document_renewal).toBe("pending");
    registry.completeRequirement("acct-1", "refresh_kyc", "passed", daysAfter(T0, 401));
    registry.completeRequirement("acct-1", "full_rescreening", "passed", daysAfter(T0, 401));
    // Still pending: document renewal outstanding.
    expect(registry.assess("acct-1", daysAfter(T0, 401)).status).toBe("reactivation_pending");
    const done = registry.completeRequirement(
      "acct-1",
      "document_renewal",
      "passed",
      daysAfter(T0, 402),
    );
    expect(done.status).toBe("active");
  });

  it("completing a not-required requirement and completing without a review fail closed", () => {
    const { registry } = registryWithDormant();
    expect(() =>
      registry.completeRequirement("acct-1", "refresh_kyc", "passed", daysAfter(T0, 400)),
    ).toThrowError(DormantError);
    registry.beginReactivation("acct-1", "login", daysAfter(T0, 400));
    expect(() =>
      registry.completeRequirement("acct-1", "document_renewal", "passed", daysAfter(T0, 400)),
    ).toThrowError(/not required/);
    expect(() =>
      registry.completeRequirement("acct-1", "refresh_kyc", "hit", daysAfter(T0, 400)),
    ).toThrowError(/only full_rescreening/);
  });
});

describe("staged limits", () => {
  it("zero outbound until screening clears, staged limit after, standard after refresh", () => {
    const { registry, audit } = registryWithDormant();
    const now = daysAfter(T0, 400);
    registry.beginReactivation("acct-1", "login", now);
    expect(registry.authorizeOutbound("acct-1", 1, now).decision).toBe("block");

    registry.completeRequirement("acct-1", "full_rescreening", "passed", now);
    const staged = registry.assess("acct-1", now);
    expect(staged.limitStage).toBe("staged");
    expect(staged.dailyOutboundLimit).toBe(500);

    // Exact staged limit allowed, one unit beyond blocked by name.
    expect(registry.authorizeOutbound("acct-1", 500, now).decision).toBe("allow");
    const over = registry.authorizeOutbound("acct-1", 1, now);
    expect(over.decision).toBe("block");
    expect(over.reasonCodes).toEqual(["STAGED_LIMIT_EXCEEDED"]);
    // Next UTC day the staged allowance resets.
    expect(registry.authorizeOutbound("acct-1", 500, daysAfter(now, 1)).decision).toBe("allow");

    const done = registry.completeRequirement("acct-1", "refresh_kyc", "passed", daysAfter(now, 1));
    expect(done.status).toBe("active");
    expect(done.limitStage).toBe("standard");
    expect(done.dailyOutboundLimit).toBe(10_000);
    expect(done.inactiveDays).toBe(0);

    const reactivated = audit.all.find((e) => e.type === "dormant_reactivated");
    expect(reactivated?.payload.limitStageAfter).toBe("standard");
    expect(reactivated?.payload.dailyOutboundLimit).toBe(10_000);
    expect(audit.verifyChain()).toBe(true);
  });

  it("staged limit never exceeds the standard limit", () => {
    const registry = new DormantAccountRegistry({
      policy: { stagedDailyOutboundLimit: 50_000 },
    });
    registry.registerAccount(
      { accountId: "small", lastQualifyingActivityAt: T0, standardDailyOutboundLimit: 300 },
      T0,
    );
    const now = daysAfter(T0, 400);
    registry.beginReactivation("small", "login", now);
    registry.completeRequirement("small", "full_rescreening", "passed", now);
    expect(registry.assess("small", now).dailyOutboundLimit).toBe(300);
  });

  it("screening hit escalates, keeps outbound at zero, and a later clear de-escalates", () => {
    const { registry } = registryWithDormant();
    const now = daysAfter(T0, 400);
    registry.beginReactivation("acct-1", "login", now);
    const hit = registry.completeRequirement("acct-1", "full_rescreening", "hit", now);
    expect(hit.status).toBe("reactivation_escalated");
    expect(hit.reasonCodes).toContain("REACTIVATION_SCREENING_HIT");
    const blocked = registry.authorizeOutbound("acct-1", 1, now);
    expect(blocked.decision).toBe("block");
    expect(blocked.reasonCodes).toEqual(["REACTIVATION_SCREENING_HIT"]);
    // Even with refresh passed, a hit grants no staged limit.
    registry.completeRequirement("acct-1", "refresh_kyc", "passed", now);
    expect(registry.assess("acct-1", now).dailyOutboundLimit).toBe(0);
    const cleared = registry.completeRequirement("acct-1", "full_rescreening", "passed", now);
    expect(cleared.status).toBe("active");
  });

  it("failed refresh keeps the account pending with staged limit only", () => {
    const { registry } = registryWithDormant();
    const now = daysAfter(T0, 400);
    registry.beginReactivation("acct-1", "login", now);
    registry.completeRequirement("acct-1", "full_rescreening", "passed", now);
    const failed = registry.completeRequirement("acct-1", "refresh_kyc", "failed", now);
    expect(failed.status).toBe("reactivation_pending");
    expect(failed.dailyOutboundLimit).toBe(500);
  });

  it("active accounts use the standard limit and invalid amounts fail closed", () => {
    const { registry } = registryWithDormant();
    expect(registry.authorizeOutbound("acct-1", 10_000, T0).decision).toBe("allow");
    const over = registry.authorizeOutbound("acct-1", 1, T0);
    expect(over.decision).toBe("block");
    expect(over.reasonCodes).toEqual(["DAILY_LIMIT_EXCEEDED"]);
    expect(() => registry.authorizeOutbound("acct-1", 0, T0)).toThrowError(DormantError);
    expect(() => registry.authorizeOutbound("acct-1", Number.NaN, T0)).toThrowError(DormantError);
  });
});

describe("perpetual-KYC composition, SLA, and report", () => {
  it("opening yields a dormant-reactivation trigger the perpetual registry accepts", () => {
    const { registry } = registryWithDormant();
    const now = daysAfter(T0, 400);
    const { perpetualTrigger } = registry.beginReactivation("acct-1", "login", now);
    expect(perpetualTrigger.type).toBe("dormant-reactivation");
    const perpetual = new PerpetualReviewRegistry();
    const ingested = perpetual.ingest("case-1", perpetualTrigger, now);
    expect(ingested.review.scope).toBe("full");
    expect(ingested.review.severity).toBe("high");
  });

  it("overdue pending reviews are named at the exact SLA boundary", () => {
    const { registry } = registryWithDormant();
    const now = daysAfter(T0, 400);
    registry.beginReactivation("acct-1", "login", now);
    const due = new Date(now.getTime() + 72 * 60 * 60 * 1000);
    expect(registry.assess("acct-1", new Date(due.getTime() - 1)).reasonCodes).not.toContain(
      "REACTIVATION_REVIEW_OVERDUE",
    );
    expect(registry.assess("acct-1", due).reasonCodes).toContain("REACTIVATION_REVIEW_OVERDUE");
    expect(registry.report(due).overdueReviews).toBe(1);
  });

  it("report recounts statuses, blocked attempts, and reactivations", () => {
    const { registry } = registryWithDormant();
    registry.registerAccount(
      { accountId: "acct-2", lastQualifyingActivityAt: T0, standardDailyOutboundLimit: 100 },
      T0,
    );
    const now = daysAfter(T0, 400);
    registry.authorizeOutbound("acct-1", 10, now); // opens review, blocked
    registry.authorizeOutbound("acct-1", 10, now); // blocked again
    const report = registry.report(now);
    expect(report.accounts).toBe(2);
    expect(report.byStatus.reactivation_pending).toBe(1);
    expect(report.byStatus.dormant).toBe(1);
    expect(report.openReviews).toBe(1);
    expect(report.blockedOutboundAttempts).toBe(2);
    registry.completeRequirement("acct-1", "full_rescreening", "passed", now);
    registry.completeRequirement("acct-1", "refresh_kyc", "passed", now);
    expect(registry.report(now).reactivated).toBe(1);
    expect(registry.report(now).byStatus.active).toBe(1);
  });

  it("audit entries carry a hashed account id, never the raw id in payload", () => {
    const { registry, audit } = registryWithDormant();
    registry.beginReactivation("acct-1", "login", daysAfter(T0, 400));
    const opened = audit.all.find((e) => e.type === "dormant_reactivation_opened");
    expect(opened).toBeDefined();
    expect(JSON.stringify(opened?.payload)).not.toContain("acct-1");
    expect(opened?.payload.accountHash).toMatch(/^[0-9a-f]{16}$/);
  });
});
