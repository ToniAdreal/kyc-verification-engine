import { describe, expect, it } from "vitest";
import { AuditLog } from "../src/audit.js";
import { CaseStore, IllegalTransitionError } from "../src/case.js";

describe("case state machine", () => {
  it("walks the happy path PENDING to APPROVED", () => {
    const store = new CaseStore(new AuditLog());
    const c = store.create("Anna Eriksson");
    store.transition(c.id, "DOCUMENT_CHECK");
    store.transition(c.id, "SCREENING");
    store.transition(c.id, "APPROVED", { reason: "auto: low risk" });
    expect(store.get(c.id).state).toBe("APPROVED");
    expect(store.get(c.id).decisionReason).toBe("auto: low risk");
  });

  it("rejects illegal transitions, including skipping screening", () => {
    const store = new CaseStore(new AuditLog());
    const c = store.create("Anna Eriksson");
    expect(() => store.transition(c.id, "APPROVED")).toThrow(IllegalTransitionError);
    store.transition(c.id, "DOCUMENT_CHECK");
    expect(() => store.transition(c.id, "MANUAL_REVIEW")).toThrow(/illegal/);
  });

  it("treats APPROVED and REJECTED as terminal", () => {
    const store = new CaseStore(new AuditLog());
    const c = store.create("Anna Eriksson");
    store.transition(c.id, "DOCUMENT_CHECK");
    store.transition(c.id, "REJECTED");
    expect(() => store.transition(c.id, "SCREENING")).toThrow(IllegalTransitionError);
  });

  it("orders the manual-review queue oldest first and flags SLA breaches", () => {
    const store = new CaseStore(new AuditLog(), 60_000);
    const t0 = new Date(Date.UTC(2026, 0, 1, 0, 0, 0));
    const mk = (name: string, at: Date) => {
      const c = store.create(name, at);
      store.transition(c.id, "DOCUMENT_CHECK", { now: at });
      store.transition(c.id, "SCREENING", { now: at });
      store.transition(c.id, "MANUAL_REVIEW", { now: at });
      return c.id;
    };
    const first = mk("First", t0);
    const second = mk("Second", new Date(t0.getTime() + 30_000));
    expect(store.reviewQueue().map((c) => c.id)).toEqual([first, second]);
    const later = new Date(t0.getTime() + 90_000);
    expect(store.isSlaBreached(first, later)).toBe(true);
    expect(store.isSlaBreached(second, later)).toBe(false);
    expect(store.slaBreaches(later).map((c) => c.id)).toEqual([first]);
  });
});

describe("hash-chained audit log", () => {
  it("verifies an intact chain and replays final state", () => {
    const audit = new AuditLog();
    const store = new CaseStore(audit);
    const c = store.create("Anna Eriksson");
    store.transition(c.id, "DOCUMENT_CHECK");
    store.transition(c.id, "SCREENING");
    store.transition(c.id, "MANUAL_REVIEW");
    expect(audit.verifyChain()).toBe(true);
    expect(audit.replayState(c.id)).toBe("MANUAL_REVIEW");
    expect(audit.forCase(c.id).length).toBeGreaterThanOrEqual(4);
  });

  it("detects tampering with a historical entry", () => {
    const audit = new AuditLog();
    audit.append("case_1", "transition", { from: null, to: "PENDING" });
    audit.append("case_1", "transition", { from: "PENDING", to: "DOCUMENT_CHECK" });
    expect(audit.verifyChain()).toBe(true);
    (audit.all as { payload: Record<string, unknown> }[])[0].payload.to = "APPROVED";
    expect(audit.verifyChain()).toBe(false);
  });

  it("links each entry to the previous hash", () => {
    const audit = new AuditLog();
    const a = audit.append("case_1", "transition", { to: "PENDING" });
    const b = audit.append("case_1", "transition", { to: "DOCUMENT_CHECK" });
    expect(b.prevHash).toBe(a.hash);
    expect(a.seq).toBe(0);
    expect(b.seq).toBe(1);
  });
});
