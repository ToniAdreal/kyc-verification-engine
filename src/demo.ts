import { KycEngine, Watchlist, SAMPLE_WATCHLIST, StepUpRegistry, verifyEvidenceBundle, PepAssociateGraph, TaxResidencyRegistry, TravelRuleRegistry } from "./index.js";

const watchlist = new Watchlist();
watchlist.load(SAMPLE_WATCHLIST, "sample-v1");

const engine = new KycEngine(watchlist, "demo-webhook-secret");

// ICAO 9303 specimen MRZ (Anna Maria Eriksson). Note: specimen expiry is in
// the past, so the demo pins "now" before expiry to show the happy path.
const now = new Date(Date.UTC(2011, 0, 1));
const outcome = engine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);

console.log("case:", outcome.case.id, "state:", outcome.case.state);
console.log("document valid:", outcome.documentValid);
console.log("eligibility:", outcome.eligibility.eligible,
  "age", outcome.eligibility.ageYears, ">=", outcome.eligibility.minimumAgeYears,
  "document", outcome.eligibility.documentStatus,
  "expires", outcome.eligibility.documentExpiryDate);
console.log("screening hits:", outcome.screening.hits.length, "list:", outcome.screening.listVersion);
console.log("risk:", outcome.risk.band, outcome.risk.score, outcome.risk.reasons);
console.log("webhook:", outcome.webhook.payload.event, outcome.webhook.headers["x-kyc-signature"].slice(0, 24) + "…");
console.log("audit chain valid:", engine.audit.verifyChain(), "entries:", engine.audit.all.length);

// Same document applying again: duplicate detection routes it to review.
const again = engine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);
console.log("reapplication:", again.case.id, "state:", again.case.state,
  "signals:", again.duplicates.signals.map((s) => s.code),
  "matched:", again.duplicates.signals.flatMap((s) => s.matchedCaseIds));

// Ongoing monitoring: a watchlist update naming the approved customer
// delta re-screens the approved book and reopens the case.
const v2 = engine.updateWatchlistAndRescreen(
  [...SAMPLE_WATCHLIST, { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" }],
  "sample-v2",
  now,
);
console.log("watchlist sample-v2: reopened", v2.reopenedCaseCount,
  "case state:", engine.cases.get(outcome.case.id).state,
  "webhook:", v2.webhooks[0]?.payload.event, "list:", v2.webhooks[0]?.payload.listVersion);

// The entry is removed in sample-v3: the hit clears but the case is not
// auto-restored; a reviewer confirms restoration explicitly.
const v3 = engine.updateWatchlistAndRescreen(SAMPLE_WATCHLIST, "sample-v3", now);
console.log("watchlist sample-v3: cleared", v3.clearedCaseCount,
  "case state:", engine.cases.get(outcome.case.id).state, "(not auto-restored)");
const restored = engine.confirmRescreenRestore(outcome.case.id, "reviewer-7", now);
console.log("restore confirmed:", engine.cases.get(outcome.case.id).state,
  "webhook:", restored.payload.event, "audit chain valid:", engine.audit.verifyChain());

// KYB: business onboarding. Anna owns 30% directly plus 60% of HoldCo BV,
// which owns 50% of the company — an effective 60% UBO stake. Her approved
// individual case (case_1, restored above) verifies the UBO linkage.
const business = engine.verifyBusiness(
  {
    companyName: "Eriksson Trading AB",
    registrationNumber: "UTO-2005-00123",
    incorporationDate: "2005-06-01",
    jurisdiction: "UTO",
    directors: [{ name: "Anna Maria Eriksson", kycCaseId: outcome.case.id }],
    shareholders: [
      { kind: "person", name: "Anna Maria Eriksson", ownershipPercent: 30, kycCaseId: outcome.case.id },
      {
        kind: "entity",
        name: "HoldCo BV",
        ownershipPercent: 50,
        shareholders: [
          { kind: "person", name: "Anna Maria Eriksson", ownershipPercent: 60, kycCaseId: outcome.case.id },
          { kind: "person", name: "Bob Lindqvist", ownershipPercent: 40 },
        ],
      },
      { kind: "person", name: "Carol Danvers", ownershipPercent: 20 },
    ],
  },
  now,
);
console.log("kyb case:", business.case.id, "state:", business.case.state,
  "ubos:", business.ubos.map((u) => `${u.name} ${u.effectivePercent}% verified=${u.verified}`),
  "risk:", business.risk.band, business.risk.score,
  "webhook:", business.webhook.payload.event,
  "audit chain valid:", engine.audit.verifyChain());

// Periodic re-KYC: Anna's low-risk 36-month tier from 2011-01-01 would
// run to 2014, but her specimen document expires 2012-04-15, so her
// refresh-due instant is capped at the document's valid-through
// instant (2012-04-16); the business case (no document cap) is not due
// yet. The scheduler tick at her due instant moves her to REFRESH_DUE
// with a signed kyc.refresh_due webhook, dependent queries report
// STALE, and her refresh re-verification escalates to manual review
// because the document is now expired.
const dueAt = new Date(Date.UTC(2012, 3, 16));
const tick = engine.tickRefresh(dueAt);
console.log("refresh tick 2012-04-16: newly due", tick.newlyDueCaseIds,
  "webhooks:", tick.webhooks.map((w) => w.payload.event),
  "stale:", tick.report.staleCaseCount);
console.log("verification status:", engine.verificationStatus(outcome.case.id, dueAt).status,
  "refreshDueAt:", engine.verificationStatus(outcome.case.id, dueAt).refreshDueAt);
try {
  engine.assertVerificationCurrent(outcome.case.id, dueAt);
} catch (err) {
  console.log("dependent-party gate:", (err as Error).name, "-", (err as Error).message);
}
const refreshed = engine.refreshCase(
  outcome.case.id,
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  dueAt,
);
console.log("refresh re-verification:", refreshed.case.id, "state:", refreshed.case.state,
  "risk:", refreshed.risk.band, refreshed.risk.reasons.map((r) => r.code),
  "escalated:", refreshed.refresh?.escalated, "renewed:", refreshed.refresh?.renewed,
  "migrations:", engine.refreshReport(dueAt).riskMigrations,
  "audit chain valid:", engine.audit.verifyChain());

// Transaction monitoring: three $9,500 debits inside a day, each just
// below the sample $10,000 reporting threshold. The third completes the
// structuring pattern (aggregate $28,500) and opens an alert case; a
// reviewer disposition closes it with an audited reason code.
let structuringAlertId = "";
for (let i = 0; i < 3; i++) {
  const res = engine.ingestTransaction({
    customerId: outcome.case.id,
    amountMinor: 950_000,
    currency: "USD",
    direction: "debit",
    occurredAt: new Date(Date.UTC(2014, 0, 2, i * 2)),
  });
  for (const hit of res.hits) {
    console.log("tx monitor hit:", hit.rule, "alert:", hit.alert.id,
      "case:", hit.alert.caseId, "merged:", hit.merged);
    if (hit.rule === "STRUCTURING") structuringAlertId = hit.alert.id;
  }
}
const disposed = engine.disposeTxAlert(
  structuringAlertId,
  "CONFIRMED_SUSPICIOUS",
  "STRUCTURING_CONFIRMED",
  "reviewer-7",
  new Date(Date.UTC(2014, 0, 3)),
);
console.log("alert disposed:", disposed.id, disposed.status,
  "case state:", engine.cases.get(disposed.caseId).state,
  "report:", engine.txMonitoringReport(new Date(Date.UTC(2014, 0, 3))),
  "audit chain valid:", engine.audit.verifyChain());

// Maker-checker (four-eyes): the escalated refresh case sits in manual
// review at a band that requires dual control. The maker proposes a
// rejection; confirming their own proposal is refused (segregation of
// duties), and only a second reviewer makes the decision take effect.
const proposal = engine.fourEyes.proposeDecision(
  refreshed.case.id,
  "analyst-1",
  "REJECTED",
  "document expired at refresh; new document required",
  dueAt,
);
console.log("four-eyes proposal:", proposal.id, proposal.decision,
  "maker:", proposal.maker, "case state:", engine.cases.get(refreshed.case.id).state);
try {
  engine.fourEyes.confirmDecision(refreshed.case.id, "analyst-1", dueAt);
} catch (err) {
  console.log("self-confirm refused:", (err as Error).name, "-", (err as Error).message);
}
const confirmed = engine.fourEyes.confirmDecision(refreshed.case.id, "lead-2", dueAt);
console.log("four-eyes confirmed:", confirmed.id, "checker:", confirmed.checker,
  "case state:", engine.cases.get(refreshed.case.id).state,
  "report:", engine.fourEyes.report(dueAt),
  "audit chain valid:", engine.audit.verifyChain());

// Shared-device signal: a second, different identity applying from the
// same device fingerprint scores SHARED_DEVICE (20 points for the first
// other identity — below the review band alone, since households share
// devices). Only the hash prefix is ever exposed; the raw fingerprint
// is neither stored nor audited.
const deviceEngine = new KycEngine(watchlist, "demo-webhook-secret");
const firstOnDevice = deviceEngine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    deviceFingerprint: "demo-device-fingerprint-001",
  },
  now,
);
console.log("first identity on device:", firstOnDevice.case.id, firstOnDevice.case.state,
  "device signals:", firstOnDevice.device?.signals.map((s) => s.code),
  "hash prefix:", firstOnDevice.device?.deviceHashPrefix);
const secondOnDevice = deviceEngine.verify(
  {
    declaredName: "Jonas Lindqvist",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOLINDQVIST<<JONAS<<<<<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "X1234567<7UTO7408122F1204159ZE184226B<<<<<18",
    deviceFingerprint: "demo-device-fingerprint-001",
  },
  now,
);
console.log("second identity on same device:", secondOnDevice.case.id, secondOnDevice.case.state,
  "device signals:", secondOnDevice.device?.signals.map((s) => s.code),
  "points:", secondOnDevice.device?.points,
  "other identities:", secondOnDevice.device?.distinctOtherIdentityCount,
  "report:", deviceEngine.devices.report(now),
  "audit chain valid:", deviceEngine.audit.verifyChain());

// SAR evidence bundle: a high-risk-counterparty transaction opens an
// alert, the MLRO confirms it suspicious, and the export assembles
// case + alert + disposition + audit slice into one hash-sealed
// package that verifies standalone. An unconfirmed case exports
// marked preliminary instead of masquerading as confirmed.
const sarEngine = new KycEngine(watchlist, "demo-webhook-secret");
const sarHit = sarEngine.ingestTransaction({
  id: "demo-tx-1",
  customerId: "cust_9",
  amountMinor: 100_000,
  currency: "USD",
  direction: "debit",
  occurredAt: now,
  counterpartyFlags: ["sanctions"],
}).hits[0];
sarEngine.disposeTxAlert(sarHit.alert.id, "CONFIRMED_SUSPICIOUS", "HIGH_RISK_COUNTERPARTY_CONFIRMED", "mlro-1", now);
const bundle = sarEngine.exportEvidenceBundle(sarHit.alert.caseId, { exportedBy: "mlro-1", now });
console.log("evidence bundle:", bundle.case.id, bundle.status,
  "alerts", bundle.transactionMonitoring.alerts.length,
  "audit entries", bundle.audit.entryCount,
  "chain valid at export", bundle.audit.chainValidAtExport,
  "seal", bundle.seal.digest.slice(0, 16) + "…",
  "verifies", verifyEvidenceBundle(bundle).valid);
const sarApplicant = sarEngine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);
const preliminary = sarEngine.exportEvidenceBundle(sarApplicant.case.id, { exportedBy: "mlro-1", now });
console.log("preliminary bundle:", preliminary.case.id, preliminary.status,
  "-", preliminary.preliminaryReasons[0]);

// Perpetual KYC: a material-change event opens a scoped re-review on
// the approved case immediately instead of waiting for the periodic
// refresh date; a repeat merges, and clearing restores approval.
const pkycEngine = new KycEngine(watchlist, "demo-webhook-secret");
const pkycApplicant = pkycEngine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);
const trigger = pkycEngine.ingestPerpetualTrigger(
  pkycApplicant.case.id,
  { type: "jurisdiction-change", evidenceRef: "addr-change-demo-1", occurredAt: now, eventId: "demo-evt-1" },
  now,
);
const mergedTrigger = pkycEngine.ingestPerpetualTrigger(
  pkycApplicant.case.id,
  { type: "jurisdiction-change", evidenceRef: "addr-change-demo-2", occurredAt: now, eventId: "demo-evt-2" },
  now,
);
console.log("perpetual trigger:", trigger.review.id, trigger.review.triggerType,
  "scope", trigger.review.scope, "case", trigger.caseState,
  "sla due", trigger.review.slaDueAt, "webhook", trigger.webhook?.payload.event,
  "merged repeat eventCount", mergedTrigger.review.eventCount);
const disposition = pkycEngine.resolvePerpetualReview(
  trigger.review.id,
  { outcome: "cleared", reviewer: "reviewer-7", reason: "new address verified" },
  now,
);
console.log("perpetual disposition:", disposition.review.resolution,
  "case", disposition.caseState,
  "report open", pkycEngine.perpetualReport(now).openCount,
  "audit chain valid:", pkycEngine.audit.verifyChain());

// Country/jurisdiction risk: an injected, versioned table tiers the
// residence, nationality, and document-issuing countries. A high-risk
// residence routes to manual review with a named reason; a prohibited
// residence hard-rejects instead of queueing for a reviewer.
const countryEngine = new KycEngine(watchlist, "demo-webhook-secret", {
  countryRisk: {
    version: "sample-2026-12",
    tiers: { UTO: "standard", GBR: "standard", ESP: "high", XXX: "prohibited" },
  },
});
const highResidence = countryEngine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    residenceCountry: "ESP",
  },
  now,
);
console.log("country risk:", highResidence.case.id, highResidence.case.state,
  "table", highResidence.countryRisk?.tableVersion,
  "signals", highResidence.countryRisk?.signals.map((s) => `${s.code}:${s.points}`),
  "risk", highResidence.risk.band, highResidence.risk.score);
const prohibitedResidence = countryEngine.verify(
  {
    declaredName: "Jonas Lindqvist",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOLINDQVIST<<JONAS<<<<<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "X1234567<7UTO7408122F1204159ZE184226B<<<<<18",
    residenceCountry: "XXX",
  },
  now,
);
console.log("prohibited jurisdiction:", prohibitedResidence.case.id,
  prohibitedResidence.case.state, "-", prohibitedResidence.case.decisionReason,
  "audit chain valid:", countryEngine.audit.verifyChain());

// Data retention & erasure: identity materials sit under a caller-injected
// schedule. Inside the window an erasure request is refused by name with
// the expiry date (the AML duty wins); a legal hold freezes even an
// expired record; after the window and hold release, erasure zeroes the
// PII fields and leaves only a hash tombstone, chain still verifying.
const retentionEngine = new KycEngine(watchlist, "demo-webhook-secret", {
  retention: {
    version: "demo-2026-12",
    periodsDays: {
      identity_materials: 30,
      screening_results: 60,
      audit_chain: 90,
      transaction_monitoring: 45,
    },
  },
});
const anchor = new Date(Date.UTC(2020, 0, 1));
const dayMs = 24 * 60 * 60 * 1000;
retentionEngine.retention.registerRecord(
  {
    id: "rec-id-1",
    caseId: "case_demo",
    recordClass: "identity_materials",
    retentionAnchorAt: anchor,
    pii: { fullName: "Anna Maria Eriksson", documentNumber: "L898902C3" },
  },
  anchor,
);
const refusedErasure = retentionEngine.retention.requestErasure(
  "rec-id-1",
  { requestedBy: "subject" },
  new Date(anchor.getTime() + 10 * dayMs),
);
console.log("erasure inside window:", refusedErasure.status,
  refusedErasure.status === "REFUSED" ? refusedErasure.reasonCode : "",
  "retained until", refusedErasure.status === "REFUSED" ? refusedErasure.retentionExpiresAt : "");
retentionEngine.retention.placeLegalHold(
  "rec-id-1",
  { reason: "regulatory inquiry demo-014", placedBy: "legal-1" },
  new Date(anchor.getTime() + 20 * dayMs),
);
const heldReport = retentionEngine.retention.dispositionReport(
  new Date(anchor.getTime() + 31 * dayMs),
);
console.log("disposition after expiry under hold: deletable", heldReport.deletable.length,
  "heldExpired", heldReport.heldExpired.map((h) => `${h.recordId}:${h.nonDeletableReason}`));
retentionEngine.retention.releaseLegalHold(
  "rec-id-1",
  { releasedBy: "legal-1" },
  new Date(anchor.getTime() + 32 * dayMs),
);
const erased = retentionEngine.retention.requestErasure(
  "rec-id-1",
  { requestedBy: "subject" },
  new Date(anchor.getTime() + 32 * dayMs),
);
console.log("erasure after window:", erased.status,
  erased.status === "ERASED" ? `zeroed [${erased.erasedFieldNames.join(", ")}]` : "",
  "tombstone", erased.status === "ERASED" ? erased.tombstone.contentHash.slice(0, 16) + "…" : "",
  "pii now", retentionEngine.retention.getRecord("rec-id-1").pii,
  "audit chain valid:", retentionEngine.audit.verifyChain());

// Consent management: every purpose needs a lawful-basis record before
// it runs. Screening without a record is blocked by name; after capture
// it runs on legal_obligation. Withdrawal stops marketing (consent)
// while the AML purposes continue, named on the receipt.
const consentEngine = new KycEngine(watchlist, "demo-webhook-secret");
const consentDay = new Date(Date.UTC(2026, 0, 1));
console.log("screening without basis record:",
  consentEngine.consent.checkPurpose("person-demo-1", "screening", consentDay).reasonCode);
for (const purpose of ["identity_verification", "screening", "transaction_monitoring", "marketing"] as const) {
  consentEngine.consent.capture(
    { personKey: "person-demo-1", purpose, channel: "web", evidenceRef: `demo-${purpose}` },
    consentDay,
  );
}
console.log("screening with basis record:",
  consentEngine.consent.requirePurpose("person-demo-1", "screening", consentDay).lawfulBasis,
  "allowed");
const withdrawal = consentEngine.consent.withdraw(
  "person-demo-1",
  { channel: "web" },
  new Date(consentDay.getTime() + dayMs),
);
console.log("withdrawal stopped:", withdrawal.stoppedPurposes,
  "continuing:", withdrawal.continuingPurposes.map((c) => `${c.purpose}:${c.lawfulBasis}`),
  "recordsRetained:", withdrawal.recordsRetained);
console.log("marketing after withdrawal:",
  consentEngine.consent.checkPurpose("person-demo-1", "marketing", consentDay).reasonCode,
  "screening still allowed:",
  consentEngine.consent.checkPurpose("person-demo-1", "screening", consentDay).allowed,
  "audit chain valid:", consentEngine.audit.verifyChain());

// Adverse-action notice + appeal window: a screening-hit rejection
// renders a customer-facing notice from the top reason codes. The
// watchlist entry id never enters the notice; the seal digest lands
// in the audit chain. An appeal moves the case to APPEAL_OPEN and
// freezes automatic closure; overturning routes to manual review.
const adverseWatchlist = new Watchlist();
adverseWatchlist.load(
  [...SAMPLE_WATCHLIST, { id: "SMP-101", name: "Anna Maria Eriksson", category: "sanctions", program: "SAMPLE" }],
  "sample-v2",
);
const adverseEngine = new KycEngine(adverseWatchlist, "demo-webhook-secret");
const adverseOutcome = adverseEngine.verify(
  {
    declaredName: "Anna Maria Eriksson",
    declaredDob: "1974-08-12",
    mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
  },
  now,
);
const notice = adverseEngine.issueAdverseActionNotice(adverseOutcome.case.id, "reject", now);
console.log("adverse case:", adverseOutcome.case.id, adverseOutcome.case.state,
  "hit entries (internal):", adverseOutcome.case.screeningHitEntryIds);
console.log("notice:", notice.id, "|", notice.headline,
  "| reasons:", notice.reasons.map((r) => r.code),
  "| appeal by:", notice.appealDeadline,
  "| seal:", notice.seal.digest.slice(0, 16) + "…",
  "| entry id in notice:", JSON.stringify(notice).includes("SMP-101"));
const appealDay = new Date(now.getTime() + 5 * dayMs);
adverseEngine.adverseActions.registerAppeal(notice.id, { channel: "web" }, appealDay);
console.log("appeal registered: case state", adverseEngine.cases.get(adverseOutcome.case.id).state,
  "auto-close frozen:", adverseEngine.adverseActions.isAutoCloseFrozen(adverseOutcome.case.id));
const sweep = adverseEngine.adverseActions.sweepAutoClose(new Date(now.getTime() + 45 * dayMs));
console.log("auto-close sweep past deadline: closed", sweep.closedNoticeIds,
  "frozen", sweep.frozenAppealNoticeIds);
const decidedNotice = adverseEngine.adverseActions.decideAppeal(
  notice.id,
  { outcome: "overturn", reviewer: "rev-demo", reason: "namesake confirmed" },
  new Date(now.getTime() + 6 * dayMs),
);
console.log("appeal decided:", decidedNotice.status,
  "case state:", adverseEngine.cases.get(adverseOutcome.case.id).state,
  "audit chain valid:", adverseEngine.audit.verifyChain());

// Step-up verification: a medium-band case (name mismatch + expiring
// document) gets a bounded document_recheck challenge instead of only
// waiting in the manual-review queue. The verifier is caller-injected;
// here it accepts one demo answer. A pass removes the target points
// and resumes manual review — it never auto-approves.
const stepUpCase = adverseEngine.cases.create("Step Up Demo", now);
adverseEngine.cases.transition(stepUpCase.id, "DOCUMENT_CHECK", { now });
adverseEngine.cases.transition(stepUpCase.id, "SCREENING", { now });
adverseEngine.cases.recordRisk(stepUpCase.id, {
  score: 50,
  band: "medium",
  reasons: [
    { code: "NAME_MISMATCH", points: 25 },
    { code: "DOC_EXPIRING_SOON", points: 10 },
    { code: "COUNTRY_RISK_ELEVATED", points: 15 },
  ],
}, now);
adverseEngine.cases.transition(stepUpCase.id, "MANUAL_REVIEW", { reason: "medium_band", now });
const stepUp = new StepUpRegistry({
  cases: adverseEngine.cases,
  audit: adverseEngine.audit,
  adverseActions: adverseEngine.adverseActions,
  verifier: ({ answer }) => answer === "demo-document-recheck-ok",
});
const challenge = stepUp.startChallenge(stepUpCase.id, now);
console.log("step-up challenge:", challenge.id, challenge.type,
  "targets", challenge.targetReasonCodes, "maxAttempts", challenge.maxAttempts);
const stepUpWrong = stepUp.submitAnswer(challenge.id, "wrong", now);
console.log("step-up wrong answer:", stepUpWrong.outcome,
  "attempts remaining", stepUpWrong.attemptsRemaining);
const stepUpResult = stepUp.submitAnswer(challenge.id, "demo-document-recheck-ok", now);
console.log("step-up passed:", stepUpResult.outcome,
  "score", challenge.issuedScore, "->", stepUpResult.adjustedRisk?.score,
  stepUpResult.adjustedRisk?.band,
  "case state", adverseEngine.cases.get(stepUpCase.id).state,
  "answer in audit:", JSON.stringify(adverseEngine.audit.all).includes("demo-document-recheck-ok"));

// PEP family and close associates: the spouse inherits EDD through
// the declared relationship graph, the business associate is
// monitoring-flagged, and screenAll names the chain behind a hit.
const pepGraph = new PepAssociateGraph({
  persons: [
    { id: "pep-1", name: "Maria Garcia Lopez", isPep: true, pepRole: "minister" },
    { id: "spouse-1", name: "Jorge Garcia" },
    { id: "associate-1", name: "Pavel Orlov" },
  ],
  relationships: [
    { fromId: "pep-1", toId: "spouse-1", type: "spouse" },
    { fromId: "pep-1", toId: "associate-1", type: "business_associate" },
  ],
  audit: engine.audit,
});
const spouseAssessment = pepGraph.assess("spouse-1", { now });
console.log("pep spouse:", spouseAssessment.diligence,
  "strength", spouseAssessment.associationStrength,
  "approval blocked without EDD evidence:", spouseAssessment.approvalBlocked,
  "reasons", spouseAssessment.reasonCodes);
console.log("pep associate:", pepGraph.assess("associate-1", { now }).diligence);
const pepScreening = pepGraph.screenAll(watchlist, { now });
console.log("pep screenAll:", pepScreening.screenedCount, "screened, hits on",
  pepScreening.hitPersonIds);

// FATCA/CRS tax-residency self-certification: a US birthplace indicium
// against a DE/GB declaration is a named conflict routed to cure, and
// the conflicted jurisdiction stays reportable until cured.
const taxRegistry = new TaxResidencyRegistry({
  policy: { homeJurisdiction: "DE" },
  audit: engine.audit,
});
const taxAssessment = taxRegistry.submitSelfCertification({
  personId: "demo-person-1",
  formVersion: "crs-self-cert-v3",
  signedAt: now,
  residencies: [
    { jurisdiction: "DE", tin: "12345678901" },
    { jurisdiction: "GB", noTinReason: "tin_not_required_to_disclose" },
  ],
  indicia: [
    { type: "residence_address", jurisdiction: "DE" },
    { type: "birthplace", jurisdiction: "US" },
  ],
}, now);
console.log("tax self-cert:", taxAssessment.status,
  "conflicts", taxAssessment.conflicts.map((c) => `${c.jurisdiction}:${c.indiciaTypes.join("+")}`),
  "reportable", taxAssessment.reportableJurisdictions,
  "cure due", taxAssessment.cureDueAt);
const taxCured = taxRegistry.cureConflict("demo-person-1", {
  jurisdiction: "US",
  method: "documentary_evidence",
  reviewer: "rev-demo",
  reason: "certificate of loss of nationality on file",
}, now);
console.log("tax cured:", taxCured.status,
  "reportable", taxCured.reportableJurisdictions,
  "audit chain valid:", engine.audit.verifyChain());

// FATF Travel Rule gating: a complete above-threshold transfer whose
// counterparty wallet sits two hops from a sanctioned address is held
// for review with the exposure named; a clean one clears.
const travelRule = new TravelRuleRegistry({
  policy: { sunriseJurisdictions: ["KY"] },
  vasps: [{ id: "vasp-de", jurisdiction: "DE", travelRuleCapable: true }],
  audit: engine.audit,
});
const travelBase = {
  customerId: "demo-person-1",
  direction: "outbound" as const,
  amount: 2500,
  currency: "USD",
  asset: "USDC",
  counterparty: { type: "vasp" as const, walletAddress: "0xDemoCounterparty", vaspId: "vasp-de" },
  originator: { name: "Anna Example", accountId: "acct-100", dateOfBirth: "1990-01-01" },
  beneficiary: { name: "Ben Example", accountId: "acct-200" },
};
const travelHeld = travelRule.assessTransfer(
  { ...travelBase, transferId: "demo-tx-1", exposure: [{ category: "sanctioned", hops: 2 }] },
  now,
);
console.log("travel rule held:", travelHeld.decision,
  "score", travelHeld.walletRiskScore, "reasons", travelHeld.reasonCodes);
const travelClear = travelRule.assessTransfer(
  { ...travelBase, transferId: "demo-tx-2" },
  now,
);
console.log("travel rule clear:", travelClear.decision,
  "applies", travelClear.travelRuleApplies,
  "audit chain valid:", engine.audit.verifyChain());
