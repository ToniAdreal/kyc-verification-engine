# kyc-verification-engine

A zero-runtime-dependency TypeScript engine for KYC / identity-verification
workflows: document authenticity checks, sanctions & PEP name screening,
weighted risk scoring, a case state machine with manual review and SLA
tracking, ongoing-monitoring watchlist re-screening, KYB business
verification with beneficial-ownership (UBO) aggregation,
document-expiry and jurisdiction age-gate eligibility, risk-tiered
periodic re-KYC refresh with stale-verification blocking, rule-based
transaction monitoring with linked alert cases, adverse-media screening,
source-of-funds consistency checks, proof-of-address verification
(recency, holder-name and jurisdiction consistency), maker-checker
(four-eyes) dual control over manual decisions, shared-device
fingerprint linkage across identities, screening false-positive
clearance with scoped expiring suppression, event-driven perpetual-KYC
review triggers, country/jurisdiction risk scoring against an injected
versioned table, risk-based CDD tiering with an enhanced-due-diligence
evidence gate, data-retention schedules with legal hold and
AML-override erasure handling, consent management with purpose
gating and withdrawal handling, adverse-action notices with appeal
windows rendered from risk reason codes, a tamper-evident audit
trail, and HMAC-signed decision webhooks.

Built for identity-verification, KYC/AML, and payments-compliance
engineering: the same checks a fintech onboarding pipeline runs before an
account is approved.

## Capabilities

- **Document checks** — ICAO 9303 TD3 passport MRZ parsing with all five
  check digits verified (7-3-1 weighting, including the composite digit);
  Chinese resident ID numbers validated with the ISO 7064 MOD 11-2 check
  character, with birth-date and gender extraction; expiry evaluation with
  days-to-expiry.
- **Document expiry & age gate** — eligibility verdicts over the MRZ
  dates: a document is valid through its printed expiry date inclusive
  and expired the day after (`DOCUMENT_EXPIRED`), expiry inside a
  configurable warning window (default 90 days, boundary inclusive)
  warns into risk scoring (`DOCUMENT_EXPIRING_SOON`), and age is
  completed years with the exact minimum-age birthday passing and
  leap-day birthdays pinned to 1 March in non-leap years. The minimum
  age is jurisdiction-configurable (default 18, per-jurisdiction
  overrides injected via `ageGatePolicy`); an unconfigured jurisdiction
  fails closed to the default and is named
  (`UNKNOWN_JURISDICTION_DEFAULT_APPLIED`, scored in risk and carried
  in the decision webhook). The verdict lands on the outcome and the
  case (`outcome.eligibility` / `case.eligibility`), and re-KYC
  validity is capped by the document: when the document expires before
  the risk tier runs out, `refreshDueAt` is the document's
  valid-through instant, not the later tier instant.
- **Name screening (AML)** — sanctions/PEP screening over a local, versioned
  watchlist: Unicode normalization, token containment, and Levenshtein
  similarity, so transliteration and word-order variants still hit. Every
  hit carries evidence (matched entry, score, matched tokens, edit
  distance) and the list version used. Lists hot-reload with a new version.
- **Screening false-positive clearance** — a reviewer who dispositions
  a watchlist hit as a namesake (`engine.clearScreeningHit(caseId,
  entryId, reviewer, reasonCode)`, reason codes
  `NAMESAKE_DIFFERENT_PERSON` / `DOB_MISMATCH` / `DOCUMENT_EVIDENCE` /
  `LIST_ENTRY_ERROR`) registers a clearance scoped to the person's
  hashed identity key plus a fingerprint of the entry's content, so
  the same hit stops scoring on reapplication, periodic re-KYC, and
  watchlist re-screening instead of reopening a case every time.
  Suppression is narrow by construction: a different person with the
  same name, a new matching entry, and the same entry after its
  content changes all still hit and score. Suppressed hits stay
  visible by name (`outcome.suppressedScreeningHits`, with clearance
  id, reviewer, and expiry) and are recorded in the audit chain
  (`screening_hit_cleared` / `screening_clearance_expired`); they are
  never silently dropped. Clearances expire (default 180 days,
  `clearance.defaultTtlDays` / per-clearance `ttlDays`; the expiry
  instant itself is already void) and the hit scores again at the
  next screening. Clearing is fail-closed: the case must actually
  carry the recorded hit and the entry must be on the current list.
  `engine.clearanceReport()` counts active / expired / expiring-soon
  clearances and active clearances per reviewer. Worked example: Anna
  Maria Eriksson hits sanctions entry `WL-100` at 0.90 and routes to
  manual review; a reviewer clears it as a namesake and approves her.
  When the list updates with `WL-100` unchanged she stays approved;
  if `WL-100` gains an alias (content change) the clearance no longer
  applies and her case reopens for a fresh look.
- **Duplicate & velocity detection** — a bounded cross-case index keyed by
  HMAC document fingerprints (document numbers are never stored in
  plaintext) and normalized name + date-of-birth person keys. A document
  already approved/in review, the same person under a different document,
  or a burst of applications inside the velocity window each raise a
  reason-coded signal (`DUPLICATE_DOCUMENT` /
  `POSSIBLE_DUPLICATE_PERSON` / `VELOCITY_HIGH`) that feeds risk scoring;
  a reviewer-confirmed legitimate reapplication resolves the cluster and
  is written to the audit log.
- **Ongoing monitoring** — watchlist versions are diffed by entry id
  (added / removed / changed); on a list update the approved book is
  delta re-screened against only the added/changed entries, deriving
  each case's resulting hit set from its recorded hits (provably equal
  to a full re-screen, pinned by an equivalence test). A new hit
  reopens the case (`APPROVED → REVIEW_REQUIRED`) with audit entries
  and a signed `kyc.review_required` webhook whose idempotency key
  folds in the list version. A hit cleared by a later list version is
  recorded but never auto-restores the case; a reviewer confirms
  restoration explicitly, also audited. Reusing a version string for
  different content fails closed.
- **KYB business verification** — company registration-number format and
  company-age checks; beneficial-ownership aggregation penetrating entity
  shareholders (direct + indirect paths summed with exact rational
  arithmetic, so exactly 25% is identified as a UBO), fail-closed when
  any level's shareholding table does not sum to 100%; every director and
  identified UBO is watchlist-screened, and each UBO must link to an
  APPROVED individual KYC case or the business case cannot auto-approve
  (`UBO_UNVERIFIED`); KYB reason codes (`DIRECTOR_SCREENING_HIT`,
  `COMPANY_TOO_NEW`, `NO_UBO_IDENTIFIED`, …) feed the same risk bands,
  case state machine, audit chain, and signed decision webhooks.
- **Periodic re-KYC refresh (CDD)** — an approval grants a validity
  window tiered by the risk band it was approved at (sample policy:
  low 36 months, medium 12, high 6; injectable, validated fail-closed
  so validity never lengthens as risk rises). Cases record
  `verifiedAt` / `refreshDueAt` / `verifiedRiskBand`; the scheduler
  `tickRefresh(now)` moves cases at/past their due instant to
  `REFRESH_DUE` (the due instant itself triggers) with audit entries
  and signed `kyc.refresh_due` webhooks whose idempotency keys fold in
  the due instant. Past due, a verification is stale: dependent
  parties querying `verificationStatus` get a named `STALE` verdict
  even before the tick runs, `assertVerificationCurrent` throws
  `StaleVerificationError`, and a stale UBO no longer verifies a KYB
  case. Refresh re-runs the full verification flow on the same case
  (own prior record excluded from duplicate detection): a low-risk
  pass renews validity at the new tier, medium/high routes to manual
  review — never auto-rejecting an existing customer — with band
  escalation flagged, risk migrations counted in `refreshReport`, and
  no direct `REFRESH_DUE → APPROVED` edge to renew without
  re-verification. Business cases refresh the same way via
  `refreshBusinessCase`.
- **Transaction monitoring (AML)** — post-onboarding transactions
  (integer minor units, currency, direction, counterparty flags) are
  evaluated against four deterministic rules: velocity (sliding-window
  count/aggregate, exactly-at-threshold fires), structuring (multiple
  transactions in the near-threshold band below a reporting threshold
  whose window aggregate exceeds it), dormant-burst (large transaction
  after a long inactivity gap), and high-risk counterparty (flag hits a
  configured category). Every hit opens a linked alert case in the same
  manual-review queue and hash-chained audit trail; repeat hits for the
  same customer + rule inside the dedupe window merge into the open
  alert. Reviewers dispose alerts as confirmed-suspicious or
  false-positive with outcome-matched reason codes (both audited; a
  cleared alert grants no verification validity), and
  `txMonitoringReport` counts per-rule hits, disposition rate, and mean
  disposition time. Malformed transactions fail closed.
- **Adverse media & source of funds (AML)** — categorized media entries
  (financial-crime / fraud / corruption / terrorism-financing /
  regulatory-penalty / other) with severity grading are injected as a
  feed (`adverseMedia` engine option) and screened with the same name
  matching as the watchlist. Each hit scores category weight x severity
  multiplier (a high-severity financial-crime hit is 30 x 1.5 = 45
  points, routing to manual review on its own), the aggregate is capped
  at 45 so many articles about one event cannot stack unbounded, and
  the verdict lands on the outcome and case (`outcome.aml` /
  `case.aml`), in the audit chain (`aml_screening_completed`), and in
  the decision webhook as `ADVERSE_MEDIA_HIGH` / `_MEDIUM` / `_LOW`.
  A declared source of funds (`sourceOfFunds` on the applicant) is
  consistency-checked: income-derived categories (employment / business
  / investment / savings) above 5x declared annual income are
  `SOURCE_OF_FUNDS_INCONSISTENT` (exactly 5x passes), windfalls
  (inheritance / gift / loan) are exempt from the income ratio, and
  missing income, an `other` declaration, unknown categories, or
  malformed amounts fail closed as named signals instead of silently
  passing. No declaration and no media hit means zero AML points.
- **Proof of address** — the second onboarding document (utility bill /
  bank statement / government letter / tax letter by default; lease
  agreements and employer letters are known types a jurisdiction may
  opt into) is checked three ways: recency inside a configurable window
  (default 90 calendar days, boundary inclusive — issued exactly 90 days
  ago passes, 91 does not; per-jurisdiction overrides injected via
  `proofOfAddressPolicy`), holder-name consistency against the identity
  document under the same normalization/similarity engine as screening
  (diacritics and word order pass, a different person signals
  `PROOF_OF_ADDRESS_NAME_MISMATCH`), and address-country fit against the
  declared jurisdiction (`PROOF_OF_ADDRESS_COUNTRY_MISMATCH`). Unknown
  document types, types the jurisdiction does not accept, future-dated
  or impossible issue dates, and missing holder/address/country fields
  all fail closed as named signals (`PROOF_OF_ADDRESS_TYPE_NOT_ACCEPTED`
  / `PROOF_OF_ADDRESS_UNVERIFIABLE`); independent defects stack. The
  verdict lands on the outcome and case (`outcome.proofOfAddress` /
  `case.proofOfAddress`), in the audit chain
  (`proof_of_address_checked`, verdict only — the street address is
  never audited), and in the decision webhook. No proof supplied means
  a null verdict and zero points.
- **Shared-device fingerprint signal** — an opaque device fingerprint
  from the caller's device-intelligence SDK (`deviceFingerprint` on the
  applicant) is HMAC-hashed (raw value never stored or audited; only a
  12-char hash prefix is exposed) and joined to the hashed person key,
  so the account-farm pattern duplicate detection cannot see — many
  *different* identities on one device — becomes a reason-coded signal.
  `SHARED_DEVICE` scales with distinct other identities (20 points for
  the first, +10 each, capped at 40: one household member sharing a
  tablet stays below the review band alone, a farm routes to review);
  the same person on their own device never fires it. A different
  identity previously rejected on the device links at 40
  (`SHARED_DEVICE_REJECTED_IDENTITY`), a burst of applications from one
  device trips `DEVICE_VELOCITY_HIGH` (default 5 in 24h, current
  included), and a supplied-but-unusable fingerprint fails closed as
  `DEVICE_FINGERPRINT_UNVERIFIABLE` instead of silently passing or
  colliding into one shared bucket. A reviewer-confirmed shared
  household (`markSharedDeviceHousehold`) stops `SHARED_DEVICE` for
  that device while rejected linkage and velocity still count. The
  verdict lands on the outcome and case (`outcome.device` /
  `case.device`), in the audit chain (`device_checked`, prefix only),
  and in the decision webhook; no fingerprint supplied means a null
  verdict and zero points. `engine.devices.report()` counts tracked /
  shared / resolved devices and lists the worst by distinct identities.
- **SAR evidence bundle export** — `exportEvidenceBundle(caseId,
  { exportedBy })` assembles one deterministic, hash-sealed JSON
  package for compliance reporting: case state and risk reason
  codes, screening hits with the list version they were screened
  under (an entry that has since left the list is named
  `onCurrentList: false`, not dropped), false-positive clearances,
  transaction-monitoring alerts with evidence and dispositions,
  maker-checker proposals with both identities, and the case's
  slice of the audit chain with its chain-verification result. The
  seal is SHA-256 over a canonical sorted-keys serialization, so
  equal evidence exports byte-identically and
  `verifyEvidenceBundle` can re-check a bundle standalone (seal,
  per-entry audit hashes, and preliminary/status consistency with
  the dispositions inside). A case with no confirmed-suspicious
  disposition exports marked `preliminary` with the reasons named;
  it never masquerades as confirmed. The export itself is audited
  (`evidence_bundle_exported` with exporter, status, seal digest),
  so a later export's audit slice includes the earlier one.
  Sensitive-field discipline holds: document number as HMAC
  fingerprint only, no date of birth, no street address, device
  fingerprint as hash prefix only, with every exclusion named in
  `redactions`.
- **Perpetual KYC review triggers** — material-change events
  (`ingestPerpetualTrigger`: document expiring, adverse-media hit,
  jurisdiction change, monitoring alert, device change) open a scoped
  re-review on an approved case immediately instead of waiting for the
  periodic refresh date, which stays on the case untouched. A policy
  table maps each trigger type to scope (targeted single-issue check
  vs full re-verification), severity, and a disposition SLA in hours
  (defaults: adverse-media/monitoring full-scope at 24h, device-change
  targeted at 168h; injectable via `perpetualPolicy`, unknown types
  and malformed policies fail closed). Targeted triggers move the
  case to `REVIEW_REQUIRED`, full-scope triggers to `REFRESH_DUE` for
  the `refreshCase` path. Repeat same-type events merge into the open
  review (counted, evidence appended, original SLA never extended)
  and a redelivered `eventId` is a named duplicate that reopens
  nothing. Disposition (`resolvePerpetualReview`) cleared restores
  approval with the original periodic window — unless that window
  already ran out, which routes to `REFRESH_DUE` instead — and
  clearing a full-scope review never waives the re-verification it
  demanded; escalation routes to manual review. A completed refresh
  supersedes open full-scope reviews while targeted ones survive
  renewal and reopen the case. `verificationStatus` names the open
  review count and `nextReviewDueAt` (the earlier of periodic due
  and perpetual SLA), opening/disposition emit signed
  `kyc.perpetual_review_opened` / `_resolved` webhooks, everything
  lands in the audit chain, and `perpetualReport` counts open and
  SLA-overdue reviews by type and scope.
- **Country / jurisdiction risk scoring** — residence (declared,
  falling back to `jurisdiction`), nationality, and document-issuing
  country (both from the MRZ) are tiered against a caller-supplied,
  versioned table (`countryRisk: { version, tiers }`, tiers
  standard / elevated / high / prohibited). Role weights are pinned
  (elevated 20/15/10, high 40/30/20 for residence/nationality/issuing),
  the same country in several roles is charged once at its highest
  role weight, and total geography points cap at 60. A country absent
  from the table fails closed as `COUNTRY_RISK_UNKNOWN` (30 points,
  manual review on its own), never silently standard; a prohibited
  country is a hard gate (`PROHIBITED_JURISDICTION`) that rejects
  outright on onboarding and at re-KYC refresh instead of queueing
  for a reviewer who cannot approve it. The verdict — evaluations,
  signals, points, and the table version that produced it — lands on
  the outcome and case (`outcome.countryRisk` / `case.countryRisk`),
  in the audit chain (`country_risk_checked`), and via reason codes
  in risk scoring and the decision webhook, so any past decision
  recomputes against its exact table. No table configured means a
  null verdict and zero points. Worked example: with the sample table
  `sample-2026-12` (UTO/GBR standard, ESP high, XXX prohibited), Anna
  Eriksson resident in ESP scores `COUNTRY_RISK_HIGH` 40 and routes
  to manual review; resident in XXX she is rejected with the table
  version named in the decision reason.
- **CDD tiering & EDD evidence gate** — with a caller-injected policy
  (`cddPolicy: { version, simplifiedMaxScore, enhancedMinScore }`,
  sample defaults 9 / 30), the risk score decides diligence depth, not
  only approve / review / reject: simplified (low score, no hard
  signal; identity document only, proof of address explicitly not
  required), standard (adds proof of address and consistent source of
  funds), and enhanced (score at/above the threshold, or a hard signal
  at any score — PEP hit, high-risk jurisdiction, high-severity
  adverse media — each named, e.g. `CDD_ENHANCED_PEP`). Enhanced adds
  a source-of-wealth declaration and a named senior approver, and
  carries a hard gate: while EDD evidence is missing the case parks in
  manual review as `EDD_EVIDENCE_REQUIRED` with the missing checklist
  items named, auto-approval is refused, and maker-checker approval
  cannot override it. `engine.submitEddEvidence(caseId, evidence)`
  recomputes the gate from the original score/signals/policy (evidence
  cannot re-tier the case); satisfying it resumes a low-band case
  straight to approval with a signed webhook, while a medium-band case
  stays in review, now approvable. The verdict lands on outcome/case
  (`outcome.cdd` / `case.cdd`), in the audit chain
  (`cdd_tier_determined` / `edd_evidence_submitted`), in the decision
  webhook (`cddTier` / `cddGateStatus` + reason codes), and in the SAR
  evidence bundle. No policy configured means a null verdict and no
  gate. Worked example: Anna Eriksson with a high-severity adverse-media
  hit scores 15 (low band) but tiers enhanced on the hard signal and
  parks at the EDD gate; supplying proof of address, consistent source
  of funds, source of wealth, and a senior approver satisfies the gate
  and she approves. Thresholds and checklists are caller-injected
  sample policy, not regulatory text.
- **Data retention, legal hold & erasure** — records are registered
  under a caller-injected, versioned per-class schedule
  (`retention: { version, periodsDays }` over `identity_materials` /
  `screening_results` / `audit_chain` / `transaction_monitoring`;
  sample defaults 1825 / 1825 / 2555 / 1825 days, malformed tables —
  unknown class, non-positive or fractional period — throw
  fail-closed). Each record's expiry is pinned at registration
  (anchor + period; the window is [anchor, expiry), so the exact
  expiry instant is already deletable). `retention.dispositionReport(now)`
  lists expired deletable records and names expired records frozen
  by a legal hold as non-deletable (`LEGAL_HOLD_ACTIVE`, with hold id,
  reason, and placer) instead of silently including or dropping
  them. An erasure request (`retention.requestErasure(id,
  { requestedBy }, now)`) inside the window is refused with the named
  reason `AML_RETENTION_ACTIVE` plus the expiry date the subject can
  be told — the AML retention duty overrides the erasure right while
  the window is open — and a legal hold refuses at any date. Outside
  the window erasure executes: every PII field is zeroed, the erased
  field names are listed, and a SHA-256 hash tombstone (record id,
  class, schedule version, expiry, erased field names, content hash)
  remains, containing no PII values; a repeat request returns the
  original tombstone. Registration, hold placement/release, refusal,
  and erasure all enter the hash-chained audit log with field names
  and hashes only, never PII values, and erasure appends rather than
  rewriting history, so the chain still verifies afterwards. Worked
  example (demo schedule `demo-2026-12`, identity materials 30 days,
  anchored 2020-01-01): erasure on day 10 is `REFUSED
  AML_RETENTION_ACTIVE` retained until 2020-01-31; under a legal hold
  the day-31 disposition report shows deletable 0 and
  `rec-id-1:LEGAL_HOLD_ACTIVE` held; after hold release on day 32
  erasure zeroes `[documentNumber, fullName]`, leaving tombstone
  `c8d5ebd71e10021a…` and an audit chain that still verifies.
- **Consent management & purpose gating** — every processing purpose
  (`identity_verification` / `screening` / `transaction_monitoring` /
  `marketing`) needs a lawful-basis record for the person before it
  runs. Caller-injected policy (`consent: { version, purposes }`)
  assigns each purpose a basis — sample policy: the AML purposes run
  on `legal_obligation`, marketing on `consent` with 365-day validity;
  malformed policy (unknown purpose/basis, blank notice version,
  non-positive validity) throws fail-closed. `consent.capture(...)`
  pins notice version, channel, evidence reference, and capture
  instant, storing the person key only as a SHA-256 hash; capturing
  against a non-current notice version is refused as `CONSENT_STALE`.
  `consent.requirePurpose(personKey, purpose, now)` is the gate for
  screening/monitoring entry points: no record fails closed as
  `CONSENT_REQUIRED` (denial audited), withdrawn consent as
  `CONSENT_WITHDRAWN`, a notice-version bump makes older captures
  stale (consent-basis processing stops until recapture;
  legal-obligation processing continues with `recaptureRequired`
  flagged), and consent expires at the exact validity boundary
  (`CONSENT_EXPIRED`). `consent.withdraw(...)` stops optional
  purposes immediately and returns a receipt naming the
  legal-obligation purposes that continue with their basis; it
  deletes nothing — capture history stays and existing records
  remain governed by the retention schedule. `consent.consentReport(now)`
  counts latest records by purpose, notice version, and
  active/withdrawn/stale/expired bucket. Worked example (demo):
  screening with no basis record is `CONSENT_REQUIRED`; after capture
  it runs on `legal_obligation`; withdrawal stops `[marketing]` while
  identity verification, screening, and transaction monitoring
  continue as `legal_obligation`, marketing then reads
  `CONSENT_WITHDRAWN`, and the audit chain still verifies. Which
  purposes are consent-basis is caller sample policy, not legal
  advice.
- **Adverse-action notices & appeal windows** — a `reject` /
  `restrict` / `step_up_failed` decision renders a customer-facing
  notice (`engine.adverseActions`, or
  `engine.issueAdverseActionNotice(caseId, decision, now)` from the
  case's recorded risk reasons): reasons are merged by code, ranked
  by contributed points (code-ascending tie-break), truncated to
  the policy's `maxReasons` (sample 4, omitted count named), and
  mapped through customer-readable templates. Scoring points and
  internal signal detail — watchlist entry ids, device fingerprints
  or hash prefixes, screening scores — never enter the notice, the
  rendered text, or the audit payload; screening wording says
  nothing about watchlists. An `approve` decision is refused by
  name (`ADVERSE_ACTION_NOT_APPLICABLE`). The appeal window is
  `[issuedAt, issuedAt + appealWindowDays)` (sample 30 days; the
  deadline instant itself is already `APPEAL_WINDOW_CLOSED`).
  Registering an appeal moves the case to `APPEAL_OPEN` (it joins
  the review queue) and freezes automatic closure:
  `sweepAutoClose(now)` closes unappealed notices past their
  deadline but never an open appeal. Uphold restores the pre-appeal
  state; overturn routes a rejection to `MANUAL_REVIEW` for a fresh
  decision (never auto-approve) and restores `APPROVED` for an
  overturned restriction, in both cases without extending the
  verification validity window. The issued copy is SHA-256 sealed
  over its canonical issuance fields (`verifyAdverseNoticeSeal`);
  the audit chain carries the notice id and seal digest, not the
  customer text, and the SAR evidence bundle likewise carries only
  id + digest in its audit slice, naming the notice text in its
  `redactions`. Worked example (demo): a screening-hit rejection
  issues `NOTICE-1` — "We are unable to open your account", reasons
  `[SCREENING_HIT_HIGH]`, appeal by `2011-01-31`, seal
  `f6dd64b4c238d5cc…`, entry id absent from the notice; an appeal on
  day 5 moves the case to `APPEAL_OPEN` with auto-close frozen (a
  day-45 sweep closes nothing, freezes `[NOTICE-1]`); overturning
  leaves the case in `MANUAL_REVIEW` with the audit chain valid.
  Templates, headlines, and window length are caller sample policy,
  not regulator-prescribed wording.
- **Step-up verification orchestration** — a medium-band case no longer
  has only the manual-review queue: `StepUpRegistry` issues a bounded
  self-service challenge selected by the contributing signals
  (document/identity-data defects → `document_recheck`,
  possible-duplicate-person → `liveness_recheck`, shared-device /
  velocity → `otp_channel`; priority document > liveness > otp).
  Low band needs no challenge and high band is never talked down by
  one; a medium case with only non-remediable signals (screening,
  adverse media, country risk) gets none (`STEP_UP_NOT_REQUIRED`) and
  stays with a reviewer. The answer check is a caller-injected
  verifier callback — this repo does no biometrics and sends no
  codes. Attempts are capped (default 3; a verifier exception counts
  as a failed attempt) and the window is `[issuedAt, expiresAt)`, so
  submitting exactly at expiry is already `STEP_UP_EXPIRED`.
  Exhaustion (`STEP_UP_EXHAUSTED`) and expiry route the case to
  `MANUAL_REVIEW` and issue the `step_up_failed` adverse-action
  notice from the target reason codes. A pass removes the target
  codes' points, recomputes score/band, and resumes manual review —
  it never auto-approves. Challenge events enter the hash audit
  chain; the submitted answer, verifier detail, and verifier error
  messages never do.
- **Customer-exit orchestration** — `CustomerExitRegistry` runs the
  orderly way out: named reasons (`risk_appetite_breach`,
  `sanctions_hit`, `fraud_confirmed`, `voluntary`), four-eyes
  approval for every involuntary exit (self-approval refused), and a
  sanctions hit freezing the account immediately — a policy that
  gives it a grace period is refused at construction. Other reasons
  carry graded notice periods (sample: 30 / 7 / 0 days) with named
  restrictions while notice runs (`outbound_only`, no new products
  or credit), and closure before the notice ends is
  `EXIT_NOTICE_ACTIVE` (the exact expiry instant is closable).
  Closure guards name every blocker — open cases, funds in transit,
  open disputes — as `EXIT_BLOCKED` and change nothing, so an
  account is never silently closed over unresolved obligations.
  Closure starts the AML retention clock: erasure inside the window
  is refused as `AML_RETENTION_ACTIVE` with the lift date, and at
  expiry the customer enters the erasure queue. Notice exits can be
  cancelled; a sanctions freeze cannot. Audit payloads carry a
  hashed customer key, reasons, and blocker names only.
- **Portfolio concentration limits** — `PortfolioConcentration` adds
  the book-level risk-appetite layer single-case scoring cannot see:
  segment caps per country, industry, and risk band, each declared
  as exactly one of a case count or a share of the book in basis
  points (malformed or duplicate declarations fail closed).
  `check` recomputes every segment a candidate falls into before
  approval and reports projected occupancy and headroom; landing
  exactly on a cap is allowed, exceeding it refuses admission by
  name (`CONCENTRATION_LIMIT`) with every breached segment and the
  tightest contributor identified, and the refused approval
  occupies nothing. Share comparisons are integer
  cross-multiplication, so exact-boundary shares never flip on
  float rounding. `report` gives per-segment utilization, warning
  status near the cap, recent-approval trend, and back-book review
  sampling suggestions for warning/breached segments. Limit
  changes are audited and never retroactively remove members;
  withdrawals (customer exits) free headroom. Candidates carry
  segment attributes only, never a customer identifier.
- **PEP family and close associates** — `PepAssociateGraph` propagates
  diligence through a declared relationship graph instead of screening
  the PEP alone: named relation types (spouse / child / parent /
  sibling / household member / close and business associates) traverse
  both ways with cycle-safe, weakest-link path strength, and malformed
  declarations fail closed. Strength at or above the policy threshold
  (exactly at it included) inherits the PEP-associated flag and the
  CDD enhanced-due-diligence evidence gate; weaker links are flagged
  for enhanced monitoring with their own review cadence.
  `screenAll` watchlist-screens every declared person and names the
  relationship chain behind each hit. Leaving office starts a
  cooling-off period that keeps EDD, and expiry still does not
  downgrade automatically — a named reviewer must clear the
  downgrade, with the expiry rendered as a targeted perpetual-KYC
  review event.
- **FATCA/CRS tax-residency self-certification** — `TaxResidencyRegistry`
  records a signed, versioned declaration of every claimed tax-residency
  jurisdiction, each with a TIN or a named no-TIN reason code (never
  neither, never both; `unable_to_obtain_tin` needs an explanation).
  Caller-supplied account indicia (residence/mailing address, phone
  jurisdiction, birthplace, standing instruction, power of attorney,
  hold-mail/care-of) are checked against the declaration: an indicium
  pointing at an undeclared jurisdiction is a named
  `TAX_INDICIA_CONFLICT` that routes the record to `cure_required`
  with a cure deadline (overdue at the due instant) instead of being
  silently accepted or silently added. Cure is explicit — documentary
  evidence or a reasonable explanation by a named reviewer, or a fresh
  self-certification declaring the jurisdiction; curing a jurisdiction
  with no open conflict is refused. Reportable jurisdictions are
  recomputed from declared plus uncured-conflict jurisdictions, minus
  the operator's home jurisdiction, intersected with a configured
  reportable list, so a conflicted jurisdiction stays reportable until
  cured. A change in circumstances flips the record to
  `recertification_required` until a new declaration supersedes the old
  one. TIN values never enter the audit chain; with a retention
  registry wired in, erasure inside the AML window is refused
  (`AML_RETENTION_ACTIVE`) and executed only after it; with a consent
  registry wired in, submission requires the `identity_verification`
  purpose, fail-closed.
- **FATF Travel Rule gating with wallet screening** — `TravelRuleRegistry`
  gates virtual-asset transfers: at or above the threshold (USD 1,000 by
  default, exact boundary included) originator name + account + one of
  address / date of birth / ID number and beneficiary name + account are
  required, with every missing field named and the transfer
  `hold_for_info` instead of silently allowed. Counterparty wallets are
  screened at any amount against caller-supplied blocked addresses and
  exposure signals (sanctioned / mixer / darknet / ransomware / stolen
  funds / high-risk exchange / gambling, base weight halved per hop):
  direct sanctioned exposure or a blocked address is `reject`, indirect
  sanctioned exposure within the configured hop distance or a high risk
  score is `hold_for_review`. Sunrise counterparties (VASP not capable,
  in a sunrise jurisdiction, or unregistered) are held for review with
  named reasons rather than rejected, unknown counterparty types above
  the threshold are held for info, and unhosted wallets above the
  threshold need a current ownership proof — a single-use challenge
  checked by a caller-injected signature verifier, with exact-expiry,
  attempt caps, and a lapsing validity window. Re-assessing a transfer
  id on the same facts returns the stored decision; different facts fail
  closed. Decisions audit by hashed wallet only, never party names.
- **Dormant-account reactivation re-KYC** — `DormantAccountRegistry`
  gates long-inactive accounts (365 days by default, exact boundary
  included) before they transact again. Only customer-initiated
  activity (login, outbound transfer, profile update) resets the
  dormancy clock; inbound credits, interest, fees, and statements are
  named non-qualifying. The first login or outbound attempt opens a
  reactivation review requiring refresh KYC and full re-screening
  (plus document renewal when the identity document expired meanwhile)
  and yields a `dormant-reactivation` perpetual-KYC trigger. Outbound
  limits are staged: zero until re-screening clears
  (`REACTIVATION_REVIEW_PENDING`), a small staged daily limit while
  refresh completes, then the standard limit, with the upgrade audited.
  A screening hit escalates and grants no staged limit. Pending
  reviews carry an SLA and overdue ones are named in the report.
- **Correspondent-banking due diligence** — `CorrespondentBankingRegistry`
  onboards respondent institutions that may clear for nested downstream
  institutions. Every downstream clearer must be declared with its
  nesting depth; clearing observed for an undeclared institution is
  `UNDISCLOSED_NESTING` and blocks onboarding, and denying nested
  clearing while listing nested institutions is a named inconsistency.
  The due-diligence questionnaire (AML policy and sanctions-screening
  attestations, shell-bank declarations, nested-clearing declaration,
  nested-customer KYC attestation when nesting exists) names every
  missing answer, false attestations block by name, and an affirmative
  shell-bank answer rejects outright. Risk composes jurisdiction points
  from the country-risk table (unknown fail-closed, prohibited
  hard-rejected) with pinned per-institution and per-level nesting
  points; depth at or beyond 2 (exact boundary) or a score of 60 or
  more requires EDD evidence (senior approval, nested-clearing
  verification, enhanced monitoring plan) before approval, and depth
  beyond the maximum blocks. Approved relationships carry a periodic
  review due date: at the due instant new business is restricted
  (`CORRESPONDENT_REVIEW_OVERDUE`) until a review re-runs the gates.
- **Trade-based money-laundering screening** — `TradeFinanceMonitor`
  cross-matches the invoice, shipment, and payment records of one
  trade. Unit price deviating from the caller-supplied reference
  price by 20% or more (exact boundary included) is `OVER_INVOICING`
  or `UNDER_INVOICING`; payment with no shipment record is
  `PHANTOM_SHIPMENT`; a payer other than the buyer is
  `THIRD_PARTY_PAYMENT`; the same seller reusing an invoice number on
  a later trade is `DUPLICATE_INVOICE`. Declared-total, shipped-
  quantity, and payment-amount mismatches and currency mismatch are
  each named (amounts are never compared across currencies — no FX
  rate is invented). Flags carry pinned points and stack with merged
  transaction-monitoring signals in a fixed order: score 30+ holds
  the trade for case review, 60+ blocks payment until a named
  reviewer releases it with a reason or confirms it suspicious.
  Re-assessing a trade on the same facts is idempotent; different
  facts fail closed, and malformed records are refused by name.
- **Synthetic-identity consistency screening** — `SyntheticIdentityMonitor`
  scores cross-field inconsistencies between the declared identity, the
  document, and caller-supplied bureau-style history signals. A document
  issued before the holder reached the minimum issuance age (default 16,
  issued exactly on that birthday passes) is `DOB_ISSUANCE_MISMATCH`;
  declared-vs-document name similarity below 80% (exact boundary
  passes, token order and diacritics ignored) is
  `NAME_DOCUMENT_MISMATCH`; a credit file younger than 24 months — or
  explicitly reported absent — is `THIN_FILE_IDENTITY`, with shallow
  address/phone history and young email domains named likewise.
  Unsupplied signals are listed in `missingSignals`, never silently
  treated as clean. Flags stack in a fixed order with merged duplicate
  and shared-device signals: score 30+ holds account opening for
  step-up verification, 60+ blocks opening until a named reviewer
  releases it or confirms it synthetic. Worked example: "Jon Smyth"
  against document "John Smith" (similarity 77.78%), document issued at
  age 10, 3-month credit file, 2-month address history, 1-month phone
  history, 10-day email domain, and a shared-device signal score 130
  raw (capped at 100) and block opening with every reason named.
- **Mule-account pass-through detection** — `MuleAccountMonitor`
  scores the conduit shape over a caller-supplied transaction window.
  Debits are FIFO-matched against earlier credits: at least 80% of
  inbound value matched out with an amount-weighted dwell of 24h or
  less (exact boundaries fire) is `RAPID_PASS_THROUGH`; inbound above
  3x the declared expected monthly turnover (exactly 3x passes) is
  `HIGH_TURNOVER_VS_PROFILE`; a sub-90-day account receiving at least
  the high-turnover floor is `NEW_ACCOUNT_HIGH_TURNOVER`; cash/crypto
  debits within 24h after inbound totalling 50% or more of inbound is
  `CASH_OUT_AFTER_INBOUND`; 3 or more credits in the [90%, 100%) band
  below the reporting threshold, 10 or more distinct senders or
  beneficiaries, and an 80%-round-amount pattern are each named.
  Unsupplied profile, account age, counterparty, and channel signals
  are listed in `missingSignals`, never treated as clean, and mixed
  currencies fail closed (no FX rate is invented). Flags stack in a
  fixed order with merged transaction-monitoring rule codes: score
  30+ holds the account for case review, 60+ blocks outbound pending
  a named reviewer release or confirm-mule disposition. Worked
  example: ten senders credit 200,000 minor units each into a 12-day
  account declaring 300,000 expected monthly turnover, and 1,900,000
  leaves as cash six hours later — 95% pass-through at 6h dwell,
  raw score 160 capped at 100, outbound blocked with every reason
  named. A flag is a reason to review, not a finding that the holder
  is a mule.
- **Risk scoring** — multi-signal weighted scoring (document validity,
  expiry, screening score, age, declared-vs-document name and DOB
  consistency) producing `low` / `medium` / `high` bands where every point
  is explained by a machine-readable reason code.
- **Case workflow** — `PENDING → DOCUMENT_CHECK → SCREENING → APPROVED /
  MANUAL_REVIEW / REJECTED` state machine; illegal transitions are
  rejected; manual-review queue is oldest-first with SLA breach detection.
- **Maker-checker (four-eyes) review** — segregation of duties over
  manual decisions (`engine.fourEyes`): a maker proposes an
  approval/rejection with a reason and the case does not move until a
  *different* checker confirms it — self-confirmation is refused,
  including case/whitespace identity variants (`SEGREGATION_OF_DUTIES`).
  Policy is risk-tiered (default: medium/high bands dual-controlled,
  unknown band fails closed, low band single-reviewer; injectable via
  `fourEyesPolicy`, including narrowing dual control to approvals
  only), and `decideDirectly` is refused with `FOUR_EYES_REQUIRED`
  wherever policy demands a checker, so the control cannot be bypassed
  through the single-reviewer path. One live proposal per case;
  checkers can send a proposal back with a note, makers can withdraw
  their own, and proposals expire after a configurable TTL (default
  72h, expiry instant already expired) so a stale proposal cannot be
  confirmed against moved-on evidence. Every step lands in the audit
  chain (`four_eyes_proposed` / `_confirmed` / `_rejected` /
  `_withdrawn` / `_expired`), both identities are written into the
  case decision reason, and `checkerQueue` / `report` expose the
  checker work queue, outcome counts, and mean maker-to-checker
  latency.
- **Audit trail** — append-only, hash-chained audit log covering every
  transition and score; chain verification detects tampering, and replay
  reconstructs a case's final state.
- **Decision webhooks** — HMAC-SHA256 signed `kyc.approved` /
  `kyc.rejected` / `kyc.review_required` payloads with stable idempotency
  keys for safe redelivery and constant-time signature verification.
- **Liveness interface layer** — a challenge-response protocol (random
  non-repeating action sequence; order, per-step timing, freshness, and
  provider-confidence verification) that a real liveness SDK plugs into.

## Quickstart

```bash
npm install
npm test        # 518 behavior tests
npm run demo    # end-to-end verification of the ICAO specimen passport
```

```ts
import { KycEngine, Watchlist, SAMPLE_WATCHLIST } from "kyc-verification-engine";

const watchlist = new Watchlist();
watchlist.load(SAMPLE_WATCHLIST, "sample-v1");
const engine = new KycEngine(watchlist, process.env.WEBHOOK_SECRET!);

const outcome = engine.verify({
  declaredName: "Anna Maria Eriksson",
  declaredDob: "1974-08-12",
  mrzLine1: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
  mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
});
// outcome.case.state: "APPROVED" | "MANUAL_REVIEW" | "REJECTED"
// outcome.eligibility: { eligible, ageYears, minimumAgeYears,
//   documentStatus: "valid" | "expiring_soon" | "expired", reasonCodes[] }
// outcome.risk: { score, band, reasons[] }
// outcome.webhook: signed payload + headers, ready to POST
// outcome.duplicates: cross-case duplicate/velocity signals for this case
```

Applying again with the same document is caught across cases:

```ts
const again = engine.verify(sameApplicant, later);
// again.case.state: "MANUAL_REVIEW"
// again.duplicates.signals: [{ code: "DUPLICATE_DOCUMENT", matchedCaseIds: ["case_1"], ... }]
engine.markLegitimateReapplication(again.case.id, "reviewer-7"); // audited; cluster resolved
```

Minimum age is a jurisdiction rule, injected as policy; the applicant
declares the market whose rule applies:

```ts
const gated = new KycEngine(wl, secret, {
  ageGatePolicy: {
    defaultMinimumAgeYears: 18,
    jurisdictionMinimumAgeYears: { US: 21 },
    expiringSoonDays: 90,
  },
});
const usOutcome = gated.verify({ ...applicant, jurisdiction: "US" }, now);
// A 20-year-old: eligibility.ageGate "underage" (minimum 21),
// risk reason UNDERAGE, case MANUAL_REVIEW.
// jurisdiction "ZZ" (unconfigured): default 18 applies and the verdict
// names UNKNOWN_JURISDICTION_DEFAULT_APPLIED instead of assuming a rule.
```

When the watchlist updates, the approved book is re-screened against
the delta (ongoing monitoring):

```ts
const report = engine.updateWatchlistAndRescreen(
  [...SAMPLE_WATCHLIST, { id: "SMP-101", name: "Anna Maria Eriksson",
                          category: "sanctions", program: "SAMPLE" }],
  "sample-v2",
);
// report.reopenedCaseCount: 1 — the approved case is now REVIEW_REQUIRED
// report.webhooks[0]: signed kyc.review_required, listVersion "sample-v2",
//   idempotency key derived from case + decision version + list version

engine.updateWatchlistAndRescreen(SAMPLE_WATCHLIST, "sample-v3");
// hit cleared and recorded, but the case stays REVIEW_REQUIRED:
engine.confirmRescreenRestore(caseId, "reviewer-7"); // audited; back to APPROVED
```

Business onboarding (KYB) aggregates beneficial ownership through holding
companies and links each UBO to their individual KYC case:

```ts
const business = engine.verifyBusiness({
  companyName: "Eriksson Trading AB",
  registrationNumber: "UTO-2005-00123",
  incorporationDate: "2005-06-01",
  jurisdiction: "UTO",
  directors: [{ name: "Anna Maria Eriksson", kycCaseId: annaCaseId }],
  shareholders: [
    { kind: "person", name: "Anna Maria Eriksson", ownershipPercent: 30, kycCaseId: annaCaseId },
    { kind: "entity", name: "HoldCo BV", ownershipPercent: 50, shareholders: [
      { kind: "person", name: "Anna Maria Eriksson", ownershipPercent: 60, kycCaseId: annaCaseId },
      { kind: "person", name: "Bob Lindqvist", ownershipPercent: 40 },
    ]},
    { kind: "person", name: "Carol Danvers", ownershipPercent: 20 },
  ],
});
// business.ubos: [{ name: "Anna Maria Eriksson", effectivePercent: 60,
//                   verified: true, kycState: "APPROVED" }]
// business.case.state: "APPROVED" — a director screening hit, an
// unverified UBO, or no identified UBO would route to MANUAL_REVIEW;
// a shareholding table not summing to 100% throws KybValidationError.
```

Verification validity is risk-tiered and refresh is scheduled, not
assumed:

```ts
// Anna approved 2011-01-01 at low risk: the 36-month tier would run to
// 2014-01-01, but her document expires 2012-04-15, so refreshDueAt is
// capped at the document's valid-through instant, 2012-04-16.
// (Custom tiers: new KycEngine(wl, secret, { refreshPolicy:
//   { lowMonths: 12, mediumMonths: 6, highMonths: 3 } }))
const tick = engine.tickRefresh(new Date(Date.UTC(2012, 3, 16)));
// tick.newlyDueCaseIds: [caseId]; case state REFRESH_DUE
// tick.webhooks[0]: signed kyc.refresh_due, refreshDueAt in payload,
//   idempotency key derived from case + decision version + due instant

engine.verificationStatus(caseId, dueDate);
// { status: "STALE", state: "REFRESH_DUE", refreshDueAt: "2012-04-16...", ... }
engine.assertVerificationCurrent(caseId, dueDate); // throws StaleVerificationError

const refreshed = engine.refreshCase(caseId, applicantInput, dueDate);
// low-risk pass: APPROVED, fresh verifiedAt/refreshDueAt, refresh.renewed
// medium/high: MANUAL_REVIEW, refresh.escalated when the band rose,
//   old window stays stale until a reviewer approves (granting that
//   band's tier). engine.refreshReport(now) counts due / overdue /
//   stale / refreshed / escalated and "low->medium" risk migrations.
```

Post-onboarding activity is monitored for structuring and friends:

```ts
// Sample policy defaults: $10,000 reporting threshold, 80% near-threshold
// band, >= 3 splits in 24h aggregating over the threshold. Inject your
// own via new KycEngine(wl, secret, { txMonitoring: { ... } }).
for (let i = 0; i < 3; i++) {
  const res = engine.ingestTransaction({
    customerId: caseId,
    amountMinor: 950_000, // $9,500 — just below the reporting threshold
    currency: "USD",
    direction: "debit",
    occurredAt: new Date(Date.UTC(2014, 0, 2, i * 2)),
  });
  // res.hits: VELOCITY on each (sample $5,000/hour aggregate), and on the
  // third also STRUCTURING (3 x $9,500 = $28,500 aggregate) opening an
  // alert case in MANUAL_REVIEW; repeat velocity hits merge into one alert.
}

engine.disposeTxAlert(alertId, "CONFIRMED_SUSPICIOUS",
  "STRUCTURING_CONFIRMED", "reviewer-7", now);
// alert case REJECTED, disposition + reason code in the audit chain.
// FALSE_POSITIVE clears the case instead, granting no validity window.
engine.txMonitoringReport(now);
// { ruleHits: { VELOCITY: {hits, alerts}, STRUCTURING: {...}, ... },
//   dispositionRate, meanDispositionMs, openAlerts, ... }
```

Adverse media and source of funds run inside the same verification:

```ts
const amlEngine = new KycEngine(wl, secret, {
  adverseMedia: [
    { id: "AM-1", name: "Anna Maria Eriksson", category: "financial-crime",
      severity: "high", source: "SAMPLE" },
  ],
});
const flagged = amlEngine.verify({
  ...applicant,
  sourceOfFunds: { category: "employment",
                   amountMinor: 2_000_000_00,   // $2,000,000 declared
                   annualIncomeMinor: 100_000_00 }, // on $100,000 income
}, now);
// flagged.case.state: "MANUAL_REVIEW"
// flagged.aml.adverseMedia: 1 hit, 45 points (30 x 1.5, capped aggregate)
// flagged.aml.sourceOfFunds: ratio 20x, SOURCE_OF_FUNDS_INCONSISTENT
// flagged.webhook.payload.reasonCodes includes ADVERSE_MEDIA_HIGH and
// SOURCE_OF_FUNDS_INCONSISTENT; both verdicts are on flagged.case.aml
// and in the audit chain. An inheritance of the same size against the
// same income is consistent (windfalls skip the income ratio).
```

Proof of address is the second onboarding document, checked for
recency, holder name, and jurisdiction fit:

```ts
const poaEngine = new KycEngine(wl, secret, {
  ageGatePolicy: { jurisdictionMinimumAgeYears: { GB: 18 } },
  proofOfAddressPolicy: { jurisdictionMaxAgeDays: { GB: 180 } }, // GB: 180-day window
});
const withBill = poaEngine.verify({
  ...applicant,
  jurisdiction: "GB",
  proofOfAddress: {
    documentType: "utility-bill",
    issuedAt: "2010-09-03",          // 120 days before 2011-01-01
    holderName: "Anna Maria Eriksson",
    addressLine: "12 Sample Street", // presence-checked, never audited
    country: "GB",
  },
}, now);
// withBill.case.state: "APPROVED" — 120 days is inside GB's 180-day
// window (the 90-day default would signal PROOF_OF_ADDRESS_EXPIRED and
// route to MANUAL_REVIEW). withBill.proofOfAddress: { accepted: true,
// ageDays: 120, maxAgeDays: 180, maxAgeSource: "jurisdiction", ... }.
// A bill in someone else's name, a DE address for a GB application, an
// unknown document type, or a future-dated bill each fail closed with
// their own reason code in risk, case, audit, and webhook.
```

Manual decisions on medium/high-band cases are dual-controlled:

```ts
// flagged.case is in MANUAL_REVIEW at medium band: one analyst cannot
// decide it alone.
engine.fourEyes.decideDirectly(caseId, "analyst-1", "APPROVED", "looks fine");
// throws FourEyesError FOUR_EYES_REQUIRED

engine.fourEyes.proposeDecision(caseId, "analyst-1", "APPROVED",
  "documents verified; media hit is a namesake", now);
// case still MANUAL_REVIEW; proposal in engine.fourEyes.checkerQueue(now)
engine.fourEyes.confirmDecision(caseId, "analyst-1", now);
// throws SEGREGATION_OF_DUTIES — the maker cannot check their own work
engine.fourEyes.confirmDecision(caseId, "lead-2", now);
// case APPROVED, decision reason names maker + checker, both audited.
// A checker can instead rejectProposal(caseId, "lead-2", note) to send
// it back; proposals expire after 72h by default (fourEyesPolicy).
```

Retention and erasure run against the same audit chain:

```ts
const retentionEngine = new KycEngine(wl, secret, {
  retention: { version: "demo-2026-12", periodsDays: {
    identity_materials: 30, screening_results: 60,
    audit_chain: 90, transaction_monitoring: 45 } },
});
retentionEngine.retention.registerRecord({
  id: "rec-id-1", caseId: "case_demo",
  recordClass: "identity_materials",
  retentionAnchorAt: new Date(Date.UTC(2020, 0, 1)),
  pii: { fullName: "Anna Maria Eriksson", documentNumber: "L898902C3" },
}, anchor);
retentionEngine.retention.requestErasure("rec-id-1",
  { requestedBy: "subject" }, day10);
// { status: "REFUSED", reasonCode: "AML_RETENTION_ACTIVE",
//   retentionExpiresAt: "2020-01-31T00:00:00.000Z", ... }
retentionEngine.retention.placeLegalHold("rec-id-1",
  { reason: "regulatory inquiry demo-014", placedBy: "legal-1" }, day20);
retentionEngine.retention.dispositionReport(day31);
// deletable: [], heldExpired: [{ recordId: "rec-id-1",
//   nonDeletableReason: "LEGAL_HOLD_ACTIVE", legalHold: {...} }]
retentionEngine.retention.releaseLegalHold("rec-id-1",
  { releasedBy: "legal-1" }, day32);
retentionEngine.retention.requestErasure("rec-id-1",
  { requestedBy: "subject" }, day32);
// { status: "ERASED", erasedFieldNames: ["documentNumber", "fullName"],
//   tombstone: { contentHash: "c8d5ebd71e10021a...", ... } }
// PII fields now "", audit chain still verifies.
```

Consent gating runs against the same audit chain:

```ts
const consentEngine = new KycEngine(wl, secret);
consentEngine.consent.checkPurpose("person-1", "screening", now);
// { allowed: false, reasonCode: "CONSENT_REQUIRED",
//   lawfulBasis: "legal_obligation", ... }
for (const purpose of ["identity_verification", "screening",
  "transaction_monitoring", "marketing"] as const) {
  consentEngine.consent.capture(
    { personKey: "person-1", purpose, channel: "web",
      evidenceRef: `demo-${purpose}` }, now);
}
consentEngine.consent.requirePurpose("person-1", "screening", now);
// { allowed: true, lawfulBasis: "legal_obligation", ... }
consentEngine.consent.withdraw("person-1", { channel: "web" }, later);
// { stoppedPurposes: ["marketing"],
//   continuingPurposes: [{ purpose: "identity_verification",
//     lawfulBasis: "legal_obligation", ... }, ... screening,
//     transaction_monitoring], recordsRetained: true, ... }
consentEngine.consent.checkPurpose("person-1", "marketing", later);
// { allowed: false, reasonCode: "CONSENT_WITHDRAWN", ... }
```

Adverse-action notices render from the case's recorded reason codes
against the same audit chain:

```ts
const notice = engine.issueAdverseActionNotice(caseId, "reject", now);
// { id: "NOTICE-1", headline: "We are unable to open your account",
//   reasons: [{ code: "SCREENING_HIT_HIGH", text: "We were unable to
//   verify your identity against the information available to us." }],
//   appealDeadline: "2011-01-31T00:00:00.000Z", seal: { digest: "f6dd…" } }
// The watchlist entry id that caused the hit is not in the notice.
engine.adverseActions.registerAppeal(notice.id, { channel: "web" }, day5);
// case -> APPEAL_OPEN, automatic closure frozen
engine.adverseActions.decideAppeal(notice.id,
  { outcome: "overturn", reviewer: "rev-1", reason: "namesake confirmed" }, day6);
// case -> MANUAL_REVIEW for a fresh decision (never auto-approved)
```

Risk-model validation replays labelled history before any weight or
threshold change ships:

```ts
import { backtestScorecard, simulateThresholds, populationStabilityIndex }
  from "kyc-verification-engine";

const history = [
  { id: "h1", signals: {/* snapshot at decision time */}, label: "confirmed_fraud" },
  { id: "h2", signals: {/* ... */}, label: "legitimate" },
  { id: "h3", signals: {/* ... */}, label: "unknown" }, // excluded, counted by name
];
backtestScorecard(history);
// { labelledCases, excludedUnknown, bands: { approve/review/reject },
//   falseApproveRate, falseRejectRate, reviewRate, captureRate }
simulateThresholds(history, { reviewAt: 20, rejectAt: 50 });
// current vs candidate side by side, with signed deltas
populationStabilityIndex(baselineScores, currentScores);
// { psi, band: "stable" | "moderate" | "significant", bins: [...] }
```

Unknown-label cases never enter a rate denominator, empty PSI bins are
floored at 0.01% so drift stays finite, and `weightSensitivity` counts
decision-band migrations under a single-weight perturbation.

Step-up verification gives a medium-band case a bounded self-service
path before a reviewer decides:

```ts
import { StepUpRegistry } from "kyc-verification-engine";

const stepUp = new StepUpRegistry({
  cases: engine.cases,
  audit: engine.audit,
  adverseActions: engine.adverseActions,
  // Caller-supplied check: document re-read, liveness SDK verdict,
  // or OTP comparison. The answer is never stored or audited.
  verifier: ({ type, answer }) => checkWithProvider(type, answer),
});
const challenge = stepUp.startChallenge(caseId, now);
// medium band + NAME_MISMATCH -> { type: "document_recheck",
//   targetReasonCodes: ["NAME_MISMATCH"], maxAttempts: 3, expiresAt }
const result = stepUp.submitAnswer(challenge.id, customerAnswer, later);
// pass -> target points removed, band recomputed, case resumes in
// MANUAL_REVIEW (never auto-approved)
// exhausted/expired -> MANUAL_REVIEW + step_up_failed notice issued
```

Customer exit closes the loop when the relationship itself must end:

```ts
import { CustomerExitRegistry } from "kyc-verification-engine";

const exits = new CustomerExitRegistry({ audit: engine.audit });
exits.initiateExit({
  customerId, reason: "risk_appetite_breach",
  proposedBy: "analyst-a", approvedBy: "manager-b", at: now,
});
// -> { status: "notice", noticeEndsAt: now + 30d,
//      restrictions: ["no_new_products", "no_new_credit", "outbound_only"] }
exits.closeExit(customerId, { openCases: 1, fundsInTransitMinor: 500, at: later });
// -> { status: "blocked", code: "EXIT_BLOCKED",
//      blockers: ["open_cases", "funds_in_transit"] }  (nothing closed)
exits.closeExit(customerId, { at: later });
// -> { status: "closed", exit: { retentionUntil: later + 1825d, ... } }
exits.requestErasure(customerId, later);
// -> { status: "refused", code: "AML_RETENTION_ACTIVE", retentionUntil }
```

Portfolio concentration caps gate approvals at the book level:

```ts
import { PortfolioConcentration } from "kyc-verification-engine";

const book = new PortfolioConcentration({
  limits: [
    { dimension: "country", key: "NG", maxShareBps: 2000 },
    { dimension: "risk_band", key: "high", maxCount: 50 },
  ],
  seed: existingBook, // imported without cap checks
  audit: engine.audit,
});
book.check({ country: "NG", industry: "fintech", riskBand: "high" });
// -> { allowed, segments: [{ dimension, key, projectedCount,
//      projectedShareBps, headroom, utilization, breached }],
//      tightest, totalMembers }   (pure: records nothing)
book.admit({ country: "NG", industry: "fintech", riskBand: "high" }, now);
// -> { status: "admitted" } or, past a cap,
//    { status: "refused", code: "CONCENTRATION_LIMIT",
//      breaches, tightest }       (exactly at a cap still admits)
book.report(now, 30);
// -> per-segment occupancy / utilization / warning status /
//    recent-approval trend + review-sampling suggestions
```

PEP family and close associates inherit diligence through the graph:

```ts
import { PepAssociateGraph } from "kyc-verification-engine";

const graph = new PepAssociateGraph({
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
graph.assess("spouse-1", { now });
// -> { diligence: "edd", associationStrength: 100, eddRequired: true,
//      reasonCodes: ["PEP_FAMILY_EDD"], approvalBlocked: true, ... }
graph.assess("associate-1", { now }).diligence; // "enhanced_monitoring"
graph.screenAll(watchlist, { now });
// -> every declared person screened; each hit names its PEP chain
// After the PEP leaves office: cooling-off keeps EDD, and expiry
// flips to downgrade_review_required until a named reviewer calls
// graph.clearDowngradeReview(personId, { reviewer, reason, now }).
```


Tax-residency self-certification checks the declaration against
account indicia and routes conflicts to cure:

```ts
import { TaxResidencyRegistry } from "kyc-verification-engine";

const tax = new TaxResidencyRegistry({
  policy: { homeJurisdiction: "DE" },
  audit: engine.audit,
});
tax.submitSelfCertification({
  personId: "person-1",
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
// -> { status: "cure_required",
//      conflicts: [{ code: "TAX_INDICIA_CONFLICT", jurisdiction: "US",
//                    indiciaTypes: ["birthplace"] }],
//      reportableJurisdictions: ["GB", "US"], cureDueAt: ... }
tax.cureConflict("person-1", {
  jurisdiction: "US",
  method: "documentary_evidence",
  reviewer: "rev-7",
  reason: "certificate of loss of nationality on file",
}, now);
// -> { status: "certified", reportableJurisdictions: ["GB"], ... }
// A later change in circumstances flips the record to
// recertification_required until a fresh declaration supersedes it.
```

Travel Rule gating screens the counterparty wallet and names what is
missing or held:

```ts
import { TravelRuleRegistry } from "kyc-verification-engine";

const travelRule = new TravelRuleRegistry({
  policy: { sunriseJurisdictions: ["KY"] },
  vasps: [{ id: "vasp-de", jurisdiction: "DE", travelRuleCapable: true }],
  blockedAddresses: ["0xBlocked..."],
  audit: engine.audit,
});
travelRule.assessTransfer({
  transferId: "tx-1",
  customerId: "customer-1",
  direction: "outbound",
  amount: 2500,
  currency: "USD",
  asset: "USDC",
  counterparty: { type: "vasp", walletAddress: "0xWallet", vaspId: "vasp-de" },
  originator: { name: "Anna Example", accountId: "acct-100", dateOfBirth: "1990-01-01" },
  beneficiary: { name: "Ben Example", accountId: "acct-200" },
  exposure: [{ category: "sanctioned", hops: 2 }],
}, now);
// -> { decision: "hold_for_review", travelRuleApplies: true,
//      walletRiskScore: 25,
//      reasonCodes: ["INDIRECT_SANCTIONED_EXPOSURE"], ... }
// Unhosted wallets above the threshold first prove ownership:
// const challenge = travelRule.issueOwnershipChallenge(customerId, wallet, now);
// travelRule.verifyOwnership(challenge.challengeId, signature, now);
```

A dormant account must re-verify before money moves again, with limits
staged while the review completes:

```ts
import { DormantAccountRegistry } from "kyc-verification-engine";

const dormant = new DormantAccountRegistry();
const t0 = new Date("2025-01-01T00:00:00Z");
dormant.registerAccount(
  { accountId: "acct-1", lastQualifyingActivityAt: t0, standardDailyOutboundLimit: 10_000 },
  t0,
);
const now = new Date(t0.getTime() + 400 * 24 * 60 * 60 * 1000);
dormant.authorizeOutbound("acct-1", 100, now);
// -> { decision: "block", limitStage: "blocked", dailyOutboundLimit: 0,
//      reasonCodes: ["REACTIVATION_REVIEW_PENDING"], review: { ... } }
dormant.completeRequirement("acct-1", "full_rescreening", "passed", now);
dormant.authorizeOutbound("acct-1", 500, now);
// -> { decision: "allow", limitStage: "staged", dailyOutboundLimit: 500, usedToday: 500 }
dormant.authorizeOutbound("acct-1", 1, now);
// -> { decision: "block", reasonCodes: ["STAGED_LIMIT_EXCEEDED"], ... }
dormant.completeRequirement("acct-1", "refresh_kyc", "passed", now);
dormant.assess("acct-1", now);
// -> { status: "active", limitStage: "standard", dailyOutboundLimit: 10000, ... }
```

A respondent bank must declare every nested downstream clearer;
undeclared clearing blocks onboarding, and deeper nesting needs EDD
evidence before approval:

```ts
import { CorrespondentBankingRegistry } from "kyc-verification-engine";

const correspondent = new CorrespondentBankingRegistry({
  countryRiskTable: {
    version: "cb-2026-01",
    tiers: { DE: "standard", PA: "high", KP: "prohibited" },
  },
});
const questionnaire = {
  amlPolicyAttested: true,
  sanctionsScreeningAttested: true,
  isShellBank: false,
  providesServicesToShellBanks: false,
  nestedDownstreamClearing: true,
  kycOnNestedCustomersAttested: true,
};
correspondent.onboard({
  relationshipId: "rel-1",
  respondentInstitutionId: "bank-de-1",
  respondentJurisdiction: "DE",
  respondentLicenseDeclared: true,
  questionnaire,
  declaredNested: [
    { institutionId: "down-1", jurisdiction: "DE", depth: 1, licenseDeclared: true },
    { institutionId: "down-2", jurisdiction: "DE", depth: 2, licenseDeclared: true },
  ],
  observedClearingInstitutionIds: ["down-1", "down-2"],
}, now);
// -> { status: "edd_required", score: 25,
//      reasonCodes: ["EDD_EVIDENCE_PENDING", "NESTING_DEPTH_EDD"], ... }
correspondent.onboard({
  relationshipId: "rel-2",
  respondentInstitutionId: "bank-de-2",
  respondentJurisdiction: "DE",
  respondentLicenseDeclared: true,
  questionnaire: { ...questionnaire, nestedDownstreamClearing: false },
  observedClearingInstitutionIds: ["shadow-1"],
}, now);
// -> { status: "blocked", reasonCodes: ["UNDISCLOSED_NESTING"],
//      undisclosedNestedInstitutionIds: ["shadow-1"], ... }
```


Invoice, shipment, and payment records that disagree are named flag
by flag, and stacked flags block payment until a reviewer disposes:

```ts
import { TradeFinanceMonitor } from "kyc-verification-engine";

const trade = new TradeFinanceMonitor();
trade.assess({
  tradeId: "trade-1",
  buyerId: "buyer-1",
  sellerId: "seller-1",
  invoice: {
    invoiceNumber: "INV-100", currency: "USD", quantity: 100,
    unitPriceMinor: 1500, referenceUnitPriceMinor: 1000,
  },
  shipment: null,
  payment: {
    paymentId: "pay-1", payerId: "third-party",
    amountMinor: 150_000, currency: "USD",
  },
});
// -> { decision: "block_payment", score: 95,
//      reasonCodes: ["OVER_INVOICING", "PHANTOM_SHIPMENT",
//                    "THIRD_PARTY_PAYMENT"], ... }
trade.authorizePayment("trade-1");
// -> { decision: "block", reasonCodes: [ ...same flags ] }
trade.dispose("trade-1", {
  action: "release", reviewerId: "rev-1",
  reason: "bill of lading verified",
});
trade.authorizePayment("trade-1");
// -> { decision: "allow", reasonCodes: ["MANUAL_RELEASE"] }
```

## Honest boundaries

- Synthetic-identity history signals (credit-file age, address and
  phone history depth, email-domain age) are **caller-supplied sample
  fields** — no credit bureau, identity database, or document registry
  is queried, and the thresholds and flag points are sample policy,
  not a validated fraud model. A flag is a reason to verify harder,
  not a finding that an identity is synthetic. State is in-memory.

- Trade-finance reference prices, deviation thresholds, tolerances,
  and flag points are **caller-supplied sample policy**. No customs
  database, price index, carrier, or bank record is checked — invoice,
  shipment, and payment records come from the caller, quantities are
  integer units, and a flag is a reason to review, not a finding of
  laundering. State is in-memory.

- Correspondent-banking questionnaire fields are **sample policy** in
  the spirit of industry due-diligence questionnaires, not the
  Wolfsberg CBDDQ text. Licence and jurisdiction signals are caller
  declarations — no regulator register is checked and no payment
  traffic is observed; observed clearing institutions are supplied by
  the caller. Nesting points, depth thresholds, and review periods
  are caller-configurable sample policy, and state is in-memory.

- Dormancy thresholds, reactivation SLAs, and staged limits are
  **caller-configurable sample policy**, not any regulator's definition
  of a dormant account. Refresh KYC and re-screening are performed by
  the caller's existing flows; the registry records outcomes and
  enforces the gate, and its state is in-memory.

- Travel Rule blocked addresses, exposure signals, VASP capability, and
  sunrise jurisdictions are **caller-supplied sample data** — no
  sanctions list, chain-analytics feed, or VASP directory is bundled,
  nothing is transmitted to a counterparty VASP, and amounts compare in
  the policy currency only (other currencies fail closed rather than
  inventing an FX rate). Address matching is case-insensitive sample
  matching, not chain address validation, and unhosted ownership proofs
  are checked by a caller-injected verifier, not bundled cryptography.

- TIN format validation is a **sample shape rule**, not any
  jurisdiction's official TIN algorithm, and the no-TIN reason codes
  are sample labels, not CRS/FATCA form text. Indicia jurisdictions
  are caller-supplied (no dialing-code mapping, no address reading),
  and nothing is filed with any tax authority — "reportable" is a
  computed list for the operator's own reporting pipeline.

- Who counts as a PEP, which relationships count, the strength
  grades, and the cooling-off length are **caller-declared sample
  policy**, not any jurisdiction's PEP definition. Relationships are
  taken as declared — the graph verifies no family or business tie
  itself — and screening runs over the caller's watchlist.

- Concentration caps, the warning threshold, and the review-sampling
  fraction are **caller-declared sample policy**, not regulatory
  concentration requirements. The ledger counts segment attributes
  the caller supplies in-process; it verifies no customer's country,
  industry, or risk band itself, and an imported seed book is taken
  as given.
- Customer-exit notice periods, restrictions, and retention length are
  **caller sample policy**, not regulatory text, and the registry
  closes no real account: it records and guards the decision so the
  operator's account system acts only on a closure that passed every
  guard. Guard counts (open cases, funds in transit, disputes) are
  caller-supplied snapshots.
- Step-up challenge mapping, attempt limits, and TTL are **caller
  sample policy**, and the verifier is caller-supplied: this repo
  performs no biometrics, sends no SMS/email codes, and re-reads no
  documents. A step-up is exactly as strong as the verifier wired
  behind it.
- Model validation runs on **caller-supplied labels**; this repo ships
  no real fraud outcomes. PSI band cut-offs (0.1 / 0.25) are the common
  industry rule of thumb, not a regulatory requirement.

- The bundled watchlist is **illustrative sample data**, not a real
  sanctions or PEP list. Production screening requires a licensed list feed
  (e.g. OFAC/UN/EU consolidated lists) loaded through `Watchlist.load`.
- The liveness module is the **protocol/interface layer only**. It does no
  face detection or anti-spoofing analysis; biometric verdicts and
  per-action confidences come from the provider SDK behind the interface.
- MRZ check digits prove the printed data is internally consistent, not
  that the physical document is genuine; chip (eMRTD) authentication and
  document-forensics checks are out of scope.
- Ongoing monitoring re-screens against **local, versioned sample
  lists**; it is the diffing / delta re-screening / case-reopening
  machinery, not a real sanctions-list subscription feed. Delta
  equivalence assumes each case's recorded hits came from the previous
  list version at the same threshold; a stale record falls back to a
  full screen for that case.
- Duplicate detection is hash equality over document fingerprints plus
  rule-based name normalization, not biometric deduplication; the index
  is in-memory and bounded (retention + max entries), so a restart
  forgets prior applications unless the caller persists fingerprints.
- Risk weights and band thresholds are a transparent, testable starting
  point, not a regulatory policy; tune them against your own labeled data.
- Expiry/age-gate checks are **MRZ text-level date validation**, not
  document-authenticity or age-estimation: they prove the printed dates
  satisfy the configured policy. The default minimum age (18), the
  90-day warning window, and any jurisdiction overrides are sample
  configuration, not a statement of any jurisdiction's actual law.
- Periodic refresh scheduling is a **caller-advanced logical clock**
  (`tickRefresh(now)`), not a real timer or cron, and the default
  36/12/6-month tiers are a sample risk-based policy, not a
  regulatory prescription; inject your own `refreshPolicy`.
- Transaction monitoring is **rule-based threshold surveillance, not
  an ML model**: velocity / structuring / dormant-burst /
  high-risk-counterparty rules over caller-supplied transaction events,
  with sample default thresholds (e.g. a $10,000 reporting threshold)
  that are configuration, not a regulatory prescription. Counterparty
  flags are taken as supplied by upstream screening; there is no
  sanctions-list lookup or payment-rail integration behind them, and
  window aggregates only sum same-currency, same-direction
  transactions held in memory.
- Adverse-media screening is the **interface and scoring layer only**:
  entries are injected by the caller and the bundled
  `SAMPLE_ADVERSE_MEDIA` entries are synthetic. There is no real media
  database behind it; production use requires a licensed adverse-media
  feed, and name matching alone cannot prove a media subject is the
  applicant (that is what manual review is for). Source-of-funds checks
  compare **declared** amounts against **declared** income; they do not
  verify either figure against bank or tax records, and the 5x
  plausibility multiple is sample policy.
- Proof-of-address checks validate **structured fields extracted from
  the document** (type, issue date, holder name, country). They do not
  authenticate the document: no OCR, issuer verification, or forgery
  detection sits behind them, and the default 90-day window and accepted
  types are sample policy, not any jurisdiction's actual rule. The
  street address is presence-checked only and never written to the
  audit log.
- The shared-device signal is **hash equality over an opaque
  caller-supplied fingerprint**, not device fingerprinting itself: no
  canvas/WebGL/font collection, bot detection, or emulator detection
  sits behind it, and a shared device is a risk signal, never proof of
  fraud (households, workplaces, and carrier-grade NAT share devices
  legitimately). The index is in-memory and bounded like the duplicate
  index.
- A false-positive clearance is an **operations disposition record,
  not a watchlist modification**: it asserts only that a named
  reviewer judged this person not to be this entry, under the entry
  content fingerprinted at clearance time. The registry is in-memory
  like the duplicate/device indexes, expiry is enforced lazily at the
  next screening of that person (an unchanged entry in a delta
  re-screen is not re-screened, so expiry bites at the next full
  verification or changed-entry delta), and KYB director/UBO name
  screening carries no person key, so clearances do not apply there.
  The 180-day default lifetime is sample policy.
- The SAR evidence bundle is an **evidence-assembly layer, not a
  regulatory filing channel**: no goAML/FinCEN schema and no
  submission transport. Its SHA-256 seal proves the bundle was not
  altered after export; it is not a signature and does not
  authenticate the caller-supplied exporter identity. Screening hit
  evidence reflects the entry as it stands on the current list
  (the screened-under version is recorded alongside), and alert
  evidence is the most recent firing's, as stored by transaction
  monitoring.
- Perpetual-KYC triggers are **caller-injected events**: there is no
  external subscription behind them (no media feed, registry, or
  device-intelligence stream), the registry is in-memory, and the
  default scope/severity/SLA table is sample policy. A trigger
  asserts only that the caller observed a material change and
  pointed at its evidence reference.
- The country-risk table is **caller-injected sample policy**: no
  FATF list, sanctions list, or country data ships with the engine,
  and the demo/test tier assignments are fictional. Which countries
  sit in which tier is the operator's compliance decision, versioned
  by the operator; codes compare as normalized strings, so the table
  must use the same code system the signals arrive in (MRZ
  nationality/issuing state are alpha-3).
- Maker-checker identities are **caller-supplied reviewer strings**;
  there is no user directory, authentication, or role system behind
  them, so segregation of duties is only as strong as the identity
  strings the calling system passes in. The default medium/high-band
  dual control and 72-hour proposal TTL are sample policy.
- Data retention is an **in-memory registry over caller-registered
  records only**: it does not reach into the case store, other
  databases, or backups, and the engine does not copy applicant PII
  into it. The sample periods (1825/1825/2555/1825 days) and the
  demo schedule are illustrative policy, **not legal advice**; the
  operator's counsel owns the real schedule and the anchor choice
  (relationship end vs record creation). The tombstone content hash
  is a commitment to the erased content, not anonymization — treat
  tombstones as pseudonymous data.
- Consent management is an **in-memory registry that records and
  gates**; it does not send privacy notices or reach into the systems
  that actually process data, so entry points must call
  `requirePurpose` for the gate to bite. The purpose-to-basis
  assignment, notice versions, and validity windows are caller
  sample policy, **not legal advice**. Person keys are stored as
  unsalted SHA-256 hashes — pseudonymous, not anonymous; a caller
  with guessable keys should pass a pre-hashed opaque key.
- Adverse-action templates, headlines, `maxReasons`, and the appeal
  window are **caller sample policy, not regulator-prescribed
  wording and not legal advice**; the registry renders and records
  but does not deliver the notice to the customer, and appeal
  outcomes are supplied by a named reviewer, not decided by the
  engine.
- KYB registry data (registration number, incorporation date, directors,
  shareholding table) is **caller-declared sample data**. The
  registration-number check is a format rule, not a lookup against any
  real company registry, and ownership percentages are taken as declared;
  production KYB requires a registry/beneficial-ownership data provider
  behind the same interface.

## Tests

456 behavior tests cover MRZ/ID check-digit verification and tamper
detection, duplicate-document / duplicate-person / velocity signals
(including threshold-exact and window-edge cases, legitimate-reapplication
resolution, and no-plaintext-fingerprint storage), watchlist version
diffing and delta re-screening (full-screen equivalence, case reopening,
version-keyed webhook idempotency, cleared-hit non-auto-restore and
reviewer-confirmed restoration), screening
hits/aliases/transliteration, risk-band boundaries,
document-expiry and age-gate eligibility (exact-birthday and leap-day
boundaries, jurisdiction overrides with unknown-jurisdiction
fail-closed naming, expiry-date-inclusive validity and warning-window
edges, impossible-date rejection, refresh-due capping by document
expiry, engine routing for underage/expired/unknown-jurisdiction
applicants), state-machine legality, review-queue SLA behavior, audit-chain tamper
detection and replay, webhook signing/idempotency, liveness protocol
verdicts, KYB beneficial-ownership aggregation (exactly-25% UBO
identification, direct + indirect path summing, fail-closed ownership
tables, director/UBO screening, UBO individual-case linkage blocking
approval, company-age and registration-number signals, reason-code
increment recomputation), periodic re-KYC refresh (per-band validity
tiers and policy validation, due-instant-exact ticking, refresh-due
webhook idempotency, named stale verdicts and the throwing gate,
refresh renewal without self-duplicate signals, risk-escalation
routing to manual review including high-risk refreshes, KYB refresh
with stale-UBO blocking and fail-closed malformed submissions,
watchlist hits landing while refresh is due, and monitoring-restore
window preservation), transaction monitoring (velocity count/amount
threshold-exact and window-edge cases, structuring band edges and
aggregate-exact non-firing with integer minor-unit aggregation,
dormant-burst gap/amount boundaries and first-activity non-firing,
high-risk counterparty categories, alert dedupe merging and
post-window reopening, both disposition paths with reason-code audit
and no validity granted on clear, disposition-rate / mean-disposition
reporting, fail-closed malformed transactions and policy), adverse-media screening and source-of-funds checks (category x severity
point recomputation, aggregate cap, alias matching, fail-closed feed
validation, exactly-5x income-multiple boundary, windfall exemption,
unverifiable and malformed declarations, reason codes in risk / webhook /
case / audit, zero increment when clean), proof-of-address verification
(exactly-90-day recency boundary and one-day-older expiry, jurisdiction
recency and accepted-type overrides, holder-name mismatch with
diacritic/word-order variants passing, country mismatch, unknown and
unaccepted document types failing closed, future/impossible issue
dates, stacked-defect point recomputation, policy validation, verdict
in outcome / case / audit / webhook with the street address never
audited, null verdict when no proof is supplied), maker-checker
four-eyes review (segregation-of-duties refusal including identity
variants, checker send-back and re-proposal, maker-only withdrawal,
one-live-proposal rule, TTL expiry-instant boundary, direct-decision
gate for medium/high/unknown bands with low-band single-reviewer path,
narrowed approvals-only policy, fail-closed policy/identity/reason
validation, checker-queue ordering and outcome/latency reporting,
REVIEW_REQUIRED cases, engine integration), shared-device fingerprint
linkage (first-other-identity below review band, same-person reuse
never firing, distinct-identity point scaling and cap,
rejected-identity linkage routing, device-velocity threshold and
window edges, supplied-but-unusable fingerprint failing closed without
becoming a shared bucket, household resolution suppressing only
SHARED_DEVICE, retention pruning, hash-prefix-only snapshot/audit/report,
null verdict when no fingerprint is supplied), screening
false-positive clearance (scoped suppression named in the outcome and
excluded from scoring, same-name different-person and new-entry hits
still scoring, entry-content change voiding the clearance, expiry
instant already void with one-time audit, clearance report counts,
fail-closed clearing of hits the case does not carry, changed-entry
re-screen reopening vs unchanged-entry non-reopening, stale-record
full re-screen suppression), perpetual-KYC event-driven review
triggers (targeted vs full scope routing, same-type merge without
SLA extension, event-id duplicate refusal including after
restoration, disposition restore vs periodic-expired and
full-scope-non-waiver paths, escalation, refresh superseding
full-scope but not targeted reviews, SLA-overdue boundary and
report counts, next-review-due taking the earlier deadline,
fail-closed unknown types/events/unapproved cases), country/
jurisdiction risk scoring (pinned per-role tier weights, same-country
single-charge dedupe, cap allocation with prohibited charged first,
unknown and malformed countries failing closed to manual review,
prohibited hard rejection on onboarding and at refresh, table version
in outcome / case / audit / webhook, null verdict with no table
configured), CDD tiering and the EDD evidence gate (exact score
boundaries, hard-signal escalation, simplified proof-of-address
exemption, gate parking and evidence-driven resume, four-eyes
non-override, audit/webhook/bundle carriage), data retention and
erasure (per-class schedule resolution with malformed-table
fail-closed, exact-expiry boundary, in-window erasure refusal named
`AML_RETENTION_ACTIVE` with expiry date, legal-hold freeze of expired
records in the disposition report and erasure path, hold release,
post-erasure PII zeroing with named fields, PII-free hash tombstone,
audit chain still verifying after erasure, repeat-erasure
idempotence, engine audit-chain integration), consent management
(no-record gate denial named `CONSENT_REQUIRED` for screening and
monitoring, legal-obligation basis carriage, withdrawal stopping
optional purposes while AML purposes continue on the receipt,
withdrawal retaining history, recapture superseding, notice-version
staleness with legal-obligation recapture flag, exact-expiry
boundary, report recount by purpose/version/bucket, raw person key
absent from records/report/audit, malformed policy and record
fail-closed), adverse-action notices and appeals (reason ranking /
merge / truncation, internal signal detail absent from notice /
rendering / audit, approve refused by name, exact appeal-deadline
boundary, APPEAL_OPEN freezing automatic closure, uphold/overturn
case write-back with validity preserved, seal recomputation and
byte-identical reissue, customer text absent from the SAR bundle,
malformed policy/input fail-closed), step-up verification
orchestration (signal-family challenge selection with priority,
low/high/non-remediable refusal by name, one-open-challenge rule,
attempt exhaustion named `STEP_UP_EXHAUSTED` routing to manual
review with the `step_up_failed` notice composed from target codes,
pass on the last attempt, exact-expiry boundary and sweep,
verifier-exception fail-closed with answer/error absent from audit,
pass write-back removing target points and resuming review without
auto-approval, report pass rate), customer-exit orchestration (sanctions immediate freeze and
zero-grace policy refusal, four-eyes/self-approval refusal, exact
notice-expiry boundary, EXIT_BLOCKED naming open cases / funds in
transit / disputes with retry-after-clearing, erasure refused inside
retention and queued at exact expiry, sweep idempotence, frozen
non-cancellable, audit chain without customer identifiers), portfolio
concentration limits (count and share caps with exact-boundary
admission, pure check with hand-computed headroom, tightest-segment
naming, malformed-declaration fail-closed, warning/trend/sampling
report, non-retroactive limit tightening, withdrawal freeing
headroom), risk-model validation
(backtest label exclusion, threshold simulation deltas, PSI drift
with empty-bin smoothing, weight sensitivity), PEP family and close associates
(spouse/child EDD inheritance with the evidence gate, exactly-at-
threshold gating vs monitoring below it, weakest-link multi-hop
strength with cycle-safe rerouting, screen-all chain naming,
cooling-off exact-expiry downgrade review with named clearance and
second-link retention, malformed-declaration fail-closed), FATCA/CRS
tax-residency self-certification (multi-jurisdiction declaration with
no-TIN reasons, indicia conflicts named `TAX_INDICIA_CONFLICT` routing
to cure with uncured jurisdictions staying reportable, reviewer cure
and no-open-conflict refusal, cure-deadline exact boundary,
change-in-circumstances recertification and supersession, reportable
home-exclusion/reportable-list hand computation, malformed-declaration
fail-closed, audit without TIN values, AML-retention erasure refusal
and post-window erasure, consent gate), FATF Travel Rule gating with
wallet screening (exact-threshold trigger, named missing fields,
blocked/direct-sanctioned rejection at any amount, indirect exposure
hop distance and score decay, sunrise/incapable/unknown counterparty
holds, unhosted ownership challenge expiry/attempts/validity lapse,
transfer-id idempotency and changed-facts refusal, currency fail-closed,
audit without party names or raw addresses), dormant-account reactivation (exact dormancy boundary,
non-qualifying activity never resetting the clock, first-attempt
review opening and outbound block, staged-limit ladder with exact
limit admission, screening-hit escalation with no staged limit,
expired-document renewal requirement, perpetual-KYC trigger
composition, SLA overdue naming, audit without raw account ids),
correspondent-banking due diligence (undisclosed-nesting block with
named institutions, questionnaire missing-field naming, shell-bank
rejection, nesting-declaration inconsistency, exact EDD depth and
score boundaries with evidence completion, depth-maximum block,
jurisdiction composition with unknown fail-closed and prohibited
rejection, review-overdue new-business restriction and periodic
review reset, idempotent re-onboarding, hashed audit), trade-based
money-laundering screening (exact price-deviation boundary,
phantom shipment, third-party payment, duplicate invoice reuse with
idempotent re-assessment, document mismatches, currency mismatch
without invented FX, flag stacking with merged monitoring signals,
reviewer release and confirm-suspicious dispositions, malformed
fail-closed, hashed audit), and
synthetic-identity consistency screening (exact issuance-age,
name-similarity, thin-file, and history-depth boundaries, missing
signals named, flag stacking with merged duplicate/device signals,
step-up hold and block with reviewer release and confirm-synthetic
dispositions, idempotent re-assessment, malformed fail-closed, hashed
audit), mule-account pass-through detection (FIFO dwell matching with
exact pass-through/profile/account-age boundaries, cash-out window,
near-threshold inbound cluster, fan-in/fan-out, round-amount pattern,
missing signals named, mixed-currency fail-closed, review hold and
outbound block with reviewer release and confirm-mule dispositions,
idempotent re-assessment, hashed audit), and
full engine flows
(approve / review / reject).

MIT
