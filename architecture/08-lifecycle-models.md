# SECTION 08 — LIFECYCLE MODELS

> State machines (§07) define **legal transitions**. Lifecycle models define the **end-to-end journey** of an object: phases, owners, durations, retention, dependencies on other lifecycles, and the controls applied in each phase.

---

## 08.0 Universal Lifecycle Phases

```
 PLAN → CREATE → VERIFY → ACTIVATE → OPERATE → CHANGE → SUSPEND/RESTORE → RETIRE → RETAIN → DISPOSE
```

| Phase | Universal Controls |
|---|---|
| PLAN | Type registered; schema & policy available; DPIA where personal data. |
| CREATE | Authority to create; minimal data; provenance recorded. |
| VERIFY | Verification proportional to assurance target. |
| ACTIVATE | Guards satisfied; accountable party (non-human); evidence. |
| OPERATE | Continuous evaluation; telemetry; periodic recertification. |
| CHANGE | Versioned; approval where governed; cascade analysis. |
| SUSPEND/RESTORE | Reasoned; reversible; propagated. |
| RETIRE | Revocation cascade; dependents resolved; notification. |
| RETAIN | Retention schedule by jurisdiction × data category; legal hold override. |
| DISPOSE | Crypto-shred / delete / anonymize; disposal evidence. |

Each object lifecycle below lists: **Phases (with state mapping), Owner, Typical Duration, Recertification, Retention & Disposal, Cross-Lifecycle Dependencies.**

---

## 08.1 Human Principal (Customer / Consumer)

| Phase | States | Activities |
|---|---|---|
| Create | PENDING | Self/assisted registration; identifier capture; consent; bot defense. |
| Verify | PENDING | Identifier verification; optional proofing to IAL target. |
| Activate | ACTIVE | Birthright entitlements; welcome; authenticator enrollment (passkey preferred). |
| Operate | ACTIVE ⇄ LOCKED/SUSPENDED | Sessions; profile management; consent preferences; trust evolution; KYC refresh for regulated. |
| Change | ACTIVE | Identifier changes (step-up), attribute updates, persona additions, household changes. |
| Retire | DEACTIVATED | Account closure request or inactivity policy (with notice). |
| Retain | ARCHIVED | Retain minimal records per law (e.g., financial records). |
| Dispose | TOMBSTONED → PURGED | Crypto-shred personal data; keep tombstone UID. |

- **Owner:** IDN. **Typical duration:** years–decades. **Recertification:** inactivity check annually; regulated KYC refresh per risk tier (e.g., high 1y, medium 3y, low 5y — profile parameters).
- **Dependencies:** Consent lifecycle (08.12), Authenticator (08.3), Session (08.4), Account (08.2), Succession/Inheritance (08.24) on death.

## 08.2 Human Principal (Workforce) — Joiner / Mover / Leaver

| Phase | Trigger | Activities | SLA |
|---|---|---|---|
| Pre-hire | HR record created | Pre-hire identity (PENDING), limited onboarding portal access | — |
| Joiner | Start date | ACTIVE; birthright roles; device provisioning; authenticator bootstrap (in-person or verified remote) | Day 0 ready |
| Mover | Org/job change | Recompute birthright; flag non-birthright access for re-approval; micro-certification | ≤ 24 h |
| Leave of absence | HR status | SUSPENDED; sessions revoked; keys suspended | ≤ 1 h |
| Leaver | Termination | DEACTIVATED; cascade revocation of grants, keys, sessions, physical credentials, delegated mandates; agent accountability transfer | ≤ 15 min (involuntary: immediate) |
| Rehire | HR rehire | Reactivate (birthright only) | Day 0 |
| Retain/Dispose | Post-employment retention schedule | Archive then tombstone | Jurisdictional |

Dependency: on Leaver, every non-human principal for which this person is the **sole** accountable party triggers CON coverage gap → successor assignment workflow before grace expiry (LAW 6).

## 08.3 Authenticator

Enroll (attested) → Active → periodic hygiene (unused > N days → prompt removal) → Rotate/Replace (method deprecation campaign) → Revoke → Purge verifier material after retention. Recovery dependency: Principal must retain ≥1 recovery path at all times; enrollment flows enforce this.

## 08.4 Session

Issue → Bind → Continuous evaluation → Refresh (rotation) → Step-up as needed → Terminate (logout/revoke/expire) → Evidence retained (session metadata) per security log retention (default 1 year, profile-overridable). Session content (tokens) never retained.

## 08.5 Organization (Tenant / Legal Entity)

| Phase | Activities |
|---|---|
| Create | KYB; tenant root of authority; ≥2 root admins; sovereign domain selection; isolation tier. |
| Configure | Scope hierarchy; industry profile; policies; federation; branding/locale. |
| Operate | Delegated admin; IGA; compliance posture; periodic KYB refresh. |
| Change | Mergers/acquisitions (scope moves with authority re-anchoring); divestiture (scope split with data export). |
| Suspend | Non-payment/legal/abuse: decision plane returns DENY for tenant resources except data-export and admin-recovery paths. |
| Close | Export window (default 90 days), then CLOSED. |
| Dispose | Purge per retention; evidence retained per law; tenant keys destroyed (crypto-shred). |

## 08.6 Household

Form (head creates) → Invite members (relationship proposals) → Active (shared entitlements; location policy) → Member changes (add/remove; minors age-out) → Transfer (head change; profile transfer to new account) → Dissolve (entitlement sharing ends; profiles optionally transferred to members' own accounts).

## 08.7 Authority Grant / Role Assignment / Entitlement

Request → (SoD check) → Approve → Activate → Use → Certify periodically (risk-based: privileged quarterly, standard semi-annual/annual) → Expire/Revoke → Retain grant record indefinitely as governance evidence (references only). Dependency: grantor lifecycle — grantor deactivation orphans grants unless they were issued under organizational authority (chain anchored at tenant root, not the individual), which is the **recommended pattern** to avoid mass orphaning.

## 08.8 Delegation / Mandate

Offer → Accept → Active → Exercise (each exercise evidenced) → Checkpoints → Exhaust/Expire/Revoke/Terminate-by-event. Mandatory periodic re-confirmation for long-lived mandates (default 90 days) by the delegator.

## 08.9 Role

Define (draft) → Review (owner, security) → Activate (versioned) → Mine & refine (role analytics) → Deprecate (migration plan to successor role) → Retire. Each role has an owner; owner departure triggers ownership transfer workflow.

## 08.10 Policy

Author → Validate (lint, static analysis, tests) → Simulate (historical replay; impact report) → Review & approve (SoD) → Shadow → Enforce → Monitor (hit rates, deny spikes) → Revise (new version) → Deprecate → Retire. Retention: all versions retained for evidence-retention duration (decisions cite them).

## 08.11 Trust Score

Seed (initial evidence from registration/proofing) → Accumulate (signals) → Decay (per dimension half-life) → Reinforce (fresh positive signals) → Revoke (compromise) → Expire (no signals within max age ⇒ confidence → 0). Scores retained as time series for explainability (default 13 months), aggregated thereafter.

## 08.12 Consent

Notice (template version, localized) → Capture → Receipt → Enforce → Review (subject preference center) → Renew/Re-consent (purpose change, expiry, or jurisdiction requirement) → Withdraw → Propagate → Retain proof of consent and withdrawal for limitation period → Dispose.

## 08.13 Personal Data (per data element)

Collect (purpose + basis tagged) → Use (purpose-checked at decision) → Share (transfer mechanism) → Retain (schedule) → Expire → Dispose (delete/anonymize; verified) or Hold (legal hold). DSR overlays: access/port/rectify/erase/restrict at any phase.

## 08.14 Device

| Phase | States | Activities | Owner |
|---|---|---|---|
| Manufacture | MANUFACTURED | Birth identity, endorsement imported from manufacturer registry | Manufacturer/DEV |
| Supply chain | MANUFACTURED | Ownership vouchers through distributor chain | DEV |
| Enroll | ENROLLED | Owner claim; tenant binding | Owner |
| Provision | PROVISIONED | Operational creds; config; network | IOT |
| Operate | ACTIVE | Posture, attestation, OTA, commands | IOT |
| Maintain | ACTIVE/QUARANTINED | Patching, re-attestation, remediation | Custodian |
| Transfer | TRANSFER_PENDING | Ownership change; credential rotation; data wipe of previous owner's data | Owners |
| Decommission | DECOMMISSIONING → DECOMMISSIONED | Wipe attestation; revoke creds; release ownership | Owner |
| Retire | RETIRED | Identity remains reserved (never reused) | DEV |

## 08.15 Firmware Release & OTA

Build (reproducible) → Sign (vendor key, quorum) → Provenance attestation & SBOM → Vulnerability scan → Register release → Approve (SoD) → Staged rollout with health gates → Monitor → Complete/Rollback → Deprecate old versions (minimum rollback version raised to block downgrade attacks).

## 08.16 Physical Space & Portal

Commission (site model, life-safety profile, controllers enrolled) → Configure (zones, schedules, policies) → Operate (normal/elevated/lockdown modes) → Maintain (battery, firmware, tamper checks) → Reconfigure (renovation: zone model versioned) → Decommission (controllers wiped, keys for portal revoked).

## 08.17 Digital Key

Issue (from grant) → Deliver (to holder device wallet) → Bind (holder key proof) → Use (each use evidenced, offline uses uploaded on sync) → Share (attenuated child keys) → Suspend/Revoke (cascade) → Expire → Purge credential material; retain usage evidence.

## 08.18 Visitor

Invite → Pre-register (identity capture proportional to site security level) → Screen (watchlist, if lawful) → Approve (host) → Issue temporary credential → Check-in → On-site (escort obligations) → Check-out → Credential auto-revoked → Visitor data retained per site policy (default short, e.g., 30–90 days) → Dispose.

## 08.19 Vehicle

Manufacture identity → Sale/registration (owner binding; regulatory registration link) → Owner key pairing → Driver authorizations & shared keys → Fleet assignment (if fleet) → Service mode access (time-boxed technician key) → Ownership transfer (all keys revoked; owner data wiped; new pairing) → End of life (keys revoked; identity retired).

## 08.20 Robot

Commission (identity, safety certification, safety envelope) → Assign operators → Assign workcells → Mission authorizations → Operate (telemetry signed) → Maintenance (maintenance authority; safety re-validation) → Incident (e-stop, evidence capture, investigation) → Decommission.

## 08.21 Drone

Register (aviation jurisdiction registration linkage; remote ID) → Operator/pilot certification verification → Mission request → Airspace authorization → Flight (telemetry, geofence enforcement) → Post-flight log sealing → Maintenance → Decommission.

## 08.22 AI Agent

| Phase | Activities |
|---|---|
| Design | AgentClass definition; declared capabilities; max autonomy; liability profile; safety evaluations. |
| Certify | Agent Governance Board review (class); conformance tests; red-team results. |
| Instantiate | AgentInstance; deployer as accountable party; model binding attested. |
| Mandate | Mandates from principals; tool grants; spend limits; checkpoints. |
| Operate | Runs; per-action decisions; behavioral monitoring; drift detection. |
| Adapt | Model updates → re-attestation; mandate re-validation; autonomy re-approval if capability changed. |
| Restrict | On drift/incident: autonomy reduced; human review. |
| Terminate | Kill path; mandates and tool grants revoked; memory scopes disposed per retention. |
| Retain | AgentRun evidence retained for liability period of the deployer's jurisdiction. |

## 08.23 Credentials, Keys, Certificates, Secrets

| Object | Lifecycle |
|---|---|
| CryptoKey | Generate in boundary → Activate → Use within crypto-period → Rotate → Deactivate (verify/decrypt only) → Destroy → retain metadata |
| Root/CA Key | Ceremony (quorum, evidence, video/witness where required) → Activate → Long crypto-period with hybrid PQ partner → Planned rotation with cross-signing → Destroy by ceremony |
| Certificate | Request → Validate → Issue → Log (transparency) → Use → Renew before expiry (automated) → Revoke/Expire |
| Token | Issue (short-lived) → Use → Refresh (rotation) → Expire/Revoke; never persisted in plaintext |
| Secret | Create → Lease → Rotate (automatic, after PAM check-in) → Expire → Destroy |
| Verifiable Credential | Define schema → Issue → Hold (wallet) → Present (selective disclosure) → Status update (revoked/suspended) → Expire |

## 08.24 Succession & Inheritance

```
Plan (nominees, instructions) → Maintain (annual reminder) → Life event claim
 → Verify (authoritative source / multi-party attestation) → Waiting period (contest window)
 → Confirm → Execute (authority transfer, disposition per asset) → Memorialize/Close accounts
 → Retain estate evidence per law
```

Organizational succession: Plan (critical roles, successors) → Test (continuity drills) → Trigger (departure/incapacity/dissolution/merger) → Transfer authority (re-anchoring of grants) → Verify coverage.

## 08.25 Contract

Draft → Negotiate → Verify signatory authority → Sign → Activate (derive entitlements) → Monitor obligations/SLAs → Amend → Renew/Terminate/Expire (entitlements adjusted) → Retain for limitation period.

## 08.26 Evidence

Produce (outbox) → Ingest (append, chain) → Seal (periodic Merkle root, quorum signatures) → Anchor (optional external) → Query/Prove (inclusion proofs) → Archive (cold tier within sovereignty) → Hold (if legal hold) → Dispose payloads at retention end (crypto-shred), retain seals and digests indefinitely.

## 08.27 Registry Entries

Propose → Review (steward + impacted domains) → Admit (versioned) → Use → Deprecate (notice ≥ 12 months if in use) → Retire (remains resolvable read-only).

## 08.28 Workflow Definitions

Author → Validate (static checks, compensation completeness) → Version → Deploy → Run instances (instances pinned to definition version) → Deprecate (new instances blocked; existing complete) → Retire.

## 08.29 Retention Reference Defaults

Defaults are profile parameters; jurisdictions override via JUR parameters. Minimum and maximum retention are both enforced.

| Data | Default Retention | Notes |
|---|---|---|
| Decision evidence (allow) | 1 year (sampled detail) / 7 years (digest) | Regulated profiles: per regulation |
| Decision evidence (deny, privileged, physical) | 7 years | |
| Governance evidence | Life of platform + 10 years | Seals indefinitely |
| Authentication logs | 1 year | |
| Proofing evidence (images) | Minimal: delete raw images after determination unless law requires | Keep result + digests |
| Consent proofs | Life of consent + limitation period | |
| Visitor records | 90 days | |
| Agent runs | Liability period of deployer jurisdiction (default 6 years) | |
| Video/physical sensor data | Not stored by platform; references only | |

## 08.30 Lifecycles for Remaining Objects

Lifecycle entries for every object that §08.1–08.28 does not cover. Phases map to the state machines named in §07.33.

| Object | Phases (→ states) | Owner | Review / Recertification | Retention & Disposal |
|---|---|---|---|---|
| Attribute | Assert → Verify → Use → Re-verify on staleness → Dispute/rectify → Remove | IDN | Per attribute validity in Attribute Registry | Per data category; crypto-shredded with subject |
| Persona | Create with context → Active while backing relationship lasts → Close | IDN | With backing relationship | With principal |
| Account | Open (KYC if regulated) → Operate → Restrict/Freeze as ordered → Close via export window or Memorialize → Archive | IDN | Regulated: KYC refresh by tier | Financial-record retention per JUR, then tombstone |
| Profile | Create → Restrict (child) → Lock/unlock → Transfer or remove; child age-out re-consent | IDN | Guardian review on age milestones | With account |
| RootOfAuthority | Propose → Ceremony → Active → Rotate → Succeed or Revoke | AUT | Annual succession readiness test (FF continuity) | Permanent governance evidence |
| AuthorityCeiling | Draft → Approve → Active → Supersede | TEN/AUT | Annual review by scope admin | Versions retained as governance evidence |
| AccountablePartyBinding | Propose → Accept → Active → Transfer → End | AUT | Quarterly coverage check (continuous control test) | Permanent governance evidence |
| EntitlementProduct | Define → Approve → Active → Supersede by new plan version → Retire after holders migrate | ENT | Product review per release | Versions retained for contract evidence |
| EntitlementGrant | Trial/Pending → Active → Grace → Suspend → Cancel/Expire | ENT | Renewal per term | Purchase evidence per financial retention |
| Group | Create → Active → Freeze during certification → Archive → Delete | RLN | Membership certification for groups used in grants | History retained 1 year after delete |
| TrustSignal | Ingest → Active (decaying) → Expire/Invalidate | TRS | — | Aggregated after 13 months |
| FraudAlert | Raise → Triage → Escalate/Dismiss/Auto-close | FRD | Dismissal sampling for quality | 2 years, then aggregate |
| DataAsset / ProcessingActivity | Register → Classify → Approve → Active → Re-assess on schema change → Retire | PRV | Annual privacy review | Records of processing kept while active + 3 years |
| RetentionSchedule | Draft → Legal approve → Active → Supersede on law change | PRV | On jurisdiction parameter change | Permanent (versions) |
| Regulation / ComplianceObligation / ControlTest | Draft → Approve → Scheduled (effective date) → Active → Supersede on amendment | CMP | On regulatory change; annual library review | Permanent (versions) |
| Jurisdiction / SovereignDomain | Draft → Approve → Scheduled → Active → Parameter changes as new versions | JUR/SOV | On legal change | Permanent (bi-temporal) |
| DeviceModel | Register with reference values → Active → End of support → Retire | DEV | Per firmware release | Permanent while any device of model exists |
| FirmwareRelease | Build → Sign → Verify → Approve → Release → Deprecate → Retire or Revoke | IOT | Vulnerability re-scan on new advisories | Permanent provenance records |
| Spatial node | Plan → Commission → Operate ⇄ Restrict → Decommission | PAC | Annual access policy and life-safety profile review | Spatial model versions retained |
| AccessSchedule | Draft → Approve → Active → Supersede | PAC | Annual holiday calendar refresh | Versions retained 1 year |
| Vehicle / Robot / Drone | Register → Commission → In service ⇄ Out of service / Grounded → Transfer → Retire | VEH/ROB/DRN | Registration and certification renewals per JUR | Asset record permanent; telemetry digests per retention |
| SafetyEnvelope | Draft → Safety approve → Active → Supersede after re-certification | ROB/DRN | On certification change or incident | Permanent (versions) |
| AirspaceAuthorization | Request → Authority decision → Active window → Expire/Revoke | DRN | Per mission | Per aviation record-keeping rules (JUR) |
| AgentClass | Draft → Review → Certify → Suspend/Decertify → Deprecate → Retire | AIA | Re-certification on model family change or annually | Permanent certification records |
| ToolRegistration / AutonomyProfile | Draft → Approve → Active → Supersede | AIA | On tool or autonomy change | Versions retained |
| ToolGrant | Request → Approve → Active ⇄ Suspend → Revoke/Expire | AIA | Quarterly review of grants with IRREVERSIBLE or FINANCIAL side effects | Governance evidence |
| VerifiableCredential | Issue → Active ⇄ Suspend → Revoke/Expire | FED | Per credential schema validity | Issuance record per issuer policy; status entry kept for list lifetime |
| LegalHold | Place → Active → Release | PRV/FOR | Quarterly hold review with counsel | Hold record permanent |
| ComplianceException | Request → Approve → Active → Renew/Expire/Revoke | CMP | At expiry (max 12 months) | Permanent governance evidence |
| SoDRule | Draft → Approve → Active → Supersede | GOV | Annual | Versions retained |
| ContinuityPlan / SuccessionPlan / DispositionInstruction | Draft → Approve (subject or governance) → Active → Annual reminder → Supersede | CON/SUC/INH | Annual | Permanent while subject exists, then per estate law |
| ConsentTemplate | Draft → Legal/privacy approve → Active → Supersede | CNS | On purpose or law change | Permanent (consent proofs cite versions) |
| ScopeNode | Create → Bind policies and ceilings → Move (simulated, governed) → Delete when empty | TEN | Annual hierarchy review by tenant governance | Structure history retained as governance evidence |
| RegistrationSession / ProofingCase / ScreeningCase | Start → Collect → Verify/Screen → Determine → Expire or Rescreen | REG | Proofing validity per JUR; rescreen on list updates | Raw proofing images deleted after determination; results and digests per regulated retention |
| CertificationItem | Open → Decide or Default → Close with campaign | GOV | Per campaign | Governance evidence |
| Supporting definitions (§06.13): FederationPartner, AttributeDefinition, LegalTextVariant, LifeSafetyProfile, LiabilityProfile, FraudRule, PolicyTestSuite, Promotion, ProtocolAdapter, TrustAnchor, TrustSource, ServiceIdentity, CertificateAuthority, KeySet, SovereignKeyDomain, TransferMechanism, EntitlementCatalogItem, PIA, ModelBinding, LawfulBasisRecord | Draft → Approve → Active → Supersede → Retire (§07.31) | Owner named in each object's spec | At least annually; on any change of the thing it describes | Versions retained while any active object references them |
| Supporting records (§06.13): ApprovalRecord, AttestationResult, BlobObject, EncryptedBlob, PurchaseEvidence, SimulationReport, ReferenceValueSet, ConsentReceipt | Create once → Retain → Dispose | Producing domain | — | Per the retention of the object they support; EncryptedBlob disposal by crypto-shredding |
| TrustProfile / RiskProfile | Continuously recomputed from signals and assessments | TRS / RSK | — | Time series 13 months, then aggregated |
