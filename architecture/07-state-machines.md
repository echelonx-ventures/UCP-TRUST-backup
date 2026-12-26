# SECTION 07 — STATE MACHINES

> Every stateful object changes state **only** through the transitions defined here (DM-02). Each transition: emits the named event (§18), writes an Evidence Record (LAW 5), increments `version`, and is rejected if its guard fails. Undefined transitions are illegal.

---

## 07.0 Conventions

### 07.0.1 Notation

Transition table columns: **From → To | Trigger (command/event) | Guard | Actions | Event Emitted**.

### 07.0.2 Universal Guards (implicitly ANDed into every transition)

| Code | Guard |
|---|---|
| G-AUTHZ | Actor is authorized by DEC for the transition action (`<kind>:<transition>`). |
| G-VER | Supplied `version` equals current (optimistic concurrency). |
| G-HOLD | If object under legal hold, destructive transitions (PURGE, DESTROY) are blocked. |
| G-SOV | Transition executes within the object's sovereign domain. |
| G-SOD | Where marked `[SoD]`, approver ≠ requester and ≠ author. |

### 07.0.3 Universal Constraints

- Terminal states (`PURGED`, `DESTROYED`, `RETIRED` where marked terminal) have no outgoing transitions.
- Every non-terminal state with a time bound defines a timer-driven transition (`⏱`).
- System-initiated transitions are performed by the `PRN.SYS` principal of the owning domain and evidenced as such.

---

## 07.1 Principal

```
            ┌──────────┐ activate  ┌────────┐ suspend   ┌───────────┐
 create ──► │ PENDING  ├──────────►│ ACTIVE ├──────────►│ SUSPENDED │
            └────┬─────┘           └─┬──┬───┘◄──────────┴─────┬─────┘
                 │ reject/⏱          │  │     reactivate      │
                 ▼                   │  │ lock(risk)          │ deactivate
            ┌──────────┐             │  ▼                     ▼
            │ REJECTED │             │ ┌────────┐ unlock  ┌─────────────┐
            └────┬─────┘             │ │ LOCKED ├────────►│ DEACTIVATED │
                 │                   │ └────────┘ (→ACTIVE)└──────┬──────┘
                 │      deactivate   └──────────────────────────► │ archive
                 │                                                ▼
                 │                                          ┌──────────┐
                 └─────────────────────────────────────────►│ ARCHIVED │
                                                            └────┬─────┘
                                       merge (from any non-terminal)│ tombstone
                                       ───────────► TOMBSTONED ◄────┘
                                                        │ purge (⏱ retention, ¬hold)
                                                        ▼
                                                     PURGED (terminal)
  Side state flags (orthogonal): MEMORIALIZED, DECEASED, LEGAL_HOLD, RESTRICTED_RECOVERY
```

| From → To | Trigger | Guard | Actions | Event |
|---|---|---|---|---|
| ∅ → PENDING | CreatePrincipal | Type registered; tenant active | Assign UID; attach identifiers (unverified) | identity.principal.created |
| PENDING → ACTIVE | ActivatePrincipal | Human: ≥1 verified identifier & required IAL; Non-human: ≥1 crypto identifier & ≥1 accountable party | Grant birthright entitlements (via ENT event) | identity.principal.activated |
| PENDING → REJECTED | Reject / ⏱ registration TTL | — | Schedule purge | identity.principal.rejected |
| ACTIVE → SUSPENDED | SuspendPrincipal / accountable-party-missing / fraud.case.confirmed | Reason code required | Revoke sessions; freeze grants (not revoke) | identity.principal.suspended |
| SUSPENDED → ACTIVE | ReactivatePrincipal | Suspension reason resolved; `[SoD]` if fraud-related | Unfreeze grants; force re-auth | identity.principal.reactivated |
| ACTIVE → LOCKED | risk/attempt threshold | — | Revoke sessions | identity.principal.locked |
| LOCKED → ACTIVE | Unlock (recovery or ⏱ lockout) | Recovery completed or lockout expiry | Flag RESTRICTED_RECOVERY if via recovery | identity.principal.unlocked |
| ACTIVE/SUSPENDED → DEACTIVATED | DeactivatePrincipal (leaver, closure) | No unresolved succession obligations for owned roots | Revoke all grants (cascade), revoke credentials | identity.principal.deactivated |
| DEACTIVATED → ACTIVE | Reactivate (rehire/reopen) | Within reactivation window; re-proof if IAL policy requires | Birthright only; prior grants NOT restored | identity.principal.reactivated |
| DEACTIVATED → ARCHIVED | ⏱ archive period | — | Move to cold tier | identity.principal.archived |
| any non-terminal → TOMBSTONED | MergePrincipals (as merged) / Erasure | Merge: `[SoD]`; Erasure: DSR verified, no legal hold | Alias to survivor or crypto-shred PII | identity.principal.tombstoned / .merged |
| ARCHIVED → TOMBSTONED | ⏱ retention end / erasure | ¬hold | Crypto-shred personal data | identity.principal.tombstoned |
| TOMBSTONED → PURGED | ⏱ purge | ¬hold; tombstone retention elapsed | Delete residual metadata except UID tombstone marker | identity.principal.purged |

## 07.2 Identifier

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → UNVERIFIED | AddIdentifier | Namespace registered; temporal uniqueness | identity.identifier.added |
| UNVERIFIED → PENDING | SendVerification | Rate limits | identity.identifier.verification_sent |
| PENDING → VERIFIED | VerifyIdentifier | Challenge valid & unexpired | identity.identifier.verified |
| PENDING → FAILED | ⏱ / max attempts | — | identity.identifier.verification_failed |
| FAILED → PENDING | Resend | Cool-down elapsed | identity.identifier.verification_sent |
| VERIFIED → STALE | ⏱ re-verification period / bounce / carrier recycle signal | — | identity.identifier.stale |
| STALE → VERIFIED | Reverify | — | identity.identifier.verified |
| any → REMOVED | RemoveIdentifier | Not last login identifier unless replacement exists | identity.identifier.removed |

## 07.3 Authenticator

```
ENROLLING ─verify─► ACTIVE ─suspend─► SUSPENDED ─resume─► ACTIVE
    │                 │  └─compromise─► COMPROMISED ─► REVOKED
    └─⏱/fail─► FAILED │
                      └─revoke/expire─► REVOKED ─⏱─► PURGED
```

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → ENROLLING | EnrollAuthenticator | Current session AAL ≥ policy for enrollment (prevents attacker enrolling after weak login) | authn.authenticator.enrollment_started |
| ENROLLING → ACTIVE | Complete | Attestation meets tier policy | authn.authenticator.enrolled |
| ENROLLING → FAILED | ⏱/invalid | — | authn.authenticator.enrollment_failed |
| ACTIVE → SUSPENDED | Suspend | — | authn.authenticator.suspended |
| SUSPENDED → ACTIVE | Resume | Step-up | authn.authenticator.resumed |
| ACTIVE → COMPROMISED | sign-count regression / breach signal / user report | — | authn.authenticator.compromised |
| COMPROMISED → REVOKED | auto | — | authn.authenticator.revoked |
| ACTIVE/SUSPENDED → REVOKED | Revoke / ⏱ expiry | If last authenticator: recovery path must exist | authn.authenticator.revoked |

## 07.4 AuthenticationTransaction

`INITIATED → CHALLENGED → (CHALLENGED)* → SUCCEEDED | FAILED | ABANDONED(⏱) | LOCKED`

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| INITIATED → CHALLENGED | risk-selected challenge issued | — | authn.attempt.challenged |
| CHALLENGED → CHALLENGED | partial success; step-up required | attempts < max | authn.attempt.challenged |
| CHALLENGED → SUCCEEDED | all required factors verified; AAL ≥ requested | risk decision ≠ DENY | authn.attempt.succeeded |
| CHALLENGED → FAILED | invalid response | — | authn.attempt.failed |
| FAILED → LOCKED | failures ≥ threshold (per principal & per source) | — | identity.principal.locked |
| any → ABANDONED | ⏱ | — | authn.attempt.abandoned |

## 07.5 Session

```
ACTIVE ⇄ STEP_UP_REQUIRED
ACTIVE → IDLE(⏱ idle) → ACTIVE (activity within grace) | EXPIRED
ACTIVE/STEP_UP_REQUIRED/IDLE → REVOKED (admin, user, risk, principal suspended, parent revoked)
ACTIVE → EXPIRED (⏱ absolute)
```

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → ACTIVE | IssueSession | AuthenticationTransaction SUCCEEDED | authn.session.created |
| ACTIVE → STEP_UP_REQUIRED | risk.level.changed ≥ threshold or action requires higher AAL | — | authn.session.step_up_required |
| STEP_UP_REQUIRED → ACTIVE | StepUp succeeded | AAL met | authn.session.stepped_up |
| STEP_UP_REQUIRED → REVOKED | ⏱ / failure | — | authn.session.revoked |
| ACTIVE → REVOKED | RevokeSession / continuous evaluation DENY / parent revoked | — | authn.session.revoked |
| ACTIVE → EXPIRED | ⏱ absolute | — | authn.session.expired |
| ACTIVE → ACTIVE | Refresh | binding proof valid; refresh token not replayed (rotation) | authn.session.refreshed |

Constraint: replay of a rotated refresh token transitions the **entire session family** to REVOKED (`authn.session.replay_detected`).

## 07.6 RecoveryCase

`OPENED → VERIFYING → COOLING_DOWN → COMPLETED | DENIED | CANCELLED`

| Transition | Guard |
|---|---|
| OPENED → VERIFYING | Path selected per policy & risk |
| VERIFYING → COOLING_DOWN | Verification passed; notify all registered channels |
| COOLING_DOWN → COMPLETED | ⏱ cool-down elapsed with no objection from existing channels |
| COOLING_DOWN → CANCELLED | Objection from any existing verified channel |
| VERIFYING → DENIED | Verification failed or risk R4 |

## 07.7 RegistrationSession & ProofingCase

**RegistrationSession:** `STARTED → IN_PROGRESS → (PENDING_REVIEW) → COMPLETED | REJECTED | ABANDONED(⏱)`.
**ProofingCase:**

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → COLLECTING | StartProofing | Consent for proofing processing recorded | proofing.started |
| COLLECTING → VALIDATING | SubmitEvidence (all required for target IAL) | — | proofing.evidence.submitted |
| VALIDATING → VERIFYING | Evidence validated | — | proofing.evidence.validated |
| VALIDATING → FAILED | Invalid/forged | — | proofing.evidence.failed |
| VERIFYING → MANUAL_REVIEW | Confidence in grey band | — | proofing.review.required |
| VERIFYING → DETERMINED | Verification passed | — | proofing.assurance.determined |
| MANUAL_REVIEW → DETERMINED / FAILED | Reviewer decision | `[SoD]` reviewer ≠ agent who assisted | proofing.assurance.determined / failed |
| DETERMINED → EXPIRED | ⏱ assurance validity | — | proofing.assurance.expired |

**ScreeningCase:** `SCREENING → CLEAR | POTENTIAL_HIT → (UNDER_REVIEW) → CLEARED | CONFIRMED_HIT → ESCALATED`; rescreen on list update returns CLEAR/CLEARED to SCREENING.

## 07.8 AuthorityGrant

```
PROPOSED ─approve[SoD]─► APPROVED ─activate─► ACTIVE ─suspend─► SUSPENDED
   │                         │                  │  ▲  ─resume──┘
   └─reject─► REJECTED       └─⏱─► LAPSED       │  └ reanchor (chain repaired)
                                                ├─chain_broken─► ORPHANED ─⏱─► REVOKED
                                                ├─revoke────────► REVOKED
                                                └─⏱ valid_until─► EXPIRED
```

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → PROPOSED | IssueGrant (requiring approval) | Grantor holds admin authority; attenuation valid | authority.grant.proposed |
| ∅ → ACTIVE | IssueGrant (no approval policy) | Same + chain resolvable | authority.grant.issued |
| PROPOSED → APPROVED | Approve | `[SoD]`; approval quorum met | authority.grant.approved |
| APPROVED → ACTIVE | Activate / `valid_from` reached | Chain still valid at activation | authority.grant.issued |
| ACTIVE → SUSPENDED | Grantee suspended / grantor suspended / policy | — | authority.grant.suspended |
| SUSPENDED → ACTIVE | Cause resolved | Chain valid | authority.grant.resumed |
| ACTIVE → ORPHANED | Upstream grant revoked/expired | — | authority.grant.orphaned |
| ORPHANED → ACTIVE | Reanchor | New chain valid & attenuating | authority.grant.reanchored |
| ORPHANED → REVOKED | ⏱ grace (default 0 for privileged, 24h for business continuity class) | — | authority.grant.revoked |
| ACTIVE/SUSPENDED → REVOKED | RevokeGrant | Actor has admin authority over scope | authority.grant.revoked (cascade to children → ORPHANED) |
| ACTIVE → EXPIRED | ⏱ | — | authority.grant.expired |

## 07.9 Delegation / Mandate

`OFFERED → ACCEPTED → ACTIVE ⇄ PAUSED → EXHAUSTED | REVOKED | EXPIRED | TERMINATED_BY_EVENT`

| Transition | Guard / Notes |
|---|---|
| OFFERED → ACCEPTED | Delegate accepts (if acceptance required) |
| ACCEPTED → ACTIVE | `valid_from` reached; delegator authority covers mandate |
| ACTIVE → PAUSED | Checkpoint pending / delegator pauses |
| ACTIVE → EXHAUSTED | Spend/count limits reached |
| ACTIVE → TERMINATED_BY_EVENT | `revocation_conditions` true (e.g., delegator deceased, trust < threshold) |
| any non-terminal → REVOKED | Delegator, delegator's admin, or legal authority |

## 07.10 Role and RoleAssignment

**Role:** `DRAFT → IN_REVIEW → ACTIVE → DEPRECATED → RETIRED` (ACTIVE versions immutable; edits create new DRAFT version; RETIRED requires zero active assignments or forced migration).
**RoleAssignment:**

| From → To | Guard |
|---|---|
| ∅ → PENDING_APPROVAL | Requested via IGA |
| PENDING_APPROVAL → ACTIVE | Approvals met; SoD check pass or mitigated |
| ∅ → ELIGIBLE | JIT eligibility (not active) |
| ELIGIBLE → ACTIVE | Elevation activated (time-boxed) |
| ACTIVE → ELIGIBLE | ⏱ elevation end |
| ACTIVE → UNDER_REVIEW | Certification campaign item open |
| UNDER_REVIEW → ACTIVE | Certified |
| UNDER_REVIEW → REVOKED | Rejected or no response with default REVOKE |
| ACTIVE → REVOKED / EXPIRED | Revoke / ⏱ |

## 07.11 Relationship and Household

**Relationship:** `PROPOSED → PENDING_VERIFICATION → ACTIVE → SUSPENDED ⇄ ACTIVE → ENDED`; `PROPOSED → DECLINED`. Guard for ACTIVE when type is authority-bearing: grant issued. Guardian-of relationships end automatically (⏱) at age of majority per JUR parameter unless extended by legal authority.
**Household:** `FORMING → ACTIVE → TRANSFERRING → ACTIVE → DISSOLVED`. Member add guard: `members < max_members` and location policy satisfied (if any).

## 07.12 Policy

```
DRAFT ─validate─► VALIDATED ─submit─► IN_REVIEW ─approve[SoD]─► APPROVED
  ▲                   │ fail                │ reject                 │ activate(staged)
  └──── edit ─────────┴─────────────────────┘                        ▼
                                    SHADOW (MONITOR mode) ─promote─► ACTIVE
                                                                   │   │
                                       rollback (to prior ACTIVE) ◄┘   └─► DEPRECATED ─► RETIRED
```

| From → To | Guard | Event |
|---|---|---|
| DRAFT → VALIDATED | Schema valid; static analysis no blocking findings; test suite passes | policy.validated |
| VALIDATED → IN_REVIEW | Author submits; impact simulation attached | policy.submitted |
| IN_REVIEW → APPROVED | `[SoD]` approvers ≥ quorum for layer | policy.approved |
| APPROVED → SHADOW | Activation plan includes shadow phase | policy.activated (mode=MONITOR) |
| SHADOW → ACTIVE | Shadow divergence within tolerance or explicitly accepted | policy.activated (mode=ENFORCE) |
| APPROVED → ACTIVE | Emergency path (Security Review Board) | policy.activated (emergency=true) |
| ACTIVE → DEPRECATED | Superseded by new version | policy.deprecated |
| ACTIVE → ROLLED_BACK → (prior version ACTIVE) | Rollback command | policy.rolled_back |
| DEPRECATED → RETIRED | No bindings reference it | policy.retired |

## 07.13 Consent

`REQUESTED → GRANTED → (PARTIALLY_WITHDRAWN) → WITHDRAWN | EXPIRED | SUPERSEDED`; `REQUESTED → DECLINED`.

| Transition | Guard / Action |
|---|---|
| REQUESTED → GRANTED | Capture meets jurisdiction validity rules (age, freely given, granular); receipt issued |
| GRANTED → PARTIALLY_WITHDRAWN | Some purposes withdrawn; propagate |
| GRANTED → WITHDRAWN | Full withdrawal; propagate to processors within SLA; dependent processing halted |
| GRANTED → EXPIRED | ⏱ expiry; re-consent request issued |
| GRANTED → SUPERSEDED | New template version accepted |

## 07.14 DataSubjectRequest

`RECEIVED → VERIFYING_IDENTITY → IN_PROGRESS → (EXTENDED) → FULFILLED | PARTIALLY_FULFILLED | REJECTED`. Guard on REJECTED: lawful reason code + notice to subject. ⏱ statutory deadline breach raises `privacy.dsr.deadline_breached` (compliance finding).

## 07.15 Trust Level (per subject × purpose)

States are trust levels `T0…T5`. Transitions are computed, not commanded:

| Transition | Trigger | Constraint |
|---|---|---|
| Tn → Tn+k | trust.score.computed with higher composite | Upward moves limited to +1 level per evaluation window for purposes flagged `stable_upgrade` (anti-gaming) |
| Tn → Tn−k | negative signal / decay | Downward moves unlimited and immediate |
| any → T0 | Revocation (compromise, confirmed fraud) | Immediate; propagates to sessions |

## 07.16 FraudCase

`NEW → TRIAGED → INVESTIGATING → (AWAITING_INFO) → CONFIRMED | DISMISSED | INCONCLUSIVE → CLOSED`. Confirmed → emits `fraud.case.confirmed` (consumed by IDN, TRS, RSK). Closing requires disposition and label decision.

## 07.17 Device

```
MANUFACTURED (birth identity imported)
   │ claim/enroll
   ▼
ENROLLED ─provision─► PROVISIONED ─activate(attestation ok)─► ACTIVE
                                                               │ ▲
                         posture fail ─► QUARANTINED ─remediate┘ │
                                                               │ │
                         suspend ─► SUSPENDED ─resume────────────┘
                         lost/stolen ─► LOST ─found+reattest─► ACTIVE
                         compromise ─► COMPROMISED ─► DECOMMISSIONING
ACTIVE ─transfer_ownership─► TRANSFER_PENDING ─accept─► ENROLLED (new owner; creds rotated)
ACTIVE ─decommission─► DECOMMISSIONING ─wipe attested─► DECOMMISSIONED ─⏱─► RETIRED
```

| From → To | Guard |
|---|---|
| MANUFACTURED → ENROLLED | Ownership claim proven (voucher/claim code/manufacturer transfer record) |
| ENROLLED → PROVISIONED | Operational credentials issued; config applied |
| PROVISIONED → ACTIVE | Attestation verified against reference values; accountable party bound |
| ACTIVE → QUARANTINED | Posture NON_COMPLIANT or attestation failure |
| QUARANTINED → ACTIVE | Re-attestation passes |
| ACTIVE → COMPROMISED | Confirmed compromise; all credentials revoked immediately |
| ACTIVE → TRANSFER_PENDING | Owner initiates; credentials marked for rotation |
| DECOMMISSIONING → DECOMMISSIONED | Wipe attestation received OR physical destruction evidence |

## 07.18 OTA Campaign

`DRAFT → APPROVED[SoD,≥2] → STAGED → ROLLING_OUT(wave n) ⇄ PAUSED → COMPLETED | ROLLING_BACK → ROLLED_BACK | ABORTED`. Guard for wave advance: health gates (failure rate < threshold, attestation of new firmware ≥ threshold). Safety-critical devices: install only in declared safety window.

## 07.19 DigitalKey

`ISSUED → DELIVERED → ACTIVE ⇄ SUSPENDED → REVOKED | EXPIRED | EXHAUSTED(max_uses)`; `ISSUED/DELIVERED → DECLINED`. Revocation of a key transitions all descendant shares to REVOKED. Guard on ACTIVE: holder device binding proof completed.

## 07.20 Portal (Door) Operational State

```
SECURED ──valid credential──► UNLOCKED(⏱ dwell) ──► OPEN ──closed──► SECURED
   │                                                  │ ⏱ held_open threshold
   │ forced (no auth)                                 ▼
   ▼                                              HELD_OPEN_ALARM ──closed──► SECURED
FORCED_ALARM ──ack+closed──► SECURED
Mode overlays (from ThreatLevelState): NORMAL | LOCKDOWN (only EMERGENCY authority unlocks)
| EVACUATION (egress free; ingress restricted) | FREE_ACCESS (scheduled) | MAINTENANCE
```

LAW 13 guard: in any mode, `egress_mode = FREE_EGRESS` portals on egress paths unlock mechanically/automatically per life-safety profile; no transition may block egress.

## 07.21 ThreatLevelState

`NORMAL ⇄ ELEVATED ⇄ HIGH → LOCKDOWN → (ALL_CLEAR) → NORMAL`; `any → EVACUATION → ALL_CLEAR → NORMAL`. Guard: declarer holds EMERGENCY authority for scope; LOCKDOWN/EVACUATION propagate to all controllers in scope with priority messaging; ALL_CLEAR requires a second authorized principal `[SoD]` except where the life-safety profile says otherwise.

## 07.22 Visit

`INVITED → PRE_REGISTERED → (SCREENING) → APPROVED → CHECKED_IN → ON_SITE → CHECKED_OUT`; `→ DENIED`, `→ NO_SHOW(⏱)`, `ON_SITE → OVERSTAY(⏱) → CHECKED_OUT`. Visitor credential is valid only in CHECKED_IN/ON_SITE.

## 07.23 DriverAuthorization / MissionAuthorization (Robots, Drones)

**DriverAuthorization:** `REQUESTED → LICENSE_VERIFIED → ACTIVE ⇄ SUSPENDED → REVOKED | EXPIRED`.
**MissionAuthorization:**

| From → To | Guard |
|---|---|
| ∅ → REQUESTED | Operator holds authority for asset |
| REQUESTED → PRE_CHECKED | Asset posture ACTIVE; operator certifications valid; safety envelope bound |
| PRE_CHECKED → PENDING_EXTERNAL | Requires external authority (e.g., airspace authority) |
| PENDING_EXTERNAL → AUTHORIZED | External authorization reference recorded |
| PRE_CHECKED → AUTHORIZED | No external authority required |
| AUTHORIZED → IN_PROGRESS | Start within window; final pre-start checks |
| IN_PROGRESS → SUSPENDED | Envelope breach / human override / external revocation |
| SUSPENDED → IN_PROGRESS | Cleared by operator with authority |
| IN_PROGRESS → COMPLETED | Mission end evidence |
| IN_PROGRESS → ABORTED | Abort condition / kill command |
| AUTHORIZED → EXPIRED | ⏱ window end |

## 07.24 AgentInstance

```
REGISTERED ─bind model+attest─► CONFIGURED ─approve[deployer]─► ACTIVE
ACTIVE ─pause─► PAUSED ─resume─► ACTIVE
ACTIVE ─drift/incident─► RESTRICTED (autonomy reduced to ≤ L1) ─review─► ACTIVE
ACTIVE/PAUSED/RESTRICTED ─kill─► TERMINATED (terminal; all mandates & tool grants revoked)
ACTIVE ─accountable party lost─► SUSPENDED ─rebind─► ACTIVE
CONFIGURED ─model change─► CONFIGURED (re-attest; mandates re-validated)
```

Guard: any model digest change while ACTIVE forces CONFIGURED (re-attestation) — an agent cannot silently swap its model.

## 07.25 AgentRun

`STARTED → RUNNING ⇄ AWAITING_CHECKPOINT → COMPLETED | FAILED | ABORTED | BUDGET_EXHAUSTED | KILLED`. Checkpoint timeout default → ABORTED (fail-safe).

## 07.26 Contract

`DRAFT → NEGOTIATION → PENDING_SIGNATURE → SIGNED → ACTIVE → (AMENDED → ACTIVE) → SUSPENDED(breach) ⇄ ACTIVE → TERMINATED | EXPIRED → (RENEWED → ACTIVE)`. Guard SIGNED: all required signatories signed and each signatory's authority verified by AUT. Effects: ACTIVE → derive entitlements; SUSPENDED → suspend derived entitlements; TERMINATED/EXPIRED → revoke.

## 07.27 Certificate

`REQUESTED → (VALIDATING) → ISSUED → ACTIVE → (SUSPENDED/ON_HOLD) → REVOKED | EXPIRED`; `ACTIVE → RENEWING → (new cert ACTIVE; old cert → SUPERSEDED → EXPIRED)`. Revocation published to status mechanism within declared bound.

## 07.28 CryptoKey

```
PRE_ACTIVATION ─activate─► ACTIVE ─⏱ crypto_period / rotate─► DEACTIVATED (verify/decrypt only)
ACTIVE ─compromise─► COMPROMISED ─► DESTROYED_COMPROMISED
ACTIVE ─suspend─► SUSPENDED ─resume─► ACTIVE
DEACTIVATED ─⏱ retention─► DESTROYED (terminal; metadata retained)
```

Guard on DESTROY: no data remains encrypted solely under this key unless crypto-shredding is the intent (erasure). Root/CA keys: activation & destruction require key ceremony with quorum evidence.

## 07.29 Secret

`CREATED → ACTIVE → ROTATING (old+new valid during overlap) → ACTIVE(new); old → EXPIRED → DESTROYED`; dynamic secrets: `LEASED → RENEWED* → REVOKED|EXPIRED`.

## 07.30 Governance Objects

| Object | States |
|---|---|
| AccessRequest | SUBMITTED → SOD_CHECKED → PENDING_APPROVAL → APPROVED → FULFILLING → FULFILLED; → REJECTED; → CANCELLED; FULFILLING → FULFILLMENT_FAILED → (retry) |
| CertificationCampaign | DRAFT → SCHEDULED → OPEN → (ESCALATED) → CLOSING (default actions applied) → CLOSED |
| Elevation | REQUESTED → APPROVED → ACTIVE → EXPIRED / REVOKED; REQUESTED → DENIED |
| BreakGlass | SEALED → UNSEAL_REQUESTED → UNSEALED (quorum) → IN_USE → RESEALED (credential rotated) → PENDING_REVIEW → REVIEWED |
| PrivilegedSession | REQUESTED → BROKERED → ACTIVE → TERMINATED / ENDED → RECORDING_SEALED |
| ChangeRequest | DRAFT → SUBMITTED → APPROVED[SoD] → IMPLEMENTED → VERIFIED → CLOSED; → REJECTED |
| Tenant | PROVISIONING → ACTIVE → SUSPENDED ⇄ ACTIVE → CLOSING (export window) → CLOSED → PURGED |
| RegistryEntry | PROPOSED → UNDER_REVIEW → ADMITTED → DEPRECATED → RETIRED |
| Control | DRAFT → ACTIVE → (FAILING ⇄ ACTIVE) → RETIRED |
| Finding | OPEN → REMEDIATING → (RISK_ACCEPTED) → VERIFIED → CLOSED |
| Investigation | OPENED → COLLECTING → ANALYZING → (REFERRED) → CLOSED; legal hold placed at OPENED |
| LifeEventClaim | SUBMITTED → VERIFYING → WAITING_PERIOD → CONFIRMED → EXECUTING_SUCCESSION → COMPLETED; → REJECTED; WAITING_PERIOD → CONTESTED → (adjudication) |
| WorkflowInstance | CREATED → RUNNING ⇄ WAITING (task/timer/event) → COMPLETED / FAILED → COMPENSATING → COMPENSATED |
| EvidenceChainSegment | OPEN → SEALING → SEALED → ANCHORED → ARCHIVED |

---

## 07.31 Governed Definition State Machine (generic)

Applies to objects that define rules, reference data or plans rather than act. Each object listed in §07.31.2 uses this machine plus the object-specific guards shown.

```
DRAFT ─submit─► IN_REVIEW ─approve[SoD]─► APPROVED ─activate─► ACTIVE ─supersede─► SUPERSEDED ─► RETIRED
  ▲                │ changes requested       │ valid_from in future        │ ▲
  └────────────────┘                         ▼                             │ │ resume
                                         SCHEDULED ─⏱ valid_from─► ACTIVE   ▼ │
                                                          ACTIVE ─suspend─► SUSPENDED
                                    ACTIVE ─deprecate─► DEPRECATED ─retire─► RETIRED (terminal)
```

### 07.31.1 Transitions

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → DRAFT | Create | Author holds authoring authority for the scope | `<kind>.drafted` |
| DRAFT → IN_REVIEW | Submit | Schema valid; all references resolve | `<kind>.submitted` |
| IN_REVIEW → DRAFT | Request changes | Reviewer comment recorded | `<kind>.changes_requested` |
| IN_REVIEW → APPROVED | Approve | `[SoD]` approver ≠ author; quorum per object (table below) | `<kind>.approved` |
| APPROVED → SCHEDULED | Activate with future `valid_from` | — | `<kind>.scheduled` |
| APPROVED / SCHEDULED → ACTIVE | Activate / ⏱ `valid_from` | Dependents can resolve the new version | `<kind>.activated` |
| ACTIVE → SUSPENDED | Emergency suspend | Security Review Board or object owner; reason code | `<kind>.suspended` |
| SUSPENDED → ACTIVE | Resume | Cause resolved | `<kind>.resumed` |
| ACTIVE → SUPERSEDED | Newer version activated | — | `<kind>.superseded` |
| ACTIVE → DEPRECATED | Deprecate | Deprecation notice per §01.9.4 | `<kind>.deprecated` |
| DEPRECATED / SUPERSEDED → RETIRED | Retire | No ACTIVE object references this version | `<kind>.retired` |

Constraints: ACTIVE versions are immutable; an edit creates a new DRAFT version. Bi-temporal objects keep every version queryable as-of any valid time.

### 07.31.2 Objects Using This Machine

| Object | Approver Quorum | Object-Specific Guards |
|---|---|---|
| AuthorityCeiling | Admin of parent scope | New ceiling may not exceed parent ceiling; impact simulation attached |
| EntitlementProduct | Product owner + finance/legal for paid tiers | Regional availability resolves to registered jurisdictions |
| DataAsset | Data owner + privacy | Every field classified with purposes and retention |
| ProcessingActivity | Privacy officer | Lawful basis recorded for every purpose |
| RetentionSchedule | Privacy + legal | min ≤ max; jurisdictional minima respected (§20.12 CR-07) |
| Regulation | Compliance + legal | `effective_from` set; obligations attached |
| ComplianceObligation | Compliance | At least one control or a signed exception before ACTIVE |
| ControlTest | Control owner | Query validated against evidence schema; pass criterion defined |
| Jurisdiction | Compliance + legal | Parameters bi-temporal; parent jurisdiction ACTIVE |
| SovereignDomain | Constitutional Council delegate + security | Key domain exists; permitted locations non-empty |
| DeviceModel | Device steward | Reference values present; end-of-support date set |
| AccessSchedule | Zone owner | Timezone valid; holiday calendar resolves |
| SafetyEnvelope | Safety officer | Limits within the asset's certified limits |
| ToolRegistration | Tool owner + security | Side-effect class and data classes declared |
| AutonomyProfile | Deployer + Agent Governance Board for L4 | Level ≤ agent class maximum |
| SoDRule | IGA owner + security | Conflicting sets resolve to catalog entries |
| ContinuityPlan | Tenant governance | Every critical role has ≥ 2 successors |
| SuccessionPlan | Subject (personal) or tenant governance (organizational) | Nominees verified; waiting period ≥ jurisdictional minimum |
| DispositionInstruction | Subject | Disposition does not exceed the subject's own authority |
| ConsentTemplate | Privacy + legal | Every required locale present for each jurisdiction |

---

## 07.32 Additional Object State Machines

### 07.32.1 Attribute

`ASSERTED → VERIFIED → STALE → VERIFIED`; `any → DISPUTED → VERIFIED | REMOVED`; `any → REMOVED`.

| From → To | Trigger | Guard | Event |
|---|---|---|---|
| ∅ → ASSERTED | SetAttribute (self or unverified source) | Assurance ≤ self-asserted cap | identity.attribute.changed |
| ∅ / ASSERTED → VERIFIED | Verify | Verifying evidence recorded; source permitted for attribute | identity.attribute.changed |
| VERIFIED → STALE | ⏱ attribute validity | — | identity.attribute.changed |
| any → DISPUTED | Subject contests value | — | identity.attribute.changed |
| DISPUTED → VERIFIED / REMOVED | Resolution | Reviewer ≠ original verifier | identity.attribute.changed |
| any → REMOVED | Remove / erasure | Not required by an ACTIVE legal obligation | identity.attribute.changed |

Rectification writes a new version; the previous version is retained per retention schedule.

### 07.32.2 Persona

`ACTIVE ⇄ SUSPENDED → CLOSED`. Guards: an organization-bound persona is ACTIVE only while the backing relationship (e.g., EMPLOYEE_OF, SELLER_ON) is ACTIVE; principal suspension suspends all personas.

### 07.32.3 Account

```
PENDING ─open─► OPEN ⇄ RESTRICTED (risk, unpaid, policy)
OPEN ─freeze (legal/compliance order)─► FROZEN ─lift─► OPEN
OPEN ─close─► CLOSING (export window) ─⏱─► CLOSED ─⏱─► ARCHIVED
OPEN ─memorialize (succession)─► MEMORIALIZED ─⏱/instruction─► CLOSED
```

| Transition | Guard |
|---|---|
| PENDING → OPEN | ≥ 1 holder with role OWNER; required KYC complete for regulated account types |
| OPEN → FROZEN | Freeze order from authority with statutory or compliance authority |
| FROZEN → OPEN | Lifting authority = freezing authority or superior |
| OPEN → CLOSING | Not FROZEN; no pending legal hold |
| OPEN → MEMORIALIZED | LifeEventClaim CONFIRMED for the sole OWNER |

### 07.32.4 Profile

`ACTIVE ⇄ LOCKED (PIN/guardian lock)`; `ACTIVE → TRANSFER_PENDING → TRANSFERRED`; `any → REMOVED`. A child profile whose linked principal reaches the jurisdiction's age threshold moves to `ACTIVE` without child restrictions only after the individual confirms (re-consent).

### 07.32.5 RootOfAuthority

```
PROPOSED ─ceremony scheduled─► CEREMONY_PENDING ─ceremony evidence (quorum)─► ACTIVE
ACTIVE ─rotate─► ROTATING ─cross-signed successor active─► ACTIVE
ACTIVE ─holder change (succession)─► SUCCESSION_PENDING ─successor confirmed─► SUCCEEDED (terminal for old record)
ACTIVE ─compromise─► COMPROMISED ─► REVOKED (terminal; all dependent grants → ORPHANED)
```

Guards: a SuccessionPlan must exist before ACTIVE; ceremonies record participants, witnesses and key attestations; REVOKED requires Constitutional Council (platform roots) or tenant governance quorum (tenant roots).

### 07.32.6 AccountablePartyBinding

`PROPOSED → ACTIVE → TRANSFER_PENDING → ENDED`; `ACTIVE → ENDED`. Guards: ACTIVE requires acceptance by the accountable party (organizations: by an authorized signatory); ENDED is allowed only if another ACTIVE binding covers the subject, otherwise the subject's grace timer starts and `authority.accountable_party.missing` is emitted (LAW 6).

### 07.32.7 EntitlementGrant

```
TRIAL ─convert─► ACTIVE           TRIAL ─⏱─► EXPIRED
PENDING (awaiting payment/contract) ─confirm─► ACTIVE
ACTIVE ─payment failure─► GRACE ─⏱ grace─► SUSPENDED ─resolve─► ACTIVE
ACTIVE ─cancel─► CANCELLED      ACTIVE ─⏱ term end─► EXPIRED      SUSPENDED ─⏱─► CANCELLED
```

Guards: ACTIVE requires `source_ref` resolving to a signed contract, purchase evidence or promotion; shared members are removed when the grant leaves ACTIVE/GRACE.

### 07.32.8 Group

`ACTIVE ⇄ FROZEN (membership changes blocked, e.g., during certification) → ARCHIVED → DELETED`. Guard on DELETED: no ACTIVE grant names the group as grantee.

### 07.32.9 TrustSignal

`ACTIVE → EXPIRED (⏱ expires_at) | INVALIDATED (source, issuer or anchor revoked)`. Signals are never edited; corrections are new signals. INVALIDATED triggers recomputation of affected trust scores.

### 07.32.10 FraudAlert

`NEW → TRIAGED → ESCALATED (→ FraudCase) | DISMISSED | MERGED (into another alert)`; `NEW → AUTO_CLOSED (⏱, low score)`. Dismissal requires a reason code; dismissed alerts feed false-positive metrics.

### 07.32.11 Spatial Node (Site, Building, Floor, Zone, Room)

```
PLANNED ─commission─► COMMISSIONING ─verify─► OPERATIONAL ⇄ RESTRICTED (maintenance, renovation, incident)
OPERATIONAL ─decommission─► DECOMMISSIONED (terminal)
```

| Transition | Guard |
|---|---|
| COMMISSIONING → OPERATIONAL | Site: life-safety profile bound; all portals in scope have enrolled, synced controllers; egress paths computed |
| OPERATIONAL → RESTRICTED | Facilities or security authority; affected access policies switch to the RESTRICTED overlay |
| any → DECOMMISSIONED | All digital keys targeting portals in scope revoked; controllers decommissioned |

### 07.32.12 Vehicle, Robot, Drone (asset level)

The asset's computing devices follow the Device machine (§07.17); the asset itself follows:

```
REGISTERED ─commission─► IN_SERVICE ⇄ OUT_OF_SERVICE (maintenance, safety hold)
IN_SERVICE ─regulatory/safety order─► GROUNDED ─cleared─► IN_SERVICE
IN_SERVICE ─transfer─► TRANSFER_PENDING ─new owner accepts─► REGISTERED
any ─retire─► RETIRED (terminal)
```

| Transition | Guard |
|---|---|
| REGISTERED → IN_SERVICE | Owner bound; regulatory registration valid; all required devices ACTIVE; robots/drones: safety certification valid and SafetyEnvelope ACTIVE |
| IN_SERVICE → GROUNDED | Statutory authority, manufacturer safety recall, or operator safety officer; all missions SUSPENDED |
| TRANSFER_PENDING → REGISTERED | All keys, driver authorizations and missions revoked; owner data wipe attested |

DriverAuthorizations and MissionAuthorizations may be ACTIVE or IN_PROGRESS only while the asset is IN_SERVICE.

### 07.32.13 AirspaceAuthorization

`REQUESTED → PENDING_AUTHORITY → GRANTED | DENIED`; `GRANTED → ACTIVE (window opens) → EXPIRED`; `GRANTED / ACTIVE → AMENDED → GRANTED`; `GRANTED / ACTIVE → REVOKED (authority)`. Revocation while ACTIVE moves the mission to SUSPENDED and the drone to its safe state.

### 07.32.14 AgentClass

```
DRAFT ─submit─► UNDER_REVIEW ─certify (Agent Governance Board)─► CERTIFIED
CERTIFIED ─incident─► SUSPENDED ─cleared─► CERTIFIED | ─► DECERTIFIED (terminal)
CERTIFIED ─deprecate─► DEPRECATED ─► RETIRED
```

Guards: CERTIFIED requires evaluation reports and red-team results for the declared max autonomy; while SUSPENDED, all instances of the class move to RESTRICTED; DECERTIFIED terminates all instances.

### 07.32.15 ToolGrant

`REQUESTED → ACTIVE ⇄ SUSPENDED → REVOKED | EXPIRED`. Guards: ACTIVE requires tool owner or tenant admin approval; the agent instance must be ACTIVE; agent RESTRICTED state suspends all non-READ_ONLY tool grants.

### 07.32.16 VerifiableCredential

`ISSUED → ACTIVE ⇄ SUSPENDED → REVOKED | EXPIRED`. Every transition updates the status list entry at `status_index`; REVOKED is terminal.

### 07.32.17 FirmwareRelease

```
BUILT ─vendor sign─► SIGNED ─provenance+SBOM+scan pass─► VERIFIED ─tenant countersign[SoD]─► APPROVED
APPROVED ─publish─► RELEASED ─► DEPRECATED ─► RETIRED
RELEASED/DEPRECATED ─security revocation─► REVOKED (devices on it → QUARANTINED per policy)
```

### 07.32.18 LegalHold

`PLACED → ACTIVE → RELEASED`. Guards: placement requires legal or statutory authority; release only by the placing authority or a superior authority; while ACTIVE, destructive transitions on objects in scope are blocked (G-HOLD).

### 07.32.19 ComplianceException

`REQUESTED → APPROVED → ACTIVE → EXPIRED | REVOKED`; `ACTIVE → RENEWAL_REQUESTED → APPROVED`. Guards: approver holds risk-acceptance authority for the obligation's severity; maximum duration 12 months.

---

## 07.33 State Machine Coverage Index

Every object in §06 maps to exactly one entry below.

| Object | State Machine |
|---|---|
| Principal | §07.1 |
| Identifier | §07.2 |
| Attribute | §07.32.1 |
| Persona | §07.32.2 |
| Account | §07.32.3 |
| Profile | §07.32.4 |
| Authenticator | §07.3 |
| AuthenticationTransaction | §07.4 |
| Session | §07.5 |
| RecoveryCase | §07.6 |
| RegistrationSession, ProofingCase, ScreeningCase | §07.7 |
| RootOfAuthority | §07.32.5 |
| AuthorityGrant | §07.8 |
| Delegation / Mandate | §07.9 |
| AuthorityCeiling | §07.31 |
| AccountablePartyBinding | §07.32.6 |
| Role, RoleAssignment | §07.10 |
| EntitlementProduct | §07.31 |
| EntitlementGrant | §07.32.7 |
| Relationship, Household | §07.11 |
| Group | §07.32.8 |
| Policy (and its Rules) | §07.12 |
| TrustScore (level) | §07.15 |
| TrustSignal | §07.32.9 |
| FraudAlert | §07.32.10 |
| FraudCase | §07.16 |
| ConsentRecord | §07.13 |
| ConsentTemplate | §07.31 |
| DataSubjectRequest | §07.14 |
| DataAsset, ProcessingActivity, RetentionSchedule | §07.31 |
| LegalHold | §07.32.18 |
| Regulation, ComplianceObligation, ControlTest | §07.31 |
| Control, Finding | §07.30 |
| ComplianceException | §07.32.19 |
| Jurisdiction, SovereignDomain | §07.31 |
| Device | §07.17 |
| DeviceModel | §07.31 |
| FirmwareRelease | §07.32.17 |
| OTACampaign | §07.18 |
| Site, Building, Floor, Zone, Room | §07.32.11 |
| Portal | §07.20 |
| Lock, Reader, Controller | §07.17 (they are Devices) |
| AccessSchedule | §07.31 |
| ThreatLevelState | §07.21 |
| Visit | §07.22 |
| DigitalKey | §07.19 |
| Vehicle, Robot, Drone | §07.32.12 |
| DriverAuthorization, MissionAuthorization | §07.23 |
| SafetyEnvelope | §07.31 |
| AirspaceAuthorization | §07.32.13 |
| AgentClass | §07.32.14 |
| AgentInstance | §07.24 |
| ToolRegistration, AutonomyProfile | §07.31 |
| ToolGrant | §07.32.15 |
| AgentRun | §07.25 |
| CryptoKey | §07.28 |
| Certificate | §07.27 |
| Secret | §07.29 |
| VerifiableCredential | §07.32.16 |
| EvidenceChainSegment | §07.30 |
| Contract | §07.26 |
| AccessRequest, CertificationCampaign, Elevation, BreakGlassAccount, PrivilegedSession, ChangeRequest, Tenant, RegistryEntry, Investigation, LifeEventClaim, WorkflowInstance | §07.30 |
| SoDRule, ContinuityPlan, SuccessionPlan, DispositionInstruction | §07.31 |
| ScopeNode | `ACTIVE → MOVING (governed move, §14.4 I-4) → ACTIVE`; `ACTIVE → DELETED` (guard: no child nodes, no bound resources or ACTIVE grants) |
| CertificationItem | `OPEN → DECIDED`; `OPEN → DEFAULTED` (campaign deadline applies default action) |
| Finding, Investigation | §07.30 |
| FederationPartner, AttributeDefinition, LegalTextVariant, LifeSafetyProfile, LiabilityProfile, FraudRule, PolicyTestSuite, Promotion, ProtocolAdapter, TrustAnchor, TrustSource, ServiceIdentity, CertificateAuthority, KeySet, SovereignKeyDomain, TransferMechanism, EntitlementCatalogItem, PIA, ModelBinding, LawfulBasisRecord | §07.31 (FederationPartner and TrustAnchor additionally support emergency SUSPENDED by Security Review Board) |
| Credential (abstract) | State machine of its concrete type (Certificate §07.27, VerifiableCredential §07.32.16, DigitalKey §07.19) |
| SecretHandle | Follows its Secret (§07.29) |
| **Derived (recomputed, no state machine):** TrustProfile, RiskProfile | Rebuilt from signals and assessments |
| **Immutable (no state machine):** DecisionRequest, Decision, Obligation, PermissionStatement, RiskAssessment, FraudLabel, EvidenceRecord, EvidenceSeal, ConsentReceipt, ApprovalRecord, AttestationResult, BlobObject, EncryptedBlob, PurchaseEvidence, SimulationReport, ReferenceValueSet | Created once; only retention applies (§08.29) |
