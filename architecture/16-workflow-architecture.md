# SECTION 16 — WORKFLOW ARCHITECTURE

> Workflows are durable, versioned, compensable processes spanning domains, humans, and time. They orchestrate by **issuing commands to owning domains** and **reacting to events**; they never mutate aggregates directly.

---

## 16.0 Workflow Framework

### 16.0.1 Workflow Definition Model

```
WorkflowDefinition
 ├── id, version, owner_domain, trigger(s) [command | event | schedule]
 ├── inputs schema, variables (classified), outputs schema
 ├── steps: [ Step ]
 │     Step := Task(command → domain) | HumanTask(assignee rule, form, SLA, escalation)
 │           | Decision(PDP call) | Gateway(exclusive | parallel | inclusive | event-based)
 │           | Timer(duration | date) | WaitForEvent(type, correlation, timeout)
 │           | SubWorkflow | Signal(emit event)
 ├── compensations: per step (saga), executed in reverse order on failure/cancel
 ├── SLAs & escalation rules
 ├── evidence policy: which steps produce evidence (default: all state-changing)
 └── localization: human task texts as LocalizedText
```

### 16.0.2 Execution Semantics

| Property | Rule |
|---|---|
| Durability | State persisted at every step boundary (Workflow Contract §25.6). |
| Idempotency | Every command carries `workflow_instance_id + step_id + attempt` as idempotency key. |
| Retry | Exponential backoff with jitter; max attempts per step; poison → FAILED + compensation. |
| Versioning | Instances pinned to definition version; migrations explicit. |
| Human tasks | Assigned via PDP-evaluated rules (SoD enforced: assignee ≠ requester where marked). |
| Timeouts | Every wait has timeout and declared default outcome (default: fail-safe — DENY/REJECT). |
| Privacy | Variables classified; minimal personal data; purged with instance per retention. |
| Observability | Each step traced; SLA metrics (§28). |

### 16.0.3 Notation in this Section

`→ CMD(domain).Command` command to owner · `⟵ EVT event` awaited event · `◆ DECIDE` PDP decision · `👤 TASK` human task · `⏱` timer · `⟲ COMP` compensation.

---

## 16.1 Registration Workflow (`WF-REG-001`)

**Trigger:** `StartRegistration` (self-service, assisted, invite, bulk, guardian-for-minor).
**Actors:** Registrant, (Guardian), Assisting agent, REG, IDN, CNS, RSK, FRD, ATN, NTF.

```
 1. → CMD(RSK).AssessRegistrationRisk (bot signals, device, network, velocity)
    ◆ DECIDE registration:start   → DENY ⇒ end(REJECTED, silent for bots) | CHALLENGE ⇒ human-verification challenge
 2. Collect identifier(s) → CMD(IDN).CreatePrincipal(PENDING) + AddIdentifier
 3. → CMD(IDN).SendVerification ; ⟵ EVT identity.identifier.verified (⏱ 24h → ABANDONED)
 4. Jurisdiction resolution → CMD(JUR).Resolve(registrant context)
    ◆ if age < digital consent age(JUR): SubWorkflow WF-CNS-002 (guardian consent) ; ⟵ guardian approval
 5. Present terms + consent notices (localized, versioned) → CMD(CNS).RecordConsent (purpose-granular)
 6. Progressive profile (only attributes required by product purposes)
 7. Enroll authenticator → CMD(ATN).EnrollAuthenticator (passkey preferred; fallback per policy)
 8. ◆ if product requires IAL ≥ 2: SubWorkflow WF-PRF-001 (Identity Proofing)
 9. → CMD(FRD).Screen(new account typologies: synthetic, multi-accounting)
    ◆ risk R3 ⇒ 👤 TASK manual review (SLA 4h) ; R4 ⇒ REJECT
10. → CMD(IDN).ActivatePrincipal ; → CMD(ENT).GrantBirthright
11. → CMD(NTF).Welcome (channel per consent)
12. Emit registration.completed
⟲ COMP on failure after step 2: TombstonePrincipal (unverified), WithdrawConsent records marked void, RevokeAuthenticator
```

**SLAs:** self-service p95 completion < 3 min (excluding proofing); manual review 4 h.
**Evidence:** consent capture, terms version, risk assessment, activation decision.

## 16.2 Identity Proofing Workflow (`WF-PRF-001`)

**Trigger:** registration step, step-up to higher IAL, recovery by re-proofing, periodic re-proofing.

```
 1. Determine target IAL & acceptable evidence set from JUR proofing profile
 2. → CMD(CNS).RecordLawfulBasis(proofing; biometric processing consent where required)
 3. Evidence collection (parallel/optional paths):
      a. Document capture → authenticity checks (adapter) ; NFC chip read → chip signature validation
      b. Selfie + liveness → presentation-attack detection
      c. VC presentation (eID wallet) → CMD(FED).VerifyPresentation
      d. Authoritative source lookup (registry adapter)
      e. In-person supervised session (👤 TASK at branch/kiosk, operator authenticated AAL3)
 4. → CMD(ATT).Verify(document & liveness attestations)
 5. Verification: 1:1 biometric match (document portrait vs selfie); data consistency vs claimed attributes
 6. Scoring → confidence ; ◆ grey band ⇒ 👤 TASK manual review (SoD: reviewer ≠ assisting operator)
 7. → CMD(REG).DetermineAssurance(IAL, evidence refs)
 8. → CMD(IDN).SetAttribute(verified attributes with assurance & source)
 9. Data minimization: raw images deleted after determination unless law requires retention (⏱ retention)
10. Optionally → CMD(FED).IssueCredential(identity/age VC to subject wallet)
⟲ COMP: delete collected biometrics; mark proofing FAILED; notify subject with accessible alternative paths (P-20)
```

**Inclusiveness paths (P-20):** vouching by accredited referee; in-person with alternative documents; assisted digital; accessible capture UIs.

## 16.3 KYC Workflow (`WF-KYC-001`) — Individuals

```
 1. Trigger: onboarding to regulated product | periodic refresh | trigger event (risk change, profile change)
 2. Determine CDD level (simplified / standard / enhanced) from risk factors: product, jurisdiction, PEP, channel, expected activity
 3. SubWorkflow WF-PRF-001 to required IAL (if not already current)
 4. Collect CDD information: occupation, source of funds/wealth (EDD), purpose of relationship, expected activity
 5. → SubWorkflow WF-AML-001 (screening)
 6. Risk rating → CMD(REG).SetDueDiligenceProfile(tier, next_refresh)
 7. ◆ EDD ⇒ 👤 TASK compliance analyst review + senior approval (SoD) for high-risk/PEP relationships
 8. Approve/decline → CMD(ENT).GrantEntitlement(regulated product) | decline notice (localized, lawful reason)
 9. Schedule ⏱ periodic refresh by tier (WF-KYC-001 re-trigger)
```

**KYB variant (`WF-KYB-001`):** entity verification via registry adapters → ownership graph construction (RLN OWNS edges) → UBO computation at jurisdictional threshold → proof each UBO & director (WF-PRF-001) → screening of entity + UBOs → authorized signatory establishment (AUT grants) → tenant root creation (for platform tenants) / seller/vendor activation.

## 16.4 AML Workflow (`WF-AML-001`) — Screening & Monitoring

```
Screening (synchronous at onboarding; re-run on list updates):
 1. Normalize names (LNG transliteration, script variants), DOB, nationality
 2. Screen against sanctions, PEP, adverse media sources (adapters)
 3. ◆ no hits ⇒ CLEAR ; potential hits ⇒ 👤 TASK L1 analyst disposition (SLA 24h)
 4. True match sanctions ⇒ CONFIRMED_HIT ⇒ → CMD(IDN).SuspendPrincipal + → CMD(CMP).FreezeOrder + regulatory reporting hook
 5. PEP ⇒ EDD path (WF-KYC-001 step 7)
Ongoing monitoring:
 6. ⟵ EVT screening.list.updated ⇒ delta rescreen of affected population
 7. Transaction monitoring hooks: FRD streaming rules on typologies (structuring, rapid movement, mule patterns)
 8. Alert ⇒ case (FRD) ⇒ 👤 TASK investigation ⇒ disposition
 9. ◆ suspicious ⇒ regulatory report preparation (👤 MLRO approval) ⇒ CMD(CMP).SubmitRegulatoryReport (adapter)
10. Tipping-off controls: customer-facing explanations suppressed per JUR law
```

## 16.5 Consent Workflows

### 16.5.1 Consent Capture & Change (`WF-CNS-001`)
```
1. Determine required consents: purposes × jurisdictions × data categories (CNS + JUR)
2. Render notice (localized template version; accessibility variant)
3. Capture granular choices → CMD(CNS).RecordConsent ; issue receipt to subject
4. ⟵ EVT consent.granted ⇒ processors notified (propagation) ; decision caches invalidated
Change/withdraw:
5. Subject withdraws (≤ same steps as grant) → CMD(CNS).Withdraw
6. Propagate to processors & sub-processors (SLA per JUR; default ≤ 24h; real-time for decision-time checks)
7. ⟵ processor acknowledgments (⏱ SLA) ; missing ack ⇒ compliance finding
8. Downstream: stop processing; trigger deletion where withdrawal implies erasure
```

### 16.5.2 Guardian / Proxy Consent (`WF-CNS-002`)
```
1. Identify guardian candidate; verify relationship (PARENT_OF/GUARDIAN_OF) and guardian identity to required IAL
2. Verify guardian's fiduciary authority for this purpose (AUT)
3. Guardian grants consent (scoped); minor notified in age-appropriate language where required
4. ⏱ On minor reaching age threshold: re-consent from the individual; guardian consent lapses
```

### 16.5.3 Agent-Mediated Consent
Agents may present consent requests to principals but **cannot grant consent on a principal's behalf** unless the mandate explicitly includes `CONSENT_GRANT` for named purposes, and the jurisdiction permits; capture records `agent_ref`.

## 16.6 Access Request Workflow (`WF-IGA-001`)

```
 1. Requester selects catalog item(s) for self/beneficiary; provides justification & duration
 2. ◆ DECIDE governance:access_request.submit (is item requestable by/for beneficiary?)
 3. SoD pre-check → CMD(GOV).CheckSoD(beneficiary current ∪ requested)
      violation ⇒ require mitigating control selection or exception approval path
 4. Risk rating of request (entitlement risk × beneficiary trust × duration)
 5. Approval routing (policy-driven): manager → entitlement owner → (security for high risk)
      👤 TASKs in sequence/parallel; SoD: approver ≠ requester ≠ beneficiary; ⏱ escalation at SLA; ⏱ auto-reject at max
 6. → CMD(AUT).IssueGrant / CMD(ENT).AssignRole (time-bound)
 7. Provisioning fulfillment → connectors (target systems) ; ⟵ fulfillment acks ; retries
 8. Notify requester & beneficiary
 9. ⏱ expiry → revoke ; schedule micro-certification if long-lived
⟲ COMP: revoke grant; deprovision from targets that succeeded
```

**JIT privileged variant (`WF-PAM-001`):** eligible role → elevation request → auto-approve if (risk ≤ R1 ∧ trust ≥ T4 ∧ change ticket valid) else approver → activate for ≤ max duration → session recording obligation → auto-expire → post-use secret rotation.

## 16.7 Delegation Workflow (`WF-AUT-001`)

```
 1. Delegator specifies delegate, purpose, actions, scope, limits, duration, checkpoints, re-delegation flag
 2. ◆ DECIDE authority:delegate — delegator holds authority covering mandate (attenuation check)
 3. Policy check: DELEGATION policies (e.g., no re-delegation of payment authority; AAL2+ to create)
 4. Step-up if required ; delegator signs mandate
 5. → CMD(AUT).Delegate (OFFERED)
 6. Notify delegate ; ⟵ acceptance (⏱ 7d → lapse) — human delegates & org-to-org must accept; agents auto-accept via deployer policy
 7. → ACTIVE ; mandate presentable as credential (Mandate VC / token) to relying parties
 8. Each exercise: decisions include delegation chain; spend/count decremented
 9. ⏱ periodic reconfirmation (90d) ; revocation conditions monitored (delegator death, trust drop)
10. Revoke → cascade to sub-delegations → notify all parties
```

**Fiduciary variant:** appointment evidence (court order, notarized PoA) → document verification → legal review 👤 TASK → AUT.AppointFiduciary with scope from the instrument.

## 16.8 Device Provisioning Workflow (`WF-DEV-001`)

```
 1. Manufacturer import: birth identities + endorsements → CMD(DEV).ImportBirthIdentities (signature-verified batch)
 2. Ownership claim: voucher / claim code / supply-chain transfer record → CMD(DEV).Claim → ENROLLED
 3. Device connects (bootstrap channel) → mutual auth with birth credential
 4. → CMD(ATT).Verify(platform attestation vs model reference values; firmware measurement)
      ◆ fail ⇒ QUARANTINED (no operational credentials)
 5. → CMD(CKM).IssueCertificate(operational, short-lived for capable devices; longer + revocation for constrained)
 6. → CMD(IOT).ApplyConfigurationProfile ; network onboarding parameters
 7. → CMD(AUT).BindAccountableParty (owner/operator)
 8. Group assignment → policies bound ; edge bundle delivered if PEP-class device
 9. → CMD(DEV).Activate → ACTIVE
⟲ COMP: revoke operational credentials; return to ENROLLED/QUARANTINED
```

**Variants:** user-initiated (phone app scans device code; proximity proof), bulk zero-touch (pre-registered vouchers), constrained devices via gateway (gateway attests children).

## 16.9 Lock Authorization Workflow (`WF-PAC-001`) — Credential Issuance & Unlock

### 16.9.1 Key Issuance
```
1. Trigger: role/zone grant (workforce), visit approval (visitor), booking (hotel/coworking), owner share (residential)
2. ◆ DECIDE dky:key.issue — issuer authority over portal scope; holder trust ≥ level for zone security level
3. → CMD(DKY).IssueKey(holder, targets, permissions, constraints, offline_validity)
4. Deliver to holder wallet ; holder device generates/binds key pair (attestation if zone ≥ L4)
5. Controllers in scope receive key list delta (edge bundle) ; status registry updated
```
### 16.9.2 Unlock (online/offline)
```
 Holder device ──(proximity: NFC/BLE/UWB)──► Reader/Lock
 1. Lock → challenge (nonce, portal id, time)
 2. Holder device: local user verification if policy requires (biometric/PIN) → signs challenge with holder key
 3. Lock/controller (edge PDP): verify signature, key validity, constraints (schedule, threat level, anti-passback),
    status freshness (≤ max_offline_window) ; online controllers: ◆ DECIDE bldg:door.unlock via regional PDP
 4. Outcome: PERMIT → actuate (dwell) ; obligations (escort, two-person) ; DENY → feedback + evidence
 5. Evidence buffered (tamper-evident) → uploaded → physical.access.granted|denied
```
### 16.9.3 Revocation
`RevokeKey → status delta pushed (≤5 s online) → offline locks honor not_after/offline_validity bound → share descendants revoked`.

## 16.10 Vehicle Access Workflow (`WF-VEH-001`)

```
Owner pairing:
 1. Proof of ownership (registration record / dealer transfer) → CMD(VEH).BindOwner
 2. Owner device + vehicle key unit mutual pairing (in-vehicle confirmation or dealer-assisted) → owner DigitalKey
Sharing:
 3. Owner shares key → specify driver, period, constraints (speed limit, geofence, hours, no trunk)
 4. ◆ DECIDE vehicle:key.share — owner authority; driver license verification required? (policy: yes for drive permission)
      → SubWorkflow: license VC presentation / document verification → DriverAuthorization
 5. → CMD(DKY).IssueKey(child of owner key, attenuated) → deliver to driver wallet
Use:
 6. Approach → unlock (as 16.9.2) ; start → second decision vehicle:engine.start (may require in-car user verification)
 7. Obligations enforced by vehicle systems: SPEED_LIMIT, GEOFENCE (alert/soft-limit), TIME_WINDOW
 8. Telemetry signed → constraint violations ⇒ vehicle.constraint_violated ⇒ notify owner
Fleet:
 9. Fleet operator authority (contract) → driver shifts → keys issued per shift → auto-revoke at shift end
Transfer of ownership:
10. All keys revoked, owner data wiped (attested), new owner pairing
```

## 16.11 Robot Authorization Workflow (`WF-ROB-001`)

```
 1. Operator requests mission: robot, workcell/zones, task, window, payload
 2. ◆ DECIDE robot:mission.start (pre-check):
      - robot ACTIVE, posture & attestation fresh, safety certification valid
      - operator holds authority (operator assignment) + competence credential
      - safety envelope bound & compatible with workcell rules (human proximity, speed/force limits)
      - zone physical access policy permits robot entry (PAC integration)
 3. ◆ if collaborative/near-humans or autonomy ≥ L3: 👤 TASK safety officer approval
 4. → CMD(ROB).AuthorizeMission (mission token: scoped, time-bound, signed; delivered to robot controller)
 5. Robot controller (edge PEP) enforces envelope; continuous telemetry → risk (F-AUT-01)
 6. ◆ Envelope breach / risk ≥ R3 ⇒ SAFE_STATE + SUSPENDED ; human operator decides resume/abort
 7. Kill/e-stop channels (LAW 14) available independent of mission token validity
 8. Mission completion → evidence sealed (telemetry digests, decisions, interventions)
```

**Drone variant (`WF-DRN-001`):** adds pilot certification verification, airspace authorization request to jurisdictional authority adapter (PENDING_EXTERNAL), geofence data bundle, remote-ID linkage, weather/airspace context, return-to-home as SAFE_STATE.

## 16.12 Agent Authorization Workflow (`WF-AIA-001`)

### 16.12.1 Agent Onboarding
```
 1. Developer registers AgentClass (capabilities, max autonomy, model bindings allowed, evals, liability profile)
 2. 👤 Agent Governance Board review (class-level) for autonomy ≥ L3 or high-risk tool categories
 3. Deployer instantiates AgentInstance → model binding attested (digest, provider) → accountable party = deployer
 4. Tool grants requested per tool (side-effect class) → approval by tool owner / tenant admin
 5. → ACTIVE (autonomy profile ≤ class max)
```
### 16.12.2 Mandate from a Principal (user-delegated agent)
```
 1. Principal (human) authenticates (AAL per mandate risk) and reviews mandate in plain language:
      purpose, tools, data scopes, spend cap, duration, checkpoints, revocation
 2. ◆ DECIDE agent:mandate.issue — principal authority ⊇ mandate (attenuation)
 3. Consent for data processing by agent (CNS) ; mandate signed → Mandate credential to agent
```
### 16.12.3 Runtime (per action)
```
 Agent ──tool call──► Tool Gateway (PEP)
 1. Gateway builds request: subject chain [agent instance, parent agents…, principal-of-record], action (tool action),
    resource, arguments digest, run context (step, spend so far, goal digest)
 2. ◆ DECIDE (online PDP): mandate scope & limits, tool grant, trust(agent, AGENT_AUTONOMY_Ln), risk
    (F-AGT-01..04), policy (irreversible ⇒ checkpoint), consent for data access
 3. PERMIT ⇒ execute with constraints (argument bounds, rate) ; DEFER ⇒ checkpoint to principal (push/notification),
    ⏱ timeout ⇒ DENY ; DENY ⇒ structured denial returned to agent (no sensitive policy internals)
 4. Result digest + decision evidence appended to AgentRun chain
 5. Behavioral monitor consumes run telemetry → drift ⇒ RESTRICTED (autonomy ≤ L1) + incident
 6. Spawning sub-agent ⇒ agent:subagent.spawn decision; sub-agent mandate ⊆ parent's remaining mandate
```
### 16.12.4 Termination
`Principal or deployer revokes / mandate expires / principal deceased → mandates revoked → tool grants revoked → in-flight runs ABORTED at next gateway call → memory scopes disposed per retention`.

---

## 16.13 Supporting Workflows (catalog)

| ID | Workflow | Key Steps |
|---|---|---|
| WF-ATN-REC | Account Recovery | path selection by risk → verify → cool-down with notification to all channels → restore with RESTRICTED_RECOVERY flag |
| WF-IGA-CERT | Certification Campaign | scope → reviewer assignment → decisions → reminders → default actions → evidence package |
| WF-IGA-JML | Joiner/Mover/Leaver | HR event → birthright compute → provisioning/deprovisioning → accountable-party transfer |
| WF-PRV-DSR | Data Subject Request | intake → identity verification → discovery → fulfill per right → deadline tracking → response |
| WF-PRV-RET | Retention Disposition | expiry detection → hold check → delete/anonymize → verification evidence |
| WF-IOT-OTA | OTA Campaign | approval (SoD) → staged waves → health gates → complete/rollback |
| WF-PAC-VISIT | Visitor | invite → pre-register → screen → approve → credential → check-in/out → revoke |
| WF-PAC-EMERG | Emergency Mode | declaration → propagate to controllers (priority) → muster accounting → all-clear (SoD) |
| WF-SUC-LIFE | Life Event Succession | claim → verify → waiting period → execute dispositions → memorialize |
| WF-CON-GAP | Continuity Gap | gap detected → successor nomination → approval → grant re-anchoring |
| WF-FRD-CASE | Fraud Case | alert → triage → investigate → disposition → label → actions |
| WF-CMP-BREACH | Breach Notification | incident classification → jurisdiction deadlines → regulator/subject notifications → evidence |
| WF-CKM-ROT | Key/Cert Rotation | schedule → generate → distribute → overlap → retire |
| WF-CKM-PQ | Crypto Migration Campaign | inventory → prioritize → hybrid enablement → migrate → deprecate legacy |
| WF-TEN-ONB | Tenant Onboarding | KYB → root of authority ceremony → admins → sovereign domain → industry profile |
| WF-POL-CHG | Policy Change | draft → validate → simulate → approve → shadow → enforce |
| WF-FOR-INV | Investigation | open (legal hold) → collect → timeline → analyze → report → close |
