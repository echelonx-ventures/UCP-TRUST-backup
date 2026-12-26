# SECTION 01 — CONSTITUTION

> The Constitution is the supreme law of UCP-TRUST Ω∞. Every other document, schema, service, policy, adapter and operational procedure is subordinate to it. Any artifact that contradicts the Constitution is void to the extent of the contradiction.

---

## 01.1 Vision

A single, universal, verifiable fabric through which **any entity — human, organization, machine, or autonomous intelligence — can be identified, trusted to a measurable degree, granted bounded authority, governed, and held accountable**, across any industry, jurisdiction, technology generation, or physical/digital boundary, for decades.

## 01.2 Mission

1. Establish **who or what** an entity is (Identity), with provable confidence.
2. Establish **how much** it can be relied upon (Trust), continuously.
3. Establish **what it may do** (Authority, Permission, Entitlement), traceably.
4. Establish **under which rules** (Policy, Compliance, Consent, Jurisdiction), explicitly.
5. **Decide** every access — digital or physical — deterministically and explainably.
6. **Prove** every decision afterward (Evidence, Audit, Forensics), immutably.
7. **Evolve** without redesign as identity, devices, AI and law evolve.

## 01.3 Scope

### 01.3.1 In Scope

| Area | Includes |
|---|---|
| Workforce IAM | Employees, contractors, partners, SSO, lifecycle (joiner/mover/leaver) |
| CIAM | Consumers, households, profiles, memberships, progressive profiling, social login |
| B2B / B2B2C | Organizations, sellers, vendors, partners, delegated administration |
| B2G / G2C | Citizens, agencies, public-sector assurance levels |
| Cloud IAM | Accounts, organizations hierarchies, roles, resource policies, service control boundaries |
| PAM | Privileged sessions, just-in-time elevation, break-glass, vaulting |
| IGA | Access certification, SoD, role mining, access requests, attestation campaigns |
| Zero Trust | Continuous verification, device posture, micro-segmentation decisions |
| Machine & Workload Identity | Services, APIs, workloads, jobs, pipelines, functions |
| IoT & Device Identity | Sensors, gateways, appliances, controllers, wearables |
| Physical Access | Buildings, floors, zones, rooms, doors, locks, turnstiles, lockers, parking |
| Mobility | Vehicles, fleets, charging, digital car keys |
| Robotics & Drones | Robot authorization, mission authorization, airspace/geo-fenced authority |
| AI Agents | Agent identity, delegated authority, tool access, liability, auditability |
| Digital Twins | Twin identity bound to physical counterpart |
| Decentralized Identity | DIDs, verifiable credentials, wallets, selective disclosure |
| Fraud & Risk | Signals, scoring, step-up, account takeover, synthetic identity |
| KYC / KYB / AML | Proofing, screening, monitoring |
| Consent & Privacy | Purpose-bound consent, data-subject rights, residency |
| Compliance | Control frameworks, evidence, continuous compliance |
| Continuity | Succession, inheritance, digital estate, organizational continuity |

### 01.3.2 Out of Scope (by design, delegated to adapters or adjacent systems)

- Business-domain transaction processing (payments, orders, claims) — the platform *authorizes* them, it does not *execute* them.
- Content storage of protected resources — the platform governs access, not content.
- Low-level physical actuation firmware — the platform issues authorizations; devices enforce.
- Legal adjudication — the platform produces evidence; humans and courts adjudicate.

## 01.4 Principles

| ID | Principle | Statement |
|---|---|---|
| P-01 | Universality | One model serves every actor type, resource type, industry and jurisdiction. |
| P-02 | Neutrality | No technology, vendor, cloud, database, protocol, runtime, device or language is privileged by the core. |
| P-03 | Least Authority | Every principal holds the minimum authority needed, for the minimum time, in the minimum scope. |
| P-04 | Explicit Authority | No authority exists without an explicit, recorded, traceable grant. |
| P-05 | Attenuation | Delegated authority MUST be ≤ the delegator's authority in every dimension (scope, time, actions, constraints). |
| P-06 | Never Trust, Always Verify | Location, network or prior session never implies trust. |
| P-07 | Continuous Evaluation | Trust, risk and authorization are re-evaluated on change, not only at login. |
| P-08 | Explainability | Every decision can be explained in human-readable form, citing policies, facts and scores. |
| P-09 | Evidence by Default | Every security-relevant action produces tamper-evident evidence. |
| P-10 | Privacy by Design & Default | Collect minimum, retain minimum, disclose minimum, process only for consented or lawful purposes. |
| P-11 | Sovereignty | Data and decisions respect the jurisdiction they belong to. |
| P-12 | Separation of Duties | No single principal can both request and approve, or both administer and audit, a sensitive action. |
| P-13 | Fail-Safe Defaults | On uncertainty, deny digital access; for life-safety physical systems, follow the declared Life-Safety Profile (§21). |
| P-14 | Human Accountability | Every non-human principal has an accountable human or legal-entity principal. |
| P-15 | Crypto Agility | No algorithm is permanent; every cryptographic artifact is algorithm-tagged and replaceable. |
| P-16 | Extension by Registration | New kinds of things enter via registries and adapters, never via core redesign. |
| P-17 | Determinism | Same inputs + same policy version + same model versions ⇒ same decision. |
| P-18 | Locality of Decision | Decisions can be made at the edge, offline, under pre-authorized bounded policy. |
| P-19 | Reversibility | Every grant is revocable; every revocation propagates within a bounded, declared time. |
| P-20 | Inclusiveness | Identity proofing and authentication paths accommodate disability, low literacy, low connectivity, and lack of formal documents. |

## 01.5 Constitutional Laws

Laws are absolute. Violations are Severity-1 defects.

**LAW 1 — Law of Identity.** Every actor that performs an action MUST be a registered Principal with a UID. Anonymous action is represented as an explicit *Anonymous* or *Pseudonymous Principal*, never as absence of a principal.

**LAW 2 — Law of Authority Provenance.** Every Permission, Entitlement, Delegation and Role Assignment MUST carry an Authority Chain that terminates at a registered Root of Authority. A grant whose chain is broken is void.

**LAW 3 — Law of Attenuation.** A delegate's effective authority is the intersection of (a) the delegator's effective authority at decision time, (b) the delegation's constraints, and (c) all applicable policies. It can never exceed any of them.

**LAW 4 — Law of Decision.** Every access to a protected resource MUST pass through a Policy Decision Point (or a pre-authorized edge decision derived from one). No resource owner may bypass the decision pipeline except via a declared and audited Break-Glass procedure.

**LAW 5 — Law of Evidence.** Every decision, grant, revocation, administrative change, and break-glass action MUST produce an Evidence Record that is append-only, hash-chained, signed, and time-stamped. Evidence is never edited; corrections are new records referencing the original.

**LAW 6 — Law of Accountability.** Every non-human Principal (device, workload, agent, robot, vehicle, drone, twin) MUST have at least one Accountable Party — a human or legal-entity Principal — at all times. Orphaned non-human principals MUST be suspended automatically.

**LAW 7 — Law of Consent and Lawful Basis.** Personal data MUST NOT be processed without a recorded Lawful Basis (consent, contract, legal obligation, vital interest, public task, or legitimate interest, or the jurisdictional equivalent). Consent withdrawal MUST propagate to all processors within the declared SLA.

**LAW 8 — Law of Sovereignty.** Data and evidence classified to a Sovereign Domain MUST be stored and processed only where that domain's residency policy permits. Cross-sovereign flows require an explicit Transfer Mechanism record.

**LAW 9 — Law of Revocability.** Every grant, credential, key, session, consent and delegation MUST be revocable, and the revocation propagation bound (max staleness) MUST be declared per object class.

**LAW 10 — Law of Separation.** The administrator of a control MUST NOT be its sole auditor. The requester of a sensitive grant MUST NOT be its sole approver. The author of a policy MUST NOT be its sole approver for production activation.

**LAW 11 — Law of Neutrality.** Core domains MUST depend only on abstract contracts (§25). A direct dependency on a concrete technology inside a core domain is a constitutional violation.

**LAW 12 — Law of Explainability.** Every Decision MUST be explainable on demand with: the request, the matched policies and rules, the trust and risk inputs with their contributing factors, and the obligations imposed.

**LAW 13 — Law of Life Safety.** No authorization rule may prevent egress from a physical space during a declared life-safety emergency. Life-safety overrides are governed by the jurisdiction's code profile and are themselves evidenced.

**LAW 14 — Law of Human Override for Autonomy.** Every autonomous agent, robot, vehicle and drone authorization MUST support an authoritative human/legal override path (suspend, revoke, recall) that is independent of the agent's own cooperation.

**LAW 15 — Law of Minimal Disclosure.** Relying parties receive the minimum claims necessary for their decision; derived predicates (e.g., "over 18") are preferred over raw attributes (e.g., birth date).

**LAW 16 — Law of Non-Repudiation of Governance.** Changes to policies, roles, roots of authority, trust anchors and the Constitution itself MUST be signed by their approvers and recorded as evidence.

## 01.6 Design Mandates

| ID | Mandate |
|---|---|
| DM-01 | All objects follow the Canonical Object Model (§06); domain-specific fields go in typed, schema-registered extensions. |
| DM-02 | All state changes occur through declared State Machines (§07); direct field mutation of `state` is prohibited. |
| DM-03 | All state changes emit Events (§18) via a transactional outbox; no state change without its event. |
| DM-04 | All decisions use the Decision Model (§13). |
| DM-05 | All APIs are versioned, contract-first, and backward compatible within a major version (§17, §29). |
| DM-06 | All infrastructure access goes through Infrastructure Contracts (§25). |
| DM-07 | All cryptography goes through the Crypto Abstraction (§19.7), using algorithm identifiers from the Algorithm Registry. |
| DM-08 | All human-facing text is localized via `LocalizedText`; no hardcoded language. |
| DM-09 | All enumerations are registry-governed (`Enum<Registry>`). |
| DM-10 | All tenants are isolated logically by default and physically on demand (Isolation Tiers §26). |
| DM-11 | All personal data fields are tagged with Data Classification and Purpose metadata at schema level. |
| DM-12 | All long-running processes are modeled as Workflows (§16) with compensations. |
| DM-13 | All components expose health, metrics, logs, traces per §28. |
| DM-14 | All decision paths have an offline/edge mode or an explicit declaration that none is permitted. |
| DM-15 | All non-human principals declare an Accountable Party and a Kill Path. |
| DM-16 | All machine learning models used in trust/risk/fraud are registered, versioned, explainable and bias-monitored. |

## 01.7 Architectural Constraints

| ID | Constraint | Rationale |
|---|---|---|
| AC-01 | Decision latency budget: p99 ≤ 10 ms in-region for cached-policy online decisions; p99 ≤ 50 ms with fresh risk scoring; edge offline decisions ≤ 5 ms. | Access is on the hot path of every request and every door. |
| AC-02 | Revocation propagation: ≤ 5 s for online PEPs, ≤ declared `max_offline_window` for offline devices (default 24 h, minimum configurable 60 s). | Bounded exposure. |
| AC-03 | Evidence durability: ≥ 11 nines equivalent, geo-redundant within sovereignty boundary. | Legal defensibility. |
| AC-04 | Scale envelope: 10¹⁰ principals, 10¹² relationships, 10⁷ decisions/s globally, 10⁶ events/s per region. | Planet-scale CIAM + IoT + agents. |
| AC-05 | Availability: decision plane ≥ 99.999%; administrative plane ≥ 99.95%; evidence ingestion ≥ 99.99% with zero loss (buffered). | Decisions must not be the outage. |
| AC-06 | Multi-region active-active for decision plane; consistency model per object class declared (§25). | Global operation. |
| AC-07 | No single cryptographic algorithm family may be the sole protection for any long-lived secret beyond its declared crypto-period. | Quantum readiness. |
| AC-08 | Tenant noisy-neighbour isolation: per-tenant quotas on every shared resource. | Fairness and safety. |
| AC-09 | The control plane MUST be operable when any single cloud/provider/region is unavailable. | Neutrality made real. |
| AC-10 | All administrative operations MUST be achievable via API; UI is a client of the API. | Automation and auditability. |

## 01.8 Governance Rules

### 01.8.1 Governance Bodies

| Body | Composition | Authority |
|---|---|---|
| **Constitutional Council** | Chief Architect, Chief Security Officer, Chief Privacy Officer, General Counsel delegate, independent member | Ratifies amendments to §01; final arbiter of conflicts. |
| **Architecture Council** | Domain architects of each bounded context | Approves ADRs, schema major versions, new registries. |
| **Trust & Risk Board** | Trust architect, risk lead, fraud lead, ML governance lead, ethics delegate | Approves trust/risk model versions, thresholds, ML models. |
| **Policy Governance Board** (per tenant and platform) | Policy owners, compliance, security | Approves platform-level and tenant-level policy sets. |
| **Registry Stewards** | One per registry | Approve registry entries and deprecations. |
| **Security Review Board** | Security architects, red team lead | Threat-model sign-off; crypto policy. |
| **Agent Governance Board** | AI safety, legal, product, security | Approves agent classes, autonomy levels, liability profiles. |

### 01.8.2 Decision Rights (RACI excerpt)

| Decision | Responsible | Accountable | Consulted | Informed |
|---|---|---|---|---|
| Constitutional amendment | Architecture Council | Constitutional Council | All boards | All tenants |
| New Principal Type | Registry Steward (Type Registry) | Architecture Council | Security, Privacy | Engineering |
| New crypto algorithm admission | Crypto Steward | Security Review Board | Compliance | Engineering |
| Trust model version | Trust architect | Trust & Risk Board | Privacy, Ethics | Tenants |
| Risk threshold change (platform default) | Risk lead | Trust & Risk Board | Fraud, Product | Tenants |
| Tenant policy activation | Tenant policy author | Tenant policy approver | Tenant compliance | Tenant auditors |
| Break-glass invocation | Requesting operator | Break-glass approver(s) | Security on-call | Audit |

### 01.8.3 Governance Invariants

1. Every governance decision is recorded as a Governance Evidence Record with signatures of all accountable approvers (LAW 16).
2. Quorum rules: amendments need ≥ ⅔ of Constitutional Council; ADRs need Architecture Council majority with no security veto.
3. Any board member may raise a **Constitutional Objection**, which freezes the change until resolved by the Constitutional Council.
4. Emergency changes (security incident) may be enacted by the Security Review Board alone, expire after 30 days unless ratified, and are reported to the Constitutional Council within 72 hours.

## 01.9 Evolution Rules

### 01.9.1 Amendment Process

```
Proposal (RFC) → Impact Analysis (all 30 sections) → Public Comment (≥ 14 days)
 → Architecture Council Review → Security & Privacy Review
 → Constitutional Council Vote (≥ ⅔) → Signed Ratification Evidence
 → Versioned Publication → Migration Plan → Effective Date
```

### 01.9.2 Versioning of the Constitution

- Semantic versioning: MAJOR (law added/removed/semantically changed), MINOR (principle/mandate added), PATCH (clarification).
- A MAJOR change requires a migration plan for every affected tenant and a compatibility window ≥ 12 months.

### 01.9.3 Extension Without Redesign — The Admission Protocol

A new paradigm (e.g., a new kind of agent, credential format, protocol, regulation, planetary jurisdiction) is admitted by:

1. **Ontology mapping** — express it in terms of existing ontology concepts (§02). If impossible, propose an ontology extension (MINOR amendment).
2. **Type registration** — register the new Principal Type / Credential Type / Resource Type / Protocol / Jurisdiction in the Type Registry with schema.
3. **Adapter implementation** — implement the adapter against the relevant contract (§25, §17.9).
4. **Policy vocabulary** — register new attributes in the Attribute Registry so policies can reference them.
5. **Trust & risk profile** — register trust sources and risk factors.
6. **Conformance testing** — pass the conformance suite (§29.4).
7. **Activation** — activate via feature governance, tenant by tenant.

No step requires modification of core domains. If a step does, that reveals an ontology gap that MUST be fixed by amendment, not by local special-casing.

### 01.9.4 Deprecation Rules

- Deprecation notice ≥ 12 months for public APIs and registry entries in active use.
- Deprecated items remain resolvable (read) for ≥ the longest retention period of any evidence referencing them.
- Cryptographic deprecations follow the Crypto Agility schedule (§19.7) and may be accelerated by Security Review Board on credible break.

### 01.9.5 Constitutional Fitness Functions

Automated checks executed continuously in CI and production (§29):

| Fitness Function | Checks |
|---|---|
| FF-NEUTRAL | No core module imports a concrete infrastructure SDK. |
| FF-EVIDENCE | Every state-changing endpoint has an evidence emission path; sampled production reconciliation of state changes vs evidence = 100%. |
| FF-AUTHCHAIN | Sampled grants have resolvable authority chains to a root. |
| FF-ACCOUNTABLE | Zero non-human principals without Accountable Party for > grace period. |
| FF-REVOKE | Measured revocation propagation ≤ declared bound. |
| FF-EXPLAIN | Sampled decisions produce complete explanations. |
| FF-RESIDENCY | No sovereign-classified data observed outside permitted locations. |
| FF-CRYPTO | No artifact uses an algorithm with status `prohibited` in the Algorithm Registry. |
