# SECTION 30 — MASTER ARCHITECTURAL DIAGRAMS

> Informative visual reference. Where a diagram and a normative section disagree, the normative section prevails (§00.1).

---

## 30.1 Capability Map

```
╔══════════════════════════════════════════════════════════════════════════════════════════════════╗
║                                UCP-TRUST Ω∞  —  CAPABILITY MAP                                   ║
╠══════════════════════════════════════════════════════════════════════════════════════════════════╣
║ IDENTITY                     │ ACCESS                        │ TRUST & RISK                       ║
║  ▸ Identity Management       │  ▸ Authorization (Decision)   │  ▸ Trust Computation               ║
║  ▸ Registration & Onboarding │  ▸ Authority & Delegation     │  ▸ Risk Scoring                    ║
║  ▸ Proofing / KYC / KYB / AML│  ▸ Entitlements & Roles       │  ▸ Fraud Detection & Cases         ║
║  ▸ Authentication            │  ▸ Relationship Management    │  ▸ Attestation Verification        ║
║  ▸ Session Management        │  ▸ Policy Lifecycle           │                                    ║
║  ▸ Federation & DID/VC       │  ▸ IGA  ▸ PAM                 │                                    ║
║  ▸ Machine/Workload Identity │  ▸ Contract-Driven Entitlement│                                    ║
║  ▸ Tenancy & Org Hierarchy   │                               │                                    ║
╟──────────────────────────────┼───────────────────────────────┼────────────────────────────────────╢
║ GOVERNANCE & COMPLIANCE      │ CONTEXT                       │ PHYSICAL & MACHINE                 ║
║  ▸ Platform/Tenant Governance│  ▸ Jurisdiction Resolution    │  ▸ Device Identity & Mgmt          ║
║  ▸ Continuous Compliance     │  ▸ Sovereignty & Residency    │  ▸ IoT Fleet & OTA Governance      ║
║  ▸ Consent Management        │  ▸ Localization               │  ▸ Physical Access Control         ║
║  ▸ Privacy & DSR             │  ▸ Language Services          │  ▸ Digital Keys                    ║
║                              │                               │  ▸ Vehicles ▸ Robots ▸ Drones      ║
╟──────────────────────────────┼───────────────────────────────┼────────────────────────────────────╢
║ AGENCY                       │ ACCOUNTABILITY                │ CONTINUITY                         ║
║  ▸ Agency & Mandates         │  ▸ Evidence Management        │  ▸ Organizational Continuity       ║
║  ▸ AI Agent Governance       │  ▸ Audit  ▸ Forensics         │  ▸ Succession                      ║
║  ▸ Tool Gateway              │  ▸ Observability              │  ▸ Digital Inheritance             ║
╟──────────────────────────────┴───────────────────────────────┴────────────────────────────────────╢
║ PLATFORM FOUNDATION:  Registry Services · Workflow · Notification · Credential/Key/Cert Mgmt ·      ║
║                       Crypto Agility · Infrastructure Contracts                                    ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

## 30.2 Domain Map (Context Map)

```
                         ┌──────────┐      ┌──────────┐      ┌──────────┐
                         │   JUR    │─────►│   SOV    │      │ L10N/LNG │
                         └────┬─────┘      └────┬─────┘      └────┬─────┘
                              │ PL               │ PL              │ OHS
       ┌──────────┐     ┌─────▼────────────────────▼───────────────▼──────┐     ┌──────────┐
       │   FED    │────►│                   IDN (Identity)                │◄────│   REG    │
       │ (ACL in) │ ACL │   Principals · Identifiers · Attributes ·       │ cmd │ proofing │
       └────┬─────┘     │   Personas · Accounts · Profiles                │     │ KYC/AML  │
            │           └──┬────────┬───────────┬───────────┬─────────────┘     └────┬─────┘
            │              │ PL     │ PL        │ PL        │ PL                     │
       ┌────▼─────┐   ┌────▼───┐ ┌──▼─────┐ ┌───▼────┐ ┌────▼────┐               ┌───▼────┐
       │   ATN    │   │  AUT   │ │  ENT   │ │  RLN   │ │   TEN   │               │  FRD   │
       │ sessions │   │ grants │ │ roles  │ │ graph  │ │ scopes  │               │  RSK   │
       └────┬─────┘   └────┬───┘ └───┬────┘ └───┬────┘ └────┬────┘               └───┬────┘
            │              └─────────┴────┬─────┴───────────┘                        │
            │                             │ PIPs                                     │
            │      ┌──────────┐     ┌─────▼──────────────────────────┐   ┌───────────▼──┐
            └─────►│   TRS    │────►│          DEC (Decision)        │◄──│     CMP      │
                   │  trust   │     │  PDP · Rule Engine · Bundles   │   │  CNS · PRV   │
                   └────▲─────┘     └─────▲───────────────┬──────────┘   └──────────────┘
                        │ signals         │ POL bundles   │ decisions → PEPs
                   ┌────┴─────┐     ┌─────┴────┐          │
                   │   ATT    │     │   POL    │          ▼
                   └────▲─────┘     └─────▲────┘   ┌──────────────────────────────────────┐
                        │                 │        │ PEP-hosting domains:                  │
           ┌────────────┴───┐        ┌────┴───┐    │  PAC · DKY · VEH · ROB · DRN · IOT ·  │
           │ DEV · IOT · MID│        │  GOV   │    │  AIA (tool gateway) · MID · apps      │
           └────────────────┘        │IGA·PAM │    └──────────────────────────────────────┘
                                     └────────┘
   Cross-cutting downstream of everything:  EVD ◄── all evidence · AUD · FOR · OBS
   Continuity:  CON · SUC · INH  (consume IDN/AUT/RLN events; issue commands to AUT/IDN)
   Platform:    RGY · WFL · NTF · CKM  (upstream OHS to all)
```

## 30.3 Component Map

```
┌───────────────────────────────────────── EXPERIENCE ──────────────────────────────────────────┐
│ End-user Self-Service │ Admin Console │ Auditor Portal │ Developer Portal │ SOC/Physical Ops UI │
└───────────────────────────────────────────────┬───────────────────────────────────────────────┘
┌──────────────────────────────────────────── INTERFACE ─────────────────────────────────────────┐
│ API Gateway │ Federation Endpoints (protocol adapters) │ Device Gateway │ Agent Tool Gateway   │
└──────┬───────────────────┬───────────────────────────────┬────────────────────┬────────────────┘
       │                   │                               │                    │
┌──────▼───────────────────▼────────── DECISION PLANE ─────▼────────────────────▼────────────────┐
│ PDP Service ─ Rule Engine ─ Decision Cache │ Attribute Hub (PIP) │ Graph Check │ Status Service │
│ Trust Engine │ Risk Engine ─ Model Serving Port │ Bundle Compiler ─ Bundle Distributor           │
└──────┬─────────────────────────────────────────────────────────────────────────────────────────┘
┌──────▼───────────────────────────────────── DOMAIN PLANE ──────────────────────────────────────┐
│ Identity │ Registration │ Authentication │ Federation │ MachineId │ Tenancy │ Authority          │
│ Entitlement │ Relationship │ Policy │ Governance(IGA/PAM) │ Compliance │ Consent │ Privacy       │
│ Jurisdiction │ Sovereignty │ L10N │ Device │ IoT/OTA │ PhysicalAccess │ DigitalKey │ Vehicle     │
│ Robot │ Drone │ Agent │ AI-Agent(Mandates, Checkpoints, Behavior Monitor, Run Ledger)          │
│ Fraud(Streaming, Cases) │ Attestation │ Contract │ Continuity │ Succession │ Inheritance         │
└──────┬─────────────────────────────────────────────────────────────────────────────────────────┘
┌──────▼──────────────────────────── ACCOUNTABILITY PLANE ───────────────────────────────────────┐
│ Outbox Relay → Evidence Ledger (chain · seal · anchor · prove · shred) │ Audit │ Forensics │ OBS │
└──────┬─────────────────────────────────────────────────────────────────────────────────────────┘
┌──────▼───────────────────────────────── PLATFORM PLANE ────────────────────────────────────────┐
│ Registry (types, schemas, attributes, actions, purposes, algorithms, jurisdictions, protocols)  │
│ Workflow Engine Port │ Notification │ Crypto Service (KMS, CA, Tokens, Secrets) │ Config/Feature │
└──────┬─────────────────────────────────────────────────────────────────────────────────────────┘
┌──────▼───────────────────────────── INFRASTRUCTURE CONTRACTS ──────────────────────────────────┐
│ AggregateStore │ LedgerStore │ Blob │ KV/Cache │ TimeSeries │ Compute │ EventStream │ Queue │    │
│ EdgeSync │ Search │ Graph │ Workflow │ KeyManager │ SecretStore │ TrustedTime │ Randomness │ ... │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
EDGE: Edge Runtime (edge PDP · evidence buffer · sync agent · local PEP adapters) on controllers, vehicles, robots, gateways
```

## 30.4 Runtime Diagram (Command & Decision Paths)

```
 (A) DECISION PATH — hot path, p99 ≤ 10 ms
 ┌──────┐  1 req   ┌──────┐  2 DecisionRequest (signed, mutual auth)   ┌──────────────────────────────────┐
 │Client├─────────►│ PEP  ├────────────────────────────────────►│ PDP                               │
 └──────┘          └──▲───┘                                     │ 3 normalize  4 bundle/target index│
                      │                                         │ 5 ║ PIP cache  ║ graph check      │
                      │                                         │   ║ trust get  ║ risk assess      │
                      │                                         │   ║ compliance gate              │
                      │ 8 Decision{outcome, obligations,        │ 6 combine → obligations → explain │
                      │   constraints, ttl, evidence_ref}       │ 7 evidence → durable buffer       │
                      └─────────────────────────────────────────┴──────────────┬───────────────────┘
                 9 enforce + report obligation fulfillment                       │ async
                                                                                 ▼
                                                                        Evidence Ledger (chain/seal)

 (B) COMMAND PATH — state change
 Client → GW → Domain Service: authorize(command) via PDP → load aggregate → state machine guard
        → apply → [ save aggregate + outbox(event, evidence) ] atomic → 200 + consistency token
 Outbox Relay → EventStream (domain topic, P0 if revocation) → consumers:
        projections · other domains · workflows · TRS/RSK signals · PDP cache invalidation · edge deltas
        → Evidence Ledger append

 (C) CONTINUOUS EVALUATION
 Signal ─► TRS/RSK ─► level change ─► ATN session manager ─► step-up | revoke ─► status ─► PEPs/edge (P0)
```

## 30.5 Registry Diagram

```
                              ┌────────────────────────────────────────┐
                              │        META-REGISTRIES (global)        │
                              │ Type · Schema · Attribute · Action ·   │
                              │ Purpose · Algorithm · Jurisdiction ·   │
                              │ Protocol Adapter · Relationship Type · │
                              │ Obligation · Event Type · Locale       │
                              └───────┬───────────────┬────────────────┘
                     defines kinds &  │               │ signed snapshots
                     vocabularies     ▼               ▼
┌────────────────────────── per Sovereign Domain / Cell ─────────────────────────────────────────┐
│ ENTITY REGISTRIES          NORMATIVE REGISTRIES        TRUST REGISTRIES        STATUS REGISTRY   │
│ ┌──────────────┐           ┌─────────────────┐         ┌────────────────┐      ┌──────────────┐ │
│ │ Principal    │◄─grants──►│ Policy          │         │ Trust Anchor   │      │ Revocation / │ │
│ │ Resource     │           │ Role/Entitlement│         │ Issuer         │─────►│ Status Lists │ │
│ │ Device       │           │ Regulation/Ctrl │         │ Fed. Partner   │      │ (credentials,│ │
│ │ Agent        │           │ Consent Template│         │ Trust Framework│      │ keys, grants,│ │
│ │ Workload     │           │ Contract        │         └────────────────┘      │ devices,     │ │
│ │ Credential   │           │ Workflow Defs   │                                 │ sessions)    │ │
│ │ Spatial      │           └─────────────────┘                                 └──────┬───────┘ │
│ │ Vehicle/Robot│                                                                      │         │
│ │ /Drone       │──── edges ───► Relationship Graph ◄──── Authority Graph               │         │
│ │ Tenant/Scope │                                                                      │         │
│ └──────────────┘                                                                      │         │
└───────────────────────────────────────────────────────────────────────────────────────┼─────────┘
                       distribution: PDP replicas · edge bundles · public status endpoints ◄┘
```

## 30.6 Trust Flow Diagram

```
 TRUST SOURCES                       SIGNALS                    TRUST ENGINE                    CONSUMERS
 ┌───────────────────┐          ┌──────────────┐        ┌───────────────────────────┐
 │ Proofing / VC      │─IDA+──► │              │        │ per dimension d:          │   ┌──────────────────┐
 │ Authentication     │─AUS±──► │  normalize   │        │  α_d += Σ m·ρ·f(t)  (+)   │──►│ DEC trust gate    │
 │ Attestation        │─DIN±──► │  weight by   │───────►│  β_d += Σ m·ρ·f(t)·ν (−)  │   ├──────────────────┤
 │ Behavior analytics │─BEH±──► │  reliability │        │  score = α/(α+β)          │──►│ ATN continuous    │
 │ Fraud engine       │─REP−──► │  ρ, freshness│        │  conf  = e/(e+k)          │   │ evaluation        │
 │ Screening / CMP    │─CMP±──► │  f(t)        │        │ purpose profile:          │   ├──────────────────┤
 │ Relationships      │─REL+──► │              │        │  composite (conf-weighted)│──►│ AIA autonomy      │
 │ Certification body │─CPT+──► │ self-asserted│        │  floors → weakest-link    │   │ governor          │
 │ Peer vouching      │─SOC+──► │ cap 0.3      │        │  → level T0..T5           │   ├──────────────────┤
 └───────────────────┘          └──────────────┘        │  hysteresis ±0.02         │──►│ Edge predicates   │
        ▲                                               └────────────┬──────────────┘   ├──────────────────┤
        │ outcome feedback (confirmed fraud ⇒ source ρ recalibration) │ trust.score.changed│ Cross-tenant      │
        └─────────────────────────────────────────────────────────────┘                   │ trust assertions  │
                                                                                         └──────────────────┘
 TRANSFER RULES (explicit only): vouching (δ≤0.5, ≤2 hops) · org→member (×0.6) · framework mapping ·
                                 device→session (binding) · gateway→child (≤) · principal↛agent (never)
 REVOCATION: compromise/fraud ⇒ T0 immediately ⇒ sessions revoked ⇒ dependent grants suspended
```

## 30.7 Decision Flow Diagram

```
                    DecisionRequest
                          │
                 ┌────────▼────────┐  unregistered action / unauth PEP
                 │ 1 NORMALIZE     ├────────────────────────────────────────────► DENY
                 └────────┬────────┘
                 ┌────────▼────────┐  life-safety egress / override channel
                 │ 2 CONSTITUTIONAL├────────────────────────────────────────────► PERMIT (mandatory)
                 └────────┬────────┘
                 ┌────────▼────────┐  principal/session/agent not ACTIVE
                 │ 3 SUBJECT STATE ├────────────────────────────────────────────► DENY
                 └────────┬────────┘
                 ┌────────▼────────┐  broken chain / attenuation fail / ceiling
                 │ 4 AUTHORITY     ├────────────────────────────────────────────► DENY
                 └────────┬────────┘
                 ┌────────▼────────┐  sanctions / no lawful basis / residency
                 │ 5 COMPLIANCE    ├────────────────────────────────────────────► DENY
                 └────────┬────────┘
                 ┌────────▼────────┐  layers L1..L9, combining algorithms
                 │ 6 POLICY        ├──DENY / NOT_APPLICABLE──────────────────────► DENY
                 └────────┬────────┘──INDETERMINATE──► Fail-Safe Profile
                          │ PERMIT(+obligations) / CHALLENGE / DEFER
                 ┌────────▼────────┐  below floor, not challengeable
                 │ 7 TRUST GATE    ├────────────────────────────────────────────► DENY
                 └────────┬────────┘  challengeable ──► (accumulate CHALLENGE)
                 ┌────────▼────────┐  R = L × I (trust-adjusted)
                 │ 8 RISK          ├── treatment matrix: PERMIT | +obligations | CHALLENGE | DEFER | DENY
                 └────────┬────────┘
                 ┌────────▼────────┐  most restrictive wins; obligations unioned (most restrictive params)
                 │ 9 COMBINE       │
                 └────────┬────────┘
                 ┌────────▼────────┐  obligation unsupported by PEP ──────────────► DENY
                 │10 OBLIGATIONS   │
                 └────────┬────────┘
                 ┌────────▼────────┐
                 │11 EXPLAIN       │  requester view (minimal) · admin/auditor view (full)
                 └────────┬────────┘
                 ┌────────▼────────┐
                 │12 EVIDENCE      │  inputs digest · versions · matched rules · trust · risk
                 └────────┬────────┘
                          ▼
              Decision → PEP enforces
```

## 30.8 Device Authorization Diagram

```
 MANUFACTURER              PLATFORM (DEV / ATT / CKM / IOT / DEC)                     DEVICE
 ┌───────────┐  birth ids +  ┌───────────────────────────────────────────┐
 │ Factory   ├─endorsements─►│ Device Registry (MANUFACTURED)             │
 └─────┬─────┘               └───────────────────────────────────────────┘
       │ vouchers  ┌────────────┐  ┌────────┐
       └──────────►│Distributor ├─►│ Owner  │── claim(voucher chain) ──► DEV: verify chain ─► ENROLLED
                   └────────────┘  └────────┘
                                                           ┌──────────────────────────────────┐
           bootstrap (birth credential, mutual auth) ◄─────┤ Device boots; contacts enrollment │
                                                           └──────────────────────────────────┘
           ATT: nonce ───────────────────────────────────────────────► attester collects claims
           ATT: ◄──────────────────────────── signed evidence (boot/fw measurements, config)
           ATT: verify chain→endorsement→anchor; compare reference values; freshness
                ├─ FAIL ─► QUARANTINED (no operational creds) ─► remediation / re-attest
                └─ PASS ─► AttestationResult{DAL, expires} ─► TRS (D-DIN, D-PRV)
           CKM: issue operational credential (CSR from device key) ──────────────► device stores in SE
           AUT: bind accountable party ; IOT: apply config ; DEC: edge bundle (if PEP-class)
           DEV: ACTIVE
 RUNTIME:
   Device action (as principal)  ──► PEP/PDP: device:<action>  (posture fresh? DAL ≥ x? trust?)
   Command to device (as resource) ─► PDP: device:<command> by commanding principal (+ safety obligations)
   OTA: release (vendor sig) + tenant countersig + SoD approvals + staged waves + post-update attestation
   Revocation: compromise ⇒ creds revoked (P0) ⇒ status ⇒ gateways/services deny
```

## 30.9 Physical Access Diagram

```
  ADMIN / ISSUER                        CONTROL PLANE (regional cell)                    SITE (edge)
 ┌──────────────┐ grant (role/visit/  ┌───────────────────────────────┐  signed bundle  ┌──────────────────────┐
 │ Zone owner / ├─booking/lease)─────►│ AUT ─► DKY: issue holder-bound├─ + key lists ──►│ Site Controller       │
 │ host / owner │                     │ key K (attenuated if shared)  │  + status Δ     │ (edge PDP, evidence   │
 └──────────────┘                     │ PAC: spatial model, schedules,│  + threat mode  │  buffer, trusted time)│
                                      │ threat level, life-safety prof│◄─ evidence ─────┤                       │
                                      │ DEC: regional PDP (L5 online) │   upload        └───┬───────────┬───────┘
                                      └───────────────────────────────┘                     │ bus/mesh  │
                                                                                     ┌───────▼──┐   ┌────▼──────┐
  HOLDER                                                                             │Door ctrl │   │Smart lock │
 ┌──────────────┐   1 approach                                                       │+ reader  │   │(offline)  │
 │ Phone/wearable├─────────────────────────────────────────────────────────────────►│          │   │           │
 │ wallet (K,    │◄── 2 challenge{nonce, portal, time} ──────────────────────────────┤          │   │           │
 │ holder key in │─── 3 user verify (L4+) → sig_holder(challenge) [+K offline] ─────►│ 4 verify │   │           │
 │ secure elem.) │                                                                   │  K, sig, │   │           │
 └──────────────┘                                                                    │  schedule│   │           │
                                                                                     │  threat  │   │           │
                                                                                     │  APB, 2P │   │           │
              5 PERMIT ⇒ actuate (dwell) + obligations | DENY ⇒ feedback             └────┬─────┘   └───────────┘
              6 local evidence chain ⇒ upload ⇒ physical.access.granted|denied           │
  EMERGENCY: fire panel / SOC (EMERGENCY authority) ─► P0 lane ─► all controllers ─► LOCKDOWN|EVACUATION
             LAW 13: egress portals always free; ALL_CLEAR requires second authority
```

## 30.10 AI Agent Diagram

```
 ┌──────────────── PRINCIPAL (human / org) ─────────────────┐
 │ reviews mandate (plain language) · step-up · signs        │──── mandate: purpose, tools, scopes,
 │ approves checkpoints · can pause/kill at any time (LAW 14)│     spend cap, duration, checkpoints
 └───────────────▲───────────────────────────────┬───────────┘
                 │ checkpoint (DEFER)            │ issue mandate (attenuated ⊆ principal authority)
                 │                               ▼
 ┌───────────────┴──────────┐       ┌──────────────────────────────────────────────────────────────┐
 │ Checkpoint Service        │       │ AUT (mandates)  ·  AIA registry (class, instance, model       │
 └───────────────▲──────────┘       │ binding, tool grants, autonomy profile, liability profile)    │
                 │                   └──────────────────────────────┬───────────────────────────────┘
 ┌───────────────┴──────────── AGENT RUNTIME ─────────────┐         │ PIPs
 │ AgentInstance (cert: class, model digest, deployer)     │         ▼
 │ reasoning loop ──► tool intent {tool, args}             │   ┌────────────────────────────────────┐
 │   ▲ untrusted inputs (web, docs, email) cannot alter    │   │ PDP: chain [agent→(sub-agents)→    │
 │   │ mandates/policies — they live outside the agent     │   │ principal]; mandate ∩ principal    │
 └───┼───────────────────────────┬─────────────────────────┘   │ authority ∩ tool grant ∩ autonomy  │
     │                           │ key-bound run token         │ ∩ class ceiling ∩ tenant policy;   │
     │ structured result/denial  ▼                             │ trust(agent); risk F-AGT-*; consent │
 ┌───┴──────────────────── TOOL GATEWAY (PEP) ──────────────┐   └──────────────▲─────────────────────┘
 │ authn agent · map tool→action · validate args ·          │──── decide ───────┘
 │ enforce constraints · meter spend/steps · route DEFER    │
 │ append AgentRun evidence chain                           │──► Tools / APIs / Robots (via ROB mission)
 └───────────────┬──────────────────────────────────────────┘
                 │ telemetry
                 ▼
 ┌──────────────────────────────┐   drift / injection / anomalies   ┌─────────────────────────────┐
 │ Behavioral Monitor           ├──────────────────────────────────►│ TRS (agent trust) → autonomy │
 └──────────────────────────────┘                                   │ reduce → RESTRICTED / kill   │
                                                                    └─────────────────────────────┘
 Accountability: actor=agent, on_behalf_of=principal, deployer=accountable party, liability profile, signed evidence
```

## 30.11 Deployment Diagram

```
                                  ┌──────────────────────────────────────────┐
                                  │ GLOBAL CONTROL SERVICES (no personal data)│
                                  │ meta-registries · cell directory ·         │
                                  │ artifact distribution · global edge routing│
                                  └──────┬───────────────┬──────────────┬─────┘
                ┌────────────────────────┘               │              └─────────────────────────┐
 ┌──────────────▼────────────── SOVEREIGN DOMAIN A ──────▼────────────┐   ┌──────── SOVEREIGN DOMAIN B ───┐
 │ Region A1 (3 zones)                 Region A2 (3 zones)             │   │ (same pattern; separate keys, │
 │ ┌──── Cell a1-01 (I1/I2) ───┐      ┌──── Cell a2-01 ───┐            │   │  operators, telemetry)        │
 │ │ GW PDP TRS RSK GRAPH      │◄────►│ active-active      │            │   └───────────────────────────────┘
 │ │ domain svcs EVD WFL CKM   │ repl │ decision plane     │            │
 │ └───────────────────────────┘      └────────────────────┘            │   ┌──────── AIR-GAPPED ENCLAVE ───┐
 │ ┌──── Cell a1-07 (I3 dedicated tenant) ───┐                          │   │ full platform; own Z0 roots;  │
 │ └─────────────────────────────────────────┘                          │   │ import/export stations        │
 │ Key domain A (protected modules; tenant-held options)                │   └───────────────────────────────┘
 └───────┬──────────────────────────────┬───────────────────────────────┘
         │ hybrid link (signed sync)     │ edge sync (bundles↓ evidence↑)
 ┌───────▼──────────────┐       ┌───────▼───────────────────────────────────────────────────────────┐
 │ CUSTOMER ON-PREM      │       │ EDGE TIERS                                                        │
 │ local PDP fleet,      │       │ E1 site controllers · depot servers · vehicle head units          │
 │ local PIP, HYOK keys  │       │ E2 door controllers · smart locks · robot/drone controllers ·     │
 └──────────────────────┘       │    IoT gateways (edge PDP-lite, SE-backed evidence chains)         │
                                │ E3 constrained sensors (via E2 gateways)                           │
                                └────────────────────────────────────────────────────────────────────┘
 Isolation tiers: I1 pooled · I2 pooled+ · I3 dedicated cell · I4 dedicated infra · I5 sovereign/air-gapped
```

## 30.12 Integration Diagram

```
                                    ┌───────────────────────────────┐
  RELYING PARTIES / APPS ──────────►│  Federation protocol adapters │◄────────── EXTERNAL IdPs / eID schemes
  (web, mobile, TV, SaaS, APIs)     │  (registered in RGY-PROTO)    │            (inbound, ACL claim mapping)
                                    └──────────────┬────────────────┘
  PEP SDKs (services, gateways,                    │
  data layers) ─────────── Decision API ──────────►│
                                                   │
  HR / ERP / CRM sources ── provisioning adapters ►│      ┌───────────────────────────────────────┐
  Target systems ◄──────── provisioning connectors─┤      │                                       │
                                                   ├─────►│           UCP-TRUST CORE              │
  Wallets / VC issuers & verifiers ◄─ VC/DID adapters ►   │  (domains · decision · evidence ·     │
                                                   │      │   registries · workflows)             │
  Document verification / biometrics / registries ─┤ ACL  │                                       │
  Sanctions / PEP / adverse-media lists ───────────┤ ACL  └───────────────────────────────────────┘
  Device manufacturers (birth ids, ref values) ────┤ ACL
  Physical access hardware (controllers, readers) ─┤ physical-access protocol adapters
  Vehicle / robot / drone platforms ───────────────┤ autonomy adapters
  Aviation/airspace authorities ───────────────────┤ external authority adapters
  AI agent runtimes / model providers ─────────────┤ tool gateway + model attestation adapters
  Payment / commerce / streaming / banking cores ──┤ Decision API + entitlement events
  Security tooling (SIEM, SOAR, threat intel) ─────┤ event subscriptions · shared security signals
  Regulators / auditors ───────────────────────────┤ regulator portal · signed audit packages
  Infrastructure providers ────────────────────────┘ §25 contracts (≥ 2 qualified providers each)

  Integration rules: every external system enters through an adapter registered in RGY-PROTO,
  behind an anti-corruption layer that maps to canonical objects; adapter outputs are provenance-tagged
  and their trust is bounded by the adapter's assurance; no core domain depends on an adapter directly.
```
