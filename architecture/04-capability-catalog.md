# SECTION 04 — CAPABILITY CATALOG

> Capabilities describe **what** the platform does, independent of **how**. Three levels: Capability (L1) → Sub-Capability (L2) → Micro-Capability (L3). Ownership is by bounded context (§05). Dependencies reference capability codes. Maturity uses the scale below with a target per Release Wave.

---

## 04.0 Conventions

### 04.0.1 Maturity Scale

| Level | Name | Definition |
|---|---|---|
| M0 | Absent | Not provided. |
| M1 | Initial | Functional for a single profile; manual operations. |
| M2 | Managed | Multi-tenant, API-complete, documented, monitored. |
| M3 | Defined | Policy-driven, all industry profiles, evidence-complete, conformance-tested. |
| M4 | Quantified | SLO-governed, continuously measured, auto-tuned thresholds, ML-assisted where applicable. |
| M5 | Optimizing | Self-healing, adaptive, formally verified critical paths, cross-ecosystem federation. |

### 04.0.2 Release Waves

| Wave | Theme | Exit Criterion |
|---|---|---|
| W1 | Foundation | Core identity, authn, authz, decision, evidence, policy, registry, tenant at M2. |
| W2 | Enterprise & Consumer | IGA, PAM, CIAM, consent, privacy, federation, risk, fraud at M3. |
| W3 | Physical & Machine | Devices, IoT, physical access, digital keys, vehicles, workloads at M3. |
| W4 | Autonomy & Ecosystem | AI agents, robots, drones, decentralized identity, cross-sovereign trust at M3; core at M4. |
| W5 | Optimization | Core at M5, all else at M4. |

### 04.0.3 Code Format

`CAP-<DOMAIN>-<nn>` (L1), `CAP-<DOMAIN>-<nn>.<m>` (L2); L3 micro-capabilities are listed inline as `.<m>.<k>`.

Domain codes (owners) are defined in §05.0.

---

## 04.1 Capability Map Summary (L1)

| Code | Capability | Owner | Depends On | Target (Wave → Maturity) |
|---|---|---|---|---|
| CAP-IDN-01 | Identity Management | IDN | RGY, EVD, PRV | W1→M2, W2→M3, W4→M4 |
| CAP-REG-01 | Registration & Onboarding | REG | IDN, CNS, RSK, FRD, WFL | W1→M2, W2→M3 |
| CAP-PRF-01 | Identity Proofing, KYC, KYB, AML | REG | IDN, ATT, RSK, JUR, CKM | W2→M3 |
| CAP-ATN-01 | Authentication | ATN | IDN, CKM, RSK, DEV | W1→M2, W2→M3, W4→M4 |
| CAP-SES-01 | Session Management | ATN | ATN, RSK, DEC | W1→M2, W2→M3 |
| CAP-FED-01 | Federation | FED | ATN, TRS, CKM | W2→M3 |
| CAP-AZN-01 | Authorization (Decision) | DEC | POL, TRS, RSK, RLN, ENT, AUT | W1→M2, W2→M3, W4→M4, W5→M5 |
| CAP-AUT-01 | Authority & Delegation | AUT | IDN, RLN, EVD | W1→M2, W2→M3 |
| CAP-ENT-01 | Entitlements & Roles | ENT | AUT, POL, CTR | W1→M2, W2→M3 |
| CAP-IGA-01 | Identity Governance & Administration | GOV | ENT, AUT, WFL, CMP | W2→M3 |
| CAP-PAM-01 | Privileged Access Management | GOV | AZN, CKM, OBS, WFL | W2→M3 |
| CAP-TRS-01 | Trust Computation | TRS | ATT, RSK, FRD, RLN | W2→M3, W4→M4 |
| CAP-RLN-01 | Relationship Management | RLN | IDN, AUT, GRF | W1→M2, W2→M3 |
| CAP-POL-01 | Policy Lifecycle | POL | GOV, RGY, EVD | W1→M2, W2→M3 |
| CAP-GOV-01 | Platform & Tenant Governance | GOV | POL, EVD, WFL | W1→M2, W2→M3 |
| CAP-CMP-01 | Continuous Compliance | CMP | EVD, AUD, JUR, POL | W2→M3, W4→M4 |
| CAP-CNS-01 | Consent Management | CNS | PRV, JUR, EVD | W2→M3 |
| CAP-PRV-01 | Privacy Engineering & Data Subject Rights | PRV | CNS, IDN, JUR, WFL | W2→M3 |
| CAP-L10N-01 | Localization | L10N | LNG, JUR | W1→M2, W2→M3 |
| CAP-LNG-01 | Language Services | LNG | — | W1→M2 |
| CAP-JUR-01 | Jurisdiction Resolution | JUR | RGY | W2→M3 |
| CAP-SOV-01 | Sovereignty & Residency | SOV | JUR, CKM | W2→M3 |
| CAP-DEV-01 | Device Identity & Management | DEV | IDN, ATT, CKM | W3→M3 |
| CAP-IOT-01 | IoT Fleet Governance | IOT | DEV, OTA, EVD | W3→M3 |
| CAP-PAC-01 | Physical Access Control | PAC | DEC, DKY, DEV, EVD | W3→M3 |
| CAP-DKY-01 | Digital Key Management | DKY | CKM, AUT, DEV | W3→M3 |
| CAP-VEH-01 | Vehicle Access & Authority | VEH | DKY, DEV, AUT | W3→M3 |
| CAP-ROB-01 | Robot Authorization | ROB | AGN, DEV, PAC | W4→M3 |
| CAP-DRN-01 | Drone Authorization | DRN | AGN, DEV, JUR | W4→M3 |
| CAP-AGN-01 | Agency & Mandates | AGN | AUT, IDN | W2→M2, W4→M3 |
| CAP-AIA-01 | AI Agent Governance | AIA | AGN, TRS, RSK, EVD, ATT | W4→M3 |
| CAP-MID-01 | Machine & Workload Identity | MID | CKM, ATT | W1→M2, W3→M3 |
| CAP-CKM-01 | Credential, Key & Certificate Management | CKM | SEC contracts | W1→M2, W2→M3, W4→M4 |
| CAP-EVD-01 | Evidence Management | EVD | CKM | W1→M2, W2→M3, W4→M4 |
| CAP-ATT-01 | Attestation Verification | ATT | CKM, RGY | W3→M3 |
| CAP-FRD-01 | Fraud Detection & Case Management | FRD | RSK, RLN, OBS | W2→M3 |
| CAP-RSK-01 | Risk Scoring | RSK | FRD, TRS, DEV | W2→M3, W4→M4 |
| CAP-AUD-01 | Audit | AUD | EVD | W1→M2, W2→M3 |
| CAP-FOR-01 | Forensics & Investigations | FOR | EVD, AUD, RLN | W2→M3 |
| CAP-CTR-01 | Contract-Driven Entitlements | CTR | ENT, AUT | W2→M3 |
| CAP-OBS-01 | Observability | OBS | — | W1→M2, W2→M3 |
| CAP-CON-01 | Continuity | CON | all | W2→M3 |
| CAP-SUC-01 | Succession | SUC | AUT, RLN, WFL | W2→M3 |
| CAP-INH-01 | Digital Inheritance | INH | SUC, PRV, CNS, WFL | W3→M3 |
| CAP-RGY-01 | Registry Services | RGY | — | W1→M2, W2→M3 |
| CAP-WFL-01 | Workflow Orchestration | WFL | — | W1→M2 |
| CAP-NTF-01 | Notification & Communication | NTF | L10N | W1→M2 |
| CAP-TEN-01 | Tenancy & Organization Hierarchy | TEN | IDN, AUT | W1→M2, W2→M3 |
| CAP-DID-01 | Decentralized Identity & Wallet Interop | FED | CKM, TRS | W4→M3 |

---

## 04.2 Detailed Catalog

### CAP-IDN-01 Identity Management — Owner: IDN

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Principal Lifecycle | .1.1 create · .1.2 activate · .1.3 suspend · .1.4 reactivate · .1.5 deactivate · .1.6 archive · .1.7 tombstone · .1.8 purge | RGY, EVD | M3 |
| .2 | Identifier Management | .2.1 add identifier · .2.2 verify identifier (OTP/link/document) · .2.3 set primary · .2.4 remove · .2.5 temporal uniqueness enforcement · .2.6 recycled-identifier detection · .2.7 namespace registration | CKM, NTF | M3 |
| .3 | Attribute Management | .3.1 set attribute with source & assurance · .3.2 attribute validation via schema · .3.3 attribute provenance · .3.4 attribute expiry · .3.5 derived attributes (predicates) · .3.6 attribute release policy | PRV, RGY | M3 |
| .4 | Persona & Profile | .4.1 create persona · .4.2 link persona to principal · .4.3 profiles under account (household/streaming) · .4.4 profile restrictions (maturity rating, spend) · .4.5 profile PIN/lock · .4.6 profile transfer | ENT | M3 |
| .5 | Account Management | .5.1 open account · .5.2 link principals to account · .5.3 account recovery · .5.4 account closure · .5.5 account portability | ATN, PRV | M3 |
| .6 | Identity Resolution | .6.1 deterministic match · .6.2 probabilistic match with confidence · .6.3 merge (governed) · .6.4 split · .6.5 duplicate detection · .6.6 golden record | RLN, FRD | M3 |
| .7 | Directory & Search | .7.1 lookup by UID · .7.2 lookup by identifier · .7.3 attribute query (purpose-checked) · .7.4 standard provisioning endpoint via protocol adapter · .7.5 change feed | SRCH | M3 |
| .8 | Pseudonymity | .8.1 pairwise identifiers per relying party · .8.2 anonymous principal issuance · .8.3 re-identification under legal authority (escrowed) | CKM, GOV | M3 |
| .9 | Identity Linking | .9.1 link federated identity · .9.2 link social identity · .9.3 link wallet/DID · .9.4 unlink with evidence | FED | M3 |

### CAP-REG-01 Registration & Onboarding — Owner: REG

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Self-Registration | .1.1 progressive profiling · .1.2 identifier capture & verification · .1.3 bot defense · .1.4 consent capture · .1.5 terms acceptance (versioned) · .1.6 passwordless first registration | CNS, RSK | M3 |
| .2 | Assisted Registration | .2.1 agent-assisted (call center/branch) · .2.2 kiosk · .2.3 bulk import · .2.4 invite-based · .2.5 guardian-registers-minor | WFL | M3 |
| .3 | Organizational Onboarding (KYB) | .3.1 legal entity capture · .3.2 registry verification · .3.3 UBO discovery · .3.4 authorized signatory establishment · .3.5 tenant root creation | PRF, AUT, TEN | M3 |
| .4 | Workforce Onboarding | .4.1 HR-source-driven joiner · .4.2 birthright access · .4.3 pre-hire identity · .4.4 contractor sponsorship | IGA, ENT | M3 |
| .5 | Ecosystem Onboarding | .5.1 seller onboarding · .5.2 vendor onboarding · .5.3 partner onboarding · .5.4 developer/API client onboarding | PRF, CTR | M3 |
| .6 | Non-Human Onboarding | .6.1 device enrollment · .6.2 workload registration · .6.3 agent registration · .6.4 vehicle/robot/drone registration | DEV, MID, AIA | M3 |

### CAP-PRF-01 Identity Proofing, KYC, KYB, AML — Owner: REG

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Evidence Collection | .1.1 document capture · .1.2 NFC chip read of eDocuments · .1.3 selfie/liveness capture · .1.4 VC presentation · .1.5 authoritative-source lookup · .1.6 in-person supervised session · .1.7 vouching/referee | ATT, DID | M3 |
| .2 | Evidence Validation | .2.1 document authenticity · .2.2 chip signature validation · .2.3 data consistency checks · .2.4 issuer status checks | CKM | M3 |
| .3 | Verification | .3.1 biometric 1:1 match · .3.2 presentation attack detection · .3.3 address verification · .3.4 knowledge-free verification | RSK | M3 |
| .4 | Assurance Determination | .4.1 IAL computation · .4.2 jurisdiction profile mapping · .4.3 assurance certificate issuance (VC) | JUR | M3 |
| .5 | Screening | .5.1 sanctions screening · .5.2 PEP screening · .5.3 adverse media · .5.4 watchlist rescreening on list change · .5.5 fuzzy name matching across scripts | LNG, JUR | M3 |
| .6 | Ongoing Due Diligence | .6.1 periodic refresh by risk tier · .6.2 event-driven refresh · .6.3 enhanced due diligence workflow · .6.4 transaction monitoring hooks · .6.5 suspicious activity case referral | FRD, WFL | M3 |
| .7 | KYB | .7.1 entity verification · .7.2 ownership graph · .7.3 UBO threshold computation per jurisdiction · .7.4 director verification | RLN | M3 |

### CAP-ATN-01 Authentication — Owner: ATN

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Authenticator Management | .1.1 enroll · .1.2 verify enrollment attestation · .1.3 list · .1.4 rename · .1.5 revoke · .1.6 backup authenticator policy · .1.7 authenticator inventory by tier | CKM, ATT | M3 |
| .2 | Primary Authentication | .2.1 passkey · .2.2 hardware key · .2.3 certificate · .2.4 password (with breached-password check) · .2.5 OTP · .2.6 push with number matching · .2.7 biometric (local match) · .2.8 magic link · .2.9 VC presentation | CKM | M3 |
| .3 | Adaptive Authentication | .3.1 risk-based method selection · .3.2 step-up · .3.3 frictionless continuation · .3.4 assurance-level targeting | RSK, DEC | M4 |
| .4 | Machine Authentication | .4.1 mutual cryptographic auth · .4.2 signed assertion client auth · .4.3 workload attestation-based auth · .4.4 token exchange | MID | M3 |
| .5 | Device Authentication | .5.1 device certificate auth · .5.2 attestation-bound auth · .5.3 constrained-device lightweight auth | DEV | M3 |
| .6 | Decoupled & Cross-Device | .6.1 device-code flow · .6.2 out-of-band approval · .6.3 QR/proximity cross-device · .6.4 TV/console sign-in | NTF | M3 |
| .7 | Account Recovery | .7.1 recovery by alternate authenticator · .7.2 recovery by re-proofing · .7.3 social/trustee recovery · .7.4 recovery cool-down & notification · .7.5 recovery fraud scoring | PRF, RSK | M3 |
| .8 | Credential Hygiene | .8.1 breached credential detection · .8.2 credential rotation enforcement for machines · .8.3 deprecated method migration campaigns | FRD | M3 |

### CAP-SES-01 Session Management — Owner: ATN

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Session Establishment | .1.1 issue session · .1.2 bind to key/device · .1.3 record auth context | ATN, CKM, DEV | M3 |
| .2 | Continuous Evaluation | .2.1 subscribe to risk/trust changes · .2.2 re-evaluate on signal · .2.3 revoke/step-up mid-session · .2.4 shared-signal receive/transmit | TRS, RSK, DEC, FED | M4 |
| .3 | Session Federation | .3.1 SSO · .3.2 single logout propagation · .3.3 session hierarchy (parent/child) | FED, ATN | M3 |
| .4 | Session Controls | .4.1 idle/absolute timeout · .4.2 concurrent session limits (e.g., streaming) · .4.3 session listing & remote termination · .4.4 household concurrent-stream policy | ENT, POL, RLN | M3 |

### CAP-FED-01 Federation — Owner: FED

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Inbound Federation (as RP) | .1.1 IdP registration · .1.2 metadata/keys refresh · .1.3 claim mapping · .1.4 just-in-time provisioning · .1.5 home-realm discovery | TRS, CKM, IDN, RGY | M3 |
| .2 | Outbound Federation (as IdP/OP) | .2.1 client registration · .2.2 token issuance · .2.3 claim release under consent · .2.4 pairwise subject · .2.5 logout | CKM, CNS, IDN | M3 |
| .3 | Trust Framework Membership | .3.1 join framework · .3.2 trust list consumption · .3.3 assurance mapping across frameworks | TRS, RGY | M3 |
| .4 | Protocol Adapters | .4.1 adapter registry · .4.2 protocol translation · .4.3 conformance tests per adapter | RGY | M3 |
| .5 | Decentralized Identity (CAP-DID-01) | .5.1 DID resolution (method registry) · .5.2 VC issuance · .5.3 VC verification · .5.4 presentation exchange · .5.5 status list management · .5.6 wallet interoperability · .5.7 selective disclosure & predicates | CKM, TRS, RGY, CNS | M3 |

### CAP-AZN-01 Authorization (Decision) — Owner: DEC

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Decision Evaluation | .1.1 request normalization · .1.2 context enrichment · .1.3 policy retrieval · .1.4 rule evaluation · .1.5 trust gate · .1.6 risk gate · .1.7 compliance gate · .1.8 obligation assembly · .1.9 explanation · .1.10 evidence emission | POL, AUT, ENT, RLN, TRS, RSK, CMP, EVD | M5 |
| .2 | Decision Modes | .2.1 single decision · .2.2 batch decision · .2.3 partial evaluation / query filter generation ("what can X see?") · .2.4 reverse query ("who can do Y on Z?") · .2.5 simulation/what-if · .2.6 shadow mode | POL, RLN, EVD | M4 |
| .3 | Edge Decisions | .3.1 policy bundle compilation · .3.2 signed bundle distribution · .3.3 offline evaluation · .3.4 decision log buffering & upload · .3.5 bounded-staleness enforcement | POL, CKM, EVD, DEV | M4 |
| .4 | Enforcement Integration | .4.1 PEP SDK contracts · .4.2 gateway enforcement · .4.3 data-layer filters · .4.4 physical controller enforcement · .4.5 agent tool gateway enforcement | RGY, MID | M4 |
| .5 | Decision Caching | .5.1 cache keying by inputs+versions · .5.2 invalidation on policy/grant/revocation events · .5.3 negative caching rules | POL, AUT, ENT, RLN | M4 |

### CAP-AUT-01 Authority & Delegation — Owner: AUT

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Roots of Authority | .1.1 register root · .1.2 root key ceremony · .1.3 root rotation · .1.4 root succession | CKM, SUC, GOV | M3 |
| .2 | Grants | .2.1 issue grant with chain · .2.2 validate attenuation · .2.3 time-box · .2.4 condition grant · .2.5 revoke cascade · .2.6 re-anchor | IDN, ENT, EVD | M3 |
| .3 | Delegation | .3.1 user-to-user delegation · .3.2 user-to-agent mandate · .3.3 org-to-org delegated admin · .3.4 sub-delegation controls (depth, re-delegable flag) · .3.5 delegation acceptance | IDN, POL, AGN | M3 |
| .4 | Fiduciary & Statutory | .4.1 guardianship · .4.2 power of attorney · .4.3 executor · .4.4 lawful access request handling | RLN, JUR, REG | M3 |
| .5 | Authority Ceilings | .5.1 organization-level permission boundaries · .5.2 account-level boundaries · .5.3 session-level boundaries · .5.4 agent mandate ceilings | TEN, POL | M3 |
| .6 | Authority Analytics | .6.1 chain visualization · .6.2 effective authority computation · .6.3 orphaned grant detection | RLN, EVD | M3 |

### CAP-ENT-01 Entitlements & Roles — Owner: ENT

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Role Management | .1.1 role definition · .1.2 hierarchy · .1.3 templates · .1.4 dynamic roles · .1.5 role versioning | POL, GOV | M3 |
| .2 | Assignment | .2.1 direct · .2.2 group-derived · .2.3 attribute-derived · .2.4 contract-derived · .2.5 time-bound · .2.6 JIT eligible assignments | AUT, RLN, CTR, GOV | M3 |
| .3 | Product Entitlements | .3.1 plan/tier entitlements (e.g., membership benefits) · .3.2 metered entitlements (quotas) · .3.3 household sharing entitlements · .3.4 regional availability entitlements · .3.5 trial/promotional entitlements | CTR, RLN, JUR | M3 |
| .4 | Entitlement Catalog | .4.1 catalog of permissions/roles/products · .4.2 owner per entitlement · .4.3 risk rating per entitlement · .4.4 requestability flags | RGY, RSK | M3 |
| .5 | Effective Access | .5.1 compute effective permissions · .5.2 explain derivation · .5.3 diff over time | AUT, POL, RLN | M3 |

### CAP-IGA-01 Identity Governance & Administration — Owner: GOV

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Access Request | .1.1 catalog browse · .1.2 request for self/other · .1.3 approval routing · .1.4 SoD pre-check · .1.5 provisioning fulfillment | ENT, AUT, WFL, DEC | M3 |
| .2 | Certification | .2.1 campaign definition · .2.2 reviewer assignment · .2.3 decisions · .2.4 auto-revoke on reject/no-response · .2.5 micro-certifications on event | ENT, WFL, NTF | M3 |
| .3 | SoD | .3.1 rule definition · .3.2 detection · .3.3 mitigating controls · .3.4 exception workflow | ENT, POL | M3 |
| .4 | Lifecycle Automation | .4.1 joiner · .4.2 mover (access re-evaluation) · .4.3 leaver (immediate revocation) · .4.4 rehire | IDN, ENT, AUT, CON | M3 |
| .5 | Role Mining | .5.1 cluster analysis · .5.2 role proposal · .5.3 outlier access detection | ENT, OBS | M4 |
| .6 | Provisioning Connectors | .6.1 connector registry · .6.2 reconciliation · .6.3 orphan account detection | RGY, WFL | M3 |

### CAP-PAM-01 Privileged Access — Owner: GOV

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | JIT Elevation | .1.1 eligible role · .1.2 elevation request · .1.3 approval/auto-approval · .1.4 time-boxed activation · .1.5 auto-expiry | ENT, AUT, WFL, TRS, RSK | M3 |
| .2 | Secrets Vaulting | .2.1 check-out/check-in · .2.2 rotation after use · .2.3 brokered credential injection (never revealed) | CKM | M3 |
| .3 | Session Control | .3.1 brokered privileged sessions · .3.2 command policy · .3.3 recording (with privacy controls) · .3.4 live termination | DEC, EVD, OBS | M3 |
| .4 | Break-Glass | .4.1 sealed emergency accounts · .4.2 multi-party unseal · .4.3 mandatory post-review | CKM, EVD, WFL | M3 |
| .5 | Standing Privilege Reduction | .5.1 standing admin inventory · .5.2 zero-standing-privilege targets | ENT, OBS | M4 |

### CAP-TRS-01 Trust Computation — Owner: TRS

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Signal Ingestion | .1.1 source registration · .1.2 signal normalization · .1.3 source reliability weighting | ATT, ATN, FRD, RLN, RGY | M3 |
| .2 | Scoring | .2.1 per-dimension scores · .2.2 confidence · .2.3 purpose-specific composite · .2.4 explanation | RGY, GOV | M4 |
| .3 | Dynamics | .3.1 decay · .3.2 reinforcement · .3.3 event-driven recompute · .3.4 revocation | ATN, DEC | M4 |
| .4 | Transfer | .4.1 vouching · .4.2 framework recognition · .4.3 org-to-member trust inheritance · .4.4 device-to-session transfer | RLN, FED | M3 |
| .5 | Trust Registry | .5.1 trust anchors · .5.2 trust lists · .5.3 framework catalog | CKM, RGY, GOV | M3 |

### CAP-RLN-01 Relationship Management — Owner: RLN

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Relationship Lifecycle | .1.1 propose · .1.2 accept/verify · .1.3 activate · .1.4 suspend · .1.5 end | IDN, AUT, EVD | M3 |
| .2 | Household & Family | .2.1 household creation · .2.2 membership with location constraints · .2.3 parental controls · .2.4 household transfer | IDN, ENT, JUR, PRV | M3 |
| .3 | Organizational Graph | .3.1 org hierarchy · .3.2 reporting lines · .3.3 subsidiaries · .3.4 ecosystem (seller/vendor/partner) | TEN, IDN, REG | M3 |
| .4 | Graph Queries | .4.1 path queries · .4.2 relationship-based permission checks · .4.3 cluster detection (fraud rings) | DEC, FRD | M4 |

### CAP-POL-01 Policy Lifecycle — Owner: POL

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Authoring | .1.1 canonical language · .1.2 visual authoring · .1.3 templates · .1.4 natural-language-to-policy draft (human-approved) · .1.5 linting | RGY | M3 |
| .2 | Validation | .2.1 schema validation · .2.2 static analysis (conflicts, shadowing, unreachable rules) · .2.3 test cases · .2.4 formal property checks for critical policies | RGY | M4 |
| .3 | Simulation | .3.1 replay historical decisions · .3.2 impact diff · .3.3 shadow mode | EVD, DEC | M4 |
| .4 | Activation | .4.1 approval with SoD · .4.2 staged rollout · .4.3 rollback · .4.4 distribution to PDPs/edges | GOV, CKM, DEC | M3 |
| .5 | Policy Analytics | .5.1 hit counts · .5.2 unused policy detection · .5.3 deny analytics | DEC, OBS | M3 |

### CAP-GOV-01 Governance — Owner: GOV

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Tenant Governance | .1.1 tenant admin model · .1.2 delegated admin · .1.3 governance boards per tenant · .1.4 approval policies | TEN, AUT | M3 |
| .2 | Change Governance | .2.1 change requests on governed objects · .2.2 multi-party approval · .2.3 signed governance evidence | WFL, EVD, CKM | M3 |
| .3 | Model Governance | .3.1 ML model registry · .3.2 validation · .3.3 bias monitoring · .3.4 approval | TRS, RSK, FRD, OBS | M3 |
| .4 | Registry Governance | .4.1 steward workflows · .4.2 entry admission · .4.3 deprecation | RGY, WFL | M3 |

### CAP-CMP-01 Continuous Compliance — Owner: CMP

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Obligation Library | .1.1 regulation catalog · .1.2 obligations · .1.3 versioning on law change | JUR, RGY | M3 |
| .2 | Applicability | .2.1 rules mapping obligations to tenants/data/jurisdictions · .2.2 applicability recompute on change | JUR, TEN, PRV | M3 |
| .3 | Controls | .3.1 control catalog · .3.2 control-obligation mapping · .3.3 automated control tests · .3.4 evidence binding | EVD, OBS, POL | M4 |
| .4 | Reporting | .4.1 compliance posture dashboard · .4.2 auditor packages · .4.3 exception register | AUD, EVD | M3 |
| .5 | Regulatory Reporting | .5.1 breach notification workflow · .5.2 suspicious activity reporting hooks · .5.3 regulator access portal | WFL, JUR, FRD | M3 |

### CAP-CNS-01 Consent — Owner: CNS

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Capture | .1.1 purpose-granular capture · .1.2 consent receipt · .1.3 proxy consent · .1.4 consent via agents (bounded) | L10N, JUR, AUT | M3 |
| .2 | Enforcement | .2.1 purpose check at decision time · .2.2 propagation to processors · .2.3 consent-aware data release | DEC, PRV | M3 |
| .3 | Management | .3.1 preference center · .3.2 withdrawal · .3.3 expiry & renewal · .3.4 re-consent on purpose change | NTF, L10N | M3 |
| .4 | Cookie/Tracking & Signals | .4.1 browser/OS privacy signals honoring · .4.2 tracking consent | DEC, JUR | M3 |

### CAP-PRV-01 Privacy — Owner: PRV

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Data Inventory | .1.1 data map · .1.2 classification · .1.3 processing activity records | RGY | M3 |
| .2 | DSR Fulfillment | .2.1 intake & identity verification · .2.2 discovery across systems · .2.3 access export · .2.4 erasure orchestration · .2.5 rectification · .2.6 restriction · .2.7 portability · .2.8 deadlines per jurisdiction | IDN, REG, WFL, JUR | M3 |
| .3 | Protection Techniques | .3.1 pseudonymization service · .3.2 tokenization · .3.3 crypto-shredding · .3.4 selective disclosure · .3.5 aggregation & DP for analytics | CKM | M3 |
| .4 | Retention | .4.1 retention schedules · .4.2 legal hold override · .4.3 deletion verification | JUR, EVD, FOR | M3 |
| .5 | Assessments | .5.1 PIA/DPIA workflows · .5.2 automated decision-making disclosure | CMP, WFL | M3 |

### CAP-L10N-01 / CAP-LNG-01 Localization & Language — Owners: L10N, LNG

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Locale Resolution | .1.1 user preference · .1.2 jurisdiction default · .1.3 fallback chains | IDN, JUR | M3 |
| .2 | Content Localization | .2.1 message catalogs · .2.2 legal text per jurisdiction+language · .2.3 pluralization/gender rules · .2.4 RTL & script support | RGY, JUR | M3 |
| .3 | Format Localization | .3.1 names (multi-part, script variants) · .3.2 addresses · .3.3 dates/calendars · .3.4 numbers/currency | JUR | M3 |
| .4 | Language Services | .4.1 transliteration · .4.2 cross-script name matching · .4.3 translation memory for policy explanations · .4.4 accessible language (plain language) variants | RGY | M3 |

### CAP-JUR-01 / CAP-SOV-01 Jurisdiction & Sovereignty — Owners: JUR, SOV

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Jurisdiction Registry | .1.1 jurisdictions · .1.2 hierarchy · .1.3 nexus rules · .1.4 age-of-majority/consent ages | RGY | M3 |
| .2 | Applicable Law Resolution | .2.1 compute set of jurisdictions for request · .2.2 conflict detection | IDN, RGY | M3 |
| .3 | Residency Enforcement | .3.1 data placement policy · .3.2 processing location checks · .3.3 transfer mechanism records | TEN, CKM | M3 |
| .4 | Sovereign Operations | .4.1 sovereign key control · .4.2 sovereign operator access controls · .4.3 sovereign cell deployment | CKM, GOV, TEN | M3 |

### CAP-DEV-01 / CAP-IOT-01 Devices & IoT — Owners: DEV, IOT

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Device Identity | .1.1 birth identity import (manufacturer) · .1.2 ownership transfer · .1.3 operational credential issuance · .1.4 identity rotation | CKM, RGY | M3 |
| .2 | Enrollment & Provisioning | .2.1 zero-touch · .2.2 user-initiated · .2.3 bulk · .2.4 onboarding to network/tenant | ATT, CKM, AUT, WFL | M3 |
| .3 | Posture & Attestation | .3.1 posture collection · .3.2 attestation verification · .3.3 compliance evaluation · .3.4 quarantine | ATT, TRS | M3 |
| .4 | Fleet Governance | .4.1 groups · .4.2 configuration policy · .4.3 OTA governance · .4.4 command authorization | POL, DEC, WFL | M3 |
| .5 | Decommissioning | .5.1 wipe attestation · .5.2 credential revocation · .5.3 ownership release | CKM, AUT, EVD | M3 |

### CAP-PAC-01 / CAP-DKY-01 Physical Access & Digital Keys — Owners: PAC, DKY

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Spatial Model | .1.1 site/building/floor/zone/room/door hierarchy · .1.2 zone adjacency · .1.3 occupancy limits | RGY, JUR | M3 |
| .2 | Access Policies | .2.1 schedules · .2.2 escort rules · .2.3 two-person rule · .2.4 anti-passback · .2.5 threat-level modes | POL, DEC, ENT | M3 |
| .3 | Credentials | .3.1 mobile keys · .3.2 card credentials · .3.3 biometric · .3.4 guest keys · .3.5 shareable keys with attenuation | CKM, DEV, AUT | M3 |
| .4 | Controller Integration | .4.1 controller enrollment · .4.2 offline policy bundles · .4.3 event upload | DEV, DEC, EVD | M3 |
| .5 | Emergency | .5.1 lockdown · .5.2 evacuation unlock · .5.3 muster accounting · .5.4 first-responder access | AUT, NTF, DEC | M3 |
| .6 | Visitor Management | .6.1 pre-registration · .6.2 host approval · .6.3 temporary credentials · .6.4 watchlist checks | IDN, REG, WFL, NTF | M3 |

### CAP-VEH-01 / CAP-ROB-01 / CAP-DRN-01 — Owners: VEH, ROB, DRN

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Registration | .1.1 vehicle/robot/drone registration with manufacturer identity · .1.2 owner/operator binding · .1.3 regulatory registration linkage | DEV, IDN, JUR | M3 |
| .2 | Authority | .2.1 owner keys · .2.2 shared keys with limits (speed/geofence/time) · .2.3 fleet operator authority · .2.4 mission authorization · .2.5 airspace authorization · .2.6 workcell authorization | AUT, DKY, AGN, JUR | M3 |
| .3 | Safety Governance | .3.1 safety envelopes as constraints · .3.2 human override path · .3.3 kill/recall · .3.4 incident evidence capture | DEC, OBS, EVD | M3 |
| .4 | Telemetry Trust | .4.1 signed telemetry · .4.2 location attestation · .4.3 remote identification broadcast linkage | ATT, CKM, TRS | M3 |

### CAP-AGN-01 / CAP-AIA-01 Agents & AI Agents — Owners: AGN, AIA

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Agent Registry | .1.1 register agent class · .1.2 register agent instance · .1.3 model provenance binding · .1.4 capability declaration | RGY, ATT, CKM | M3 |
| .2 | Mandates | .2.1 issue mandate · .2.2 scope/budget/time limits · .2.3 approval checkpoints · .2.4 revoke · .2.5 mandate presentation to RPs | AUT, CNS | M3 |
| .3 | Runtime Governance | .3.1 tool gateway authorization · .3.2 per-action decisions · .3.3 spend controls · .3.4 sub-agent spawning control · .3.5 human-in-the-loop routing | DEC, AUT, WFL, NTF | M3 |
| .4 | Safety & Trust | .4.1 behavioral monitoring · .4.2 goal-drift detection · .4.3 prompt-injection risk signals · .4.4 agent reputation | TRS, RSK, OBS | M3 |
| .5 | Accountability | .5.1 liability profile · .5.2 action provenance · .5.3 replayable decision trails · .5.4 incident handling | EVD, CTR | M3 |

### CAP-MID-01 Machine & Workload Identity — Owner: MID

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Workload Identity Issuance | .1.1 attestation-based issuance · .1.2 short-lived credentials · .1.3 federation across clusters/clouds | ATT, CKM | M3 |
| .2 | Service Identity | .2.1 service registration · .2.2 service-to-service authorization · .2.3 call-chain context propagation | DEC, RGY | M3 |
| .3 | API Clients | .3.1 client registration · .3.2 key-bound clients · .3.3 quotas | CKM, TEN | M3 |
| .4 | Secret Elimination | .4.1 static secret inventory · .4.2 migration to identity-based access | CKM, OBS | M4 |

### CAP-CKM-01 Credential, Key & Certificate Management — Owner: CKM

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Key Lifecycle | .1.1 generate (in protected boundary) · .1.2 activate · .1.3 rotate · .1.4 suspend · .1.5 revoke · .1.6 destroy · .1.7 escrow (where lawful) | SOV, GOV | M4 |
| .2 | Certificate Authority | .2.1 hierarchy management · .2.2 issuance profiles · .2.3 status publication · .2.4 transparency logging | RGY | M3 |
| .3 | Token Service | .3.1 issue · .3.2 introspect · .3.3 exchange · .3.4 revoke · .3.5 PoP binding | ATN, DEC | M4 |
| .4 | Crypto Agility | .4.1 algorithm registry · .4.2 inventory · .4.3 migration campaigns · .4.4 hybrid (classical+PQ) | RGY, WFL | M4 |
| .5 | Secrets | .5.1 store · .5.2 dynamic secrets · .5.3 rotation · .5.4 leasing | MID | M3 |

### CAP-EVD-01 / CAP-AUD-01 / CAP-FOR-01 Evidence, Audit, Forensics — Owners: EVD, AUD, FOR

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Evidence Ingestion | .1.1 append · .1.2 hash-chain · .1.3 seal (periodic signed Merkle root) · .1.4 external anchoring (optional) | CKM | M4 |
| .2 | Evidence Query | .2.1 by subject · .2.2 by resource · .2.3 by decision · .2.4 inclusion proofs | DEC, PRV | M3 |
| .3 | Audit | .3.1 audit views · .3.2 auditor role access · .3.3 export packages · .3.4 continuous audit rules | AUT | M3 |
| .4 | Forensics | .4.1 case creation · .4.2 legal hold · .4.3 timeline reconstruction · .4.4 graph investigation · .4.5 chain-of-custody export | RLN, PRV | M3 |

### CAP-FRD-01 / CAP-RSK-01 Fraud & Risk — Owners: FRD, RSK

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Signal Collection | .1.1 device signals · .1.2 behavioral biometrics · .1.3 network signals · .1.4 velocity · .1.5 consortium signals | DEV, ATN, RLN | M3 |
| .2 | Scoring | .2.1 rules · .2.2 ML models · .2.3 graph features · .2.4 ensemble | GOV, RGY | M4 |
| .3 | Response | .3.1 risk-to-action mapping · .3.2 step-up · .3.3 hold/review · .3.4 block | DEC, ATN | M3 |
| .4 | Case Management | .4.1 alerting · .4.2 queues · .4.3 investigation · .4.4 labeling · .4.5 feedback loop | WFL, IDN | M3 |
| .5 | AML Monitoring Hooks | .5.1 typology rules · .5.2 alert to case · .5.3 report generation hooks | REG, CMP | M3 |

### CAP-CTR-01 Contracts — Owner: CTR

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Contract Registry | .1.1 register contract · .1.2 parties · .1.3 governing law · .1.4 term | JUR, IDN | M3 |
| .2 | Contract-to-Entitlement | .2.1 entitlement derivation rules · .2.2 suspension on breach · .2.3 termination revocation | ENT, AUT | M3 |
| .3 | Signatures | .3.1 signature capture · .3.2 signature verification · .3.3 signer authority check | CKM, AUT | M3 |

### CAP-CON-01 / CAP-SUC-01 / CAP-INH-01 Continuity, Succession, Inheritance — Owners: CON, SUC, INH

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| .1 | Organizational Continuity | .1.1 critical role coverage · .1.2 admin succession plans · .1.3 root-of-authority succession | AUT, IDN, WFL | M3 |
| .2 | Personal Succession | .2.1 nominee designation · .2.2 death/incapacity verification · .2.3 asset access transfer · .2.4 account memorialization | IDN, AUT, REG, WFL | M3 |
| .3 | Digital Inheritance | .3.1 digital estate inventory · .3.2 per-asset disposition instructions · .3.3 executor authority · .3.4 privacy of deceased (jurisdictional) | PRV, CNS, AUT | M3 |
| .4 | Device & Agent Succession | .4.1 orphan prevention · .4.2 accountable-party transfer · .4.3 agent mandate termination on principal death | AUT, DEV, AIA | M3 |

### CAP-RGY-01, CAP-WFL-01, CAP-NTF-01, CAP-TEN-01, CAP-OBS-01 — Platform Capabilities

| L2 | Sub-Capability | Micro-Capabilities (L3) | Depends | Target |
|---|---|---|---|---|
| RGY.1 | Meta-Registries | .1.1 type registry · .1.2 schema registry · .1.3 attribute registry · .1.4 action registry · .1.5 purpose registry · .1.6 algorithm registry · .1.7 jurisdiction registry · .1.8 protocol adapter registry | GOV, EVD | M3 |
| RGY.2 | Snapshot & Distribution | .2.1 signed snapshots · .2.2 deltas · .2.3 inclusion proofs · .2.4 change subscriptions | CKM | M3 |
| WFL.1 | Durable Execution | .1.1 start/signal/query/cancel · .1.2 timers · .1.3 retries with idempotency keys · .1.4 version pinning | — (Workflow contract) | M3 |
| WFL.2 | Human Tasks | .2.1 assignment by policy · .2.2 SoD on assignee · .2.3 escalation · .2.4 localized task forms | DEC, L10N, NTF | M3 |
| WFL.3 | Compensation | .3.1 saga compensations · .3.2 reverse-order execution · .3.3 compensation evidence | EVD | M3 |
| NTF.1 | Channels | .1.1 email · .1.2 SMS · .1.3 push · .1.4 in-app · .1.5 voice · .1.6 postal | — (Notification contract) | M2 |
| NTF.2 | Templates & Preferences | .2.1 localized templates · .2.2 consent-aware sending · .2.3 channel preferences | L10N, CNS | M3 |
| NTF.3 | Delivery Evidence | .3.1 delivery receipts · .3.2 bounce handling · .3.3 identifier staleness signals | EVD, IDN | M2 |
| TEN.1 | Tenant Lifecycle | .1.1 provision · .1.2 suspend · .1.3 close with export window · .1.4 purge | AUT, CKM, WFL | M3 |
| TEN.2 | Scope Hierarchy | .2.1 org → OU → account → project tree · .2.2 governed moves · .2.3 authority ceilings | AUT, POL | M3 |
| TEN.3 | Isolation & Quotas | .3.1 isolation tiers I1–I5 · .3.2 per-tenant quotas · .3.3 tenant-scoped keys | CKM, SOV | M3 |
| OBS.1 | Telemetry | .1.1 metrics · .1.2 logs · .1.3 traces · .1.4 privacy scrubbing | PRV | M3 |
| OBS.2 | SLO Management | .2.1 SLO definitions · .2.2 burn-rate alerts · .2.3 release gating | — | M3 |
| OBS.3 | Decision Analytics | .3.1 deny analytics · .3.2 unused permissions · .3.3 who-can-access snapshots | DEC, ENT | M3 |

---

## 04.3 Capability Dependency Rules

1. Dependencies form a DAG at L1 except declared *cyclic pairs* resolved by events (e.g., TRS↔RSK: risk consumes trust scores; trust consumes confirmed fraud outcomes asynchronously).
2. A capability may not reach maturity M*n* until all its hard dependencies are at ≥ M*n*-1.
3. Platform capabilities (RGY, WFL, NTF, TEN, OBS, CKM, EVD) are foundational: W1 mandatory.
