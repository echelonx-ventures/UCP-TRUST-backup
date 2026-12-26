# SECTION 05 — DOMAIN ARCHITECTURE

> Each domain is a **bounded context** with exclusive ownership of its aggregates, a published language (objects §06, events §18, APIs §17), and explicit upstream/downstream relationships. No domain writes another domain's aggregates; cross-domain effects happen via commands to the owner or via events.

---

## 05.0 Domain Index and Context Map

### 05.0.1 Domain Groups

| Group | Domains (code) |
|---|---|
| **Core Identity** | Identity (IDN), Registration (REG), Authentication (ATN), Federation (FED), Machine Identity (MID), Tenancy (TEN) |
| **Core Authorization** | Authorization/Decision (DEC), Authority (AUT), Entitlements (ENT), Relationships (RLN), Policies (POL) |
| **Trust & Risk** | Trust (TRS), Risk (RSK), Fraud (FRD), Attestation (ATT) |
| **Governance & Compliance** | Governance (GOV), Compliance (CMP), Consent (CNS), Privacy (PRV), Contracts (CTR) |
| **Context** | Localization (L10N), Language (LNG), Jurisdiction (JUR), Sovereignty (SOV) |
| **Physical & Machine** | Devices (DEV), IoT (IOT), Physical Access (PAC), Digital Keys (DKY), Vehicles (VEH), Robots (ROB), Drones (DRN) |
| **Agency** | Agents (AGN), AI Agents (AIA) |
| **Accountability** | Evidence (EVD), Audit (AUD), Forensics (FOR), Observability (OBS) |
| **Continuity** | Continuity (CON), Succession (SUC), Inheritance (INH) |
| **Platform** | Credential & Key Mgmt (CKM), Registry (RGY), Workflow (WFL), Notification (NTF) |

### 05.0.2 Context Relationship Types

`U/D` upstream/downstream · `OHS` open host service · `PL` published language · `ACL` anti-corruption layer · `CF` conformist · `SK` shared kernel (only the Canonical Kernel: UID, Timestamp, Digest, Signature, LocalizedText, Ref).

### 05.0.3 Standard Domain Template

Every domain below specifies: **Purpose · Responsibilities · Aggregates (owned) · Commands · Queries · Events Published · Events Consumed · Invariants · Upstream/Downstream · Extension Points**.

---

## 05.1 Identity (IDN)

- **Purpose:** System of record for Principals and their identifiers, attributes, personas, profiles and accounts.
- **Responsibilities:** principal lifecycle; identifier uniqueness; attribute provenance; identity resolution (match/merge/split); pseudonym issuance; directory queries.
- **Aggregates:** `Principal` (root) ⟶ {`Identifier`, `Attribute`, `Persona`}; `Account` ⟶ {`Profile`}; `IdentityLink`; `MergeRecord`.
- **Commands:** CreatePrincipal, ActivatePrincipal, SuspendPrincipal, ReactivatePrincipal, DeactivatePrincipal, ArchivePrincipal, TombstonePrincipal, PurgePrincipal, AddIdentifier, VerifyIdentifier, RemoveIdentifier, SetAttribute, RemoveAttribute, CreatePersona, CreateAccount, AddProfile, RestrictProfile, MergePrincipals, SplitPrincipal, IssuePairwiseIdentifier, LinkExternalIdentity.
- **Queries:** GetPrincipal, ResolveIdentifier, SearchPrincipals (purpose-scoped), GetEffectiveAttributes, GetAccountProfiles, GetIdentityHistory.
- **Events Published:** `identity.principal.created|activated|suspended|reactivated|deactivated|archived|tombstoned|purged|merged|split`, `identity.identifier.added|verified|removed`, `identity.attribute.changed`, `identity.persona.created`, `identity.account.opened|closed`, `identity.profile.added|restricted|removed`.
- **Events Consumed:** `registration.completed`, `proofing.assurance.determined`, `fraud.case.confirmed`, `privacy.erasure.requested`, `succession.principal.deceased_confirmed`.
- **Invariants:** temporal identifier uniqueness; every attribute has source+assurance; personal attributes have classification and purposes; non-human principals have ≥1 accountable party (enforced jointly with AUT).
- **Upstream/Downstream:** Upstream of almost every domain (OHS + PL). Downstream of REG, PRF (proofing results), PRV (erasure).
- **Extension Points:** Principal Type Registry; Identifier Namespace Registry; Attribute Registry.

## 05.2 Registration (REG)

- **Purpose:** Orchestrate the creation of trustworthy identities of any type, including proofing, KYC/KYB/AML screening.
- **Responsibilities:** registration journeys; proofing sessions; assurance determination; screening and ongoing due diligence; bulk and assisted onboarding.
- **Aggregates:** `RegistrationSession`, `ProofingCase`, `ScreeningCase`, `DueDiligenceProfile`, `OnboardingJourneyDefinition`.
- **Commands:** StartRegistration, SubmitStep, CompleteRegistration, AbandonRegistration, StartProofing, SubmitEvidence, DetermineAssurance, StartScreening, ResolveScreeningHit, ScheduleRefresh, EscalateToEDD.
- **Queries:** GetRegistrationStatus, GetProofingResult, GetScreeningStatus, GetDueDiligenceTier.
- **Events Published:** `registration.started|step_completed|completed|abandoned|rejected`, `proofing.evidence.submitted|validated|failed`, `proofing.assurance.determined`, `screening.hit.detected|cleared|confirmed`, `kyc.refresh.due`, `kyb.ubo.identified`.
- **Events Consumed:** `risk.score.computed`, `fraud.signal.raised`, `jurisdiction.rule.changed`, `screening.list.updated` (external watchlist update).
- **Invariants:** an assurance level is only assigned with sufficient validated evidence per jurisdiction profile; screening hits cannot be cleared by the same operator who triggered manual review (SoD).
- **Upstream/Downstream:** Downstream of JUR, RSK, FRD, CKM; upstream of IDN, ENT (birthright).
- **Extension Points:** Proofing Method Registry; Evidence Type Registry; Screening Provider adapters (ACL).

## 05.3 Authentication (ATN)

- **Purpose:** Verify that a requester controls the claimed Principal's authenticators, establish and continuously evaluate sessions.
- **Aggregates:** `Authenticator`, `AuthenticationTransaction`, `Session`, `RecoveryCase`, `AuthenticationPolicyBinding`.
- **Commands:** EnrollAuthenticator, RevokeAuthenticator, BeginAuthentication, SubmitChallengeResponse, CompleteAuthentication, StepUp, IssueSession, RefreshSession, RevokeSession, RevokeAllSessions, StartRecovery, CompleteRecovery.
- **Queries:** ListAuthenticators, GetSession, ListSessions, GetAuthContext.
- **Events Published:** `authn.authenticator.enrolled|revoked|compromised`, `authn.attempt.succeeded|failed|challenged`, `authn.session.created|refreshed|stepped_up|revoked|expired`, `authn.recovery.started|completed|denied`.
- **Events Consumed:** `risk.level.changed`, `trust.score.changed`, `device.posture.changed`, `identity.principal.suspended`, `fraud.ato.suspected`, `ssf.signal.received` (shared signals from federated partners).
- **Invariants:** recovery cannot lower AAL silently — recovered sessions are flagged and restricted for a cool-down; session lifetime ≤ policy; passwords never stored reversibly.
- **Extension Points:** Authentication Method Registry (each method an adapter implementing `AuthenticatorContract` §25.7).

## 05.4 Federation (FED)

- **Purpose:** Trust and exchange identity assertions with external parties (inbound and outbound), including decentralized identity.
- **Aggregates:** `FederationPartner` (IdP or RP), `ClientRegistration`, `ClaimMapping`, `TrustFrameworkMembership`, `DIDDocumentCache`, `VCIssuanceProfile`, `StatusList`.
- **Commands:** RegisterPartner, RotatePartnerKeys, MapClaims, JoinFramework, IssueCredential, RevokeCredential, VerifyPresentation.
- **Events Published:** `federation.partner.registered|updated|suspended`, `federation.assertion.accepted|rejected`, `vc.issued|revoked|presented|verified`.
- **Invariants:** inbound assertions mapped through ACL to canonical attributes; assurance downgraded to the partner's certified FAL/IAL ceiling.
- **Extension Points:** Protocol Adapter Registry (any federation protocol, current or future), DID Method Registry, Credential Format Registry.

## 05.5 Machine Identity (MID)

- **Purpose:** Identity for workloads, services, API clients, pipelines and jobs.
- **Aggregates:** `ServiceIdentity`, `WorkloadIdentity` (instance), `APIClient`, `WorkloadAttestationPolicy`, `TrustDomain`.
- **Commands:** RegisterService, DefineAttestationPolicy, IssueWorkloadCredential, RotateClientKey, RevokeWorkload, FederateTrustDomain.
- **Events:** `machine.service.registered`, `machine.workload.attested|credential_issued|revoked`, `machine.client.registered|key_rotated|disabled`.
- **Invariants:** workload credentials only issued after attestation against policy; no long-lived static secrets for new registrations (legacy flagged as `restricted-tier`).

## 05.6 Tenancy (TEN)

- **Purpose:** Organizational containment: Platform → Sovereign Domain → Tenant → Organization hierarchy → Account → Project/Environment.
- **Aggregates:** `Tenant`, `ScopeNode` (hierarchy node: org, OU, account, project, environment, household), `IsolationProfile`, `Quota`.
- **Commands:** CreateTenant, CreateScopeNode, MoveScopeNode, SetAuthorityCeiling, SetIsolationTier, SetQuota, SuspendTenant, CloseTenant.
- **Events:** `tenant.created|suspended|closed`, `scope.node.created|moved|deleted`, `scope.ceiling.changed`.
- **Invariants:** tree structure (no cycles); moving a node re-evaluates inherited policies and ceilings atomically (with evidence); every tenant has ≥2 root administrators (continuity).
- **Cloud-provider pattern:** organizations → organizational units → accounts → resources, with ceilings at each node = service-control-boundary equivalent.

## 05.7 Authorization / Decision (DEC)

- **Purpose:** The universal Policy Decision Point: evaluate any request for any principal on any resource, digital or physical.
- **Aggregates:** `DecisionRequest` (transient), `Decision` (persisted via evidence), `PolicyBundle` (compiled), `EdgeDecisionGrant`, `DecisionCacheEntry`.
- **Commands:** Evaluate, EvaluateBatch, PartialEvaluate, ReverseQuery, Simulate, CompileBundle, PublishBundle.
- **Events:** `authz.decision.made` (sampled/full per policy), `authz.decision.denied`, `authz.bundle.compiled|published`, `authz.edge.decisions_uploaded`.
- **Events Consumed:** all policy, grant, role, relationship, revocation, trust, risk events (cache invalidation).
- **Invariants:** P-17 determinism; every decision records versions of policy, trust model, risk model; INDETERMINATE handling per fail-safe profile.
- **Upstream:** POL, AUT, ENT, RLN, TRS, RSK, CNS, JUR, IDN (attributes). **Downstream:** all PEPs.

## 05.8 Authority (AUT)

- **Purpose:** System of record for Roots of Authority, Grants, Delegations, Mandates and Authority Ceilings.
- **Aggregates:** `RootOfAuthority`, `AuthorityGrant`, `Delegation`, `FiduciaryAppointment`, `AuthorityCeiling`, `AccountablePartyBinding`.
- **Commands:** RegisterRoot, IssueGrant, RevokeGrant, Delegate, AcceptDelegation, RevokeDelegation, AppointFiduciary, SetCeiling, BindAccountableParty, TransferAccountability.
- **Queries:** GetAuthorityChain, GetEffectiveAuthority, ListDelegationsFrom/To, FindOrphanedGrants.
- **Events:** `authority.root.registered|rotated|succeeded`, `authority.grant.issued|revoked|expired|reanchored`, `authority.delegation.created|accepted|revoked`, `authority.accountable_party.bound|transferred|missing`.
- **Invariants:** LAW 2, LAW 3, LAW 6; chain depth ≤ policy max; cascade revocation within AC-02.

## 05.9 Entitlements (ENT)

- **Purpose:** Roles, permissions catalog, assignments, product/plan entitlements, quotas.
- **Aggregates:** `Role`, `PermissionDefinition`, `RoleAssignment`, `EntitlementProduct` (plan/tier/membership benefit), `EntitlementGrant`, `Quota/Meter`.
- **Commands:** DefineRole, VersionRole, AssignRole, UnassignRole, DefineProduct, GrantEntitlement, RevokeEntitlement, ConsumeQuota.
- **Events:** `entitlement.role.defined|versioned|retired`, `entitlement.assignment.created|removed|expired`, `entitlement.product.granted|revoked|changed`, `entitlement.quota.exhausted`.
- **Invariants:** role DAG; SoD at assignment; product entitlements trace to contract or purchase evidence.
- **Ecosystem patterns:** membership benefits (shipping, streaming, partner benefits) as `EntitlementProduct`; household sharing via `RLN` household + `ENT` share rules; seller/vendor capabilities as product entitlements bound to contracts.

## 05.10 Trust (TRS)

- **Purpose:** Compute, store, explain and distribute trust scores; manage trust anchors and frameworks.
- **Aggregates:** `TrustProfile` (per subject), `TrustScore` (per subject × purpose), `TrustSource`, `TrustAnchor`, `TrustFramework`, `TrustTransferRule`, `TrustModelVersion`.
- **Events:** `trust.score.computed|changed|decayed|revoked`, `trust.anchor.added|removed`, `trust.framework.joined|left`, `trust.model.activated`.
- **Invariants:** §11 rules: confidence mandatory; decay; non-transitivity unless rule.

## 05.11 Relationships (RLN)

- **Purpose:** System of record for typed relationships; serves the relationship graph for ReBAC, households, orgs, ecosystems, fraud ring detection.
- **Aggregates:** `Relationship`, `Household`, `Group` (static/dynamic membership), `RelationshipTypeDefinition`.
- **Events:** `relationship.proposed|accepted|verified|activated|suspended|ended`, `household.created|member_added|member_removed|transferred`, `group.membership.changed`.
- **Invariants:** relationship types registered; authority-bearing relationships require grants; household location constraints evaluated per policy.

## 05.12 Policies (POL)

- **Purpose:** Author, validate, simulate, approve, version, distribute policies.
- **Aggregates:** `PolicySet`, `Policy`, `Rule` (owned by Policy), `PolicyBinding`, `PolicyTestSuite`, `PolicyChangeRequest`.
- **Events:** `policy.drafted|validated|submitted|approved|rejected|activated|deprecated|retired|rolled_back`, `policy.conflict.detected`.
- **Invariants:** immutability of activated versions; SoD approval; constitutional and sovereign layers cannot be overridden by lower layers.

## 05.13 Governance (GOV)

- **Purpose:** IGA, PAM, change governance, model governance, registry stewardship.
- **Aggregates:** `AccessRequest`, `CertificationCampaign`, `CertificationItem`, `SoDRule`, `SoDViolation`, `ElevationEligibility`, `Elevation`, `PrivilegedSession`, `BreakGlassAccount`, `ChangeRequest`, `ModelRegistration`.
- **Events:** `governance.access_request.*`, `governance.certification.*`, `governance.sod.violation_detected|mitigated`, `pam.elevation.requested|approved|activated|expired`, `pam.session.started|terminated`, `pam.break_glass.invoked|reviewed`, `governance.change.approved`.
- **Invariants:** LAW 10 enforced by approval policies; break-glass requires post-review within declared SLA.

## 05.14 Compliance (CMP)

- **Purpose:** Map obligations → controls → tests → evidence; maintain posture; regulatory reporting.
- **Aggregates:** `Regulation`, `Obligation`, `Control`, `ControlTest`, `ControlResult`, `ApplicabilityRule`, `ComplianceException`, `Finding`, `RegulatoryReport`.
- **Events:** `compliance.obligation.added|changed`, `compliance.control.test_passed|test_failed`, `compliance.finding.opened|closed`, `compliance.exception.granted|expired`, `compliance.posture.changed`.

## 05.15 Consent (CNS)

- **Purpose:** Capture and enforce purpose-bound consent and lawful basis.
- **Aggregates:** `ConsentRecord`, `ConsentTemplate` (versioned notice text), `LawfulBasisRecord`, `ConsentReceipt`, `PreferenceProfile`.
- **Events:** `consent.granted|updated|withdrawn|expired|renewed`, `consent.template.published`, `lawful_basis.recorded|ended`.
- **Invariants:** LAW 7; withdrawal propagation SLA; proxy consent requires fiduciary authority.

## 05.16 Privacy (PRV)

- **Purpose:** Data inventory, classification, DSR fulfillment, retention, pseudonymization, crypto-shredding.
- **Aggregates:** `DataAsset`, `ProcessingActivity`, `DataSubjectRequest`, `RetentionSchedule`, `LegalHold`, `PseudonymizationDomain`, `PIA`.
- **Events:** `privacy.dsr.received|verified|fulfilled|rejected|extended`, `privacy.erasure.requested|completed`, `privacy.retention.expired`, `privacy.legal_hold.placed|released`.

## 05.17 Localization (L10N) and Language (LNG)

- **Purpose:** Locale resolution, localized content (UI, legal notices, explanations), formats; language services (transliteration, cross-script matching).
- **Aggregates:** `Locale`, `MessageCatalog`, `LegalTextVariant`, `FormatProfile`, `TransliterationScheme`.
- **Events:** `l10n.catalog.published`, `l10n.legal_text.published`.
- **Invariants:** legal text served must match the version recorded in consent/contract records; fallback chain never silently changes legal meaning (legal text has no fallback across jurisdictions).

## 05.18 Jurisdiction (JUR)

- **Purpose:** Registry of jurisdictions and resolution of applicable law per request, principal, data and resource.
- **Aggregates:** `Jurisdiction`, `NexusRule`, `JurisdictionalParameter` (age of majority, consent age, retention minima, breach-notification deadlines), `ConflictRule`.
- **Events:** `jurisdiction.added|changed|parameter_changed`, `jurisdiction.conflict.detected`.
- **Invariants:** parameters are bi-temporal (effective date of law).

## 05.19 Sovereignty (SOV)

- **Purpose:** Enforce data, operational and key sovereignty.
- **Aggregates:** `SovereignDomain`, `ResidencyPolicy`, `TransferMechanism`, `SovereignOperatorRoster`, `SovereignKeyDomain`.
- **Events:** `sovereignty.domain.created`, `sovereignty.transfer.authorized|blocked`, `sovereignty.violation.detected`.

## 05.20 Devices (DEV)

- **Purpose:** Device identity, ownership, enrollment, posture, attestation-bound trust.
- **Aggregates:** `Device`, `DeviceModel`, `Manufacturer`, `DeviceOwnership`, `DevicePosture`, `DeviceCredentialSet`.
- **Events:** `device.manufactured_identity.imported`, `device.enrolled|provisioned|activated|suspended|quarantined|decommissioned`, `device.ownership.transferred`, `device.posture.changed`.

## 05.21 IoT (IOT)

- **Purpose:** Fleet-scale governance of constrained and unattended devices: groups, configuration, commands, OTA.
- **Aggregates:** `Fleet`, `DeviceGroup`, `ConfigurationProfile`, `FirmwareRelease`, `OTACampaign`, `CommandAuthorization`.
- **Events:** `iot.ota.campaign_created|approved|started|paused|completed|rolled_back`, `iot.command.authorized|executed|rejected`, `iot.config.applied|drifted`.

## 05.22 Physical Access (PAC)

- **Purpose:** Spatial model and physical access decisions, emergency modes, visitor management.
- **Aggregates:** `Site`, `Building`, `Floor`, `Zone`, `Room`, `Portal` (door/gate/turnstile/elevator), `Lock`, `Reader`, `Controller`, `AccessSchedule`, `ThreatLevelState`, `Visit`, `OccupancyState`.
- **Events:** `physical.access.granted|denied|forced|held_open|tailgate_suspected`, `physical.threat_level.changed`, `physical.emergency.declared|ended`, `physical.visit.*`.
- **Invariants:** LAW 13 life-safety egress.

## 05.23 Digital Keys (DKY)

- **Purpose:** Issue, share, attenuate, revoke cryptographic keys that open physical resources (doors, lockers, vehicles, equipment).
- **Aggregates:** `DigitalKey`, `KeyShare`, `KeyHolderBinding`, `KeyRevocationList`.
- **Events:** `key.digital.issued|shared|accepted|used|suspended|revoked|expired`.
- **Invariants:** share ⊆ parent key (attenuation); holder-bound (device key); offline revocation bounded by `max_offline_window`.

## 05.24 Vehicles (VEH)

- **Purpose:** Vehicle identity, owner/driver/fleet authority, digital car keys, driving constraints.
- **Aggregates:** `Vehicle`, `VehicleOwnership`, `DriverAuthorization`, `VehicleProfile` (constraints: speed, geofence, hours), `FleetAssignment`.
- **Events:** `vehicle.registered|ownership_transferred|driver_authorized|driver_revoked|access_used|constraint_violated`.

## 05.25 Robots (ROB)

- **Purpose:** Robot identity, operator authority, workcell/mission authorization, safety envelopes.
- **Aggregates:** `Robot`, `RobotOperatorAssignment`, `Workcell`, `SafetyEnvelope`, `MissionAuthorization`.
- **Events:** `robot.registered|mission_authorized|mission_started|envelope_breached|estopped|recalled`.

## 05.26 Drones (DRN)

- **Purpose:** Drone identity, operator certification linkage, mission and airspace authorization.
- **Aggregates:** `Drone`, `PilotCertification` (reference to external VC), `FlightMission`, `AirspaceAuthorization`, `Geofence`.
- **Events:** `drone.registered|mission_requested|airspace_authorized|airspace_denied|takeoff|geofence_breached|landed|recalled`.
- **Invariants:** airspace authority sourced from the relevant aviation jurisdiction's root of authority (JUR + AUT).

## 05.27 Agents (AGN)

- **Purpose:** General agency: human and software agents acting on behalf of principals under mandates.
- **Aggregates:** `AgencyRelationship`, `Mandate`, `MandateCheckpoint`.
- **Events:** `agent.mandate.issued|accepted|exercised|exceeded|revoked|expired`.

## 05.28 AI Agents (AIA)

- **Purpose:** AI-specific governance: agent classes, instances, model provenance, autonomy levels, tool authorization, behavior monitoring, liability.
- **Aggregates:** `AgentClass`, `AgentInstance`, `ModelBinding`, `ToolRegistration`, `ToolGrant`, `AutonomyProfile`, `AgentRun`, `LiabilityProfile`.
- **Events:** `ai_agent.class.registered|certified`, `ai_agent.instance.created|activated|suspended|terminated`, `ai_agent.tool.invoked|denied`, `ai_agent.checkpoint.requested|approved|rejected`, `ai_agent.drift.detected`, `ai_agent.incident.opened`.

## 05.29 Credential & Key Management (CKM)

- **Purpose:** Keys, certificates, tokens, secrets, algorithm registry, crypto agility.
- **Aggregates:** `CryptoKey`, `KeySet`, `CertificateAuthority`, `Certificate`, `Token` (reference/introspection state), `Secret`, `AlgorithmEntry`.
- **Events:** `crypto.key.generated|activated|rotated|suspended|revoked|destroyed`, `cert.issued|renewed|revoked|expired`, `token.revoked`, `secret.rotated|leased|expired`, `crypto.algorithm.status_changed`.

## 05.30 Evidence (EVD)

- **Purpose:** Immutable, hash-chained, sealed evidence store.
- **Aggregates:** `EvidenceRecord`, `EvidenceChainSegment`, `EvidenceSeal`, `LegalHoldBinding`.
- **Events:** `evidence.sealed`, `evidence.anchored`, `evidence.integrity_violation_detected`.

## 05.31 Attestation (ATT)

- **Purpose:** Verify attestations (devices, workloads, agents/models, software supply chain, location, presence) against reference values and endorsements.
- **Aggregates:** `AttestationPolicy`, `ReferenceValueSet`, `Endorsement`, `AttestationResult`.
- **Events:** `attestation.verified|failed|reference_values_updated`.

## 05.32 Fraud (FRD)

- **Aggregates:** `FraudSignal`, `FraudRule`, `FraudModelBinding`, `FraudAlert`, `FraudCase`, `FraudLabel`, `RingCluster`.
- **Events:** `fraud.signal.raised`, `fraud.alert.created`, `fraud.case.opened|confirmed|dismissed`, `fraud.ring.detected`, `fraud.ato.suspected`.

## 05.33 Risk (RSK)

- **Aggregates:** `RiskModelVersion`, `RiskFactorDefinition`, `RiskAssessment` (per occurrence), `RiskProfile` (aggregate per principal), `RiskThresholdSet`, `RiskAppetiteStatement`.
- **Events:** `risk.score.computed`, `risk.level.changed`, `risk.threshold.changed`, `risk.model.activated`.

## 05.34 Audit (AUD)

- **Aggregates:** `AuditView`, `AuditEngagement`, `AuditPackage`, `ContinuousAuditRule`, `AuditFinding`.
- **Events:** `audit.engagement.opened|closed`, `audit.package.exported`, `audit.rule.triggered`.
- **Invariants:** auditors have read-only access to evidence; auditor access itself is evidenced.

## 05.35 Forensics (FOR)

- **Aggregates:** `Investigation`, `ForensicCapture`, `ChainOfCustodyEntry`, `Timeline`.
- **Events:** `forensics.investigation.opened|closed`, `forensics.capture.taken`, `forensics.custody.transferred`.

## 05.36 Contracts (CTR)

- **Aggregates:** `Contract`, `Party`, `Clause`, `ContractEntitlementRule`, `SignatureRecord`.
- **Events:** `contract.drafted|signed|activated|amended|breached|suspended|terminated|expired|renewed`.

## 05.37 Observability (OBS)

- **Purpose:** Platform-wide telemetry: metrics, logs, traces, decision analytics, SLOs (§28). Distinct from Evidence: telemetry is operational, sampled, and mutable in retention; evidence is legal, complete and immutable.

## 05.38 Continuity (CON)

- **Purpose:** Ensure no critical authority, administrative role, root, or accountable party is ever vacant.
- **Aggregates:** `ContinuityPlan`, `CriticalRole`, `CoverageRequirement`, `ContinuityTest`.
- **Events:** `continuity.coverage.gap_detected|restored`, `continuity.test.executed`.

## 05.39 Succession (SUC) and Inheritance (INH)

- **Succession Purpose:** transfer of authority on departure, death, incapacity, dissolution, merger.
- **Inheritance Purpose:** disposition of a deceased or incapacitated individual's digital estate per their instructions and law.
- **Aggregates:** `SuccessionPlan`, `Nominee`, `LifeEventClaim` (death/incapacity), `EstateInventory`, `DispositionInstruction`, `ExecutorAppointment`.
- **Events:** `succession.plan.updated`, `succession.life_event.claimed|verified|rejected`, `succession.authority.transferred`, `inheritance.disposition.executed`, `identity.account.memorialized`.
- **Invariants:** verification of life events requires authoritative evidence or multi-party attestation and a waiting period; dispositions never exceed deceased's authority; jurisdictional privacy of the deceased respected.

## 05.40 Platform Domains (RGY, WFL, NTF)

| Domain | Aggregates | Key Events |
|---|---|---|
| Registry (RGY) | `RegistryEntry`, `SchemaVersion`, `TypeDefinition` | `registry.entry.proposed|admitted|deprecated|retired`, `schema.version.published` |
| Workflow (WFL) | `WorkflowDefinition`, `WorkflowInstance`, `HumanTask`, `Timer` | `workflow.started|step_completed|task_assigned|completed|failed|compensated` |
| Notification (NTF) | `NotificationTemplate`, `NotificationRequest`, `DeliveryRecord`, `ChannelEndpoint` | `notification.sent|delivered|failed|bounced` |

## 05.41 Industry Profiles

An Industry Profile is a deployable bundle (registry entries + policies + workflows + trust frameworks + compliance applicability) — never code. Seed profiles:

| Profile | Composition Highlights |
|---|---|
| Cloud IAM | TEN hierarchy with ceilings; resource-based + identity-based policies; MID workload federation; PAM JIT; policy simulator. |
| E-commerce Ecosystem | Customer CIAM; Seller/Vendor orgs via KYB; membership `EntitlementProduct`; household sharing; seller sub-users with delegated admin; fraud/promo abuse models. |
| Media Streaming | Account → Profiles; household relationship with location-consistency signals; device limits; concurrent streams quota; maturity-rated profile restrictions; TV device-code sign-in. |
| Banking | IAL2+ proofing; KYC/AML; transaction signing (AAL3 for high value); joint accounts and PoA via fiduciary authority; regulatory reporting. |
| Insurance | Policyholder/insured/beneficiary relationships; agent/broker delegation; claims authorization obligations. |
| Telecom | Subscriber identity; SIM/eSIM binding as device credential; number-port and SIM-swap risk signals. |
| Healthcare | Patient/clinician; consent directives; clinical break-glass; minors & guardians; PHI classification. |
| Government | National eID federation; IAL3 in-person; multi-agency sharing with lawful basis; citizen delegation. |
| Defense | Clearance attributes; need-to-know relationships; compartments as scopes; cross-domain transfer mechanisms; air-gapped deployment. |
| Education | Students (minors), guardians, faculty; age-based consent; credentials as VCs. |
| Smart Building | PAC + DKY + visitor + emergency; workforce linkage. |
| Mobility | VEH + DKY + fleet; shared keys with constraints. |
| Robotics/UAS | ROB/DRN + mission authorization + jurisdictional airspace authority. |
| Agentic Enterprise | AIA + AGN + tool gateway + spend controls + HITL. |
