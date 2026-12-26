# SECTION 06 — CANONICAL OBJECT MODEL

> The Canonical Object Model (COM) is the single published language of the platform. Every object defined here is serialization-neutral; adapters bind it to concrete formats. Types refer to §00.3.3. Cardinality notation: `1` required, `0..1` optional, `0..*` / `1..*` collections.

---

## 06.0 Universal Object Envelope (inherited by every object)

**Purpose.** Uniform identity, versioning, tenancy, sovereignty, classification and provenance for all objects.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `uid` | UID | 1 | Immutable; format per §00.3.1; kind segment matches object kind. |
| `kind` | Enum<KindRegistry> | 1 | Immutable. |
| `schema_ref` | String<256> | 1 | `<kind>/<major>.<minor>`; must exist in Schema Registry. |
| `tenant_ref` | Ref<Tenant> | 1 | Immutable except via governed tenant migration. `platform` for global objects. |
| `scope_ref` | Ref<ScopeNode> | 0..1 | Must be within `tenant_ref`. |
| `sovereign_domain` | Enum<SovereignDomainRegistry> | 1 | Determines residency (LAW 8). |
| `state` | Enum<StateMachine(kind)> | 1 | Mutated only by state machine transitions (§07). |
| `version` | Int64 | 1 | Monotonic; optimistic concurrency token. |
| `created_at` / `updated_at` | Timestamp | 1 | System-set. |
| `created_by` / `updated_by` | Ref<Principal> | 1 | Actor; for agent actions also `on_behalf_of`. |
| `on_behalf_of` | Ref<Principal> | 0..1 | Required when actor is an agent/delegate. |
| `valid_from` / `valid_until` | Timestamp | 0..1 | `valid_from ≤ valid_until`. |
| `classification` | Enum<DataClassRegistry> | 1 | Default by schema; may be raised, never lowered without governance. |
| `labels` | Map<String<64>,String<256>> | 0..* | No personal data; max 64 entries. |
| `extensions` | Map<SchemaRef, Document> | 0..* | Each extension validated against registered extension schema. |
| `provenance` | Provenance | 1 | `{source_system, source_ref, ingest_method, assurance}`. |
| `evidence_ref` | Ref<EvidenceRecord> | 1 | Evidence of the last state-changing operation. |
| `etag` | Digest | 1 | Hash of canonical serialization. |

**Ownership Rule (universal).** Each object kind has exactly one owning domain (§05); only the owner mutates it.

---

## 06.1 Identity Objects

### 06.1.1 Principal

**Purpose.** The canonical actor.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `principal_type` | Enum<PrincipalTypeRegistry> | 1 | Code from §03.1; immutable except governed reclassification. |
| `display_name` | LocalizedText | 0..1 | Max 256 per locale; no control characters. |
| `identifiers` | List<Ref<Identifier>> | 1..* | ≥1 verified identifier for ACTIVE state (human) or ≥1 cryptographic identifier (non-human). |
| `attributes` | List<Ref<Attribute>> | 0..* | |
| `personas` | List<Ref<Persona>> | 0..* | |
| `assurance` | AssuranceVector | 1 | `{ial, aal_max_enrolled, dal, wal, gal}` as applicable by type. |
| `accountable_parties` | List<Ref<AccountablePartyBinding>> | 0..* | **≥1 required** when type is non-human and state ACTIVE (LAW 6). |
| `home_jurisdictions` | Set<Ref<Jurisdiction>> | 0..* | |
| `preferred_locale` | String<35> | 0..1 | BCP-47 valid. |
| `trust_profile_ref` | Ref<TrustProfile> | 0..1 | |
| `risk_profile_ref` | Ref<RiskProfile> | 0..1 | |
| `lifecycle_flags` | Set<Enum<FlagRegistry>> | 0..* | e.g., `MINOR`, `DECEASED`, `MEMORIALIZED`, `LEGAL_HOLD`, `RESTRICTED_RECOVERY`. |
| `merged_into` | Ref<Principal> | 0..1 | Set only when TOMBSTONED via merge. |

**Relationships.** has Identifier (1..*), Attribute (0..*), Persona (0..*), Authenticator (0..*), Account (0..*), Relationship (0..*), AuthorityGrant as grantee/grantor (0..*), Session (0..*).
**Ownership.** IDN. Accountable party bindings are owned by AUT and referenced.

### 06.1.2 Identifier

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 | |
| `namespace` | Enum<IdentifierNamespaceRegistry> | 1 | §03.3. |
| `value` | String<1024> (protected) | 1 | Normalized per namespace rules (e.g., case-folding, E.164-like for phone); stored encrypted + blind index for lookup. |
| `verification` | `{status ∈ UNVERIFIED|PENDING|VERIFIED|FAILED, method, verified_at, assurance}` | 1 | |
| `is_primary` | Boolean | 1 | ≤1 primary per namespace per principal. |
| `is_login_identifier` | Boolean | 1 | |
| `issuer_ref` | Ref<Principal> | 0..1 | For government/federated identifiers. |
| `pairwise_rp_ref` | Ref<FederationPartner> | 0..1 | Required for pairwise pseudonyms. |

**Validation.** Temporal uniqueness `(namespace, normalized value)` across ACTIVE identifiers; recycled values must have non-overlapping validity windows.

### 06.1.3 Attribute

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `subject_ref` | Ref<Principal|Persona|Resource> | 1 | |
| `attribute_def` | Ref<AttributeDefinition> | 1 | Must exist in Attribute Registry; defines value type, classification, allowed purposes. |
| `value` | Typed by definition | 1 | Validated against definition schema. |
| `source` | Enum<TrustSourceRegistry> | 1 | |
| `assurance` | Score | 1 | |
| `verified_by` | Ref<EvidenceRecord> | 0..1 | Required if assurance > self-asserted cap. |
| `purposes` | Set<Enum<PurposeRegistry>> | 1..* | Purposes for which use is permitted. |
| `release_policy` | Ref<Policy> | 0..1 | |

### 06.1.4 Persona

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 | |
| `context` | Enum<PersonaContextRegistry> | 1 | e.g., `EMPLOYEE`, `SELLER`, `CONSUMER`, `CITIZEN`. |
| `org_ref` | Ref<Principal(ORG)> | 0..1 | |
| `persona_attributes` | List<Ref<Attribute>> | 0..* | |
| `authenticator_policy` | Ref<Policy> | 0..1 | |

### 06.1.5 Account

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `account_type` | Enum<AccountTypeRegistry> | 1 | e.g., `CONSUMER`, `MEMBERSHIP`, `BUSINESS`, `CLOUD_ACCOUNT`, `FINANCIAL`. |
| `holders` | List<{principal_ref, holder_role ∈ OWNER|JOINT_OWNER|AUTHORIZED_USER|BENEFICIARY|ADMIN}> | 1..* | ≥1 OWNER. |
| `service_provider_ref` | Ref<Principal(ORG)> | 1 | |
| `entitlement_grants` | List<Ref<EntitlementGrant>> | 0..* | |
| `profiles` | List<Ref<Profile>> | 0..* | Max by entitlement (e.g., N profiles per plan). |
| `household_ref` | Ref<Household> | 0..1 | |

### 06.1.6 Profile

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `account_ref` | Ref<Account> | 1 | |
| `label` | String<64> | 1 | Unique within account. |
| `linked_principal_ref` | Ref<Principal> | 0..1 | Profiles may be unlinked (shared) or linked to a household member. |
| `restrictions` | `{maturity_rating_max, spend_limit, purchase_requires_approval, pin_protected}` | 0..1 | |
| `is_child_profile` | Boolean | 1 | If true, restrictions required and guardian relationship applies. |

---

## 06.2 Authentication Objects

### 06.2.1 Authenticator

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 | |
| `method` | Enum<AuthnMethodRegistry> | 1 | §03.5. |
| `tier` | Enum<CredentialTierRegistry> | 1 | §03.4 tiers. |
| `public_material` | Document | 0..1 | Public key, credential id; never secrets. |
| `secret_ref` | Ref<SecretHandle> | 0..1 | For verifier-held secrets (e.g., password verifier, OTP seed) — stored in protected store; password verifiers use memory-hard salted derivation. |
| `attestation_ref` | Ref<AttestationResult> | 0..1 | Hardware authenticator attestation. |
| `device_binding_ref` | Ref<Device> | 0..1 | |
| `aal_contribution` | Enum<AAL> | 1 | |
| `last_used_at` | Timestamp | 0..1 | |
| `sign_count` | Int64 | 0..1 | Clone detection. |

### 06.2.2 AuthenticationTransaction

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `claimed_principal_ref` | Ref<Principal> | 0..1 | Null for discoverable credentials until resolved. |
| `client_ref` | Ref<APIClient|FederationPartner> | 1 | |
| `requested_assurance` | `{aal_min, methods_allowed}` | 1 | |
| `challenges` | List<{method, nonce_digest, issued_at, expires_at, status}> | 1..* | Nonces single-use, TTL ≤ 5 min. |
| `context` | ContextSnapshot | 1 | Device, network, geo, user agent digest. |
| `risk_assessment_ref` | Ref<RiskAssessment> | 1 | |
| `outcome` | Enum{SUCCEEDED, FAILED, CHALLENGED, ABANDONED, LOCKED} | 0..1 | |

### 06.2.3 Session

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 | |
| `persona_ref` / `profile_ref` | Ref | 0..1 | |
| `acting_agent_ref` | Ref<Principal(AGT)> | 0..1 | |
| `auth_context` | `{methods[], aal, auth_time, amr[], acr}` | 1 | |
| `binding` | `{type ∈ KEY|DEVICE|SECURE_CHANNEL|NONE, ref}` | 1 | `NONE` disallowed for AAL3. |
| `parent_session_ref` | Ref<Session> | 0..1 | SSO hierarchy. |
| `idle_timeout`, `absolute_timeout` | Duration | 1 | ≤ policy. |
| `risk_level` | Enum<RiskLevel> | 1 | Continuously updated. |
| `trust_snapshot_ref` | Ref<TrustScore> | 0..1 | |
| `device_ref` | Ref<Device> | 0..1 | |
| `jurisdiction_set` | Set<Ref<Jurisdiction>> | 0..* | |

### 06.2.4 RecoveryCase

#### RecoveryCase

**Purpose.** Tracks one attempt to restore a principal's access after losing or compromising authenticators.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 | Principal must not be TOMBSTONED |
| `trigger` | Enum{LOST_AUTHENTICATOR, FORGOT_PASSWORD, COMPROMISE, ADMIN_INITIATED} | 1 |  |
| `path` | Enum<RecoveryPathRegistry> | 1 | Selected by policy and risk; SMS-based paths prohibited for privileged principals |
| `risk_assessment_ref` | Ref<RiskAssessment> | 1 | R4 ⇒ path forced to REPROOFING or DENIED |
| `verification_evidence` | List<Ref<EvidenceRecord>> | 0..* | Required before COOLING_DOWN |
| `trustee_approvals` | List<{trustee_ref: Ref<Principal>, approved_at: Timestamp, signature: Signature}> | 0..* | TRUSTEE path: k ≥ 2 distinct trustees, none the requester |
| `notified_channels` | List<Ref<Identifier>> | 1..* | All verified channels notified when cool-down starts |
| `cool_down_until` | Timestamp | 0..1 | ≥ now + policy minimum (default 24 h; 72 h for high-value accounts) |
| `objection` | {channel_ref, at: Timestamp} | 0..1 | Any objection cancels the case |
| `restored_session_ref` | Ref<Session> | 0..1 | Session flagged RESTRICTED_RECOVERY |
| `admin_ref` | Ref<Principal> | 0..1 | Required for ADMIN path; ≠ principal_ref |

**Relationships.** Of Principal; uses Identifiers (notification), RiskAssessment, Evidence; produces Session. **Owner:** ATN.

### 06.2.5 RegistrationSession, ProofingCase, ScreeningCase

#### RegistrationSession

**Purpose.** Tracks one registration journey from start to activation or rejection.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `journey` | Enum<JourneyRegistry> | 1 |  |
| `channel` | Enum<ChannelRegistry> | 1 |  |
| `locale` | String<35> | 1 | BCP-47 |
| `principal_ref` | Ref<Principal> | 0..1 | Set after identifier capture |
| `steps` | List<{step: Enum<RegistrationStepRegistry>, outcome: Code, at: Timestamp}> | 0..* | Append-only |
| `risk_assessment_ref` | Ref<RiskAssessment> | 1 |  |
| `assisted_by` | Ref<Principal> | 0..1 | For assisted registration |
| `guardian_ref` | Ref<Principal> | 0..1 | Required when registrant is a minor per JUR |
| `expires_at` | Timestamp | 1 | Default 24 h from last activity |

**Relationships.** Produces Principal, ConsentRecords, Authenticators; may start ProofingCase and ScreeningCase. **Owner:** REG.

#### ProofingCase

**Purpose.** Collects and evaluates evidence to reach a target identity assurance level.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 |  |
| `target_ial` | Enum<IAL> | 1 |  |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* | Determines acceptable evidence |
| `lawful_basis_ref` | Ref<LawfulBasisRecord> | 1 | Biometric processing basis recorded before capture |
| `evidence` | List<{type: Enum<EvidenceTypeRegistry>, digest: Digest, payload_ref: Ref<EncryptedBlob>?, checks: List<{name: Code, result: Enum{PASS, FAIL}}>}> | 0..* | Raw payloads deleted after determination unless law requires |
| `confidence` | Score | 0..1 |  |
| `reviewer_ref` | Ref<Principal> | 0..1 | ≠ assisting operator |
| `ial_achieved` | Enum<IAL> | 0..1 | ≤ target_ial |
| `valid_until` | Timestamp | 0..1 | Assurance validity per JUR profile |

**Relationships.** About Principal; sets Attributes and assurance; may issue a VerifiableCredential. **Owner:** REG.

#### ScreeningCase

**Purpose.** Screens a subject against sanctions, PEP and adverse-media lists.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 | Human or organization |
| `lists` | List<{list: Enum<ScreeningListRegistry>, version: String<64>}> | 1..* |  |
| `hits` | List<{hit_ref: UID, list_type: Code, match_score: Score, disposition: Enum{OPEN, CLEARED, CONFIRMED}, disposed_by: Ref<Principal>?, rationale_ref: UID?}> | 0..* | Disposer ≠ operator who triggered review |
| `status` | Enum<StateMachine(ScreeningCase)> | 1 |  |
| `next_rescreen_at` | Timestamp | 0..1 | Also triggered by list updates |

**Relationships.** About Principal; feeds Trust (compliance dimension) and AML workflow. **Owner:** REG.

## 06.3 Authority, Entitlement and Relationship Objects

### 06.3.1 RootOfAuthority

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `root_type` | Enum{CONSTITUTIONAL, SOVEREIGN, TENANT, RESOURCE_OWNER, STATUTORY, FIDUCIARY_BY_LAW} | 1 | |
| `holder_ref` | Ref<Principal> | 1 | |
| `scope` | ScopeSelector | 1 | Resource/scope it governs. |
| `signing_keyset_ref` | Ref<KeySet> | 1 | Multi-party controlled for CONSTITUTIONAL/SOVEREIGN/TENANT. |
| `succession_plan_ref` | Ref<SuccessionPlan> | 1 | Mandatory (continuity). |
| `jurisdiction_ref` | Ref<Jurisdiction> | 0..1 | Required for STATUTORY/SOVEREIGN. |

### 06.3.2 AuthorityGrant

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `grantor_ref` | Ref<Principal> | 1 | Must hold ADMIN authority for scope at issuance. |
| `grantee_selector` | SubjectSelector | 1 | Principal UID, group, role, or attribute predicate. |
| `grant_type` | Enum{PERMISSION_SET, ROLE_ASSIGNMENT, ADMIN_AUTHORITY, DELEGATION, MANDATE, ENTITLEMENT, KEY} | 1 | |
| `payload_ref` | Ref<Role|PermissionSet|Mandate|DigitalKey|EntitlementProduct> | 1 | |
| `scope` | ScopeSelector | 1 | ⊆ grantor scope. |
| `constraints` | Expression | 0..1 | Time windows, location, device, risk ceilings, spend limits. |
| `chain` | List<Ref<AuthorityGrant>> | 1 | Ordered to root; last element references RootOfAuthority. |
| `chain_digest` | Digest | 1 | Hash of chain at issuance. |
| `redelegable` | `{allowed: Boolean, max_depth: Int}` | 1 | |
| `justification` | String<2048> | 0..1 | Required for privileged grants. |
| `approval_refs` | List<Ref<ApprovalRecord>> | 0..* | Required per approval policy. |
| `signature` | Signature | 1 | Grantor or issuing system on behalf with evidence. |

**Validation.** `attenuates(grant, parent)` must hold for each hop: `scope ⊆`, `actions ⊆`, `valid_until ≤`, `constraints ⊇` (at least as restrictive). Chain length ≤ `max_chain_depth`.

### 06.3.3 Delegation / Mandate

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `delegator_ref` | Ref<Principal> | 1 | |
| `delegate_ref` | Ref<Principal> | 1 | ≠ delegator. |
| `mandate_kind` | Enum{GENERAL, SPECIFIC, FIDUCIARY, AGENT_TASK, EMERGENCY} | 1 | |
| `purpose` | LocalizedText + Enum<PurposeRegistry> | 1 | |
| `permitted_actions` | ActionSelector | 1 | |
| `resource_scope` | ResourceSelector | 1 | |
| `limits` | `{spend_max: Money, rate: per-period, count, geo, time_windows}` | 0..1 | |
| `checkpoints` | List<{condition: Expression, approver_selector, timeout, default_on_timeout ∈ DENY}> | 0..* | Default must be DENY. |
| `acceptance` | `{required: Boolean, accepted_at}` | 1 | |
| `revocation_conditions` | Expression | 0..1 | Auto-revoke triggers (e.g., delegator death, trust below threshold). |

### 06.3.4 AuthorityCeiling

#### AuthorityCeiling

**Purpose.** Sets the maximum authority any grant can confer within a scope, regardless of who issues it.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `scope_ref` | Ref<ScopeNode> | 1 | One ACTIVE ceiling per scope node |
| `max_actions` | ActionSelector | 1 | Must be ⊆ parent scope ceiling |
| `deny_actions` | ActionSelector | 0..1 | Evaluated before max_actions |
| `conditions` | Expression | 0..1 | Type-checks as Bool; references only context and subject attributes |
| `applies_to` | Enum{ALL_PRINCIPALS, NON_ROOT, SELECTOR} | 1 |  |
| `subject_selector` | SubjectSelector | 0..1 | Required when applies_to = SELECTOR |
| `exempt_break_glass` | Boolean | 1 | Default false; true requires Security Review Board approval |
| `simulation_ref` | Ref<SimulationReport> | 1 | Impact simulation attached before approval |

**Relationships.** Bound to ScopeNode; intersects AuthorityGrants in the scope and its descendants; governed by §07.31. **Owner:** AUT.

### 06.3.5 AccountablePartyBinding

#### AccountablePartyBinding

**Purpose.** Names the human or organization answerable for a non-human principal (LAW 6).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 | Principal type must be non-human (device, machine, agent, autonomous system, twin) |
| `accountable_ref` | Ref<Principal> | 1 | Type HUMAN or ORG; state ACTIVE |
| `accountability_type` | Enum{OWNER, OPERATOR, DEPLOYER, CUSTODIAN, MANUFACTURER_SAFETY} | 1 |  |
| `liability_profile_ref` | Ref<LiabilityProfile> | 0..1 | Required for AI agents with autonomy ≥ L3 |
| `accepted_by` | Ref<Principal> | 1 | accountable_ref itself, or an authorized signatory when accountable_ref is an organization |
| `accepted_at` | Timestamp | 1 |  |
| `valid_from` | Timestamp | 1 |  |
| `valid_until` | Timestamp | 0..1 | Coverage of the subject must remain continuous across bindings |
| `transfer_to_ref` | Ref<AccountablePartyBinding> | 0..1 | Set in TRANSFER_PENDING |

**Relationships.** Links a non-human Principal to an accountable Principal; referenced by Principal.accountable_parties; monitored by CON. **Owner:** AUT.

### 06.3.6 Role

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `name` | LocalizedText | 1 | Unique within scope. |
| `role_kind` | Enum{BUSINESS, TECHNICAL, COMPOSITE, TEMPLATE, DYNAMIC} | 1 | |
| `permissions` | List<PermissionStatement> | 0..* | |
| `inherits` | List<Ref<Role>> | 0..* | DAG. |
| `parameters` | List<{name, type}> | 0..* | For TEMPLATE. |
| `membership_rule` | Expression | 0..1 | Required for DYNAMIC. |
| `risk_rating` | Enum<RiskLevel> | 1 | |
| `owner_ref` | Ref<Principal> | 1 | |
| `sod_constraints` | List<Ref<SoDRule>> | 0..* | |
| `max_assignment_duration` | Duration | 0..1 | |
| `requestable` | Boolean | 1 | |

### 06.3.7 PermissionStatement

#### PermissionStatement

**Purpose.** The atomic allow or deny statement used inside roles and permission sets (value object, immutable).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `effect` | Enum{ALLOW, DENY} | 1 |  |
| `actions` | ActionSelector | 1 | Every action or pattern resolves in the Action Registry |
| `resources` | ResourceSelector | 1 | Type-checks against Resource Type Registry; wildcards bounded by grantor scope |
| `condition` | Expression | 0..1 | CPL Bool expression (§14.1.4) |
| `obligations` | List<ObligationSpec> | 0..* | Codes exist in Obligation Registry |

**Relationships.** Contained in Role or PermissionSet; conveyed by AuthorityGrant. **Owner:** ENT.

### 06.3.8 RoleAssignment

#### RoleAssignment

**Purpose.** Assigns one role version to one principal within a scope.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 | ACTIVE principal |
| `role_ref` | Ref<Role> | 1 | Pinned to a role version; role ACTIVE |
| `scope` | ScopeSelector | 1 | ⊆ assigner authority scope; within ceilings |
| `parameters` | Map<String<64>, Document> | 0..* | Required when role is a TEMPLATE; values type-check against template parameters |
| `source` | Enum{DIRECT, GROUP, ATTRIBUTE_RULE, CONTRACT, JIT, BIRTHRIGHT} | 1 |  |
| `source_ref` | UID | 0..1 | Group, rule, contract or elevation that produced it |
| `grant_ref` | Ref<AuthorityGrant> | 1 | Chain must resolve (LAW 2) |
| `sod_check` | {result: Enum{PASS, MITIGATED, EXCEPTED}, ref: UID?} | 1 | MITIGATED or EXCEPTED requires ref |
| `valid_from` | Timestamp | 1 |  |
| `valid_until` | Timestamp | 0..1 | ≤ role.max_assignment_duration from valid_from |
| `last_certified_at` | Timestamp | 0..1 |  |
| `certified_by` | Ref<Principal> | 0..1 | ≠ principal_ref |

**Relationships.** Joins Principal and Role under an AuthorityGrant; reviewed by CertificationItems; checked by SoDRules. **Owner:** ENT.

### 06.3.9 EntitlementProduct and EntitlementGrant

#### EntitlementProduct

**Purpose.** Defines a plan, tier or membership and the features it confers.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Code | 1 | Unique within tenant; immutable |
| `name` | LocalizedText | 1 |  |
| `features` | List<{feature: Enum<FeatureRegistry>, limit: Decimal(18,6)?, unit: Code?, period: Enum<QuotaPeriodRegistry>?}> | 1..* | No duplicate features |
| `shareable` | {max_members: Int, relationship_types: Set<Enum<RelationshipTypeRegistry>>} | 0..1 | max_members ≥ 1 |
| `regional_availability` | Set<Ref<Jurisdiction>> | 0..* | Empty = everywhere permitted by policy |
| `profiles_max` | Int | 0..1 | Caps Account.profiles |
| `concurrent_sessions_max` | Int | 0..1 | Enforced by SESSION policy |
| `contract_template_ref` | Ref<Contract> | 0..1 |  |
| `price_ref` | UID | 0..1 | Reference into the commerce system; pricing is out of scope |

**Relationships.** Granted through EntitlementGrants; may derive from Contracts; governed by §07.31. **Owner:** ENT.

#### EntitlementGrant

**Purpose.** Records that a holder has a product, with its quota state and sharing.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `product_ref` | Ref<EntitlementProduct> | 1 | Product version pinned |
| `holder_ref` | Ref<Account> | Ref<Principal> | 1 |  |
| `source_ref` | Ref<Contract> | Ref<PurchaseEvidence> | Ref<Promotion> | 1 | Required for ACTIVE |
| `term` | {start: Timestamp, end: Timestamp?, renews: Boolean} | 1 |  |
| `quota_state` | Map<Enum<FeatureRegistry>, {used: Decimal(18,6), limit: Decimal(18,6), period_start: Timestamp}> | 0..* | used ≤ limit unless product allows overage |
| `shared_with` | List<Ref<Principal>> | 0..* | Count ≤ product.shareable.max_members; each linked by an allowed relationship type |
| `grace_until` | Timestamp | 0..1 | Set in GRACE state |
| `jurisdiction_ref` | Ref<Jurisdiction> | 0..1 | Must be in product.regional_availability when that is non-empty |

**Relationships.** Held by Account or Principal; instance of EntitlementProduct; checked by `has_entitlement` and `quota_remaining` in policies. **Owner:** ENT.

### 06.3.10 Relationship

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `relationship_type` | Enum<RelationshipTypeRegistry> | 1 | §03.17. |
| `source_ref` | Ref<Entity> | 1 | |
| `target_ref` | Ref<Entity> | 1 | |
| `direction` | Enum{DIRECTED, BIDIRECTIONAL} | 1 | Per type definition. |
| `attributes` | Map | 0..* | Type-specific (e.g., ownership percentage, reporting line type). |
| `verification` | `{status, method, evidence_ref}` | 1 | |
| `strength` | Score | 0..1 | |
| `confers_authority_grant_ref` | Ref<AuthorityGrant> | 0..1 | Required if type definition says authority-bearing. |

### 06.3.11 Household / Group

#### Household

**Purpose.** Groups people who share a home for shared entitlements and parental controls.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `head_ref` | Ref<Principal> | 1 | ADULT member; exactly one head |
| `members` | List<{principal_ref: Ref<Principal>, member_role: Enum<HouseholdRoleRegistry>, joined_at: Timestamp}> | 1..* | Count ≤ max_members; each backed by an ACTIVE HOUSEHOLD_MEMBER relationship |
| `max_members` | Int | 1 | From the governing EntitlementProduct, else tenant default |
| `primary_location` | Geo | 0..1 | Classification SENSITIVE_PERSONAL; used only by location policy |
| `location_policy_ref` | Ref<Policy> | 0..1 |  |
| `transfer_history` | List<{from_head: Ref<Principal>, to_head: Ref<Principal>, at: Timestamp}> | 0..* | Append-only |

**Relationships.** Members are Principals via Relationships; Accounts reference a Household; EntitlementGrants share to members. **Owner:** RLN.

#### Group

**Purpose.** A named set of principals used as a grantee or policy target.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `name` | LocalizedText | 1 | Unique within scope |
| `group_kind` | Enum{STATIC, DYNAMIC, NESTED} | 1 |  |
| `scope_ref` | Ref<ScopeNode> | 1 |  |
| `members` | List<Ref<Principal>> | 0..* | STATIC only |
| `rule` | Expression | 0..1 | Required for DYNAMIC; Bool over subject attributes; re-materialized on attribute change |
| `nested_groups` | List<Ref<Group>> | 0..* | NESTED only; acyclic; depth ≤ 4 |
| `owner_ref` | Ref<Principal> | 1 |  |
| `materialized_count` | Int64 | 1 | System-maintained |

**Relationships.** Grantee of AuthorityGrants; target of policies; members linked by MEMBER_OF edges. **Owner:** RLN.

## 06.4 Policy, Decision and Rule Objects

### 06.4.1 Policy

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `policy_kind` | Enum<PolicyKindRegistry> | 1 | §03.11. |
| `layer` | Enum<PolicyLayer> | 1 | |
| `target` | TargetExpression | 1 | Subjects/actions/resources/context it applies to. |
| `rules` | List<Rule> | 1..* | |
| `combining_algorithm` | Enum<CombiningAlgorithmRegistry> | 1 | §14.6. |
| `obligations`, `advice` | List<ObligationSpec> | 0..* | |
| `mode` | Enum{ENFORCE, MONITOR, SIMULATE, DISABLED} | 1 | |
| `priority` | Int32 | 1 | Within layer. |
| `overridable_by_lower_layers` | Boolean | 1 | Default false for CONSTITUTIONAL/SOVEREIGN/REGULATORY. |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 0..* | |
| `author_ref`, `approver_refs` | Ref<Principal> | 1 / 1..* | author ∉ approvers. |
| `test_suite_ref` | Ref<PolicyTestSuite> | 1 | Mandatory for ENFORCE activation. |
| `source_text` | String (canonical policy language) | 1 | |
| `compiled_digest` | Digest | 1 | |

### 06.4.2 Rule

#### Rule

**Purpose.** One condition-effect statement inside a policy (versioned with its policy).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `rule_id` | Identifier | 1 | Unique within policy |
| `description` | LocalizedText | 1 |  |
| `effect` | Enum{PERMIT, DENY, CHALLENGE, DEFER, OBLIGATE} | 1 | CHALLENGE needs aal or methods; DEFER needs queue (SR-5) |
| `effect_args` | Map<Identifier, Expression> | 0..* |  |
| `target` | Expression | 0..1 | Indexable predicates only |
| `condition` | Expression | 0..1 | Bool; absent means `otherwise`, allowed only on last rule |
| `priority` | Int32 | 1 | −1000..1000 |
| `salience` | Enum{S0, S1, S2, S3, S4, S5} | 1 | S0 allowed only in CONSTITUTIONAL layer |
| `obligations` | List<ObligationSpec> | 0..* |  |
| `advice` | List<ObligationSpec> | 0..* |  |
| `explanation_template` | LocalizedText | 1 | Slots bind only to lets or attributes |
| `cost_budget` | {max_attribute_fetches: Int, max_path_depth: Int, max_eval_us: Int} | 1 | Within engine bounds (§15.3.3) |

**Relationships.** Owned by Policy; references Attributes, Actions, Functions, Obligations. **Owner:** POL.

### 06.4.3 DecisionRequest

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `request_id` | UID | 1 | Idempotency key. |
| `subject` | `{principal_ref, session_ref?, persona_ref?, acting_agent_ref?, on_behalf_of_ref?, delegation_chain?}` | 1 | |
| `action` | ActionCode | 1 | Registered. |
| `resource` | `{resource_ref | resource_descriptor{type, attributes}}` | 1 | |
| `context` | ContextSnapshot | 1 | time, geo, device, network, channel, transaction attributes (amount, currency, counterparty). |
| `purpose` | Enum<PurposeRegistry> | 0..1 | Required when action touches personal data. |
| `pep_ref` | Ref<PEP registration> | 1 | |
| `requested_obligation_support` | Set<ObligationType> | 1 | PEP declares which obligations it can enforce. |

### 06.4.4 Decision

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `request_ref` | UID | 1 | |
| `outcome` | Enum{PERMIT, DENY, CHALLENGE, PERMIT_WITH_OBLIGATIONS, DEFER, NOT_APPLICABLE, INDETERMINATE} | 1 | |
| `obligations` | List<Obligation> | 0..* | Must be subset of PEP-supported; else outcome DENY. |
| `constraints` | List<Constraint> | 0..* | e.g., ttl, max_amount, field mask. |
| `challenge` | `{required_aal, methods, reason}` | 0..1 | For CHALLENGE. |
| `ttl` | Duration | 1 | Cacheability. |
| `explanation` | Explanation | 1 | Matched rules, failed conditions, trust/risk contributions; localized summary. |
| `inputs_digest` | Digest | 1 | Of normalized request+context. |
| `versions` | `{policy_bundle, trust_model, risk_model, rule_engine, registry_snapshot}` | 1 | Determinism. |
| `trust_ref`, `risk_ref` | Ref | 0..1 | |
| `latency_ms` | Decimal | 1 | |
| `evidence_ref` | Ref<EvidenceRecord> | 1 | |

### 06.4.5 Obligation

#### Obligation

**Purpose.** An action a PEP must perform for a decision to be valid (value object inside a Decision).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `type` | Enum<ObligationRegistry> | 1 | e.g. LOG_ENHANCED, NOTIFY_OWNER, REQUIRE_SECOND_PERSON, MASK_FIELDS, WATERMARK, RECORD_SESSION, LIMIT_DURATION, RECHECK_AFTER, ESCORT_REQUIRED, SPEED_LIMIT, GEOFENCE, HUMAN_APPROVAL, RATE_LIMIT, CONSENT_RECEIPT, AI_DISCLOSURE, TWO_PERSON, ANTI_PASSBACK |
| `parameters` | Document | 0..1 | Validates against the type's parameter schema |
| `fulfillment` | Enum{BEFORE, DURING, AFTER} | 1 |  |
| `on_failure` | Enum{DENY, ALERT} | 1 | BEFORE obligations must use DENY |
| `source` | Enum{POLICY, RISK, COMPLIANCE} | 1 |  |
| `source_rule_ref` | String<256> | 0..1 | policy@version#rule_id |

**Relationships.** Carried by Decision; fulfilment reported by PEP as evidence. **Owner:** DEC.

## 06.5 Trust and Risk Objects

### 06.5.1 TrustScore

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 | |
| `evaluator_ref` | Ref<Principal> | 1 | Tenant or platform. |
| `purpose` | Enum<TrustPurposeRegistry> | 1 | e.g., `LOGIN`, `PAYMENT`, `ADMIN`, `PHYSICAL_ENTRY`, `AGENT_AUTONOMY`. |
| `dimensions` | Map<TrustDimension, {score: Score, confidence: Score, contributors: List<SignalContribution>}> | 1..* | |
| `composite` | `{score: Score, confidence: Score, level: T0..T5}` | 1 | |
| `computed_at` | Timestamp | 1 | |
| `decay_profile_ref` | Ref | 1 | |
| `model_version` | String | 1 | |

### 06.5.2 TrustSignal

#### TrustSignal

**Purpose.** One piece of evidence for or against a subject on one trust dimension (immutable once ingested).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `source_ref` | Ref<TrustSource> | 1 | Source registered and ACTIVE |
| `subject_ref` | Ref<Principal> | 1 |  |
| `dimension` | Enum<TrustDimensionRegistry> | 1 | Applicable to subject type |
| `polarity` | Enum{POSITIVE, NEGATIVE} | 1 |  |
| `magnitude` | Score | 1 |  |
| `reliability` | Score | 1 | Copied from source at ingest (ρ) |
| `observed_at` | Timestamp | 1 | ≤ ingest time + clock tolerance |
| `expires_at` | Timestamp | 1 | > observed_at |
| `self_asserted` | Boolean | 1 | True ⇒ contribution capped (C-TR-2) |
| `evidence_ref` | Ref<EvidenceRecord> | 0..1 | Required when reliability > 0.5 |
| `anchor_ref` | Ref<TrustAnchor> | 0..1 | For anchor-rooted signals; anchor removal invalidates |

**Relationships.** About Principal; from TrustSource; aggregated into TrustScore. **Owner:** TRS.

### 06.5.3 RiskAssessment

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `occurrence_ref` | Ref<DecisionRequest|AuthenticationTransaction|Session|Transaction> | 1 | |
| `factors` | List<{factor_code, value, weight, contribution, reason_code}> | 1..* | |
| `likelihood` | Score | 1 | |
| `impact` | Score | 1 | From action×resource impact table. |
| `score` | Score | 1 | |
| `level` | Enum<RiskLevel> | 1 | |
| `recommended_treatment` | Enum<RiskTreatment> | 1 | |
| `model_version` | String | 1 | |

### 06.5.4 FraudCase / FraudAlert / FraudLabel

#### FraudAlert

**Purpose.** A detection from a fraud rule or model awaiting triage.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `trigger_ref` | Ref<FraudRule> | Ref<ModelBinding> | 1 |  |
| `subjects` | List<Ref<Principal> | Ref<Device>> | 1..* |  |
| `typology` | Enum<FraudTypologyRegistry> | 1 |  |
| `score` | Score | 1 |  |
| `features_digest` | Digest | 1 | Inputs that produced the alert |
| `queue` | Enum<QueueRegistry> | 1 |  |
| `merged_into_ref` | Ref<FraudAlert> | 0..1 | Set in MERGED |
| `case_ref` | Ref<FraudCase> | 0..1 | Set in ESCALATED |
| `dismissal_reason` | Enum<ReasonCodeRegistry> | 0..1 | Required in DISMISSED |

**Relationships.** Grouped into FraudCase; raised from FraudSignals. **Owner:** FRD.

#### FraudCase

**Purpose.** An investigation of one or more alerts leading to a disposition.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `alerts` | List<Ref<FraudAlert>> | 1..* |  |
| `typology` | Enum<FraudTypologyRegistry> | 1 |  |
| `subjects` | List<UID> | 1..* |  |
| `assignee_ref` | Ref<Principal> | 0..1 | Analyst; not a subject of the case |
| `disposition` | Enum{CONFIRMED, FALSE_POSITIVE, INCONCLUSIVE} | 0..1 | Required to close |
| `loss_amount` | Money | 0..1 |  |
| `actions_taken` | List<{action: ActionCode, at: Timestamp, decision_ref: Ref<Decision>}> | 0..* | Each action authorized and evidenced |
| `sar_ref` | UID | 0..1 | Regulatory report reference; content outside the event stream |
| `legal_hold_ref` | Ref<LegalHold> | 0..1 |  |

**Relationships.** Contains FraudAlerts; produces FraudLabels; confirmed cases revoke Trust and suspend Principals. **Owner:** FRD.

#### FraudLabel

**Purpose.** A governed outcome label used for model training and calibration (immutable).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | UID | 1 |  |
| `label` | Enum<FraudLabelRegistry> | 1 |  |
| `confidence` | Score | 1 |  |
| `source_case_ref` | Ref<FraudCase> | 1 | Case CLOSED |
| `usable_for_training` | Boolean | 1 | True only with lawful basis and governance approval |
| `labelled_at` | Timestamp | 1 |  |

**Relationships.** From FraudCase; consumed by Model registry training pipelines. **Owner:** FRD.

## 06.6 Consent, Privacy, Compliance, Jurisdiction Objects

### 06.6.1 ConsentRecord

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `data_subject_ref` | Ref<Principal> | 1 | |
| `given_by_ref` | Ref<Principal> | 1 | Subject or fiduciary; if ≠ subject, `fiduciary_grant_ref` required. |
| `fiduciary_grant_ref` | Ref<AuthorityGrant> | 0..1 | |
| `controller_ref` | Ref<Principal(ORG)> | 1 | |
| `processors` | List<Ref<Principal(ORG)>> | 0..* | |
| `purposes` | List<{purpose, granted: Boolean}> | 1..* | Granular, not bundled. |
| `data_categories` | Set<Enum<DataCategoryRegistry>> | 1..* | |
| `template_ref` | Ref<ConsentTemplate> (versioned) | 1 | Notice text shown. |
| `locale_shown` | String<35> | 1 | |
| `capture` | `{channel, method, ui_digest, timestamp, agent_ref?}` | 1 | |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* | |
| `expires_at` | Timestamp | 0..1 | |
| `receipt_ref` | Ref<ConsentReceipt> | 1 | Issued to subject. |

### 06.6.2 DataSubjectRequest

#### DataSubjectRequest

**Purpose.** One request by or for a data subject to exercise a privacy right.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 |  |
| `requester_ref` | Ref<Principal> | 1 | Subject, or agent/fiduciary with verified authority |
| `authority_ref` | Ref<AuthorityGrant> | 0..1 | Required when requester ≠ subject |
| `right` | Enum<DataSubjectRightRegistry> | 1 |  |
| `identity_verification` | {method: Code, assurance: Enum<IAL>, evidence_ref: UID} | 1 | Proportional to request risk |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `received_at` | Timestamp | 1 |  |
| `statutory_deadline` | Timestamp | 1 | Computed from JUR parameters; earliest applicable |
| `scope` | Document | 0..1 | Categories or systems the subject limited the request to |
| `systems` | List<{data_asset_ref: Ref<DataAsset>, status: Enum{PENDING, DONE, EXEMPT, FAILED}, exemption_reason: Code?}> | 0..* | Every registered asset holding subject data appears |
| `extension` | {reason: LocalizedText, new_deadline: Timestamp} | 0..1 | new_deadline ≤ jurisdiction maximum |
| `outcome` | Enum{FULFILLED, PARTIALLY_FULFILLED, REJECTED} | 0..1 | REJECTED requires lawful reason code |
| `response_ref` | Ref<BlobObject> | 0..1 | Export package for access/portability |

**Relationships.** About Principal; touches DataAssets; propagates to processors; evidenced. **Owner:** PRV.

### 06.6.3 DataAsset / ProcessingActivity / RetentionSchedule

#### DataAsset

**Purpose.** A registered store of data (inside or outside the platform) and what personal data it holds.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `system_ref` | UID | 1 | Registered system or adapter |
| `schema_ref` | String<256> | 1 |  |
| `fields` | List<{path: String<512>, classification: Enum<DataClassRegistry>, data_category: Enum<DataCategoryRegistry>?, purposes: Set<Enum<PurposeRegistry>>, retention_ref: Ref<RetentionSchedule>, residency: Enum<SovereignDomainRegistry>}> | 1..* | Every personal field has purposes and retention |
| `owner_ref` | Ref<Principal> | 1 |  |
| `processors` | List<Ref<Principal>> | 0..* | Organizations with contracts |
| `dsr_connector_ref` | Ref<ProtocolAdapter> | 0..1 | Required for automated DSR fulfilment |

**Relationships.** Referenced by ProcessingActivity, DataSubjectRequest, RetentionSchedule. **Owner:** PRV.

#### ProcessingActivity

**Purpose.** A record of processing: who processes what personal data, why, and on what basis.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `controller_ref` | Ref<Principal> | 1 | Organization |
| `purposes` | Set<Enum<PurposeRegistry>> | 1..* |  |
| `lawful_basis` | Map<Enum<PurposeRegistry>, Enum<LawfulBasisRegistry>> | 1..* | Every purpose has a basis |
| `data_categories` | Set<Enum<DataCategoryRegistry>> | 1..* |  |
| `data_asset_refs` | List<Ref<DataAsset>> | 1..* |  |
| `recipients` | List<Ref<Principal>> | 0..* |  |
| `transfers` | List<Ref<TransferMechanism>> | 0..* | Required for any cross-sovereign recipient |
| `retention_ref` | Ref<RetentionSchedule> | 1 |  |
| `security_measures_ref` | String<256> | 1 | Reference to control set |
| `pia_ref` | Ref<PIA> | 0..1 | Required for high-risk processing |

**Relationships.** Links Controller, DataAssets, Purposes, LawfulBasisRecords. **Owner:** PRV.

#### RetentionSchedule

**Purpose.** How long a category of data is kept and what happens after.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `data_category` | Enum<DataCategoryRegistry> | 1 |  |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `min_retention` | Duration | 1 | ≥ jurisdictional minimum |
| `max_retention` | Duration | 1 | ≥ min_retention |
| `trigger` | Enum{CREATION, LAST_ACTIVITY, ACCOUNT_CLOSURE, PURPOSE_COMPLETION, CONSENT_WITHDRAWAL} | 1 |  |
| `disposition` | Enum{DELETE, ANONYMIZE, ARCHIVE} | 1 |  |
| `legal_hold_override` | Boolean | 1 | Default true |

**Relationships.** Referenced by DataAsset fields and ProcessingActivity; executed by retention workflow. **Owner:** PRV.

### 06.6.4 Regulation / Obligation / Control / ControlTest / Finding / ComplianceException

#### Regulation

**Purpose.** A law, standard or framework in the Regulation Library.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Code | 1 | Unique |
| `title` | LocalizedText | 1 |  |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `version` | String<64> | 1 |  |
| `effective_from` | Timestamp | 1 |  |
| `sector_scope` | Set<Code> | 0..* | Empty = cross-sector |
| `source_uri` | String<1024> | 1 | Official text |
| `thresholds` | Expression | 0..1 | Applicability thresholds over tenant declarations |

**Relationships.** Issued by Jurisdiction; imposes ComplianceObligations. **Owner:** CMP.

#### ComplianceObligation

**Purpose.** One requirement extracted from a regulation.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `regulation_ref` | Ref<Regulation> | 1 |  |
| `citation` | String<128> | 1 | Article, section or requirement number |
| `statement` | LocalizedText | 1 |  |
| `applicability_rule` | Expression | 1 | Bool over tenant, data asset and activity |
| `obligation_type` | Enum{PREVENTIVE, DETECTIVE, CORRECTIVE, DOCUMENTARY, REPORTING} | 1 |  |
| `control_refs` | List<Ref<Control>> | 0..* | ≥ 1, or an ACTIVE ComplianceException, before ACTIVE |

**Relationships.** From Regulation; satisfied by Controls. **Owner:** CMP.

#### Control

**Purpose.** A safeguard that satisfies one or more obligations.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Code | 1 | e.g. CCS-02 |
| `objective` | LocalizedText | 1 |  |
| `obligation_refs` | List<Ref<ComplianceObligation>> | 1..* |  |
| `owner_ref` | Ref<Principal> | 1 |  |
| `control_type` | Enum{PREVENTIVE, DETECTIVE, CORRECTIVE} | 1 |  |
| `responsibility` | Enum{P, S, O} | 1 | Per §20.0.1 |
| `automation` | Enum{AUTOMATED, SEMI, MANUAL} | 1 |  |
| `mechanism_refs` | List<UID> | 0..* | Policies, workflows, configurations implementing it |
| `test_refs` | List<Ref<ControlTest>> | 1..* |  |

**Relationships.** Satisfies ComplianceObligations; implemented by Policies; tested by ControlTests. **Owner:** CMP.

#### ControlTest

**Purpose.** An automated or manual test proving a control operates.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `control_ref` | Ref<Control> | 1 |  |
| `query` | Document | 1 | Query over evidence/telemetry, validated against schemas |
| `frequency` | Enum{CONTINUOUS, HOURLY, DAILY, WEEKLY, PER_CAMPAIGN, ANNUAL} | 1 |  |
| `pass_criteria` | Expression | 1 | Bool over query result |
| `last_result` | {result: Enum{PASS, FAIL, ERROR}, at: Timestamp, result_digest: Digest} | 0..1 |  |

**Relationships.** Tests Control; failures open Findings. **Owner:** CMP.

#### Finding

**Purpose.** A control failure or audit observation requiring remediation.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `control_ref` | Ref<Control> | 1 |  |
| `source` | Enum{CONTROL_TEST, AUDIT, INCIDENT, SELF_ASSESSMENT} | 1 |  |
| `severity` | Enum<SeverityRegistry> | 1 |  |
| `description` | LocalizedText | 1 |  |
| `owner_ref` | Ref<Principal> | 1 |  |
| `due_at` | Timestamp | 1 | By severity SLA |
| `exception_ref` | Ref<ComplianceException> | 0..1 | Set when risk accepted |
| `verification_ref` | Ref<EvidenceRecord> | 0..1 | Required to close |

**Relationships.** Against Control; may be accepted via ComplianceException. **Owner:** CMP.

#### ComplianceException

**Purpose.** A time-boxed, signed acceptance of risk where an obligation is not met.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `obligation_ref` | Ref<ComplianceObligation> | 1 |  |
| `control_ref` | Ref<Control> | 0..1 |  |
| `justification` | LocalizedText | 1 |  |
| `compensating_controls` | List<Ref<Control>> | 0..* |  |
| `approver_ref` | Ref<Principal> | 1 | Holds risk-acceptance authority for the severity; ≠ requester |
| `valid_until` | Timestamp | 1 | ≤ approval + 12 months |

**Relationships.** Accepts risk on ComplianceObligation; referenced by Findings. **Owner:** CMP.

### 06.6.5 Jurisdiction

#### Jurisdiction

**Purpose.** A legal or regulatory domain whose rules can apply to principals, data and resources.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Enum<JurisdictionRegistry> | 1 | Unique, immutable |
| `jurisdiction_type` | Enum{SUPRANATIONAL, NATIONAL, SUBNATIONAL, MUNICIPAL, SECTORAL_REGULATOR, CONTRACTUAL, EXTRATERRITORIAL, ORBITAL, PLANETARY, VIRTUAL_ECOSYSTEM} | 1 |  |
| `parent_ref` | Ref<Jurisdiction> | 0..1 | Acyclic |
| `names` | LocalizedText | 1 |  |
| `parameters` | Map<Enum<JurisdictionParameterRegistry>, List<{value: Document, valid_from: Timestamp, valid_until: Timestamp?}>> | 0..* | Bi-temporal; non-overlapping validity per parameter |
| `nexus_rules` | List<{nexus: Enum{TERRITORY, CITIZENSHIP, RESIDENCY, ESTABLISHMENT, TARGETING, DATA_LOCATION, REGISTRATION, CONTRACT_CHOICE}, rule: Expression}> | 0..* |  |
| `regulation_refs` | List<Ref<Regulation>> | 0..* |  |
| `residency_rules` | List<{data_category: Code, permitted_domains: Set<Code>}> | 0..* |  |
| `calendar_ref` | UID | 0..1 | Public holidays for schedules |

**Relationships.** Contains sub-Jurisdictions; issues Regulations; grouped into SovereignDomains. **Owner:** JUR.

### 06.6.6 SovereignDomain

#### SovereignDomain

**Purpose.** A deployment and data boundary aligned to one or more jurisdictions.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Enum<SovereignDomainRegistry> | 1 | Appears in every object envelope |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `permitted_storage_locations` | Set<String<128>> | 1..* | Provider-reported location codes |
| `permitted_processing_locations` | Set<String<128>> | 1..* |  |
| `operator_eligibility_rule` | Expression | 1 | Bool over operator attributes (citizenship, residency, clearance) |
| `key_domain_ref` | Ref<SovereignKeyDomain> | 1 | Keys controlled inside the domain |
| `transfer_mechanisms_allowed` | Set<Enum{ADEQUACY, CONTRACTUAL_CLAUSES, BINDING_RULES, DEROGATION, FRAMEWORK}> | 0..* |  |
| `cell_refs` | List<UID> | 1..* | Deployment cells in the domain |

**Relationships.** Aligned to Jurisdictions; contains cells; controls a key domain; restricts TransferMechanisms. **Owner:** SOV.

### 06.6.7 ConsentTemplate, ConsentReceipt, LawfulBasisRecord, LegalHold

#### ConsentTemplate

**Purpose.** The versioned notice and choices shown when consent is requested.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `purposes` | List<Enum<PurposeRegistry>> | 1..* |  |
| `data_categories` | Set<Enum<DataCategoryRegistry>> | 1..* |  |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `texts` | Map<String<35>, Ref<LegalTextVariant>> | 1..* | Every locale required by each jurisdiction present (e.g., DPDP s.5(3)) |
| `granularity` | Enum{PER_PURPOSE, PER_PURPOSE_AND_PROCESSOR} | 1 | Bundled consent not allowed |
| `version` | String<64> | 1 | Immutable once ACTIVE |

**Relationships.** Referenced by ConsentRecord; uses LegalTextVariants. **Owner:** CNS.

#### ConsentReceipt

**Purpose.** The record given to the data subject proving what they agreed to (immutable).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `consent_ref` | Ref<ConsentRecord> | 1 |  |
| `issued_to_ref` | Ref<Principal> | 1 |  |
| `summary` | LocalizedText | 1 | Plain-language purposes and controller |
| `consent_digest` | Digest | 1 | Hash of the consent record version |
| `signature` | Signature | 1 | Signed by the controller's consent key |
| `issued_at` | Timestamp | 1 |  |

**Relationships.** Issued for a ConsentRecord. **Owner:** CNS.

#### LawfulBasisRecord

**Purpose.** Records the lawful basis relied on for a purpose where consent is not the basis.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `controller_ref` | Ref<Principal> | 1 |  |
| `purpose` | Enum<PurposeRegistry> | 1 |  |
| `basis` | Enum<LawfulBasisRegistry> | 1 |  |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `assessment_ref` | UID | 0..1 | Required for legitimate interest (balancing test) and DPDP legitimate uses |
| `approved_by` | Ref<Principal> | 1 | Privacy or legal role |
| `valid_until` | Timestamp | 0..1 |  |

**Relationships.** Checked by the compliance gate (§13.7) alongside ConsentRecords. **Owner:** CNS.

#### LegalHold

**Purpose.** Suspends deletion of data and evidence in scope while litigation, investigation or regulatory process is pending.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `scope_selector` | Document | 1 | Subjects, data assets, evidence segments or time ranges |
| `authority_ref` | Ref<Principal> | 1 | Legal or statutory authority |
| `basis` | LocalizedText | 1 |  |
| `placed_at` | Timestamp | 1 |  |
| `review_due_at` | Timestamp | 1 | ≤ placed_at + 90 days |
| `released_by` | Ref<Principal> | 0..1 | Placing authority or superior |

**Relationships.** Blocks destructive transitions (G-HOLD) on objects in scope; referenced by Investigations and EvidenceRecords. **Owner:** PRV.

## 06.7 Device, Physical, Mobility and Autonomy Objects

### 06.7.1 Device

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `device_class` | Enum<DeviceClassRegistry> | 1 | |
| `model_ref` | Ref<DeviceModel> | 1 | |
| `manufacturer_ref` | Ref<Principal(ORG)> | 1 | Immutable. |
| `birth_identity` | `{identifier, certificate_ref, endorsement_ref}` | 1 | Immutable. |
| `operational_credentials` | List<Ref<Certificate|CryptoKey>> | 0..* | Rotatable. |
| `capabilities` | Set<Enum<DEV.CAPABILITY>> | 0..* | |
| `ownership` | `{owner_ref, ownership_type, since}` | 0..1 | |
| `custodian_ref` | Ref<Principal> | 0..1 | |
| `posture` | `{status, last_attestation_ref, firmware_version, patch_level, evaluated_at}` | 1 | |
| `dal` | Enum<DAL> | 1 | |
| `location` | Geo | 0..1 | Privacy-classified. |
| `max_offline_window` | Duration | 1 | Revocation staleness bound. |
| `safety_critical` | Boolean | 1 | |

### 06.7.2 DeviceModel / FirmwareRelease / OTACampaign

#### DeviceModel

**Purpose.** A manufacturer's product model, with the reference values used to appraise attestation.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `manufacturer_ref` | Ref<Principal> | 1 | Organization with a registered trust anchor |
| `model_code` | String<128> | 1 | Unique per manufacturer |
| `device_class` | Enum<DeviceClassRegistry> | 1 |  |
| `capability_profile` | Enum{DP_A, DP_B, DP_C, DP_D} | 1 | §22.2.2 |
| `reference_values_ref` | Ref<ReferenceValueSet> | 1 | Per firmware release |
| `supported_algorithms` | Set<Enum<AlgorithmRegistry>> | 1..* | At least one APPROVED algorithm |
| `security_certifications` | List<{scheme: Code, level: Code, valid_until: Timestamp}> | 0..* |  |
| `end_of_support` | Timestamp | 1 | Devices past this date lose device-integrity trust |

**Relationships.** Manufactured by Organization; instantiated by Devices; endorsed via TrustAnchor. **Owner:** DEV.

#### FirmwareRelease

**Purpose.** A signed firmware build approved for a set of device models.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `model_refs` | List<Ref<DeviceModel>> | 1..* |  |
| `version` | String<64> | 1 | Monotonic per model line |
| `artifact_digest` | Digest | 1 |  |
| `vendor_signature` | Signature | 1 | Manufacturer firmware key |
| `tenant_countersignature` | Signature | 0..1 | Required for APPROVED |
| `sbom_ref` | Ref<BlobObject> | 1 |  |
| `provenance_attestation_ref` | Ref<AttestationResult> | 1 |  |
| `vulnerability_scan` | {result: Enum{PASS, FAIL}, at: Timestamp, critical_count: Int} | 1 | PASS required for VERIFIED |
| `min_rollback_version` | String<64> | 1 | Devices refuse older versions |
| `approvals` | List<Ref<ApprovalRecord>> | 0..* | ≥ 2 approvers, none the release author |

**Relationships.** For DeviceModels; deployed by OTACampaigns; measured in Device attestation. **Owner:** IOT.

#### OTACampaign

**Purpose.** A staged rollout of one firmware release to a set of devices.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `release_ref` | Ref<FirmwareRelease> | 1 | Release APPROVED |
| `target_selector` | Expression | 1 | Bool over device attributes |
| `rollout_plan` | List<{wave: Int, percentage: Decimal(5,2), min_soak: Duration, health_gates: List<Expression>}> | 1..* | Percentages ascending; final wave 100 |
| `safety_window` | Expression | 0..1 | Required for safety-critical devices |
| `approvals` | List<Ref<ApprovalRecord>> | 2..* | SoD: approvers ≠ release author |
| `rollback_plan` | {automatic: Boolean, target_version: String<64>} | 1 | target_version ≥ min_rollback_version |
| `current_wave` | Int | 0..1 |  |

**Relationships.** Deploys FirmwareRelease to Devices; authorized as action iot:firmware.deploy. **Owner:** IOT.

### 06.7.3 Spatial Objects

#### Site

**Purpose.** A campus or property under one life-safety profile.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `name` | LocalizedText | 1 |  |
| `address` | Document | 1 | Localized address format |
| `geo_boundary` | Geo | 1 | Polygon |
| `jurisdiction_refs` | Set<Ref<Jurisdiction>> | 1..* |  |
| `life_safety_profile_ref` | Ref<LifeSafetyProfile> | 1 | Required for OPERATIONAL |
| `owner_ref` | Ref<Principal> | 1 | Root of authority for the site |
| `operator_ref` | Ref<Principal> | 0..1 | Authority via contract |

**Relationships.** Contains Buildings; root of spatial authority; bound to Jurisdictions. **Owner:** PAC.

#### Building

**Purpose.** A structure within a site.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `site_ref` | Ref<Site> | 1 |  |
| `name` | LocalizedText | 1 |  |
| `occupancy_max` | Int | 1 | > 0 |
| `emergency_plan_ref` | Ref<BlobObject> | 1 |  |

**Relationships.** Part of Site; contains Floors. **Owner:** PAC.

#### Floor

**Purpose.** A level within a building.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `building_ref` | Ref<Building> | 1 |  |
| `level` | Int | 1 | Unique within building |
| `egress_routes` | List<List<Ref<Portal>>> | 1..* | Each ends at an assembly point |
| `leased_to_ref` | Ref<Principal> | 0..1 | Tenant organization holding delegated authority via lease contract |

**Relationships.** Part of Building; contains Zones. **Owner:** PAC.

#### Zone

**Purpose.** An access-controlled area with one security level.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `parent_ref` | Ref<Site> | Ref<Building> | Ref<Floor> | Ref<Zone> | 1 | Acyclic |
| `name` | LocalizedText | 1 |  |
| `security_level` | Int | 1 | 0..5; ≥ parent zone level unless declared exception |
| `adjacent_zones` | List<Ref<Zone>> | 0..* | Derived from Portals |
| `occupancy_max` | Int | 0..1 |  |
| `anti_passback` | Enum{NONE, SOFT, HARD} | 1 |  |
| `schedule_ref` | Ref<AccessSchedule> | 0..1 |  |
| `muster_point_ref` | UID | 0..1 |  |

**Relationships.** Connected by Portals; contains Rooms; target of physical policies. **Owner:** PAC.

#### Room

**Purpose.** A bookable or assignable space inside a zone.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `zone_ref` | Ref<Zone> | 1 |  |
| `room_type` | Code | 1 |  |
| `occupancy_max` | Int | 0..1 |  |
| `bookable` | Boolean | 1 |  |
| `booking_system_ref` | Ref<ProtocolAdapter> | 0..1 | Required when bookable |

**Relationships.** Part of Zone; access may derive from bookings. **Owner:** PAC.

#### Portal

**Purpose.** A door, gate, turnstile, elevator floor, locker or safe connecting two zones.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `portal_type` | Enum{DOOR, GATE, TURNSTILE, MANTRAP, ELEVATOR_FLOOR, BARRIER, LOCKER, SAFE, CABINET} | 1 |  |
| `from_zone_ref` | Ref<Zone> | 1 |  |
| `to_zone_ref` | Ref<Zone> | 1 | ≠ from_zone_ref |
| `egress_mode` | Enum{FREE_EGRESS, CONTROLLED} | 1 | FREE_EGRESS required on egress routes |
| `fail_mode` | Enum{FAIL_SAFE, FAIL_SECURE} | 1 | Must comply with site life-safety profile |
| `lock_refs` | List<Ref<Lock>> | 1..* |  |
| `reader_refs` | List<Ref<Reader>> | 0..* |  |
| `controller_ref` | Ref<Controller> | 0..1 | Required unless locks are standalone |

**Relationships.** Connects Zones; has Locks and Readers; target of DigitalKeys. **Owner:** PAC.

#### Lock

**Purpose.** The locking device on a portal (a Device with portal-specific fields).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `device_ref` | Ref<Device> | 1 | Device class LOCK |
| `portal_ref` | Ref<Portal> | 1 |  |
| `lock_type` | Enum{STRIKE, MAGLOCK, MORTISE, SMART_LOCK, LOCKER_LATCH} | 1 |  |
| `offline_capable` | Boolean | 1 |  |
| `max_offline_window` | Duration | 1 | Per zone level (§21.3.2) |
| `battery_state` | Score | 0..1 | For battery locks |

**Relationships.** Is a Device; installed at Portal. **Owner:** PAC.

#### Reader

**Purpose.** A credential reader on a portal.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `device_ref` | Ref<Device> | 1 | Device class READER |
| `portal_ref` | Ref<Portal> | 1 |  |
| `direction` | Enum{IN, OUT} | 1 |  |
| `credential_technologies` | Set<Enum<ProtocolAdapterRegistry>> | 1..* | Restricted-tier technologies flagged |
| `user_verification` | Enum{NONE, PIN, BIOMETRIC} | 1 | L4+ zones require PIN or BIOMETRIC |

**Relationships.** Is a Device; installed at Portal. **Owner:** PAC.

#### Controller

**Purpose.** A site or door controller running the edge decision runtime.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `device_ref` | Ref<Device> | 1 | Device class CONTROLLER |
| `managed_portals` | List<Ref<Portal>> | 1..* |  |
| `policy_bundle_version` | Digest | 1 |  |
| `bundle_seq` | Int64 | 1 | Monotonic; anti-rollback |
| `last_sync_at` | Timestamp | 1 |  |
| `evidence_chain_head` | Digest | 1 | Head of local evidence chain |
| `threat_level` | Enum<ThreatLevelRegistry> | 1 | Mirrors ThreatLevelState for its scope |

**Relationships.** Is a Device; manages Portals; receives edge bundles. **Owner:** PAC.

#### AccessSchedule

**Purpose.** Weekly time windows plus exceptions used by physical policies.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `timezone` | String<64> | 1 | IANA-style zone identifier |
| `weekly_rules` | List<{days: Set<Code>, start: String<5>, end: String<5>}> | 1..* | HH:MM; start < end or spans midnight explicitly |
| `exceptions` | List<{date: String<10>, closed: Boolean, windows: List<Document>?}> | 0..* |  |
| `holiday_calendar_ref` | UID | 0..1 | From Jurisdiction |

**Relationships.** Referenced by Zones and policies (`time_in_schedule`). **Owner:** PAC.

#### ThreatLevelState

**Purpose.** The current emergency or threat mode for a scope.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `scope_ref` | Ref<Site> | Ref<Building> | Ref<Zone> | 1 | One state per scope |
| `level` | Enum<ThreatLevelRegistry> | 1 | NORMAL, ELEVATED, HIGH, LOCKDOWN, EVACUATION, SHELTER_IN_PLACE |
| `declared_by` | Ref<Principal> | 1 | Holds EMERGENCY authority (may be a system principal such as a fire panel) |
| `declared_at` | Timestamp | 1 |  |
| `all_clear_by` | Ref<Principal> | 0..1 | ≠ declared_by unless life-safety profile allows |
| `acknowledgments` | List<{controller_ref: Ref<Controller>, at: Timestamp}> | 0..* | Missing acknowledgments raise alarms |

**Relationships.** Applies to Zones and their Portals; overlays physical policies. **Owner:** PAC.

#### Visit

**Purpose.** A visitor's authorized presence on a site.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `visitor_ref` | Ref<Principal> | 1 |  |
| `host_ref` | Ref<Principal> | 1 | Accountable for the visitor |
| `site_ref` | Ref<Site> | 1 |  |
| `window` | {start: Timestamp, end: Timestamp} | 1 | start < end |
| `zones_allowed` | List<Ref<Zone>> | 1..* | Within host's own access |
| `escort_required` | Boolean | 1 | True for zones above visitor policy level |
| `identity_assurance` | Enum<IAL> | 1 | Proportional to zone levels |
| `credential_ref` | Ref<DigitalKey> | 0..1 | Valid only while CHECKED_IN/ON_SITE |

**Relationships.** Links visitor and host Principals to Site; issues a DigitalKey. **Owner:** PAC.

### 06.7.4 DigitalKey

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `target_ref` | Ref<Portal|Vehicle|Locker|Equipment> | 1 | |
| `holder_ref` | Ref<Principal> | 1 | |
| `holder_device_binding` | `{device_ref, public_key_ref}` | 1 | Holder-of-key. |
| `parent_key_ref` | Ref<DigitalKey> | 0..1 | For shared keys. |
| `permissions` | ActionSelector | 1 | ⊆ parent. |
| `constraints` | `{time_windows, max_uses, speed_limit, geofence, require_owner_presence}` | 0..1 | ⊇ parent restrictiveness. |
| `offline_validity` | Duration | 1 | ≤ target's `max_offline_window`. |
| `grant_ref` | Ref<AuthorityGrant> | 1 | |
| `sharing` | `{allowed, max_depth, max_recipients}` | 1 | |
| `credential_blob_ref` | Ref<Credential> | 1 | Format adapter-specific. |

### 06.7.5 Vehicle / Robot / Drone

#### Vehicle

**Purpose.** A road vehicle as an asset and principal, with its owner, drivers and constraint profiles.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `vin_identifier_ref` | Ref<Identifier> | 1 | Namespace VIN |
| `device_refs` | List<Ref<Device>> | 1..* | Telematics and key units |
| `registration_jurisdiction_ref` | Ref<Jurisdiction> | 1 |  |
| `registration_expires_at` | Timestamp | 0..1 | IN_SERVICE requires validity |
| `owner_ref` | Ref<Principal> | 1 |  |
| `fleet_ref` | Ref<Principal> | 0..1 | Fleet operator organization |
| `profiles` | List<{name: String<64>, max_speed: Decimal(6,2)?, geofence: Geo?, hours: Ref<AccessSchedule>?}> | 0..* |  |
| `safety_state` | Enum{NORMAL, LIMP, IMMOBILIZED} | 1 |  |

**Relationships.** Has Devices; owned by Principal; DriverAuthorizations and DigitalKeys target it. **Owner:** VEH.

#### DriverAuthorization

**Purpose.** Permission for one person to drive one vehicle within limits.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `vehicle_ref` | Ref<Vehicle> | 1 | IN_SERVICE |
| `driver_ref` | Ref<Principal> | 1 |  |
| `license_verification_ref` | Ref<EvidenceRecord> | 1 | Licence VC or document verification, not expired |
| `constraints` | {max_speed: Decimal(6,2)?, geofence: Geo?, hours: Ref<AccessSchedule>?, no_trunk: Boolean?} | 0..1 | ⊇ restrictiveness of the issuing key |
| `key_ref` | Ref<DigitalKey> | 1 |  |
| `valid_from` | Timestamp | 1 |  |
| `valid_until` | Timestamp | 1 | ≤ licence expiry |

**Relationships.** Links driver Principal to Vehicle; backed by DigitalKey. **Owner:** VEH.

#### Robot

**Purpose.** A robot as an asset and principal.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `device_ref` | Ref<Device> | 1 | Controller device |
| `robot_class` | Enum<PrincipalTypeRegistry> | 1 | Under PRN.AUT.ROB |
| `safety_certifications` | List<{scheme: Code, valid_until: Timestamp}> | 1..* | Valid for IN_SERVICE |
| `operator_assignments` | List<{operator_ref: Ref<Principal>, valid_until: Timestamp}> | 0..* | Operators hold competence credentials |
| `workcell_refs` | List<Ref<Zone>> | 0..* |  |
| `autonomy_level` | Enum<AutonomyLevel> | 1 |  |
| `safety_envelope_ref` | Ref<SafetyEnvelope> | 1 | ACTIVE |
| `estop_channels` | List<Code> | 1..* | Independent of mission token (LAW 14) |

**Relationships.** Has Device, SafetyEnvelope; operated by Principals; MissionAuthorizations target it. **Owner:** ROB.

#### SafetyEnvelope

**Purpose.** The physical limits a robot or drone must stay within.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `max_speed` | Decimal(6,2) | 1 | m/s; ≤ certified limit |
| `max_force` | Decimal(8,2) | 0..1 | Newtons; robots |
| `allowed_zones` | List<Ref<Zone>> | Geo | 1..* |  |
| `human_proximity_rules` | List<{distance_m: Decimal(5,2), max_speed: Decimal(6,2)}> | 0..* |  |
| `payload_limit_kg` | Decimal(8,2) | 0..1 |  |
| `altitude_band` | {min_m: Decimal(7,2), max_m: Decimal(7,2)} | 0..1 | Drones |
| `version` | String<64> | 1 |  |

**Relationships.** Bound to Robots, Drones and MissionAuthorizations; enforced as obligations. **Owner:** ROB.

#### MissionAuthorization

**Purpose.** Authorization for one mission by a robot or drone.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Robot> | Ref<Drone> | 1 | Asset IN_SERVICE |
| `operator_ref` | Ref<Principal> | 1 | Holds operator authority and valid competence credential |
| `objective` | LocalizedText | 1 |  |
| `zones` | List<Ref<Zone>> | Geo | 1..* | Within envelope |
| `window` | {start: Timestamp, end: Timestamp} | 1 |  |
| `constraints` | Ref<SafetyEnvelope> | 1 |  |
| `checkpoints` | List<{condition: Expression, approver_selector: SubjectSelector}> | 0..* |  |
| `abort_conditions` | List<Expression> | 1..* |  |
| `airspace_authorization_ref` | Ref<AirspaceAuthorization> | 0..1 | Required for drones in controlled airspace |
| `grant_ref` | Ref<AuthorityGrant> | 1 |  |
| `mission_token` | Ref<Credential> | 0..1 | Signed, time-bound; issued at AUTHORIZED |

**Relationships.** For Robot or Drone; operated by Principal; may require AirspaceAuthorization. **Owner:** ROB/DRN.

#### Drone

**Purpose.** An unmanned aircraft as an asset and principal.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `device_ref` | Ref<Device> | 1 | Flight controller |
| `remote_id_identifier_ref` | Ref<Identifier> | 1 | Namespace DRONE_REMOTE_ID |
| `registration_jurisdiction_ref` | Ref<Jurisdiction> | 1 |  |
| `class` | Enum<PrincipalTypeRegistry> | 1 | Under PRN.AUT.DRN |
| `operator_ref` | Ref<Principal> | 1 |  |
| `pilot_certification_refs` | List<Ref<VerifiableCredential>> | 0..* | Required for missions |
| `safety_envelope_ref` | Ref<SafetyEnvelope> | 1 |  |
| `safe_state` | Enum{RETURN_HOME, LAND, HOVER} | 1 | Default safe state (§13.10.2) |

**Relationships.** Has Device; operated by Principal; MissionAuthorizations and AirspaceAuthorizations target it. **Owner:** DRN.

#### AirspaceAuthorization

**Purpose.** Permission from an airspace authority for a drone mission.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `mission_ref` | Ref<MissionAuthorization> | 1 |  |
| `airspace_cells` | List<String<64>> | 1..* | Cell identifiers per authority adapter |
| `altitude_band` | {min_m: Decimal(7,2), max_m: Decimal(7,2)} | 1 |  |
| `window` | {start: Timestamp, end: Timestamp} | 1 |  |
| `issuing_authority_ref` | Ref<Principal> | 1 | Statutory authority of the aviation jurisdiction |
| `conditions` | List<LocalizedText> | 0..* |  |
| `external_reference` | String<128> | 0..1 | Authority's own reference |

**Relationships.** For MissionAuthorization; issued by statutory Principal. **Owner:** DRN.

## 06.8 Agent Objects

### 06.8.1 AgentClass

#### AgentClass

**Purpose.** Defines a kind of agent: who built it, what it can do, and its maximum autonomy.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `name` | LocalizedText | 1 |  |
| `origin` | Enum{FIRST_PARTY, TENANT_BUILT, THIRD_PARTY_MARKETPLACE, PERSONAL} | 1 |  |
| `developer_ref` | Ref<Principal> | 1 | Organization |
| `model_bindings_allowed` | List<{provider_ref: Ref<Principal>, model_family: String<128>, min_attestation: Code}> | 1..* |  |
| `declared_capabilities` | Set<Enum<SideEffectClassRegistry>> | 1..* | Tool grants cannot exceed this set |
| `max_autonomy_level` | Enum<AutonomyLevel> | 1 | L5 prohibited |
| `certification_refs` | List<Ref<VerifiableCredential>> | 0..* | Required for CERTIFIED |
| `evaluation_reports` | List<Ref<BlobObject>> | 1..* | Safety and capability evaluations for the declared autonomy |
| `liability_profile_ref` | Ref<LiabilityProfile> | 1 |  |
| `risk_rating` | Enum<RiskLevel> | 1 |  |
| `version` | String<64> | 1 |  |

**Relationships.** Instantiated by AgentInstances; certified by Agent Governance Board. **Owner:** AIA.

### 06.8.2 AgentInstance

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `agent_class_ref` | Ref<AgentClass> | 1 | |
| `principal_ref` | Ref<Principal(AGT.AI)> | 1 | The agent's own principal. |
| `deployer_ref` | Ref<Principal> | 1 | Accountable party (LAW 6). |
| `principal_of_record_ref` | Ref<Principal> | 0..1 | For user-delegated agents. |
| `mandate_refs` | List<Ref<Mandate>> | 0..* | |
| `model_binding` | `{model_id, model_digest, provider_ref, attestation_ref}` | 1 | |
| `autonomy_profile_ref` | Ref<AutonomyProfile> | 1 | ≤ class max. |
| `tool_grants` | List<Ref<ToolGrant>> | 0..* | |
| `parent_agent_ref` | Ref<AgentInstance> | 0..1 | Sub-agent. |
| `runtime_attestation_ref` | Ref<AttestationResult> | 0..1 | |
| `kill_path` | `{channels, owner_refs}` | 1 | LAW 14. |
| `memory_scopes` | List<{store_ref, classification_max, retention}> | 0..* | |

### 06.8.3 ToolRegistration / ToolGrant

#### ToolRegistration

**Purpose.** A tool that agents can call, with what it does to the world.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `tool_id` | Code | 1 | Unique within tenant |
| `provider_ref` | Ref<Principal> | 1 |  |
| `actions_exposed` | List<ActionCode> | 1..* | Registered in Action Registry |
| `side_effect_class` | Enum<SideEffectClassRegistry> | 1 | Highest class among actions |
| `data_classes_touched` | Set<Enum<DataClassRegistry>> | 0..* |  |
| `schema_ref` | String<256> | 1 | Argument and result schema |
| `policy_visible_args` | List<String<128>> | 0..* | Argument paths exposed to policies |

**Relationships.** Granted through ToolGrants; invoked via tool gateway. **Owner:** AIA.

#### ToolGrant

**Purpose.** Permission for one agent instance to use one tool within limits.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `agent_instance_ref` | Ref<AgentInstance> | 1 | ACTIVE |
| `tool_ref` | Ref<ToolRegistration> | 1 | Side-effect class ∈ agent class declared capabilities |
| `actions` | List<ActionCode> | 1..* | ⊆ tool actions_exposed |
| `constraints` | {rate: String<32>?, spend_max: Money?, args_predicate: Expression?} | 0..1 |  |
| `requires_checkpoint` | Boolean | Expression | 1 | True by default for IRREVERSIBLE |
| `grant_ref` | Ref<AuthorityGrant> | 1 |  |
| `valid_until` | Timestamp | 0..1 |  |

**Relationships.** Links AgentInstance and ToolRegistration under an AuthorityGrant. **Owner:** AIA.

### 06.8.4 AgentRun

#### AgentRun

**Purpose.** One episode of an agent's work, with every step evidenced.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `agent_instance_ref` | Ref<AgentInstance> | 1 |  |
| `trigger` | Enum{USER, SCHEDULE, EVENT, PARENT_AGENT} | 1 |  |
| `parent_run_ref` | Ref<AgentRun> | 0..1 | Required when trigger = PARENT_AGENT |
| `goal_digest` | Digest | 1 |  |
| `mandate_ref` | Ref<Delegation> | 0..1 | Required for user-delegated agents |
| `model_binding_digest` | Digest | 1 | Equals instance binding at start |
| `steps` | List<{step: Int, decision_ref: Ref<Decision>, tool_ref: Ref<ToolRegistration>, args_digest: Digest, result_digest: Digest?, at: Timestamp}> | 0..* | Append-only |
| `spend_total` | Money | 1 | ≤ mandate and autonomy limits |
| `human_interventions` | List<{checkpoint_ref: UID, approver_ref: Ref<Principal>, outcome: Code, signature: Signature}> | 0..* |  |
| `evidence_chain_ref` | Ref<EvidenceChainSegment> | 1 |  |

**Relationships.** Of AgentInstance under Mandate; produces Decisions and Evidence. **Owner:** AIA.

### 06.8.5 AutonomyProfile

#### AutonomyProfile

**Purpose.** The operating limits for one agent instance.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `level` | Enum<AutonomyLevel> | 1 | ≤ agent class max_autonomy_level |
| `irreversible_actions_require_approval` | Boolean | 1 | Default true; false only at L4 with Board approval |
| `max_spend_per_run` | Money | 0..1 |  |
| `max_steps` | Int | 1 | > 0 |
| `max_duration` | Duration | 1 |  |
| `allowed_side_effect_classes` | Set<Enum<SideEffectClassRegistry>> | 1..* | ⊆ class declared capabilities |
| `escalation_targets` | List<SubjectSelector> | 1..* |  |
| `drift_thresholds` | Map<Code, Decimal(10,4)> | 1..* |  |

**Relationships.** Bound to AgentInstance; enforced by tool gateway. **Owner:** AIA.

## 06.9 Credential, Key and Evidence Objects

### 06.9.1 CryptoKey

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `algorithm` | Enum<AlgorithmRegistry> | 1 | Status must be `approved` or `legacy-allowed` at generation. |
| `purpose` | Enum{SIGN, VERIFY, ENCRYPT, DECRYPT, WRAP, DERIVE, MAC, KEY_AGREEMENT} | 1..* | |
| `protection` | Enum{SOFTWARE, PROTECTED_MODULE, SECURE_ELEMENT, TEE, MPC_SHARDED} | 1 | Policy minimum per key class. |
| `key_domain_ref` | Ref<SovereignKeyDomain> | 1 | |
| `public_material` | Document | 0..1 | |
| `crypto_period` | Duration | 1 | |
| `rotation_policy_ref` | Ref | 1 | |
| `custodians` | List<Ref<Principal>> | 0..* | For multi-party keys: k-of-n. |
| `hybrid_partner_ref` | Ref<CryptoKey> | 0..1 | Hybrid classical+PQ pairing. |

### 06.9.2 Certificate

#### Certificate

**Purpose.** A public-key certificate binding a key to a subject under a profile.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `issuer_ref` | Ref<CertificateAuthority> | 1 | CA ACTIVE; path and name constraints satisfied |
| `subject_ref` | Ref<Principal> | 1 |  |
| `public_key_ref` | Ref<CryptoKey> | 1 | Algorithm permitted for profile |
| `profile` | Enum<CertificateProfileRegistry> | 1 | USER, DEVICE_BIRTH, DEVICE_OPERATIONAL, WORKLOAD, AGENT, CODE_SIGNING, CA |
| `serial` | String<128> | 1 | Unique per issuer |
| `not_before` | Timestamp | 1 |  |
| `not_after` | Timestamp | 1 | Within profile maximum validity (§19.6) |
| `extensions` | Document | 0..1 | Agent certs: class, model digest, deployer, autonomy ceiling |
| `status_mechanism` | Enum{SHORT_LIVED, STATUS_LIST, ONLINE} | 1 |  |
| `transparency_log_ref` | UID | 0..1 | Required for public-facing profiles |

**Relationships.** Issued by CA to Principal; binds CryptoKey; status in Status Registry. **Owner:** CKM.

### 06.9.3 VerifiableCredential (canonical, format-neutral)

#### VerifiableCredential

**Purpose.** A signed set of claims a holder can present, independent of any one credential format.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `format` | Enum<CredentialFormatRegistry> | 1 |  |
| `issuer_ref` | Ref<Principal> | 1 | Accredited for this credential type in Issuer Registry |
| `subject_identifier` | String<512> | 1 | DID or pairwise identifier; never the platform UID |
| `schema_ref` | String<256> | 1 |  |
| `claims` | Document | 1 | Validates against schema; personal claims minimized |
| `selective_disclosure` | Boolean | 1 |  |
| `status_ref` | {list_ref: UID, index: Int64} | 1 |  |
| `valid_from` | Timestamp | 1 |  |
| `valid_until` | Timestamp | 0..1 |  |
| `proof` | Signature | 1 | Algorithm APPROVED or LEGACY_ALLOWED |
| `holder_binding` | Ref<CryptoKey> | 0..1 | Required for mandate and digital-key credentials |

**Relationships.** Issued by Issuer to subject; held in wallet; verified by relying parties; status in Status Registry. **Owner:** FED.

### 06.9.4 EvidenceRecord

| Field | Type | Card. | Constraints |
|---|---|---|---|
| `evidence_class` | Enum<EVD> | 1 | §03.16. |
| `occurred_at` | Timestamp | 1 | |
| `recorded_at` | Timestamp | 1 | |
| `actor_ref` / `on_behalf_of_ref` | Ref<Principal> | 1 / 0..1 | |
| `subject_refs` | List<Ref> | 0..* | |
| `action` | ActionCode | 1 | |
| `outcome` | String<64> | 1 | |
| `payload_digest` | Digest | 1 | Hash of full payload. |
| `payload_ref` | Ref<EncryptedBlob> | 0..1 | Encrypted under per-subject key → crypto-shredding for erasure without breaking chain. |
| `context_digest` | Digest | 1 | |
| `versions` | Map | 0..* | Policy/model versions. |
| `prev_hash` | Digest | 1 | Chain link within segment. |
| `record_hash` | Digest | 1 | Hash(record fields + prev_hash). |
| `segment_ref` | Ref<EvidenceChainSegment> | 1 | Segmentation by tenant × sovereign domain × time. |
| `producer_signature` | Signature | 1 | Producing service's workload key. |
| `legal_holds` | List<Ref<LegalHold>> | 0..* | |

### 06.9.5 EvidenceSeal, EvidenceChainSegment, Secret

#### EvidenceSeal

**Purpose.** A periodic signed checkpoint over a range of evidence records (immutable).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `segment_ref` | Ref<EvidenceChainSegment> | 1 |  |
| `range` | {first: Int64, last: Int64} | 1 | Contiguous; first = previous seal last + 1 |
| `merkle_root` | Digest | 1 |  |
| `record_count` | Int64 | 1 | = last − first + 1 |
| `sealed_at` | Timestamp | 1 | With signed time token |
| `seal_signatures` | List<Signature> | 2..* | k-of-n platform evidence keys; hybrid algorithms |
| `external_anchor` | String<512> | 0..1 |  |

**Relationships.** Seals an EvidenceChainSegment range; countersigned on algorithm migration. **Owner:** EVD.

#### EvidenceChainSegment

**Purpose.** One hash chain of evidence for a tenant, sovereign domain and time period.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `tenant_ref` | Ref<Tenant> | 1 |  |
| `sovereign_domain` | Enum<SovereignDomainRegistry> | 1 |  |
| `period` | {start: Timestamp, end: Timestamp?} | 1 |  |
| `head_hash` | Digest | 1 |  |
| `record_count` | Int64 | 1 |  |
| `seal_refs` | List<Ref<EvidenceSeal>> | 0..* |  |
| `retention_lock_until` | Timestamp | 1 | WORM |

**Relationships.** Contains EvidenceRecords; sealed by EvidenceSeals. **Owner:** EVD.

#### Secret

**Purpose.** A secret value held in the secret store (metadata only in this model; the value never leaves the store unwrapped).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `path` | String<512> | 1 | Unique within tenant |
| `secret_type` | Enum{STATIC, DYNAMIC, BREAK_GLASS} | 1 | STATIC is restricted-tier for new integrations |
| `owner_ref` | Ref<Principal> | 1 |  |
| `rotation_policy` | {interval: Duration, after_checkout: Boolean} | 1 |  |
| `allowed_workloads` | List<Ref<ServiceIdentity>> | 1..* | Access only by attested workload identity |
| `lease_ttl` | Duration | 0..1 | DYNAMIC only |
| `last_rotated_at` | Timestamp | 1 |  |

**Relationships.** Used by Services; checked out via PAM. **Owner:** CKM.

## 06.10 Contract, Governance, Continuity, Tenancy Objects

#### Contract

**Purpose.** An agreement between parties that may derive entitlements and authority.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `parties` | List<{party_ref: Ref<Principal>, role: Code}> | 2..* |  |
| `governing_law_ref` | Ref<Jurisdiction> | 1 |  |
| `term` | {start: Timestamp, end: Timestamp?, renewal: Code} | 1 |  |
| `clauses` | List<{id: Code, text: LocalizedText, machine_rule: Expression?}> | 1..* |  |
| `entitlement_rules` | List<{product_ref: Ref<EntitlementProduct>, holder_selector: SubjectSelector}> | 0..* |  |
| `signatures` | List<{signer_ref: Ref<Principal>, signature: Signature, authority_ref: Ref<AuthorityGrant>, at: Timestamp}> | 0..* | Each signer's authority verified at signing |
| `amendments` | List<Ref<Contract>> | 0..* |  |

**Relationships.** Between Principals; governed by Jurisdiction; derives EntitlementGrants and delegated authority. **Owner:** CTR.

#### AccessRequest

**Purpose.** A request for access on behalf of a beneficiary.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `requester_ref` | Ref<Principal> | 1 |  |
| `beneficiary_ref` | Ref<Principal> | 1 |  |
| `requested_items` | List<Ref<EntitlementCatalogItem>> | 1..* | Each requestable |
| `justification` | LocalizedText | 1 |  |
| `duration` | Duration | 0..1 | ≤ item maximum |
| `approval_route` | List<{step: Int, approver_selector: SubjectSelector, decided_by: Ref<Principal>?, decision: Code?}> | 1..* | Approver ∉ {requester, beneficiary} |
| `sod_check_result` | {result: Code, violations: List<Ref<SoDRule>>} | 1 |  |
| `fulfillment_status` | List<{target_ref: UID, status: Code}> | 0..* |  |

**Relationships.** For beneficiary Principal; results in RoleAssignments or AuthorityGrants. **Owner:** GOV.

#### CertificationCampaign

**Purpose.** A periodic review of who has access to what.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `scope_selector` | Document | 1 |  |
| `reviewer_rule` | Expression | 1 | Reviewer ≠ the access holder |
| `items` | List<Ref<CertificationItem>> | 0..* |  |
| `opens_at` | Timestamp | 1 |  |
| `deadline` | Timestamp | 1 | > opens_at |
| `default_action_on_no_response` | Enum{REVOKE, KEEP, ESCALATE} | 1 | REVOKE recommended |

**Relationships.** Contains CertificationItems over RoleAssignments and AuthorityGrants. **Owner:** GOV.

#### CertificationItem

**Purpose.** One access decision within a campaign.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `campaign_ref` | Ref<CertificationCampaign> | 1 |  |
| `subject_access_ref` | Ref<RoleAssignment> | Ref<AuthorityGrant> | 1 |  |
| `reviewer_ref` | Ref<Principal> | 1 |  |
| `decision` | Enum{CERTIFY, REVOKE, DELEGATE} | 0..1 |  |
| `decided_at` | Timestamp | 0..1 |  |
| `comment` | LocalizedText | 0..1 | Required for REVOKE |

**Relationships.** In CertificationCampaign; acts on RoleAssignment or AuthorityGrant. **Owner:** GOV.

#### SoDRule

**Purpose.** A combination of entitlements one principal must not hold together.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `conflicting_sets` | List<EntitlementSelector> | 2..* |  |
| `severity` | Enum<SeverityRegistry> | 1 |  |
| `scope_ref` | Ref<ScopeNode> | 1 |  |
| `mitigating_controls` | List<Ref<Control>> | 0..* |  |

**Relationships.** Checked against RoleAssignments and AccessRequests. **Owner:** GOV.

#### Elevation

**Purpose.** A time-boxed activation of an eligible privileged role.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `eligibility_ref` | Ref<RoleAssignment> | 1 | Assignment in ELIGIBLE state |
| `requested_role_ref` | Ref<Role> | 1 |  |
| `justification` | LocalizedText | 1 |  |
| `ticket_ref` | String<128> | 0..1 | Change ticket |
| `approvals` | List<Ref<ApprovalRecord>> | 0..* | Unless auto-approval criteria met |
| `activated_at` | Timestamp | 0..1 |  |
| `expires_at` | Timestamp | 0..1 | ≤ activated_at + eligibility maximum |

**Relationships.** Activates an eligible RoleAssignment; obligations include session recording. **Owner:** GOV.

#### BreakGlassAccount

**Purpose.** A sealed emergency credential for a scope.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `scope_ref` | Ref<ScopeNode> | 1 |  |
| `sealed_credential_ref` | Ref<Secret> | 1 | Secret type BREAK_GLASS |
| `unseal_quorum` | {k: Int, n: Int, custodians: List<Ref<Principal>>} | 1 | k ≥ 2 |
| `notify_targets` | List<SubjectSelector> | 1..* |  |
| `review_sla` | Duration | 1 |  |

**Relationships.** Uses Secret; each use produces a PrivilegedSession and a review task. **Owner:** GOV.

#### PrivilegedSession

**Purpose.** A brokered, recorded privileged session to a target system.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `principal_ref` | Ref<Principal> | 1 |  |
| `elevation_ref` | Ref<Elevation> | Ref<BreakGlassAccount> | 1 |  |
| `target_ref` | UID | 1 |  |
| `command_policy_ref` | Ref<Policy> | 0..1 |  |
| `recording_ref` | Ref<BlobObject> | 0..1 | Sealed at end; access evidenced |
| `started_at` | Timestamp | 1 |  |
| `ended_at` | Timestamp | 0..1 |  |

**Relationships.** Under Elevation or BreakGlassAccount; recorded as evidence. **Owner:** GOV.

#### ChangeRequest

**Purpose.** A governed change to platform or tenant objects.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `object_refs` | List<UID> | 1..* |  |
| `description` | LocalizedText | 1 |  |
| `impact_analysis_ref` | Ref<BlobObject> | 1 |  |
| `requester_ref` | Ref<Principal> | 1 |  |
| `approvals` | List<Ref<ApprovalRecord>> | 1..* | Approver ≠ requester |
| `implemented_at` | Timestamp | 0..1 |  |
| `verification_ref` | Ref<EvidenceRecord> | 0..1 |  |

**Relationships.** Governs changes to any object; produces governance evidence. **Owner:** GOV.

#### ContinuityPlan

**Purpose.** Coverage rules for critical roles in a scope.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `scope_ref` | Ref<ScopeNode> | 1 |  |
| `critical_roles` | List<{role_ref: Ref<Role>, min_coverage: Int}> | 1..* | min_coverage ≥ 2 |
| `successor_rules` | List<{role_ref: Ref<Role>, successor_selector: SubjectSelector}> | 1..* |  |
| `test_schedule` | Duration | 1 | ≤ 1 year |

**Relationships.** Monitored by CON against RoleAssignments. **Owner:** CON.

#### SuccessionPlan

**Purpose.** Who takes over a subject's authority and when.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | Ref<RootOfAuthority> | 1 |  |
| `nominees` | List<{nominee_ref: Ref<Principal>, order: Int, scope: ScopeSelector}> | 1..* | Nominees verified |
| `activation_conditions` | List<Enum<LifeEventTypeRegistry>> | 1..* |  |
| `waiting_period` | Duration | 1 | ≥ jurisdictional minimum |

**Relationships.** For Principal or RootOfAuthority; executed through LifeEventClaims. **Owner:** SUC.

#### LifeEventClaim

**Purpose.** A claim that a subject has died, become incapacitated, dissolved or merged.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 |  |
| `event_type` | Enum<LifeEventTypeRegistry> | 1 |  |
| `claimant_ref` | Ref<Principal> | 1 |  |
| `evidence_refs` | List<Ref<EvidenceRecord>> | 1..* | Authoritative source or multi-party attestation |
| `waiting_period_ends` | Timestamp | 1 |  |
| `contest` | {by: Ref<Principal>, at: Timestamp, reason: LocalizedText} | 0..1 |  |

**Relationships.** About Principal; triggers SuccessionPlan and DispositionInstructions. **Owner:** SUC.

#### DispositionInstruction

**Purpose.** What should happen to an asset or account after a life event.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 |  |
| `asset_selector` | Document | 1 | Accounts, data, keys, devices |
| `disposition` | Enum{TRANSFER, DELETE, MEMORIALIZE, ARCHIVE, DELIVER_COPY} | 1 |  |
| `beneficiary_ref` | Ref<Principal> | 0..1 | Required for TRANSFER and DELIVER_COPY |
| `conditions` | Expression | 0..1 |  |

**Relationships.** From subject Principal; executed by INH after a confirmed LifeEventClaim. **Owner:** INH.

#### WorkflowInstance

**Purpose.** One running instance of a workflow definition.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `definition_ref` | String<256> | 1 | Pinned definition version |
| `variables` | Document | 0..1 | Classified; minimal personal data |
| `history` | List<{step: Code, status: Code, at: Timestamp}> | 0..* | Append-only |
| `compensations` | List<{step: Code, status: Code}> | 0..* |  |
| `correlation_id` | UID | 1 |  |

**Relationships.** Issues commands to domains; produces evidence per step. **Owner:** WFL.

#### RegistryEntry

**Purpose.** One entry in a registry.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `registry` | Enum<RegistryCodeRegistry> | 1 |  |
| `code` | String<256> | 1 | Immutable; never reused |
| `definition` | Document | 1 | Validates against registry schema |
| `steward_ref` | Ref<Principal> | 1 |  |
| `deprecation` | {notice_at: Timestamp, retire_after: Timestamp} | 0..1 | ≥ 12 months notice when in use |

**Relationships.** Belongs to a Registry; referenced by typed fields. **Owner:** RGY.

#### Tenant

**Purpose.** An isolated customer of the platform.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `name` | LocalizedText | 1 |  |
| `sovereign_domain` | Enum<SovereignDomainRegistry> | 1 | Immutable except governed migration |
| `isolation_tier` | Enum<IsolationTierRegistry> | 1 |  |
| `root_of_authority_ref` | Ref<RootOfAuthority> | 1 |  |
| `root_admins` | List<Ref<Principal>> | 2..* |  |
| `industry_profiles` | Set<Code> | 0..* |  |
| `key_domain_ref` | Ref<SovereignKeyDomain> | 1 |  |
| `quotas` | Map<Enum<QuotaResourceRegistry>, Decimal(18,6)> | 0..* |  |

**Relationships.** Root of a ScopeNode tree; owns all tenant objects. **Owner:** TEN.

#### ScopeNode

**Purpose.** A node in the tenant hierarchy (organization, OU, account, project, environment, household).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `tenant_ref` | Ref<Tenant> | 1 |  |
| `node_type` | Enum<ScopeNodeTypeRegistry> | 1 |  |
| `parent_ref` | Ref<ScopeNode> | 0..1 | Acyclic; absent only for tenant root node |
| `name` | LocalizedText | 1 | Unique among siblings |
| `ceiling_ref` | Ref<AuthorityCeiling> | 0..1 |  |

**Relationships.** Tree under Tenant; binds Policies and Ceilings; scopes Grants. **Owner:** TEN.

#### Investigation

**Purpose.** A forensic or compliance investigation with chain of custody.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `investigation_type` | Code | 1 |  |
| `lead_ref` | Ref<Principal> | 1 | Not a subject of the investigation |
| `subjects` | List<UID> | 0..* |  |
| `legal_hold_ref` | Ref<LegalHold> | 1 | Placed at OPENED |
| `captures` | List<{capture_ref: UID, digest: Digest, custody: List<{holder_ref: Ref<Principal>, at: Timestamp}>}> | 0..* | Custody chain unbroken |
| `findings_ref` | Ref<BlobObject> | 0..1 |  |

**Relationships.** Uses LegalHold, Evidence; may reference FraudCases and Findings. **Owner:** FOR.

## 06.11 Ownership Rules Summary

| Object Family | Owning Domain | Who may create | Who may mutate | Deletion rule |
|---|---|---|---|---|
| Principal, Identifier, Attribute, Persona, Account, Profile | IDN | REG/IDN APIs under policy | IDN via state machine | Tombstone; purge after retention unless legal hold |
| Authenticator, Session, RecoveryCase | ATN | ATN | ATN | Revoke, then purge after retention |
| RootOfAuthority, AuthorityGrant, Delegation, Ceiling, AccountablePartyBinding | AUT | Principals with ADMIN authority | AUT | Revoke only; never delete (evidence) |
| Role, PermissionDefinition, RoleAssignment, EntitlementProduct/Grant | ENT | Role owners / admins | ENT | Retire; assignments revoked |
| Relationship, Household, Group | RLN | Participants / admins | RLN | End; history retained |
| Policy, Rule, PolicySet | POL | Policy authors | New versions only | Retire |
| Decision, EvidenceRecord, Seal | DEC/EVD | System | Never | Retention + crypto-shred payload |
| TrustScore, TrustSignal | TRS | System | TRS | Expire |
| RiskAssessment, Fraud objects | RSK/FRD | System/analysts | RSK/FRD | Retention |
| Consent, DSR, DataAsset, Retention | CNS/PRV | Subjects/controllers | CNS/PRV | Retention (consent proof retained per law) |
| Device, Spatial, Keys, Vehicle, Robot, Drone | DEV/PAC/DKY/VEH/ROB/DRN | Owners/operators | Owning domain | Decommission/retire |
| AgentClass, AgentInstance, ToolGrant, AgentRun | AIA | Developers/deployers | AIA | Terminate; runs retained as evidence |
| CryptoKey, Certificate, Secret | CKM | CKM | CKM | Destroy keys per policy; metadata retained |

---

## 06.12 Purpose and Relationships of Core Objects

Purpose and relationships for the objects specified with field tables in §06.1–06.9 before version 1.0.2. Objects added in 1.0.2 carry these inline.

| Object | Purpose | Relationships |
|---|---|---|
| Principal | The canonical actor | See §06.1.1 |
| Identifier | A label that resolves to a principal within a namespace | Identifies Principal; verified via Evidence; pairwise identifiers scoped to FederationPartner |
| Attribute | A property of a principal, persona or resource, with source and assurance | About Principal, Persona or Resource; defined in Attribute Registry; read by Policies under purpose checks |
| Persona | A context-specific facet of a principal | Of Principal; tied to Organization by a Relationship; holds persona Attributes |
| Account | A relationship container between principals and a service provider | Held by Principals; holds EntitlementGrants and Profiles; may belong to Household |
| Profile | A sub-identity inside an account | In Account; optionally linked to a Principal; restricted by guardian Relationship for children |
| Authenticator | A means of proving control of a principal | Of Principal; may be bound to Device; attested by AttestationResult; used by AuthenticationTransactions |
| AuthenticationTransaction | One authentication attempt | Claims a Principal; uses Authenticators; assessed by RiskAssessment; produces Session |
| Session | A continuing authenticated context | Of Principal; bound to Device or key; parent/child Sessions; source of DecisionRequests |
| RootOfAuthority | A constitutive source of authority | Held by Principal; anchors AuthorityGrant chains; has SuccessionPlan and KeySet |
| AuthorityGrant | Conveys authority from grantor to grantee | From grantor Principal to grantee selector; chain to RootOfAuthority; payload Role, PermissionSet, Mandate, Key or EntitlementProduct |
| Delegation / Mandate | Bounded authority to act on another's behalf | From delegator to delegate (human or agent); conveyed by AuthorityGrant; exercised in AgentRuns |
| Role | A governed bundle of permissions | Contains PermissionStatements; inherits Roles; assigned through RoleAssignments; constrained by SoDRules |
| Relationship | A typed edge between entities | Connects Entities; typed by Relationship Type Registry; may confer AuthorityGrant |
| Policy | Versioned decision rules | Contains Rules; bound to ScopeNodes; implements Controls; cited by Decisions |
| DecisionRequest | The normalized input to a decision | About Subject chain, Action, Resource; from PEP; answered by Decision |
| Decision | The outcome of a request | Answers DecisionRequest; cites Policies; uses TrustScore and RiskAssessment; recorded as EvidenceRecord |
| TrustScore | Trust of a subject for a purpose | About Principal; computed from TrustSignals; consumed by Decisions |
| RiskAssessment | Risk of one occurrence | Of DecisionRequest, AuthenticationTransaction, Session or transaction; consumed by Decision |
| ConsentRecord | A data subject's recorded consent | Given by subject or fiduciary; uses ConsentTemplate; issues ConsentReceipt; checked by Decisions |
| Device | A computing entity acting and managed | Instance of DeviceModel; owned by Principal; bound to AccountableParty; attested; installed at Portals or attached to Vehicles |
| DigitalKey | Holder-bound credential that opens a physical resource | Issued under AuthorityGrant; held by Principal on Device; targets Portal, Vehicle, Locker or Equipment; parent and child keys |
| AgentInstance | A deployed agent | Instance of AgentClass; deployed by accountable Principal; holds Mandates and ToolGrants; runs AgentRuns |
| CryptoKey | A cryptographic key in a protection boundary | In SovereignKeyDomain; bound to Certificates; used by CKM operations |
| EvidenceRecord | Immutable record of an occurrence | In EvidenceChainSegment; sealed by EvidenceSeal; may be under LegalHold |

---

## 06.13 Supporting Objects

Objects referenced by the core objects above, specified in the same form.

#### ApprovalRecord

**Purpose.** A signed approval of a governed action.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | UID | 1 | Object being approved |
| `approver_ref` | Ref<Principal> | 1 | ≠ requester and ≠ author (LAW 10) |
| `decision` | Enum{APPROVE, REJECT} | 1 |  |
| `signature` | Signature | 1 |  |
| `at` | Timestamp | 1 |  |
| `comment` | LocalizedText | 0..1 | Required for REJECT |

**Relationships.** Attached to grants, policies, campaigns, change requests. **Owner:** GOV.

#### AttestationResult

**Purpose.** A verifier's signed appraisal of attestation evidence.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `target_ref` | UID | 1 | Device, workload, agent runtime or artifact |
| `attestation_type` | Enum<AttestationTypeRegistry> | 1 |  |
| `status` | Enum{PASS, FAIL, PARTIAL} | 1 |  |
| `claims_ok` | List<Code> | 0..* |  |
| `claims_failed` | List<Code> | 0..* | Non-empty when FAIL |
| `assurance` | Enum{DAL0, DAL1, DAL2, DAL3, DAL4, WAL0, WAL1, WAL2, WAL3, GAL0, GAL1, GAL2, GAL3, GAL4} | 1 |  |
| `reference_values_version` | String<64> | 1 |  |
| `nonce_digest` | Digest | 1 | Freshness |
| `expires_at` | Timestamp | 1 |  |
| `verifier_signature` | Signature | 1 |  |

**Relationships.** About an attested target; feeds TrustSignals and state guards. **Owner:** ATT.

#### AttributeDefinition

**Purpose.** Registry entry defining an attribute (stored in the Attribute Registry).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | String<128> | 1 | Namespaced, immutable |
| `value_type` | String<256> | 1 | Abstract type (§00.3.3) |
| `classification` | Enum<DataClassRegistry> | 1 |  |
| `data_category` | Enum<DataCategoryRegistry> | 0..1 |  |
| `allowed_purposes` | Set<Enum<PurposeRegistry>> | 1..* |  |
| `sources_allowed` | Set<Enum<TrustSourceRegistry>> | 1..* |  |
| `cardinality` | Enum{ONE, MANY} | 1 |  |
| `derivation_rule` | Expression | 0..1 | For derived predicates such as age_over_18 |

**Relationships.** Defines Attributes; referenced by Policies and claims. **Owner:** RGY.

#### BlobObject

**Purpose.** Reference to stored binary content (reports, SBOMs, recordings, exports).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `digest` | Digest | 1 | Content address |
| `media_type` | String<128> | 1 |  |
| `size_bytes` | Int64 | 1 |  |
| `classification` | Enum<DataClassRegistry> | 1 |  |
| `encryption_key_ref` | Ref<CryptoKey> | 0..1 | Required for PERSONAL and above |
| `retention_ref` | Ref<RetentionSchedule> | 1 |  |

**Relationships.** Stored via Blob Store contract (§25.1.3). **Owner:** Platform.

#### EncryptedBlob

**Purpose.** A BlobObject whose payload is encrypted under a per-subject key, enabling crypto-shredding.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `blob_ref` | Ref<BlobObject> | 1 |  |
| `subject_key_ref` | Ref<CryptoKey> | 1 | Destroyed on erasure |
| `aad_digest` | Digest | 1 | Associated data bound into encryption |

**Relationships.** Payload store for EvidenceRecords and proofing evidence. **Owner:** EVD.

#### CertificateAuthority

**Purpose.** An issuing CA in the platform hierarchy.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `name` | String<256> | 1 |  |
| `parent_ref` | Ref<CertificateAuthority> | 0..1 | Absent for roots |
| `signing_key_ref` | Ref<CryptoKey> | 1 | Protection ≥ PROTECTED_MODULE |
| `profiles_allowed` | Set<Enum<CertificateProfileRegistry>> | 1..* |  |
| `name_constraints` | Document | 0..1 |  |
| `path_length` | Int | 1 |  |
| `sovereign_domain` | Enum<SovereignDomainRegistry> | 1 |  |

**Relationships.** Issues Certificates; chains to TrustAnchors. **Owner:** CKM.

#### Credential

**Purpose.** Abstract supertype for any presentable credential (authenticator public material, certificate, VC, digital key, mandate token).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `credential_type` | Enum<CredentialTypeRegistry> | 1 |  |
| `issuer_ref` | Ref<Principal> | 1 |  |
| `subject_ref` | Ref<Principal> | 1 |  |
| `format` | Enum<CredentialFormatRegistry> | 1 |  |
| `valid_from` | Timestamp | 1 |  |
| `valid_until` | Timestamp | 0..1 |  |
| `status_ref` | {list_ref: UID, index: Int64} | 0..1 | Required unless short-lived |
| `holder_binding` | Ref<CryptoKey> | 0..1 |  |

**Relationships.** Specialized by Certificate, VerifiableCredential, DigitalKey credential blobs, mandate tokens. **Owner:** CKM.

#### EntitlementCatalogItem

**Purpose.** A requestable item in the IGA catalog.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `item_type` | Enum{ROLE, PERMISSION_SET, ENTITLEMENT_PRODUCT, APPLICATION_ACCESS} | 1 |  |
| `target_ref` | UID | 1 |  |
| `owner_ref` | Ref<Principal> | 1 |  |
| `risk_rating` | Enum<RiskLevel> | 1 |  |
| `requestable` | Boolean | 1 |  |
| `max_duration` | Duration | 0..1 |  |
| `approval_policy_ref` | Ref<Policy> | 1 |  |

**Relationships.** Listed in Role & Entitlement Catalog; requested via AccessRequests. **Owner:** ENT.

#### FederationPartner

**Purpose.** An external identity provider or relying party.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `role` | Enum{IDP, RP} | 1 |  |
| `protocol_adapter_ref` | Ref<ProtocolAdapter> | 1 |  |
| `metadata_digest` | Digest | 1 |  |
| `key_ids` | List<String<128>> | 1..* |  |
| `claim_mappings` | List<{external: String<256>, attribute_code: String<128>}> | 0..* |  |
| `fal_ceiling` | Enum<FAL> | 1 | Caps assurance of accepted assertions |
| `framework_ref` | UID | 0..1 |  |

**Relationships.** In Federation Partner Registry; source of assertions and pairwise subject scope. **Owner:** FED.

#### FraudRule

**Purpose.** A deterministic or streaming fraud detection rule.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `rule_source` | String | 1 | CPL streaming rule (§15.7) |
| `typology` | Enum<FraudTypologyRegistry> | 1 |  |
| `mode` | Enum{ENFORCE, MONITOR} | 1 |  |
| `owner_ref` | Ref<Principal> | 1 |  |
| `version` | String<64> | 1 |  |

**Relationships.** Raises FraudAlerts and signals. **Owner:** FRD.

#### KeySet

**Purpose.** A set of keys used together (rotation overlap or k-of-n control).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `key_refs` | List<Ref<CryptoKey>> | 1..* |  |
| `threshold` | {k: Int, n: Int} | 0..1 | For multi-party control |
| `purpose` | Code | 1 |  |
| `active_key_ref` | Ref<CryptoKey> | 1 |  |

**Relationships.** Used by RootOfAuthority, token issuers, seal signing. **Owner:** CKM.

#### LegalTextVariant

**Purpose.** One localized legal text for one jurisdiction.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `document_kind` | Enum{TERMS, PRIVACY_NOTICE, CONSENT_NOTICE, DISCLOSURE} | 1 |  |
| `jurisdiction_ref` | Ref<Jurisdiction> | 1 |  |
| `locale` | String<35> | 1 | BCP-47 |
| `text_digest` | Digest | 1 |  |
| `version` | String<64> | 1 |  |
| `approved_by` | Ref<Principal> | 1 | Legal role |

**Relationships.** Used by ConsentTemplates and registration; served version recorded in consent and contract evidence. **Owner:** L10N.

#### LiabilityProfile

**Purpose.** How liability for a non-human principal's actions is allocated.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `profile` | Enum{OPERATOR_LIABLE, DEPLOYER_LIABLE, PRINCIPAL_LIABLE, SHARED, INSURED} | 1 |  |
| `contract_refs` | List<Ref<Contract>> | 0..* | Required for SHARED |
| `governing_law_ref` | Ref<Jurisdiction> | 1 |  |
| `insurance_ref` | String<256> | 0..1 | Required for INSURED |
| `limits` | Document | 0..1 | Aligned spend and checkpoint thresholds |

**Relationships.** Referenced by AgentClass and AccountablePartyBinding. **Owner:** AIA.

#### LifeSafetyProfile

**Purpose.** Jurisdiction-specific building and fire code requirements applied to a site.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `jurisdiction_ref` | Ref<Jurisdiction> | 1 |  |
| `code_reference` | String<256> | 1 | Code and edition in force |
| `egress_rules` | List<Expression> | 1..* | Checked by policy validator (§14.6.3) |
| `fail_mode_rules` | List<Expression> | 1..* |  |
| `all_clear_requires_second_authority` | Boolean | 1 |  |
| `approved_by` | Ref<Principal> | 1 | Qualified life-safety reviewer |

**Relationships.** Bound to Site; constrains Portals and emergency policies. **Owner:** PAC.

#### ModelBinding

**Purpose.** Binds an agent instance or engine to a specific model version.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `model_id` | String<256> | 1 |  |
| `model_digest` | Digest | 1 | Weights/package digest or provider version attestation digest |
| `provider_ref` | Ref<Principal> | 1 |  |
| `system_configuration_digest` | Digest | 1 |  |
| `tool_manifest_digest` | Digest | 0..1 | Agents |
| `attestation_ref` | Ref<AttestationResult> | 0..1 |  |

**Relationships.** Used by AgentInstance and registered ML models. **Owner:** AIA.

#### PIA

**Purpose.** A privacy or data protection impact assessment.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `processing_activity_ref` | Ref<ProcessingActivity> | 1 |  |
| `risks` | List<{risk: LocalizedText, likelihood: Enum<RiskLevel>, impact: Enum<RiskLevel>, mitigation: LocalizedText}> | 1..* |  |
| `residual_risk` | Enum<RiskLevel> | 1 | R3+ routes to prior consultation review |
| `approved_by` | Ref<Principal> | 1 | Privacy officer |
| `review_due_at` | Timestamp | 1 |  |

**Relationships.** Assesses ProcessingActivity. **Owner:** PRV.

#### PolicyTestSuite

**Purpose.** Test cases a policy version must pass before activation.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `policy_ref` | Ref<Policy> | 1 |  |
| `cases` | List<{request: Ref<DecisionRequest> | Document, expected_outcome: Code, expected_obligations: List<Code>}> | 1..* | Every rule covered at least once |
| `property_checks` | List<Expression> | 0..* | Required for critical policies |
| `last_run` | {result: Enum{PASS, FAIL}, at: Timestamp} | 0..1 |  |

**Relationships.** Required by Policy activation. **Owner:** POL.

#### Promotion

**Purpose.** A promotional grant source for entitlements.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | String<64> | 1 |  |
| `product_ref` | Ref<EntitlementProduct> | 1 |  |
| `window` | {start: Timestamp, end: Timestamp} | 1 |  |
| `eligibility` | Expression | 1 |  |
| `max_redemptions` | Int64 | 0..1 |  |

**Relationships.** Source of EntitlementGrants; checked by promo-abuse risk factors. **Owner:** ENT.

#### ProtocolAdapter

**Purpose.** An admitted adapter for a protocol or infrastructure contract (Protocol Adapter Registry entry).

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Code | 1 |  |
| `category` | Code | 1 | FEDERATION, PROVISIONING, AUTHN, DEVICE_ONBOARDING, PHYSICAL_ACCESS, VC_FORMAT, DID_METHOD, MESSAGING, SIGNAL_SHARING, INFRASTRUCTURE |
| `version` | String<64> | 1 |  |
| `contract_ref` | String<256> | 1 |  |
| `conformance_report_ref` | Ref<BlobObject> | 1 | Passing |
| `security_review_ref` | UID | 1 |  |

**Relationships.** Referenced by FederationPartners, DataAssets, Readers, Rooms. **Owner:** RGY.

#### PurchaseEvidence

**Purpose.** Proof of purchase from the commerce system.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `order_ref` | String<256> | 1 | External order id |
| `buyer_ref` | Ref<Principal> | 1 |  |
| `product_ref` | Ref<EntitlementProduct> | 1 |  |
| `amount` | Money | 1 |  |
| `purchased_at` | Timestamp | 1 |  |
| `signature` | Signature | 1 | Signed by commerce system workload |

**Relationships.** Source of EntitlementGrants. **Owner:** ENT.

#### ReferenceValueSet

**Purpose.** Expected measurements for a device model and firmware release.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `model_ref` | Ref<DeviceModel> | 1 |  |
| `release_ref` | Ref<FirmwareRelease> | 1 |  |
| `measurements` | Map<Code, Digest> | 1..* |  |
| `publisher_signature` | Signature | 1 | Manufacturer or firmware publisher |
| `version` | String<64> | 1 |  |

**Relationships.** Used by attestation appraisal. **Owner:** ATT.

#### RiskProfile

**Purpose.** Aggregate risk view of a subject.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 |  |
| `percentile_90d` | Score | 1 |  |
| `open_fraud_cases` | Int | 1 |  |
| `compliance_flags` | Set<Code> | 0..* |  |
| `trend` | Enum{RISING, STABLE, FALLING} | 1 |  |
| `computed_at` | Timestamp | 1 |  |

**Relationships.** Of Principal; input factor to RiskAssessments (§12.5.4). **Owner:** RSK.

#### SecretHandle

**Purpose.** Opaque handle to verifier secret material held in the protected store.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `store_ref` | UID | 1 |  |
| `secret_ref` | Ref<Secret> | 1 |  |
| `derivation` | Enum{MEMORY_HARD_HASH, SEALED, HSM_WRAPPED} | 1 | Passwords: memory-hard salted derivation only |

**Relationships.** Used by Authenticators for verifier-held secrets. **Owner:** CKM.

#### ServiceIdentity

**Purpose.** The logical identity of a service whose workloads receive short-lived credentials.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `name` | String<128> | 1 | Unique within trust domain |
| `trust_domain` | Enum<TrustDomainRegistry> | 1 |  |
| `owner_ref` | Ref<Principal> | 1 |  |
| `attestation_policy` | Document | 1 | Required measurements for credential issuance |
| `credential_ttl` | Duration | 1 | ≤ 24 h; ≤ 1 h recommended |
| `accountable_party_ref` | Ref<AccountablePartyBinding> | 1 |  |

**Relationships.** Principal of type MCH.SERVICE; instantiated by workloads; allowed to read Secrets. **Owner:** MID.

#### SimulationReport

**Purpose.** Result of replaying decisions under a proposed change.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `change_ref` | UID | 1 | Policy version, ceiling, scope move |
| `window` | {start: Timestamp, end: Timestamp} | 1 |  |
| `decisions_replayed` | Int64 | 1 |  |
| `flipped` | Map<Code, Int64> | 1 | Counts by from→to outcome |
| `segments` | Document | 0..1 | Breakdown by subject segment |

**Relationships.** Attached to policy and ceiling approvals. **Owner:** POL.

#### SovereignKeyDomain

**Purpose.** The key hierarchy controlled within a sovereign domain.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `code` | Enum<SovereignKeyDomainRegistry> | 1 |  |
| `sovereign_domain` | Enum<SovereignDomainRegistry> | 1 |  |
| `root_key_ref` | Ref<KeySet> | 1 |  |
| `custody` | Enum{PLATFORM, SOVEREIGN_PARTNER, TENANT_HELD} | 1 |  |
| `external_manager_ref` | Ref<ProtocolAdapter> | 0..1 | Required for TENANT_HELD |

**Relationships.** Owns tenant KEKs; referenced by CryptoKey and SovereignDomain. **Owner:** SOV.

#### TransferMechanism

**Purpose.** The legal mechanism permitting a cross-sovereign data flow.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `from_domain` | Enum<SovereignDomainRegistry> | 1 |  |
| `to_domain` | Enum<SovereignDomainRegistry> | 1 | ≠ from_domain |
| `mechanism` | Enum{ADEQUACY, CONTRACTUAL_CLAUSES, BINDING_RULES, DEROGATION, FRAMEWORK} | 1 |  |
| `data_categories` | Set<Enum<DataCategoryRegistry>> | 1..* |  |
| `evidence_ref` | Ref<BlobObject> | 1 | Signed agreement or decision |
| `valid_until` | Timestamp | 0..1 |  |
| `approved_by` | Ref<Principal> | 1 | Legal |

**Relationships.** Referenced by ProcessingActivity and SOV transfer checks. **Owner:** SOV.

#### TrustAnchor

**Purpose.** A root key or certificate the platform trusts for a defined scope.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `anchor_type` | Enum<TrustAnchorTypeRegistry> | 1 |  |
| `public_material` | Document | 1 |  |
| `algorithms` | Set<Enum<AlgorithmRegistry>> | 1..* |  |
| `scope_of_trust` | Set<Code> | 1..* | What assertions it may anchor |
| `jurisdiction_ref` | Ref<Jurisdiction> | 0..1 |  |
| `valid_until` | Timestamp | 1 |  |
| `pinning_rules` | Document | 0..1 |  |

**Relationships.** Anchors Issuers, CertificateAuthorities, manufacturer endorsements, TrustSignals. **Owner:** TRS.

#### TrustProfile

**Purpose.** Per-subject trust state across dimensions.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `subject_ref` | Ref<Principal> | 1 | One per subject per evaluator |
| `evaluator_ref` | Ref<Principal> | 1 |  |
| `dimension_state` | Map<Enum<TrustDimensionRegistry>, {alpha: Decimal(18,9), beta: Decimal(18,9), updated_at: Timestamp}> | 1..* | α, β ≥ priors |
| `model_version` | String<64> | 1 |  |

**Relationships.** Of Principal; source of TrustScores. **Owner:** TRS.

#### TrustSource

**Purpose.** A registered producer of trust signals.

| Field | Type | Card. | Constraints / Validation |
|---|---|---|---|
| `source_class` | Enum<TrustSourceRegistry> | 1 |  |
| `producer_ref` | Ref<Principal> | 1 | Workload or external organization |
| `reliability` | Score | 1 | ρ; recalibrated from outcomes |
| `dimensions` | Set<Enum<TrustDimensionRegistry>> | 1..* |  |
| `self_asserted` | Boolean | 1 |  |
| `approved_by` | Ref<Principal> | 1 | Trust & Risk Board delegate |

**Relationships.** Produces TrustSignals. **Owner:** TRS.
