# SECTION 09 — REGISTRY ARCHITECTURE

> A **registry** is an authoritative, governed system of record for a class of entities or definitions. Registries are how the platform stays extensible without redesign (P-16): new kinds of things are *registered*, not *coded*.

---

## 09.0 Registry Framework

### 09.0.1 Registry Classes

| Class | Holds | Mutation Profile | Examples |
|---|---|---|---|
| **Meta-Registries** | Definitions of types, schemas, vocabularies | Low volume, high governance, global replication | Type, Schema, Attribute, Action, Purpose, Algorithm, Jurisdiction, Protocol Adapter |
| **Entity Registries** | Instances of first-class entities | High volume, tenant-scoped, sovereign-pinned | Principal, Device, Agent, Resource, Credential |
| **Normative Registries** | Policies, contracts, regulations, consent templates | Medium volume, versioned, approval-gated | Policy, Regulation, Contract, Consent Template |
| **Trust Registries** | Anchors, frameworks, trust lists, issuers | Low volume, very high governance | Trust Anchor, Issuer, Federation Partner, Certification Body |
| **Status Registries** | Revocation/status of credentials, keys, devices | High read volume, low latency, edge-distributed | Revocation, Status List, Device Status |

### 09.0.2 Universal Registry Structure

```
Registry
├── Header: registry_code, owner_domain, steward_ref, class, version, governance_policy_ref
├── Schema: entry schema (versioned, in Schema Registry)
├── Entries: [ RegistryEntry{ code|uid, definition, status, version, validity, provenance, signatures } ]
├── Indexes: declared lookup keys (exact, prefix, attribute, geo, graph)
├── Change Log: append-only (→ Evidence)
├── Snapshots: signed, versioned snapshots for distribution (PDP/edge)
└── Federation: upstream/downstream registries (e.g., manufacturer device registry, national trust lists)
```

### 09.0.3 Universal Registry API Contract

Every registry exposes the same abstract operations (bound per §17):

| Operation | Semantics |
|---|---|
| `propose(entry)` | Create PROPOSED entry (meta/normative/trust registries) |
| `register(entry)` | Direct registration (entity registries, under policy) |
| `get(id, at?)` | Read current or as-of (bi-temporal) |
| `resolve(identifier)` | Resolve external identifier to entry |
| `query(filter, page)` | Purpose-checked query |
| `update(id, patch, version)` | Versioned update via state machine |
| `deprecate(id, notice)` / `retire(id)` | Lifecycle |
| `snapshot(scope)` | Produce signed snapshot for distribution |
| `diff(from_version, to_version)` | Delta for incremental sync |
| `subscribe(filter)` | Change stream (events) |
| `prove(id)` | Inclusion proof of entry in sealed snapshot |

### 09.0.4 Universal Registry Governance

1. Each registry has a **Steward** (§01.8). Meta, normative and trust registries require steward approval for admission; entity registries follow tenant policy.
2. Every mutation produces evidence; every snapshot is signed.
3. Codes are immutable and never reused.
4. Deprecation follows §01.9.4.
5. Conflicting proposals are resolved by steward with Architecture Council escalation.

### 09.0.5 Universal Registry Events

`registry.<code>.entry_proposed | entry_admitted | entry_registered | entry_updated | entry_deprecated | entry_retired | snapshot_published`.

---

## 09.1 Meta-Registries

### 09.1.1 Type Registry (`RGY-TYPE`)

- **Purpose:** Defines every kind of object, principal type, resource type, credential type, device class, agent class family. The extensibility backbone.
- **Structure:** `TypeDefinition{code, parent_code, ontology_concept, schema_ref, state_machine_ref, lifecycle_ref, owning_domain, default_classification, required_relationships, assurance_dimensions, trust_dimensions_applicable, risk_factors_applicable, policy_attributes_exposed}`.
- **APIs:** universal + `getTypeHierarchy(code)`, `isA(code, ancestor)`.
- **Governance:** Architecture Council admission; conformance test suite required.
- **Events:** `registry.type.entry_admitted` etc.
- **Relationships:** Schema Registry (schemas), Attribute Registry (exposed attributes), State machines (§07).

### 09.1.2 Schema Registry (`RGY-SCHEMA`)

- **Purpose:** Versioned schemas for objects, extensions, events, API payloads, credentials.
- **Structure:** `Schema{ref, kind, major, minor, patch, definition (neutral schema language), compatibility_mode ∈ {BACKWARD, FORWARD, FULL, NONE}, classification_annotations, deprecated}`.
- **APIs:** `publish`, `get`, `checkCompatibility(new, existing)`, `listVersions`.
- **Governance:** MINOR/PATCH by domain owner with automated compatibility check; MAJOR via Architecture Council.
- **Events:** `schema.version.published|deprecated`.

### 09.1.3 Attribute Registry (`RGY-ATTR`)

- **Purpose:** Vocabulary of attributes usable in policies, claims, credentials.
- **Structure:** `AttributeDefinition{code (namespaced, e.g., "person.age_over_18"), value_type, classification, data_category, allowed_purposes, sources_allowed, derivation_rule?, cardinality, localization_label, jurisdiction_restrictions}`.
- **Governance:** steward approval; privacy review when classification ≥ PERSONAL.
- **Relationships:** Policies, Claim mappings, VC schemas.

### 09.1.4 Action Registry (`RGY-ACTION`)

- **Purpose:** All actions (verbs) that can be authorized.
- **Structure:** `Action{code ("bldg:door.unlock"), resource_types, side_effect_class, default_risk_impact, required_min_aal, obligation_types_supported, financial: Boolean, physical: Boolean, reversible: Boolean}`.
- **Governance:** namespace owners register actions within their namespace; platform namespaces by Architecture Council.

### 09.1.5 Purpose Registry (`RGY-PURPOSE`)

`Purpose{code, description LocalizedText, lawful_bases_permitted, jurisdictions, requires_consent_in, sensitive_data_allowed}`; Privacy Officer stewardship.

### 09.1.6 Algorithm Registry (`RGY-ALG`)

- **Purpose:** Crypto agility (§19.7).
- **Structure:** `Algorithm{id, family (SIGNATURE, KEM, AEAD, HASH, KDF, MAC, PRF), parameters, security_level_classical, security_level_quantum, status ∈ {EXPERIMENTAL, APPROVED, LEGACY_ALLOWED, DEPRECATED, PROHIBITED}, status_dates, approved_contexts, jurisdiction_restrictions, hybrid_combinations}`.
- **Governance:** Security Review Board.
- **Events:** `crypto.algorithm.status_changed` — triggers inventory scan and migration campaigns.

### 09.1.7 Jurisdiction Registry (`RGY-JUR`)

Holds Jurisdiction objects (§06.6.5), nexus rules, parameters (bi-temporal), regulations linkage. Stewardship: Compliance/Legal. Supports future codes (orbital/planetary) without schema change.

### 09.1.8 Protocol Adapter Registry (`RGY-PROTO`)

`ProtocolAdapter{code, category (FEDERATION, PROVISIONING, AUTHN, DEVICE_ONBOARDING, PHYSICAL_ACCESS, VC_FORMAT, DID_METHOD, MESSAGING, SIGNAL_SHARING), version, contract_ref, conformance_report, security_review_ref, status}`.

### 09.1.9 Other Meta-Registries

| Registry | Entries |
|---|---|
| Relationship Type Registry | type code, source/target types, direction, authority-bearing flag, verification methods, expiry rules |
| Identifier Namespace Registry | namespace, normalization rules, uniqueness scope, verification methods, PII class |
| Obligation Registry | obligation type, parameters schema, enforcing PEP classes |
| Combining Algorithm Registry | algorithm code, semantics spec, test vectors |
| Trust Dimension / Risk Factor Registries | definitions, value ranges, sources |
| Event Type Registry | event type, schema ref, classification, retention |
| Data Category Registry | category, sensitivity, special-category flags per jurisdiction |
| Locale Registry | BCP-47 tags, fallback chains, formats |
| Credential Format / DID Method Registry | formats & methods with verification adapters |

---

## 09.2 Entity Registries

### 09.2.1 Principal Registry (`RGY-PRN`)

- **Purpose:** System of record for all Principals (owned by IDN).
- **Structure:** Principal objects + identifier indexes (blind-indexed), type partitioning, sovereign partitioning.
- **APIs:** universal + `resolveIdentifier(namespace, value)`, `getEffectiveAttributes(uid, purpose)`, `merge`, `split`.
- **Governance:** tenant-scoped policy; merges require SoD.
- **Events:** identity.* (§18).
- **Relationships:** Relationship Registry (graph edges), Authority Registry, Credential Registry, Device Registry (device principals), Agent Registry.

### 09.2.2 Resource Registry (`RGY-RES`)

- **Purpose:** Registration of protected resources the platform must reason about (not all resources — only those needing policy binding, ownership, or relationship reasoning). Resource servers may also describe resources inline in decision requests.
- **Structure:** `Resource{type, owner_ref, scope_ref, attributes, classification, parent_ref, policy_bindings, jurisdiction}`.
- **APIs:** universal + `getResourceHierarchy`, `bindPolicy`.

### 09.2.3 Device Registry (`RGY-DEV`)

- **Purpose:** All devices, their birth identity, ownership chain, posture.
- **Structure:** Device + Manufacturer + DeviceModel; ownership voucher chain; status index for edge distribution.
- **APIs:** universal + `importBirthIdentities(batch, manufacturer_signature)`, `claim(voucher)`, `transferOwnership`, `getStatus(device)`.
- **Federation:** consumes manufacturer registries via adapters (ACL).
- **Events:** device.*.

### 09.2.4 Agent Registry (`RGY-AGT`)

- **Purpose:** AgentClasses, AgentInstances, ModelBindings, ToolRegistrations.
- **APIs:** universal + `certifyClass`, `bindModel`, `attestInstance`, `listToolGrants`, `kill`.
- **Governance:** Agent Governance Board for classes; deployers for instances.

### 09.2.5 Credential Registry (`RGY-CRD`)

Metadata and status of authenticators, certificates, VCs issued, digital keys (never secret material). APIs: `status(credential_id)`, `revoke`, `suspend`, `statusList(segment)`.

### 09.2.6 Workload / Service Registry (`RGY-WKL`)

ServiceIdentity, TrustDomain, attestation policies, API clients.

### 09.2.7 Spatial Registry (`RGY-SPACE`)

Sites, buildings, floors, zones, rooms, portals, locks, readers, controllers, adjacency graph; versioned spatial model for renovations; APIs: `getPath(zoneA, zoneB)`, `getEgressPaths(zone)`, `getPortalsInScope`.

### 09.2.8 Vehicle / Robot / Drone Registries (`RGY-VEH`, `RGY-ROB`, `RGY-DRN`)

Asset records; owner/operator; regulatory registration linkage; safety envelopes; mission records (drones: remote-ID linkage).

### 09.2.9 Tenant & Scope Registry (`RGY-TEN`)

Tenant, ScopeNode tree, ceilings, isolation profiles; APIs: `getAncestors(scope)`, `move(scope, new_parent)` (governed).

---

## 09.3 Normative Registries

| Registry | Purpose | Structure | Governance | Key APIs |
|---|---|---|---|---|
| Policy Registry (`RGY-POL`) | All policies & versions | PolicySet/Policy/Rule + bindings + test suites | Layer-specific approval | `simulate`, `activate`, `rollback`, `bundle(scope)` |
| Role & Entitlement Catalog (`RGY-ENT`) | Roles, permissions, products | Role DAG, product catalog, owners, risk ratings | Owners + IGA | `effectivePermissions(role)` |
| Regulation & Control Library (`RGY-CMP`) | Regulations, obligations, controls, tests | Graph obligation↔control↔test | Compliance | `applicability(tenant)`, `posture(scope)` |
| Consent Template Registry (`RGY-CNS-T`) | Versioned notices | template × locale × jurisdiction | Privacy + Legal | `publish`, `getForContext` |
| Contract Registry (`RGY-CTR`) | Contracts | Contract objects | Contract owners | `deriveEntitlements` |
| Workflow Definition Registry (`RGY-WFL`) | Workflow definitions | Versioned definitions | Domain owners | `deploy`, `deprecate` |

## 09.4 Trust Registries

### 09.4.1 Trust Anchor Registry (`RGY-ANCHOR`)

- **Purpose:** Root certificates, root keys, national eID roots, manufacturer roots, ecosystem roots.
- **Structure:** `TrustAnchor{anchor_type, public_material, algorithms, scope_of_trust (what assertions it may anchor), jurisdiction, validity, source_trust_list, pinning_rules}`.
- **Governance:** Security Review Board + Trust & Risk Board; dual approval; emergency removal by Security Review Board alone.
- **Events:** `trust.anchor.added|removed|scope_changed`.

### 09.4.2 Issuer Registry (`RGY-ISSUER`)

Credential issuers (VC issuers, IdPs, document issuers, certification bodies) with accredited credential types and assurance ceilings. Federation with external trust lists via adapters.

### 09.4.3 Federation Partner Registry (`RGY-FED`)

Inbound IdPs and outbound RPs/clients, metadata, keys, claim mappings, FAL ceilings.

### 09.4.4 Trust Framework Registry (`RGY-FWK`)

Frameworks the platform participates in; rules of recognition; assurance mappings; liability terms reference.

## 09.5 Status Registries

### 09.5.1 Revocation & Status Registry (`RGY-STATUS`)

- **Purpose:** Low-latency, edge-distributable status of credentials, keys, grants, devices, sessions.
- **Structure:** Partitioned status bitmaps/lists per issuer × segment; delta logs; signed snapshots with sequence numbers.
- **APIs:** `check(id)`, `checkBatch`, `getSnapshot(segment, since_seq)`, `subscribe`.
- **Governance:** Automated (driven by state machine events); integrity monitored.
- **SLOs:** propagation ≤ 5 s online; snapshot freshness per `max_offline_window`.

---

## 09.6 Registry Relationships

```
                      ┌──────────────┐
                      │ Type Registry│◄─────────── Schema Registry
                      └──────┬───────┘                  ▲
         defines kinds for   │                           │ schemas of
  ┌──────────────┬───────────┼───────────────┬───────────┴────────┐
  ▼              ▼           ▼               ▼                    ▼
Principal     Device      Agent          Resource             Credential
Registry      Registry    Registry       Registry             Registry
  │  ▲           │           │               │                    │
  │  └──is-a─────┘ (device/agent principals) │                    │ status
  │                                          │                    ▼
  ├──── Relationship Graph ◄─────────────────┘             Status Registry
  │                                                               ▲
  └──── Authority Registry ── grants reference ── Role/Entitlement Catalog
                 │                                     │
                 └──── evaluated by ──► Policy Registry ◄── Attribute / Action / Purpose Registries
                                              │
             Jurisdiction Registry ──► Regulation Library ──► Controls ──► Evidence
                                              │
             Trust Anchor / Issuer / Framework Registries ──► Trust computation
             Algorithm Registry ──► CKM (keys, certs) ──► Status Registry
```

## 09.7 Registry Distribution Model

| Consumer | Needs | Mechanism |
|---|---|---|
| Online PDP | Policies, roles, attributes, status | In-memory replicas fed by change streams; snapshot on boot |
| Edge PDP (controllers, vehicles, gateways) | Compiled policy bundle, status deltas, key lists | Signed bundles + deltas; sequence numbers; staleness bound |
| Relying parties (external) | Status lists, issuer keys | Public, cacheable, signed endpoints |
| Analytics | Historical snapshots | As-of queries on bi-temporal store |

---

## 09.8 Registry Specification Matrix

Every named registry, with all six required aspects. **APIs** lists operations beyond the universal contract (§09.0.3), which every registry also exposes. **Events** use the universal pattern `registry.<code>.*` (§09.0.5) unless domain events are named; entity registries emit their domain events from §18.

### 09.8.1 Meta-Registries

| Registry (code) | Purpose | Structure (key fields) | APIs (additional) | Governance | Events | Relationships |
|---|---|---|---|---|---|---|
| Type (`RGY-TYPE`) | Define every kind of object, principal, resource, credential, device and agent family | code, parent_code, ontology_concept, schema_ref, state_machine_ref, lifecycle_ref, owning_domain, default_classification | `getTypeHierarchy`, `isA` | Architecture Council; conformance suite required | universal | Schema, Attribute, State machines (§07) |
| Schema (`RGY-SCHEMA`) | Versioned schemas for objects, extensions, events, APIs, credentials | ref, kind, major/minor/patch, definition, compatibility_mode, classification annotations | `checkCompatibility`, `listVersions` | Domain owner (minor/patch); Architecture Council (major) | `schema.version.published|deprecated` | Type, Event Type, API contracts |
| Attribute (`RGY-ATTR`) | Vocabulary of attributes usable in policies, claims, credentials | code, value_type, classification, data_category, allowed_purposes, sources_allowed, derivation_rule, cardinality | `listByPurpose`, `derive` | Steward; privacy review when ≥ PERSONAL | universal | Policies, claim mappings, VC schemas, Data Category |
| Action (`RGY-ACTION`) | All authorizable verbs | code, resource_types, side_effect_class, default_risk_impact, required_min_aal, obligation_types_supported, trust_purpose | `listByNamespace` | Namespace owners; platform namespaces by Architecture Council | universal | Policies, Risk (impact), Trust Purpose |
| Purpose (`RGY-PURPOSE`) | Processing purposes | code, description, lawful_bases_permitted, jurisdictions, requires_consent_in, sensitive_data_allowed | `requirementsFor(jurisdiction)` | Privacy Officer | universal | Consent, Attribute, Data Category |
| Algorithm (`RGY-ALG`) | Cryptographic algorithm lifecycle | id, family, parameters, classical/quantum security levels, status, status_dates, approved_contexts, hybrid_combinations | `permitted(context)` | Security Review Board | `crypto.algorithm.status_changed` | CKM keys & certificates, protocol adapters |
| Jurisdiction (`RGY-JUR`) | Jurisdictions, nexus rules, bi-temporal parameters | code, type, parent, names, parameters, regulation_refs, residency_rules | `resolve(context)`, `parameterAsOf` | Compliance + legal | `jurisdiction.*` | Regulation Library, Sovereign Domains, Policies |
| Protocol Adapter (`RGY-PROTO`) | Admitted protocol and infrastructure adapters | code, category, version, contract_ref, conformance_report, security_review_ref, status | `conformanceStatus` | Architecture Council + security | universal | Federation, Device, Physical, infrastructure contracts |
| Relationship Type (`RGY-RELTYPE`) | Typed edges of the graph | code, source_types, target_types, direction, authority_bearing, verification_methods, expiry_rule | `allowedBetween(typeA,typeB)` | RLN steward | universal | Relationship registry, Policies (path queries) |
| Identifier Namespace (`RGY-IDNS`) | Identifier kinds and normalization | namespace, normalization_rules, uniqueness_scope, verification_methods, pii_class | `normalize(value)` | IDN steward + privacy | universal | Identifiers, Principal registry |
| Obligation (`RGY-OBL`) | Obligation types PEPs can enforce | type, parameter_schema, enforcing_pep_classes, exclusivity_set, fulfillment_phase | `supportedBy(pep_class)` | DEC steward | universal | Policies, Decisions, PEP registrations |
| Combining Algorithm (`RGY-COMB`) | Policy combining semantics | code, semantics_spec, allowed_layers, test_vectors | — | Architecture Council | universal | Policies, rule engine conformance |
| Function (`RGY-FUNC`) | Functions callable from CPL | name, signature, pure flag, cost_class, conformance_vectors | `signature(name)` | POL steward + security | universal | Policies, rule engine |
| Trust Dimension (`RGY-TDIM`) | Trust dimensions | code, description, half_life_default, applicable_subject_types, sources | — | Trust & Risk Board | universal | Trust model, Trust Purpose profiles |
| Trust Purpose (`RGY-TPUR`) | Purpose profiles for composite trust | code, weights, floors, min_confidence | `profile(purpose)` | Trust & Risk Board | `trust.model.activated` | Action Registry, Trust scores |
| Risk Factor (`RGY-RFAC`) | Risk factors | code, group, normalization, reason_codes, hard_indicator flag, lawful_basis_required | — | Trust & Risk Board | `risk.model.activated` | Risk model, Fraud rules |
| Event Type (`RGY-EVT`) | Event types | type, schema_ref, classification, retention, priority_lane | `subscribableBy(principal)` | Domain owners | universal | Schema, subscriptions |
| Data Category (`RGY-DCAT`) | Personal data categories | code, sensitivity, special_category_in (jurisdictions), default_retention | — | Privacy Officer | universal | Attribute, Purpose, Retention |
| Locale (`RGY-LOC`) | Locales and formats | BCP-47 tag, fallback chain, formats, script, direction | `resolveFallback` | L10N steward | universal | Message catalogs, legal texts |
| Credential Format (`RGY-CFMT`) | Credential formats and verifiers | format, verification_adapter, selective_disclosure support, algorithms | — | FED steward + security | universal | VCs, Federation |
| DID Method (`RGY-DID`) | Decentralized identifier methods | method, resolver_adapter, security_notes, status | `resolve(did)` | FED steward + security | universal | Identifiers (DID), VCs |
| Model (`RGY-MODEL`) | ML models used in trust, risk, fraud, proofing | model_ref, version, purpose, training data lineage, validation report, fairness report, approval | `active(purpose)` | Trust & Risk Board (DM-16) | `governance.model.*` | Risk, Trust, Fraud, Proofing |

### 09.8.2 Entity Registries

| Registry (code) | Purpose | Structure (key fields) | APIs (additional) | Governance | Events | Relationships |
|---|---|---|---|---|---|---|
| Principal (`RGY-PRN`) | All principals | Principal + identifier blind indexes, partitioned by sovereign × tenant | `resolveIdentifier`, `getEffectiveAttributes`, `merge`, `split` | Tenant policy; merges with SoD | `identity.*` | Relationship, Authority, Credential, Device, Agent |
| Resource (`RGY-RES`) | Protected resources needing policy binding or relationship reasoning | type, owner, scope, attributes, classification, parent, policy_bindings | `getResourceHierarchy`, `bindPolicy` | Resource owners | `resource.registered|updated|retired` | Policy, Relationship, Scope |
| Device (`RGY-DEV`) | Devices, manufacturers, models, ownership chain | Device, Manufacturer, DeviceModel, voucher chain, status index | `importBirthIdentities`, `claim`, `transferOwnership`, `getStatus` | Owners; manufacturer imports signature-verified | `device.*` | Principal (device principals), Spatial, Vehicle/Robot/Drone, Status |
| Agent (`RGY-AGT`) | Agent classes, instances, model bindings, tools | AgentClass, AgentInstance, ModelBinding, ToolRegistration, ToolGrant | `certifyClass`, `bindModel`, `attestInstance`, `kill` | Agent Governance Board (classes), deployers (instances) | `ai_agent.*` | Principal, Authority (mandates), Trust |
| Credential (`RGY-CRD`) | Metadata and status of authenticators, certificates, VCs, digital keys (no secrets) | credential_id, type, issuer, subject, validity, status_index | `status`, `revoke`, `suspend`, `statusList` | Issuing domain | `authn.authenticator.*`, `cert.*`, `vc.*`, `key.digital.*` | Status registry, Principal |
| Workload / Service (`RGY-WKL`) | Services, workloads, trust domains, API clients | ServiceIdentity, WorkloadIdentity, TrustDomain, AttestationPolicy, APIClient | `issueCredential`, `federateTrustDomain` | Service owners + security | `machine.*` | Principal, Attestation, CKM |
| Spatial (`RGY-SPACE`) | Sites to rooms, portals, hardware, adjacency | Spatial nodes, Portal, hardware bindings, egress graph, model version | `getPath`, `getEgressPaths`, `getPortalsInScope` | Facilities / security | `physical.*` | Device, Digital Keys, Policies |
| Vehicle (`RGY-VEH`) | Vehicles and their authorizations | Vehicle, ownership, driver authorizations, profiles, fleet assignment | `bindOwner`, `authorizeDriver` | Owners / fleet operators | `vehicle.*` | Device, Digital Keys, Jurisdiction |
| Robot (`RGY-ROB`) | Robots, operators, workcells, envelopes, missions | Robot, operator assignments, workcells, SafetyEnvelope, missions | `authorizeMission`, `estop` | Operators + safety officer | `robot.*` | Device, Spatial, Agent |
| Drone (`RGY-DRN`) | Drones, pilots, missions, airspace | Drone, pilot certification refs, missions, AirspaceAuthorization, geofences | `requestAirspace`, `recall` | Operators; airspace authority adapters | `drone.*` | Device, Jurisdiction, Trust |
| Tenant & Scope (`RGY-TEN`) | Tenants and scope tree | Tenant, ScopeNode, ceilings, isolation profile, quotas | `getAncestors`, `move` (governed) | Tenant governance | `tenant.*`, `scope.*` | Authority, Policy |
| Authority (`RGY-AUTH`) | Roots, grants, delegations, ceilings, accountable-party bindings | RootOfAuthority, AuthorityGrant (with chain digest), Delegation, AuthorityCeiling, AccountablePartyBinding | `getAuthorityChain`, `getEffectiveAuthority`, `findOrphanedGrants` | Grantors under approval policies; roots by ceremony | `authority.*` | Principal, Role & Entitlement Catalog, Relationship, Status |
| Relationship (`RGY-REL`) | Typed relationships, households, groups | Relationship edges (bi-temporal), Household, Group | `check`, `expand`, `lookupSubjects` (graph contract) | Participants; verification per type | `relationship.*`, `household.*`, `group.*` | Principal, Relationship Type, Authority, Policies |

### 09.8.3 Normative, Trust and Status Registries

| Registry (code) | Purpose | Structure (key fields) | APIs (additional) | Governance | Events | Relationships |
|---|---|---|---|---|---|---|
| Policy (`RGY-POL`) | Policies and versions | PolicySet, Policy, Rule, bindings, test suites | `simulate`, `activate`, `rollback`, `bundle(scope)` | Layer-specific approval (§14.7) | `policy.*` | Attribute, Action, Function, Control |
| Role & Entitlement Catalog (`RGY-ENT`) | Roles, permissions, products | Role DAG, PermissionDefinition, EntitlementProduct, owners, risk ratings | `effectivePermissions(role)` | Owners + IGA | `entitlement.*` | Authority, Contract, SoD |
| Regulation & Control Library (`RGY-CMP`) | Regulations, obligations, controls, tests | Regulation → Obligation → Control → ControlTest graph, ApplicabilityRule | `applicability(tenant)`, `posture(scope)` | Compliance + legal | `compliance.*` | Jurisdiction, Evidence, Policy |
| Consent Template (`RGY-CNS-T`) | Versioned notices | template × locale × jurisdiction, purposes, version | `publish`, `getForContext` | Privacy + legal | `consent.template.published` | Consent, Purpose, Locale |
| Contract (`RGY-CTR`) | Contracts | Contract, parties, clauses, entitlement rules, signatures | `deriveEntitlements` | Contract owners | `contract.*` | Authority, Entitlement, Jurisdiction |
| Workflow Definition (`RGY-WFL`) | Workflow definitions | definition, version, steps, compensations | `deploy`, `deprecate` | Domain owners | `workflow.*` | All domains |
| Trust Anchor (`RGY-ANCHOR`) | Root keys and certificates trusted by the platform | anchor_type, public_material, algorithms, scope_of_trust, jurisdiction, pinning_rules | `chainTo(anchor)` | Security Review Board + Trust & Risk Board; emergency removal by Security Review Board | `trust.anchor.*` | Issuer, Device (manufacturer roots), Federation |
| Issuer (`RGY-ISSUER`) | Credential issuers and their accreditation | issuer, accredited credential types, assurance ceilings, trust list source | `accredited(issuer, type)` | Trust & Risk Board | universal | Trust Anchor, Credential Format |
| Federation Partner (`RGY-FED`) | Inbound IdPs and outbound RPs | partner, role, metadata, keys, claim mappings, FAL ceiling | `rotateKeys`, `killSwitch` | Tenant admins + security | `federation.partner.*` | Trust Framework, Protocol Adapter |
| Trust Framework (`RGY-FWK`) | Frameworks the platform participates in | framework, recognition rules, assurance mappings, liability terms | `mapAssurance` | Trust & Risk Board + legal | `trust.framework.*` | Issuer, Federation Partner |
| Revocation & Status (`RGY-STATUS`) | Low-latency status of credentials, keys, grants, devices, sessions | status bitmaps per issuer × segment, delta logs, signed snapshots | `check`, `checkBatch`, `getSnapshot`, `subscribe` | Automated from state machines; integrity monitored | `registry.status.snapshot_published` | Credential, Authority, Device, Session |

## 09.9 Code-List Registries

Every `Enum<…Registry>` in this corpus is a **code-list registry**: a governed list of codes with localized labels. All share one specification.

| Aspect | Specification |
|---|---|
| Purpose | Hold the allowed values of one enumerated field, so new values are added without code changes (DM-09) |
| Structure | `{code (immutable), labels: LocalizedText, description, parent_code?, status, valid_from, valid_until, owning_domain}` |
| APIs | Universal contract (§09.0.3) plus `list(status=ACTIVE)` and `isA(code, parent)` for hierarchical lists |
| Governance | Owning domain's steward admits codes; removal is deprecation only; codes never reused |
| Events | `registry.<code-list>.entry_admitted|entry_deprecated` |
| Relationships | Referenced by the schema fields typed with it; distributed in registry snapshots to PDPs and edges |

Code-list registries in use, by owning domain:

| Owning Domain | Code-List Registries |
|---|---|
| IDN | AccountType, PersonaContext, Flag, IdentityLinkType, PrincipalType, LifeEventType |
| REG | CddLevel, Journey, RegistrationStep, ScreeningList, ExternalRegistrySource, VerificationMethod, EvidenceType |
| ATN | AuthnMethod, CredentialTier, CredentialType, RecoveryPath, SessionBinding, Method |
| FED | CredentialFormat, SharedSignalType, RoleInRelationship |
| MID | TrustDomain |
| TEN | IsolationTier, QuotaResource, QuotaPeriod, ScopeNodeType |
| DEC | DecisionStep, Outcome, ConstraintType, Obligation, Mode |
| AUT | GrantType, MandateKind, RootType |
| ENT | Feature |
| RLN | HouseholdRole, RelationshipType |
| POL | PolicyKind, CombiningAlgorithm, ConflictType |
| TRS | TrustDimension, TrustPurpose, TrustSource, TrustAnchorType, SignalSource |
| RSK / FRD | RiskFactor, RiskTier, FraudTypology, FraudLabel, DetectionMethod, RuleOrModel |
| CNS / PRV | Purpose, LawfulBasis, DataSubjectRight, DataCategory, DataClass, Disposition |
| CMP | ComplianceFramework, ControlType, RegulatoryReport, ChangeType |
| JUR / SOV | Jurisdiction, JurisdictionParameter, SovereignDomain, SovereignKeyDomain |
| DEV / ATT | DeviceClass, AttestationType, AttestationPlatform, Command |
| PAC / DRN / ROB | ThreatLevel, GeofenceBreach, SafetyParameter |
| AIA / GOV | ModelType, Queue, SideEffectClass |
| CKM | Algorithm, CertificateProfile, KeyProtection |
| CON | CoverageGap |
| Platform | Kind, RegistryCode, ErrorCode, ReasonCode, CauseCode, Trigger, Channel, Result, Severity, Source, StorageTier, RequestClass, Attribute, IdentifierNamespace, ProtocolAdapter |
