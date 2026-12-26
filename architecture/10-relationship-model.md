# SECTION 10 — RELATIONSHIP MODEL

> The platform's knowledge of the world is a **typed, temporal, property graph**. Seven logical graphs are views over one canonical graph store contract (§25.5), partitioned by tenant and sovereign domain.

---

## 10.0 Canonical Graph Model

### 10.0.1 Primitives

| Primitive | Definition |
|---|---|
| **Node** | `{uid, kind, type_code, tenant, sovereign_domain, properties (policy-visible subset), valid_from, valid_until}` |
| **Edge** | `{edge_id, edge_type (Relationship Type Registry), from_uid, to_uid, properties, verification, strength, authority_grant_ref?, valid_from, valid_until, recorded_at, provenance}` |
| **Hyperedge** | n-ary relation reified as a node of kind `relation` (e.g., a contract among 3 parties, a mission with robot+operator+site) |

### 10.0.2 Graph Rules

1. **Temporal:** every edge is bi-temporal; queries are evaluated `as_of` a time (default: now).
2. **Typed:** edges must conform to Relationship Type Registry (`source_types`, `target_types`).
3. **Verified flag:** ReBAC evaluation uses only `verification.status = VERIFIED` edges unless the policy explicitly opts in to unverified.
4. **Negative edges:** `BLOCKED`, `EXCLUDED_FROM`, `CONFLICTS_WITH` are first-class and evaluated before positive paths.
5. **Privacy:** edges carry classification; graph traversal is purpose-checked (traversing family edges for marketing is denied by default).
6. **Bounded traversal:** policy-time traversals have declared max depth (default 6) and max fan-out; unbounded queries are analytics-only.
7. **Cross-tenant edges:** permitted only via explicit federation edges (`FEDERATES_WITH`, `PARTNER_OF`) backed by contracts or trust frameworks.

---

## 10.1 Identity Graph

**Purpose:** Resolve and link identities, identifiers, personas, accounts, profiles, devices, external identities.

```
 (Identifier:email) ──IDENTIFIES──► (Principal) ◄──IDENTIFIES── (Identifier:phone)
        │                              │   │  └──PRESENTS_AS──► (Persona:Seller) ──ACTS_FOR──► (Org:SellerCo)
        │                              │   └──HOLDS──► (Account:Membership) ──HAS_PROFILE──► (Profile:Kids)
        │                              ├──LINKED_TO──► (ExternalIdentity: issuer+sub)
        │                              ├──LINKED_TO──► (DID)
        │                              └──USES──► (Device:Phone) ──BOUND_KEY──► (Authenticator:Passkey)
   (Principal-B) ──ALIAS_OF──► (Principal)   [post-merge tombstone]
```

| Edge | From → To | Properties | Use |
|---|---|---|---|
| IDENTIFIES | Identifier → Principal | namespace, primary | Login resolution |
| PRESENTS_AS | Principal → Persona | context | Contextual identity |
| HOLDS | Principal → Account | holder_role | Account access |
| HAS_PROFILE | Account → Profile | restrictions | Profiles |
| LINKED_TO | Principal → ExternalIdentity/DID | link_method, assurance | Federation, wallets |
| USES | Principal → Device | first_seen, last_seen, trust | Device binding, risk |
| ALIAS_OF | Principal → Principal | merge_evidence | Merge resolution |
| SAME_AS_CANDIDATE | Principal ↔ Principal | match_score | Dedup / fraud |

## 10.2 Trust Graph

**Purpose:** Represent who trusts whom, for what, on what basis; propagate trust under explicit transfer rules.

```
(TrustAnchor:NationalRoot) ─ANCHORS─► (Issuer:GovID) ─ISSUED─► (Credential) ─ABOUT─► (Principal)
(TrustFramework:X) ─RECOGNIZES─► (Issuer:BankIdP)    (Org:Employer) ─VOUCHES_FOR{dim:employment}─► (Principal)
(Tenant) ─TRUSTS{purpose:login, ceiling:T4}─► (FederationPartner)
(Principal) ─VOUCHES_FOR{dim:social, weight}─► (Principal)   [sybil-limited]
```

| Edge | Semantics | Transfer Rule |
|---|---|---|
| ANCHORS | Anchor → Issuer (scope of trust) | Issuer trust ≤ anchor scope |
| RECOGNIZES | Framework → Issuer/IdP | Assurance mapping applies |
| TRUSTS | Evaluator → Subject (purpose, ceiling) | Explicit evaluator trust |
| VOUCHES_FOR | Voucher → Subject (dimension, weight) | Transferred trust = voucher_trust × weight × discount (≤ 0.5 default); sybil defenses: vouching budget, graph-based anomaly checks |
| ENDORSED_BY | Device model/firmware → Manufacturer | Device integrity baseline |
| CERTIFIED_BY | Agent class/Robot/Device model → Certification body | Competence/provenance dimension |

## 10.3 Authority Graph

**Purpose:** Every grant as an edge, every chain as a path to a root. Enables effective-authority computation, cascade revocation, orphan detection.

```
(Root:Tenant Acme) ─GRANTS{admin, scope:/acme}─► (Principal: CISO)
      │                                             │
      │                         ─GRANTS{admin, scope:/acme/eng}─► (Principal: EngDirector)
      │                                                               │
      │                                  ─GRANTS{role:Deployer, scope:/acme/eng/prod, 8h}─► (Principal: Alice)
      │                                                                                       │
      │                                              ─DELEGATES{mandate: deploy svc-x, 1h}─► (AI Agent: release-bot)
      │
      └─CEILING{deny: billing:*}─► (Scope:/acme/eng)
```

| Edge | Properties | Invariant |
|---|---|---|
| GRANTS | grant_ref, payload, scope, constraints, validity | Path to a ROOT node exists (LAW 2) |
| DELEGATES | mandate_ref, limits | Attenuation (LAW 3) |
| APPOINTS (fiduciary) | appointment basis (court order, PoA document) | Evidence required |
| CEILING | ceiling_ref | Applied as intersection on all paths through scope |
| ACCOUNTABLE_FOR | Accountable party → non-human principal | Continuous coverage (LAW 6) |

**Effective authority algorithm (summary):**
```
EffectiveAuthority(p, scope, t) =
   ⋃ over active grant-paths π from any Root to p valid at t:
        ⋂ over hops h in π: payload(h) ∩ scope(h) ∩ constraints(h)
   ∩ ⋂ over ceilings c on scope ancestors: c
   − explicit denies
```
Computed incrementally; materialized per (principal, scope) with invalidation on any edge change along the path.

## 10.4 Device Graph

```
(Manufacturer) ─MANUFACTURED─► (Device) ─MODEL_OF─► (DeviceModel) ─ENDORSED_BY─► (Manufacturer)
(Owner) ─OWNS─► (Device) ◄─CUSTODIAN_OF─ (Employee)
(Device:Gateway) ─PARENT_OF─► (Device:Sensor)*            [constrained devices behind gateways]
(Device:Lock) ─INSTALLED_AT─► (Portal) ─CONNECTS─► (Zone A, Zone B)
(Device:Telematics) ─ATTACHED_TO─► (Vehicle)
(Device) ─RUNS─► (FirmwareRelease) ─BUILT_FROM─► (SBOM)
(Device) ─PAIRED_WITH─► (Device:Phone)   [proximity/key holder]
(Device) ─TWIN_OF─► (DigitalTwin)
```

Uses: ownership chain validation, blast-radius analysis (which devices run vulnerable firmware), gateway-mediated trust (sensor trust bounded by gateway trust), physical topology for access decisions.

## 10.5 Relationship Graph (Social, Organizational, Legal)

```
(Person) ─EMPLOYEE_OF─► (Org) ─SUBSIDIARY_OF─► (ParentOrg)
(Person) ─REPORTS_TO─► (Manager)
(Person) ─PARENT_OF─► (Minor)        (Person) ─GUARDIAN_OF{court_order}─► (Minor)
(Person) ─HOUSEHOLD_MEMBER{role}─► (Household)
(SellerOrg) ─SELLER_ON{contract}─► (Marketplace)   (VendorOrg) ─VENDOR_TO─► (Retailer)
(Person) ─POA_HOLDER_FOR{scope}─► (Person)   (Person) ─EXECUTOR_OF─► (Estate)
(Person) ─OWNS{pct:30%}─► (Org)   [UBO computation]
```

ReBAC examples:
- *Manager can approve expense for direct reports:* path `requester -REPORTS_TO-> actor` (depth 1).
- *Guardian can manage child profile:* `actor -GUARDIAN_OF|PARENT_OF-> profile.linked_principal` where child is MINOR per JUR.
- *Seller sub-user may edit listings of their seller org:* `actor -MEMBER_OF{role:listing_editor}-> sellerOrg -OWNS-> listing`.
- *Household member may stream on account:* `actor -HOUSEHOLD_MEMBER-> household <-HOUSEHOLD_OF- account` AND location-consistency obligation.

## 10.6 Policy Graph

**Purpose:** Policies, their bindings to scopes/resources/principals, inheritance, overrides, conflicts, and the attributes they depend on.

```
(PolicySet:Constitutional) ─CONTAINS─► (Policy:LifeSafetyEgress)
(Policy:Regulatory-X) ─APPLIES_IN─► (Jurisdiction)
(Policy:TenantAccess v7) ─BOUND_TO─► (Scope:/acme) ─PARENT_OF─► (Scope:/acme/eng)  [inherited]
(Policy:EngOverride v2) ─OVERRIDES{allowed_by: TenantAccess.overridable}─► (Policy:TenantAccess v7)
(Policy:X) ─CONFLICTS_WITH{detected_by:static-analysis}─► (Policy:Y)
(Policy) ─DEPENDS_ON_ATTR─► (Attribute:person.clearance_level)
(Policy) ─SUPERSEDES─► (Policy prior version)
(Control) ─IMPLEMENTED_BY─► (Policy)      (Obligation) ─SATISFIED_BY─► (Control)
```

Uses: policy resolution (§14), impact analysis ("which decisions change if attribute X's source changes?"), compliance traceability (obligation → control → policy → decision evidence).

## 10.7 Knowledge Graph

**Purpose:** The union of all graphs plus derived knowledge (inferred relationships, risk clusters, entity resolution candidates, compliance lineage), used for investigation, analytics, fraud, and explainability. **Not** used directly for real-time authorization unless an inferred edge is promoted to a verified edge by governed process.

| Derived Element | Derivation | Governance |
|---|---|---|
| `SAME_AS_CANDIDATE` | Entity resolution model | Promotion via merge workflow |
| `RING_MEMBER` | Graph clustering over shared devices/payment instruments/addresses | Fraud analyst confirmation |
| `LIKELY_HOUSEHOLD` | Co-location/device sharing signals | Privacy-gated; consent or legitimate-interest assessment |
| `BLAST_RADIUS` | Reachability from compromised node via authority/device edges | Incident response use |
| `LINEAGE` | Evidence → Decision → Policy → Control → Obligation | Compliance |
| `TOXIC_COMBINATION` | Reachable permission sets violating SoD across paths | IGA |

## 10.8 Graph Query Classes and Budgets

| Class | Examples | Latency Budget | Consistency |
|---|---|---|---|
| Q1 Check | "Is path A→B of type T within depth d?" | p99 ≤ 5 ms | Bounded staleness ≤ 1 s, or causal token |
| Q2 Expand | "List resources A can reach via T" (for filtering) | p99 ≤ 50 ms (paged) | Bounded staleness |
| Q3 Reverse | "Who can perform X on R?" | p99 ≤ 500 ms | Snapshot |
| Q4 Analytics | Clusters, blast radius, mining | Batch/minutes | Snapshot |

**Consistency token:** writes return a causal token; a subsequent check carrying the token is evaluated at a snapshot ≥ that token, preventing "new enemy" problems (e.g., revoking a share then immediately adding sensitive content).

## 10.9 Graph Partitioning and Scale

- Partition key: `(sovereign_domain, tenant)`; very large tenants sub-partition by scope subtree or by hashed node id with edge co-location for hot paths.
- Super-nodes (e.g., "all employees" group, marketplace org): modeled via **group indirection** and **materialized membership** to avoid fan-out explosions.
- Cross-partition edges (federation) resolved via remote check protocol with signed responses.
