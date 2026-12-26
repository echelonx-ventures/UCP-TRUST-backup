# UCP-TRUST Ω∞ — Architecture Corpus

**Universal Trust, Identity, Authority, Governance & Access Platform**
Constitutional and implementation source of truth.

| Attribute | Value |
|---|---|
| Corpus version | 1.0.5 |
| Status | Ratified Draft (pending Architecture Council ratification per §01 Governance Rules) |
| Change control | Architecture Decision Records (ADR) + Constitutional Amendment Process (§01.9) |
| Normative language | RFC-2119 keywords: MUST, MUST NOT, SHALL, SHOULD, MAY |

---

## 1. Reading Order

| # | Document | Purpose | Normative? |
|---|---|---|---|
| 01 | [Constitution](01-constitution.md) | Supreme laws, mandates, constraints, amendment process | Supreme |
| 02 | [Ontology](02-ontology.md) | What things *are* | Normative |
| 03 | [Taxonomy](03-taxonomy.md) | How things are *classified* | Normative |
| 04 | [Capability Catalog](04-capability-catalog.md) | What the platform *does* | Normative |
| 05 | [Domain Architecture](05-domain-architecture.md) | Bounded contexts and their responsibilities | Normative |
| 06 | [Canonical Object Model](06-canonical-object-model.md) | Data contracts | Normative |
| 07 | [State Machines](07-state-machines.md) | Legal state transitions | Normative |
| 08 | [Lifecycle Models](08-lifecycle-models.md) | Birth-to-archive lifecycle of every object | Normative |
| 09 | [Registry Architecture](09-registry-architecture.md) | Systems of record | Normative |
| 10 | [Relationship Model](10-relationship-model.md) | Graph model | Normative |
| 11 | [Trust Model](11-trust-model.md) | Trust computation | Normative |
| 12 | [Risk Model](12-risk-model.md) | Risk computation | Normative |
| 13 | [Decision Model](13-decision-model.md) | The universal decision pipeline | Normative |
| 14 | [Policy Model](14-policy-model.md) | Policy schema and resolution | Normative |
| 15 | [Rule Engine Model](15-rule-engine-model.md) | Rule evaluation semantics | Normative |
| 16 | [Workflow Architecture](16-workflow-architecture.md) | Long-running processes | Normative |
| 17 | [API Architecture](17-api-architecture.md) | External and internal interfaces | Normative |
| 18 | [Event Architecture](18-event-architecture.md) | Event catalog | Normative |
| 19 | [Security Architecture](19-security-architecture.md) | Zero Trust, threat model, crypto | Normative |
| 20 | [Compliance Architecture](20-compliance-architecture.md) | Regulatory control mappings | Normative |
| 21 | [Physical Access Architecture](21-physical-access-architecture.md) | Buildings, doors, locks, keys | Normative |
| 22 | [Device & IoT Architecture](22-device-iot-architecture.md) | Things and devices | Normative |
| 23 | [AI Agent Architecture](23-ai-agent-architecture.md) | Autonomous agents | Normative |
| 24 | [Implementation Architecture](24-implementation-architecture.md) | Modules, services, deployment units | Normative |
| 25 | [Infrastructure Contracts](25-infrastructure-contracts.md) | Abstract infrastructure interfaces | Normative |
| 26 | [Deployment Architecture](26-deployment-architecture.md) | Topologies | Normative |
| 27 | [Operations Architecture](27-operations-architecture.md) | HA, DR, SRE, IR | Normative |
| 28 | [Observability Architecture](28-observability-architecture.md) | Telemetry per domain | Normative |
| 29 | [Engineering Architecture](29-engineering-architecture.md) | Repo, versioning, testing, release | Normative |
| 30 | [Master Diagrams](30-master-diagrams.md) | Visual reference | Informative |
| A1 | [Readiness Scorecard](A1-readiness-scorecard.md) | Measured coverage against the brief's targets; remaining work | Informative |

Precedence on conflict: **01 > 02 > 03 > 06 > 07 > 13 > 14 > all others**. A conflict MUST be raised as a defect against the lower-precedence document.

---

## 2. The Seven Load-Bearing Ideas

Everything in this corpus derives from seven ideas. If you remember nothing else, remember these.

1. **Everything that acts is a Principal.** Humans, organizations, households, devices, workloads, APIs, robots, vehicles, drones, AI agents, digital twins — one abstraction, many registered *Principal Types*. No subsystem may special-case a kind of actor outside the type registry.
2. **Everything acted upon is a Resource.** A database row, a bank account, a video profile, a door, a car ignition, a drone airspace cell. Physical and digital resources share one model.
3. **Every right traces to a Root of Authority.** Permissions are not free-floating; every grant carries an *Authority Chain* back to a sovereign, owner, or constitutional root. Delegation can only *attenuate*, never amplify.
4. **Every decision is a function, and every function leaves evidence.** `Decision = f(Request, Context, Policy, Trust, Risk, Compliance)`; every decision emits an immutable *Evidence Record*.
5. **Trust is continuous, multi-dimensional, decaying, and explainable.** It is never a boolean, never permanent, and never opaque.
6. **The platform is defined by contracts, not technologies.** Every infrastructure dependency is an abstract contract (§25). Vendors, clouds, databases and protocols are pluggable adapters.
7. **Extension by registration, not redesign.** New identity paradigms, credential formats, protocols, jurisdictions, regulations, device classes and agent kinds are added as *Type Registry* entries plus adapters. The core never changes to admit a new kind of thing.

---

## 3. Corpus-Wide Conventions

### 3.1 Universal Identifier (UID)

All objects are addressed by a Universal Resource Name:

```
urn:ucp:<kind>:<sovereign>:<realm>:<local-id>[#<fragment>][?v=<version>]

kind       := registered object kind (principal, resource, policy, credential, ...)
sovereign  := sovereign domain code (jurisdictional/data-residency boundary), or "global"
realm      := tenant realm identifier (opaque, immutable)
local-id   := globally unique, time-ordered, opaque, non-semantic identifier (≥128 bits entropy)
fragment   := sub-object addressing (e.g. key id within a key set)
version    := monotonically increasing object version
```

Rules:
- UIDs MUST be immutable and MUST NOT encode personal data.
- UIDs MUST NOT be reused, even after hard deletion (tombstones retain the UID).
- External identifiers (email, phone, government ID, MAC address, VIN, serial number, DID) are *Identifiers* attached to a Principal, never the Principal's UID.

### 3.2 Time

- All timestamps: UTC, ISO-8601 with nanosecond precision optional, plus a *Hybrid Logical Clock* (HLC) value for causal ordering across regions.
- Every mutable object carries `created_at`, `updated_at`, `valid_from`, `valid_until`, `version`.
- Bi-temporal: *valid time* (when true in the world) and *transaction time* (when recorded) are tracked separately for all governance objects.

### 3.3 Types

Abstract type system used across the corpus (bindings to concrete serialization are adapter concerns):

| Type | Meaning |
|---|---|
| `UID` | URN as above |
| `String<n>` | Unicode NFC string, max *n* code points |
| `LocalizedText` | Map of BCP-47 language tag → String |
| `Int64`, `Decimal(p,s)` | Integers, fixed decimals |
| `Score` | Decimal in [0.000, 1.000] |
| `Timestamp` | UTC instant + HLC |
| `Duration` | ISO-8601 duration |
| `Enum<Registry>` | Value drawn from a governed registry (extensible), never a hardcoded list |
| `Ref<Kind>` | UID reference to an object of Kind |
| `Set<T>`, `List<T>`, `Map<K,V>` | Collections |
| `Expression` | Policy expression in the Canonical Policy Language (§14) |
| `Digest` | Algorithm-tagged hash: `{alg, value}` (crypto-agile) |
| `Signature` | Algorithm-tagged signature: `{alg, key_ref, value}` |
| `Geo` | Abstract location: coordinates, geohash, polygon, or logical location ref |
| `Document` | Schema-tagged structured payload |

### 3.4 Extension Points

Every enumeration in this corpus that is marked `Enum<…Registry>` is extensible at runtime through the Type Registry (§09.4). Values listed in the corpus are the **seed set**, not the closed set.

---

## 4. Directory Layout

```
architecture/
  00-README.md                 ← you are here
  01-constitution.md … 30-master-diagrams.md
  A1-readiness-scorecard.md
```

## 5. Statement of Readiness

This corpus is an architecture specification with reference code for its executable parts: a policy engine, a canonical encoding codec, executable infrastructure contracts with reference providers, and conformance suites for all three (see the repository `README.md`). Appendix A1 measures the corpus against the brief's targets; every target is met by its stated method, and A1 §A.5 explains what that does not mean: nothing has run in production, vendor neutrality still has to be demonstrated with real providers, and compliance mappings need counsel and an independent assessor (§20.11–§20.13). Items that require organization-specific decisions (pricing, staffing, legal determinations, vendor selection) are delegated to adapter, profile or governance decisions.
