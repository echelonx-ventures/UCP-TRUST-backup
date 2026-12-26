# SECTION 24 — IMPLEMENTATION ARCHITECTURE

> Technology-agnostic decomposition of the platform into modules, components, services, boundaries, interfaces, runtime interactions, and deployment units. No language, framework, database, or vendor is implied; every infrastructure dependency is an abstract contract (§25).

---

## 24.1 Architectural Style

| Decision | Choice | Rationale |
|---|---|---|
| Decomposition | Domain-aligned modules (bounded contexts §05) deployable as independent services **or** co-located in a modular monolith per deployment profile | Same code serves hyperscale cloud and air-gapped single-site deployments |
| Internal structure | Hexagonal (ports & adapters): domain core ← application services ← ports → adapters | Enforces neutrality (LAW 11) |
| Write model | Command → aggregate → state machine → outbox (event + evidence) | DM-02, DM-03, LAW 5 |
| Read model | Projections (CQRS) per query class (directory, graph, search, analytics) | Scale & latency |
| Decision path | Separate, read-optimized decision plane with compiled bundles and replicas | AC-01 latency |
| Integration | Events for propagation; commands (sync) for intent; no shared databases | Autonomy of domains |
| Edge | Embedded runtime profile of decision engine + evidence buffer | P-18 locality |

## 24.2 Planes

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│ EXPERIENCE PLANE   end-user apps · admin consoles · developer portal · auditor portal │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ INTERFACE PLANE    API gateways · federation endpoints · device gateways · tool gateway│
├─────────────────────────────────────────────────────────────────────────────────────┤
│ DECISION PLANE     PDP fleet · trust engine · risk engine · attribute cache · graph check│
├─────────────────────────────────────────────────────────────────────────────────────┤
│ DOMAIN PLANE       domain services (IDN, REG, ATN, FED, MID, TEN, AUT, ENT, RLN, POL,  │
│                    GOV, CMP, CNS, PRV, JUR, SOV, L10N, DEV, IOT, PAC, DKY, VEH, ROB,   │
│                    DRN, AGN, AIA, FRD, RSK, TRS, ATT, CTR, CON, SUC, INH)               │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ ACCOUNTABILITY PLANE  evidence ledger · audit · forensics · observability           │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ PLATFORM PLANE     registry · workflow · notification · crypto/key · tenancy · config │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ INFRASTRUCTURE CONTRACTS  storage · compute · messaging · search · graph · workflow ·  │
│                           security (crypto/secrets) · time · identity-of-infra          │
└─────────────────────────────────────────────────────────────────────────────────────┘
EDGE PLANE (separate runtime): edge PDP · evidence buffer · bundle/status sync · local PEP adapters
```

## 24.3 Modules

Each module = one bounded context (§05). Standard module structure:

```
module <domain>/
  domain/            aggregates, value objects, state machines, invariants, domain events (pure; no I/O)
  application/       command handlers, query handlers, process managers (workflow steps), policies on use cases
  ports/
    inbound/         command API, query API, event consumers (interfaces)
    outbound/        repository, event publisher, evidence writer, PDP client, PIP providers, crypto, clock
  adapters/          bindings for ports (generated or implemented per deployment profile)
  contracts/         public schemas (objects, commands, events, APIs) — published to Schema Registry
  conformance/       tests proving adapter conformance to port contracts
```

**Module dependency rules:**
1. `domain/` depends on nothing but the Canonical Kernel (UID, Timestamp, Digest, Signature, LocalizedText, Ref, Expression AST types).
2. `application/` depends on `domain/` and `ports/`.
3. Modules depend on other modules **only** through their `contracts/` (APIs/events), never on internals.
4. Cycles between modules are prohibited at the contract level except event-mediated cycles declared in §04.3.

## 24.4 Components and Services

### 24.4.1 Decision Plane Components

| Component | Responsibility | Interfaces |
|---|---|---|
| **PDP Service** | Request normalization, pipeline orchestration (§13.8), combination, explanation | `Evaluate`, `EvaluateBatch`, `PartialEvaluate`, `ReverseQuery`, `Simulate` |
| **Rule Engine** | CPL evaluation (§15) | in-process library: `evaluate(bundle, request, attrs)` |
| **Bundle Compiler** | CPL → bundle; edge profiles | `Compile(policy_set, registry_snapshot) → Bundle` |
| **Bundle Distributor** | Signed distribution to PDP replicas & edges | `Publish(bundle, targets)`, `Delta(since_seq)` |
| **Attribute Service (PIP Hub)** | Unified attribute fetch with caching and purpose checks | `Fetch(plan, subject, resource, purpose)` |
| **Graph Check Service** | Bounded relationship checks with consistency tokens | `Check`, `Expand`, `LookupSubjects` |
| **Trust Engine** | §11 computation; signal ingestion; level change events | `GetTrust(subject, purpose)`, `IngestSignal` |
| **Risk Engine** | §12 computation; rule + model ensemble | `Assess(occurrence)` |
| **Model Serving Port** | Registered ML model inference (abstract) | `Infer(model_ref, features)` |
| **Decision Cache** | Keyed decision caching & invalidation | internal |
| **Status Service** | Revocation/status checks; status list publication | `Check`, `Snapshot`, `Subscribe` |

### 24.4.2 Domain Services (one per module; representative internals)

| Service | Key Internal Components |
|---|---|
| Identity Service | Principal aggregate store, identifier blind index, resolution engine (match/merge), pseudonym issuer |
| Registration Service | Journey orchestrator, proofing coordinator, screening coordinator, evidence verifiers (adapter ports) |
| Authentication Service | Authenticator registry, challenge manager, method plugins (port per method), session manager, continuous evaluation subscriber, recovery manager |
| Federation Service | Partner registry, protocol adapter host, claim mapper (ACL), VC issuer/verifier, status list manager |
| Machine Identity Service | Workload attestor coordinator, short-lived credential issuer, trust domain federation |
| Tenancy Service | Tenant lifecycle, scope tree, ceilings, quotas, isolation profile manager |
| Authority Service | Grant store, chain validator, attenuation checker, cascade revocation engine, accountable-party monitor |
| Entitlement Service | Role catalog, assignment engine, product/plan entitlement engine, quota meters |
| Relationship Service | Edge store, verification manager, household manager, group membership materializer |
| Policy Service | Authoring store, validator/analyzer, simulator (replay harness), approval manager |
| Governance Service | Access request engine, certification engine, SoD engine, PAM broker, break-glass vault, change manager |
| Compliance Service | Regulation library, applicability engine, control test scheduler, posture calculator, report builder |
| Consent Service | Consent store, template manager, propagation manager, preference center backend |
| Privacy Service | Data inventory, DSR orchestrator, retention engine, pseudonymization/tokenization service, crypto-shred coordinator |
| Jurisdiction / Sovereignty / L10N | Jurisdiction registry & resolver; residency enforcer; locale resolver & catalogs |
| Device / IoT Services | Device registry, voucher verifier, enrollment, posture, fleet/config manager, OTA campaign manager, command authorizer |
| Physical Access Service | Spatial registry, controller manager, threat-level manager, visitor manager, occupancy/muster |
| Digital Key Service | Key issuer, share/attenuation engine, key-list delta generator |
| Mobility/Autonomy Services | Vehicle, robot, drone registries; mission authorization; external authority adapters |
| Agent Services | Agent registry, mandate service, tool gateway, checkpoint service, behavioral monitor, run ledger |
| Fraud Service | Streaming rule runner, case manager, label store, ring detection (analytics) |
| Attestation Service | Verifier, reference value store, endorsement manager |
| Contract Service | Contract registry, signature verifier, entitlement derivation |
| Continuity Services | Coverage monitor, succession plans, life-event verification, disposition executor |

### 24.4.3 Accountability & Platform Components

| Component | Responsibility |
|---|---|
| Evidence Ledger | Append, chain, seal, anchor, prove, query, shred payloads |
| Outbox Relay | Reliable publication of outbox entries to messaging & evidence |
| Audit Service | Auditor views, packages, continuous audit rules |
| Forensics Service | Investigations, captures, custody, timelines |
| Registry Service | Meta-registries, schema registry, snapshotting |
| Workflow Engine Port | Durable workflow execution (abstract contract §25.6) |
| Notification Service | Channel adapters, templates, delivery evidence |
| Crypto Service (CKM) | Keys, CA, tokens, secrets, algorithm registry, ceremonies |
| Config & Feature Governance | Versioned configuration, feature activation per tenant/profile |
| Telemetry Pipeline | Metrics, logs, traces export (§28) |

## 24.5 Boundaries

| Boundary | Enforcement |
|---|---|
| Module boundary | Contract-only access; automated architecture tests (FF-NEUTRAL, dependency rules) |
| Tenant boundary | Tenant id in every command/query context; storage contract enforces tenant predicate; per-tenant keys |
| Sovereign boundary | Deployment cells per sovereign domain; routing layer; residency checks on writes and replication |
| Trust zone boundary (§19.1.3) | Separate deployment units & identities; mutual auth; zone-specific policies |
| Edge boundary | Signed bundles in; signed evidence out; no direct DB access |
| Admin boundary | Admin plane separated from data plane; AAL3; JIT |

## 24.6 Interfaces (Ports)

### 24.6.1 Inbound Ports (per module)

| Port | Shape |
|---|---|
| `CommandPort<C, R>` | `handle(command: C, ctx: CallContext) → Result<R, DomainError>`; ctx = {caller, subject chain, tenant, sovereign, idempotency key, trace} |
| `QueryPort<Q, R>` | `query(q: Q, ctx) → R` with purpose |
| `EventConsumerPort<E>` | `on(event: E, delivery_meta) → Ack | Retry | DeadLetter` (idempotent) |

### 24.6.2 Outbound Ports (shared vocabulary)

| Port | Bound To Contract |
|---|---|
| `AggregateRepository<T>` | Storage contract (§25.1) — load/save with version check + outbox write in same unit of work |
| `ProjectionStore<T>` | Storage/Search contracts |
| `EventPublisher` | Outbox → Messaging contract (§25.3) |
| `EvidenceWriter` | Evidence ledger (via outbox) |
| `DecisionClient` | PDP API |
| `AttributeProvider` | PIP registration |
| `GraphPort` | Graph contract (§25.5) |
| `CryptoPort` | Security contract (§25.7) |
| `SecretPort` | Security contract |
| `ClockPort` | Time contract (trusted time + HLC) |
| `WorkflowPort` | Workflow contract (§25.6) |
| `NotificationPort` | Notification channels |
| `ExternalAdapterPort<T>` | Protocol/provider adapters (document verification, screening lists, registries, airspace authorities, payment processors) behind ACL |

### 24.6.3 CallContext (propagated everywhere)

```
CallContext {
  caller_workload_ref, caller_attestation_ref,
  subject_chain: [ {principal_ref, role_in_chain: ACTOR|ON_BEHALF_OF|DELEGATE|AGENT} ],
  transaction_token (signed, short-lived: original decision_ref, purpose, scope),
  tenant, sovereign_domain, scope_ref,
  idempotency_key, correlation_id, causation_id, trace_context,
  locale, deadline
}
```

## 24.7 Runtime Interactions

### 24.7.1 Command Path (state change)

```
Client → API Gateway (authn, rate limit) → Domain Service.CommandPort
  → DecisionClient.evaluate("<kind>:<transition>")        (authorize the command itself)
  → load aggregate (repository) → state machine guard → apply → new state
  → unit of work: save aggregate + outbox{event, evidence draft}   (atomic)
  → response (with consistency token)
Outbox Relay → Messaging (event) + Evidence Ledger (append & chain)
Consumers → projections / other domains / workflows / trust-risk signals / cache invalidation
```

### 24.7.2 Decision Path (hot path)

```
PEP → PDP: DecisionRequest
 PDP: normalize → bundle lookup (in-memory) → target index → attribute plan
      → parallel: PIP cache fetch | graph check | trust get | risk assess | compliance gate
      → combine → obligations → explanation → evidence (async durable buffer) → response
Budget (p99, in-region): normalize 0.5 ms · index 0.3 ms · attributes 3 ms (cache hit) · graph 2 ms ·
                         trust 1 ms · risk 2 ms (rules) / 15 ms (model) · combine 0.5 ms · total ≤ 10 ms (rules-only)
```

### 24.7.3 Continuous Evaluation Path

```
Signal (posture change / fraud / trust level drop) → Trust/Risk Engine → level change event
  → Session Manager (step-up or revoke) → token revocation status → PEPs (status check / push)
  → Decision Cache invalidation → Edge status delta (P0 if revocation)
```

### 24.7.4 Edge Path

```
Edge Runtime boot → verify bundle signature & seq → load → serve local decisions
  → buffer evidence (local chain) → sync loop: pull deltas (bundle/status), push evidence
  → staleness monitor: if now − last_sync > max_offline_window → restrict to egress-only/safe-state mode
```

## 24.8 Deployment Units

| Unit | Contains | Scaling Characteristic | Statefulness |
|---|---|---|---|
| DU-GW | API gateway, federation endpoints | Horizontal, stateless | Stateless |
| DU-PDP | PDP service + rule engine + decision cache + attribute cache | Horizontal, memory-heavy; per region & per large tenant | Cache only |
| DU-TRS | Trust engine | Partitioned by subject | Stateful (trust state) |
| DU-RSK | Risk engine + model serving port | Horizontal; model-serving accelerators optional | Stateless (features from stores) |
| DU-GRAPH | Graph check service | Partitioned by tenant | Stateful (graph replicas) |
| DU-IDN, DU-ATN, DU-AUT, … | One per domain service (or grouped) | Horizontal | Stateful via storage contract |
| DU-EVD | Evidence ledger | Partitioned by segment | Stateful (append-only) |
| DU-WFL | Workflow workers per domain | Horizontal | State in workflow contract |
| DU-CKM | Crypto service, CA issuers | Small, highly protected | Keys in protected modules |
| DU-STREAM | Fraud/risk streaming rules | Partitioned by key | Windowed state |
| DU-EDGE-CTRL | Edge runtime for site controllers/gateways | Per site | Local state |
| DU-EDGE-LITE | Embedded edge runtime (locks, vehicles, robots) | Per device | Minimal |
| DU-TOOLGW | Agent tool gateway | Horizontal; near agent runtimes | Stateless (+ run ledger writes) |
| DU-ADMIN | Admin plane APIs & consoles | Small | Stateless |

### 24.8.1 Packaging Profiles

| Profile | Packaging | Target |
|---|---|---|
| P-HYPERSCALE | Every DU independent; cells per sovereign domain × tenant shard | Billions of identities |
| P-ENTERPRISE | Grouped DUs (identity group, authorization group, governance group, accountability group) | Single large enterprise / regional provider |
| P-SITE | Modular monolith + edge controllers | Single campus / air-gapped facility |
| P-EMBEDDED | Edge runtime only, synchronized with upstream | Vehicles, robots, locks |

## 24.9 Implementation Readiness Checklist (per module)

1. Contracts published (objects, commands, queries, events) with schema versions.
2. State machine implemented from §07 with guard tests.
3. Outbox + evidence on every transition.
4. Authorization of every command via DEC.
5. Port adapters for at least two independent infrastructure implementations (neutrality proof).
6. Conformance tests pass for adapters.
7. Telemetry per §28.
8. Threat model entries & mitigations verified.
9. Data classification annotations on all personal fields.
10. Runbooks (§27) published.
