# SECTION 25 — INFRASTRUCTURE CONTRACTS

> The platform depends on infrastructure only through the abstract contracts below (LAW 11). A **provider** is any implementation (managed service, self-hosted software, embedded library, hardware module) that satisfies a contract and passes its conformance suite. No product is named or assumed. Contracts specify **operations, semantics, guarantees, and conformance tests** — not APIs of any vendor.

---

## 25.0 Contract Conventions

| Element | Meaning |
|---|---|
| **Operations** | Abstract signatures; types per §00.3.3 |
| **Semantics** | Behavioral rules, including failure behavior |
| **Guarantees** | Consistency, durability, ordering, latency classes |
| **Isolation** | Tenant and sovereign isolation obligations |
| **Security** | Encryption, access, audit obligations |
| **Conformance** | Test suite IDs (`CT-<contract>-nn`) that every provider must pass |
| **Capability flags** | Optional features a provider declares; the platform adapts (e.g., `supports_transactions_across_partitions`) |

All contracts share: `ctx` parameter (tenant, sovereign, deadline, trace), deterministic error taxonomy (`NOT_FOUND`, `CONFLICT`, `UNAVAILABLE`, `TIMEOUT`, `PERMISSION`, `INVALID`, `QUOTA`), and idempotency keys for mutations.

---

## 25.1 Storage Contracts

### 25.1.1 Aggregate Store (transactional, per-aggregate)

```
interface AggregateStore {
  load(ctx, kind, uid) → (Document, version) | NOT_FOUND
  loadAsOf(ctx, kind, uid, valid_time?, tx_time?) → Document          -- bi-temporal
  save(ctx, kind, uid, expected_version, document, outbox_entries[]) → new_version | CONFLICT
      -- atomic: document write + outbox entries in one unit of work
  delete(ctx, kind, uid, expected_version, mode ∈ {TOMBSTONE, HARD}) → ok
  query(ctx, kind, index_name, predicate, page_cursor, limit) → Page<Document>
}
```

| Guarantee | Requirement |
|---|---|
| Consistency | Linearizable per aggregate (uid); read-your-writes for the writing session |
| Atomicity | `save` atomic across document + outbox entries |
| Durability | Acknowledged writes survive single-zone failure; RPO per object class (§27) |
| Concurrency | Optimistic via `expected_version` |
| Bi-temporal | Valid & transaction time history retained per retention policy |
| Isolation | Tenant predicate enforced by the provider adapter on every operation; cross-tenant read impossible without platform-tenant context |
| Residency | Physical placement constrained to sovereign domain's permitted locations; provider reports actual placement for verification |
| Encryption | At rest with keys from Key contract (tenant KEK → DEK); field-level encryption for classified fields |
| Conformance | CT-AGG-01 linearizability (history checker), CT-AGG-02 outbox atomicity under crash injection, CT-AGG-03 tenant isolation fuzzing, CT-AGG-04 as-of queries, CT-AGG-05 residency reporting |

### 25.1.2 Append-Only Ledger Store (evidence)

```
interface LedgerStore {
  append(ctx, segment, record_bytes, expected_prev_hash) → (position, record_hash) | CONFLICT
  read(ctx, segment, from_position, limit) → [records]
  seal(ctx, segment, up_to_position, seal_bytes) → seal_ref
  retentionLock(ctx, segment, until)                           -- WORM: no delete/modify before `until`
  shredPayload(ctx, payload_ref)                                -- only payload blobs; chain metadata immutable
}
```
Guarantees: immutability (no update/delete of records; enforced by provider and verified by chain), WORM retention lock, ≥ 3 replicas within sovereign domain, ordered per segment. Conformance: CT-LED-01 tamper detection, CT-LED-02 WORM enforcement, CT-LED-03 crash consistency.

### 25.1.3 Blob Store

`put(ctx, key, bytes, classification, encryption_key_ref) → digest`, `get`, `delete`, `lifecycle(policy)`. Content-addressed option; encryption mandatory for classification ≥ PERSONAL.

### 25.1.4 Key-Value / Cache Store

`get`, `put(ttl)`, `cas`, `delete`, `invalidate(prefix|tag)`. Guarantees: bounded staleness declared; never authoritative for state; tenant-namespaced keys.

### 25.1.5 Time-Series Store

`write(series, points)`, `query(series, range, aggregation)`, retention tiers. Used for trust/risk histories, telemetry aggregates.

---

## 25.2 Compute Contracts

```
interface ComputeRuntime {
  deploy(unit_spec) → deployment_ref           -- unit_spec: artifact digest, resources, identity, zone, sovereign placement
  scale(deployment_ref, replicas | policy)
  attest(deployment_ref) → workload attestation evidence (platform measurements, artifact digest)
  identity(deployment_ref) → workload identity credential issuance hook
  drain / terminate
}
```

| Requirement | Detail |
|---|---|
| Artifact integrity | Runs only signed artifacts whose provenance verifies (supply chain policy) |
| Workload identity | Every instance obtains attested identity via MID; no static credentials injected |
| Isolation classes | `SHARED`, `DEDICATED_HOST`, `CONFIDENTIAL` (TEE-backed, attestable) — Z1/Z2 components may require CONFIDENTIAL where available |
| Placement | Sovereign placement constraints honored and reported |
| Edge/embedded | Same artifact semantics; may be firmware-packaged |
| Conformance | CT-CMP-01 attestation evidence validity, CT-CMP-02 placement reporting, CT-CMP-03 unsigned artifact rejection |

---

## 25.3 Messaging Contracts

### 25.3.1 Event Stream

```
interface EventStream {
  publish(ctx, stream, partition_key, event_bytes, headers) → offset      -- idempotent by event_id
  subscribe(ctx, stream, consumer_group, from ∈ {EARLIEST, LATEST, OFFSET, TIME}) → iterator
  ack(ctx, consumer_group, offset)
  createStream(ctx, stream, {partitions, retention, compaction: bool, priority_lane})
}
```

| Guarantee | Requirement |
|---|---|
| Delivery | At-least-once |
| Ordering | Total order within partition |
| Durability | Replicated before ack (configurable min in-sync replicas ≥ 2) |
| Priority | P0 lane with independent capacity & latency SLO (p99 ≤ 1 s end-to-end in region) |
| Residency | Streams pinned to sovereign domain |
| Replay | From offset/time within retention |
| Conformance | CT-MSG-01 ordering per partition under failover, CT-MSG-02 no-loss after ack, CT-MSG-03 P0 isolation under load |

### 25.3.2 Queue (work distribution)

`enqueue(ctx, queue, message, delay?, dedup_id)`, `lease(ctx, queue, visibility_timeout)`, `complete`, `abandon`, dead-letter. At-least-once; dedup window.

### 25.3.3 Edge Sync Channel

`pushDelta(target_group, delta, seq)`, `pullDelta(device, since_seq)`, `uploadEvidence(device, chain_segment)` — tolerant of intermittent connectivity, resumable, signed payloads, monotonic sequences.

---

## 25.4 Search Contracts

```
interface SearchIndex {
  index(ctx, collection, doc_id, document, classification, purposes[])
  delete(ctx, collection, doc_id)
  search(ctx, collection, query{text?, filters, sort, facets}, purpose, page) → results
  suggest(ctx, collection, prefix, purpose)
}
```
Requirements: purpose-aware filtering (documents tagged with allowed purposes; queries must declare purpose); tenant isolation; multi-script & transliteration-aware analyzers (via LNG adapters); erasure propagation ≤ declared SLA; no indexing of secrets; blind-indexed identifiers for exact-match on protected fields. Conformance: CT-SRCH-01 purpose filter enforcement, CT-SRCH-02 erasure propagation, CT-SRCH-03 cross-script matching corpus.

---

## 25.5 Graph Contracts

```
interface GraphStore {
  upsertNode(ctx, node) ; upsertEdge(ctx, edge) → consistency_token
  removeEdge(ctx, edge_id, valid_until) → consistency_token
  check(ctx, from, edge_type_expr, to, max_depth, as_of | consistency_token) → {result, token}
  expand(ctx, from, edge_type_expr, direction, max_depth, page) → [nodes]
  lookupSubjects(ctx, to, edge_type_expr, max_depth, page) → [nodes]
  traverseAnalytics(ctx, query_spec) → job_ref        -- unbounded, async, snapshot-based
}
```

| Guarantee | Requirement |
|---|---|
| Consistency | Causal consistency with tokens: a check with token T observes all writes ≤ T |
| Bounds | Enforced max depth & fan-out for `check`/`expand`; returns UNKNOWN when exceeded |
| Temporal | as-of evaluation on valid time |
| Latency | `check` p99 ≤ 5 ms in-region for depth ≤ 3 cached paths |
| Negative edges | Supported and evaluated first |
| Conformance | CT-GRF-01 new-enemy scenario, CT-GRF-02 bounds, CT-GRF-03 temporal correctness |

---

## 25.6 Workflow Contracts

```
interface WorkflowEngine {
  register(definition_version) → ok
  start(ctx, definition_ref, instance_id, input) → instance_ref          -- idempotent by instance_id
  signal(ctx, instance_ref, signal_name, payload)
  query(ctx, instance_ref) → state
  cancel(ctx, instance_ref, reason)                                       -- triggers compensations
  // worker side
  pollTask(ctx, task_queue) → task ; completeTask(task, result) ; failTask(task, error, retryable)
  // timers & human tasks are first-class
}
```
Guarantees: durable execution (state survives process/zone failure), deterministic replay of workflow logic, exactly-once *state transition* semantics for workflow history (activities at-least-once with idempotency keys), versioning with instance pinning, timers accurate to ±1 s, visibility for operations. Conformance: CT-WFL-01 crash/resume, CT-WFL-02 compensation ordering, CT-WFL-03 version pinning.

---

## 25.7 Security Contracts

### 25.7.1 Key Management & Crypto

```
interface KeyManager {
  generate(ctx, algorithm_id, purpose[], protection_class, key_domain, exportable=false) → key_ref
  import(ctx, wrapped_key, wrapping_key_ref, metadata) → key_ref          -- governed
  sign(ctx, key_ref, data | digest) → Signature
  verify(ctx, key_ref | public_material, data, Signature) → bool
  encrypt / decrypt (AEAD) ; wrap / unwrap ; deriveKey ; kemEncapsulate / kemDecapsulate
  rotate(ctx, key_ref) → new_key_ref ; setState(ctx, key_ref, state) ; destroy(ctx, key_ref)
  thresholdSign(ctx, key_set_ref, data, participants) → Signature          -- k-of-n
  getPublic(ctx, key_ref) ; attestKey(ctx, key_ref) → key attestation (protection proof)
}
```

| Requirement | Detail |
|---|---|
| Protection classes | SOFTWARE, PROTECTED_MODULE, SECURE_ELEMENT, TEE, MPC_SHARDED — provider declares supported classes with certifications |
| Algorithm agility | Algorithms selected by `algorithm_id` from Algorithm Registry; provider declares supported ids; unsupported ⇒ explicit error |
| Non-exportability | Keys marked non-exportable never leave protection boundary in plaintext |
| Key sovereignty | Key domains pinned to sovereign domains; external/tenant-held key managers supported via same contract (BYOK/HYOK adapters) |
| Audit | Every key operation produces audit record (aggregated for high-volume data-plane ops) |
| Conformance | CT-KMS-01 algorithm test vectors, CT-KMS-02 non-exportability probe, CT-KMS-03 threshold signing, CT-KMS-04 state enforcement (deactivated keys can't sign) |

### 25.7.2 Secret Store

`put(ctx, path, secret, policy)`, `get(ctx, path) → lease`, `rotate(ctx, path, rotator_ref)`, `issueDynamic(ctx, backend_ref, role) → lease`, `revokeLease`. Access only by attested workload identity; all reads audited.

### 25.7.3 Trusted Time

`now(ctx) → {timestamp, uncertainty_bound, source}`, `hlc(ctx) → HLC`, `timestampToken(ctx, digest) → signed time token`. Requirements: bounded uncertainty (declared; e.g., ≤ 10 ms in cloud, ≤ 1 s edge), signed time tokens for evidence seals, monotonicity.

### 25.7.4 Randomness

`random(ctx, n_bytes)` from a cryptographically secure source with health tests; edge devices use secure element sources.

### 25.7.5 Attestation Verification Support

`verifyPlatformEvidence(ctx, evidence, policy_ref) → appraisal` — pluggable verifiers for different hardware/TEE families behind one contract.

---

## 25.8 Additional Contracts

| Contract | Operations | Key Guarantees |
|---|---|---|
| **Notification Channel** | `send(ctx, channel, endpoint_ref, rendered_message, priority) → delivery_ref`, `status(delivery_ref)` | Delivery receipts; no message content retention beyond policy |
| **Model Serving** | `infer(ctx, model_ref@version, features) → {output, attributions?}`, `describe(model_ref)` | Version pinning; deterministic for same inputs (or declared stochasticity disallowed for decision use); latency class |
| **External Verification Adapter** | `verify(ctx, request) → result+evidence` (documents, registries, screening, airspace) | Signed responses where available; timeouts; provenance tagging |
| **Observability Export** | `emitMetric`, `emitLog`, `emitSpan` | Non-blocking; PII-scrubbed by schema annotation |
| **Configuration Store** | `get(scope, key) → value@version`, `watch` | Versioned, signed configuration; rollback |

---

## 25.9 Provider Admission

1. Provider declares contract version, capability flags, supported regions/sovereign placements, certifications.
2. Conformance suite executed in a qualification environment; results signed and registered in `RGY-PROTO` (category INFRASTRUCTURE).
3. Security review (data handling, isolation, operator access).
4. **Neutrality rule:** every contract MUST have ≥ 2 qualified providers of different origin before a deployment profile may depend on it in production, and the platform MUST be able to migrate between them (export/import procedures tested annually) — AC-09.

## 25.10 Reference Providers and Conformance Suites

The contracts in this section exist as executable interfaces in `contracts/infrastructure/ucp_contracts.py`. The conformance suites in `conformance/infrastructure/suites.py` use providers only through those interfaces.

| Contract | Suite tests | Memory provider | SQLite provider |
|---|---|---|---|
| Aggregate Store (§25.1.1) | CT-AGG-01, 01b, 02, 03, 04, 05 | Pass | Pass |
| Ledger Store (§25.1.2) | CT-LED-01 … 06 | Pass | Pass |
| Event Stream (§25.3.1) | CT-MSG-01 … 05 | Pass | Pass |
| Search Index (§25.4) | CT-SRCH-01 … 04 | Pass | — |
| Graph Store (§25.5) | CT-GRF-01 … 05 | Pass | — |
| Workflow Engine (§25.6) | CT-WFL-01 … 05 | Pass | — |
| Key Manager (§25.7.1) | CT-KMS-01 … 06 | Pass | — |
| Compute Runtime (§25.2) | CT-CMP-01 … 04 | Pass | — |

**Providers.** `adapters/infrastructure/memory` implements all eight contracts in process memory. `adapters/infrastructure/sqlite` is an independently written second implementation of three contracts on an embedded SQL database; it gets atomicity from database transactions instead of in-process staging, so it exercises the same suites through different mechanisms. Cryptography for the reference providers uses pure-Python Ed25519 (RFC 8032) and ChaCha20-Poly1305 (RFC 8439) in `kernel/ucp_kernel/crypto`, both verified against the RFC test vectors.

**What this proves and what it does not.** The suites are runnable, pass on two implementations of three contracts, and detect defects: 21 planted provider defects (non-atomic outbox, missing tenant key, missing version check, ignored retention lock, unreplicated writes, missing redelivery, ignored purpose filter, ignored consistency token, wrong compensation order, unpinned versions, exportable keys, unsigned artifacts, unenforced placement and others) were each caught. The reference providers are not production providers: they are single-process, not constant-time, and offer only the SOFTWARE protection class. The §25.9 admission rule (two qualified providers of different origin per contract) is met only when real infrastructure providers pass these suites.
