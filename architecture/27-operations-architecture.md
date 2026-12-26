# SECTION 27 — OPERATIONS ARCHITECTURE

> Operating a trust platform means the decision plane must never be the outage, revocations must always propagate, evidence must never be lost, and operators must never hold standing power over tenant data.

---

## 27.1 High Availability

### 27.1.1 Availability Targets

| Plane / Service | Target | Error Budget (30 days) | Strategy |
|---|---|---|---|
| Decision plane (PDP, graph check, status) | 99.999% | ~26 s | Active-active multi-zone & multi-region within sovereign domain; edge fallback; cached bundles |
| Authentication (login, token issuance) | 99.99% | ~4.3 min | Active-active; session continuation with cached validation |
| Evidence ingestion | 99.99% with zero loss | ~4.3 min of delayed ingestion; 0 loss | Durable outbox buffering at producers; replicated ledger |
| Revocation propagation (P0) | 99.99% within 5 s | — | Dedicated lane; push + pull |
| Domain write APIs (admin, registration) | 99.95% | ~22 min | Multi-zone; regional failover |
| Analytics, reporting | 99.5% | ~3.6 h | Best effort |

### 27.1.2 HA Patterns

| Pattern | Application |
|---|---|
| Stateless horizontal scaling | GW, PDP, RSK, TOOLGW |
| Partitioned stateful with replicas | TRS, GRAPH, EVD, domain stores |
| Static stability | PDPs keep serving last-known-good bundles & caches if control plane fails |
| Bulkheads | Per-tenant quotas; per-cell isolation; P0 lane separation |
| Load shedding | Priority-based: P0 (safety/revocation) > decisions > authentication > writes > analytics |
| Graceful degradation | Risk engine → rule-only mode; trust → cached levels with conservative expiry; external verifiers → queue & DEFER |
| Health-mediated routing | Remove unhealthy zones/cells within 10 s |

### 27.1.3 Consistency Classes

| Class | Objects | Write Consistency | Cross-Region |
|---|---|---|---|
| C1 Critical-security | Revocations, suspensions, key states, emergency modes | Linearizable in home region; synchronous replication to ≥ 2 regions in domain before ack | RPO 0 |
| C2 Governance | Grants, roles, policies, consent | Linearizable per aggregate; synchronous zone, async region (< 1 s) | RPO ≤ 1 s |
| C3 Identity | Principals, identifiers, attributes | Linearizable per aggregate; async region | RPO ≤ 5 s |
| C4 Evidence | Ledger | Durable in ≥ 3 replicas in domain before producer outbox clears | RPO 0 (buffered) |
| C5 Derived | Trust state, projections, caches | Rebuildable | RPO not applicable (recompute) |

## 27.2 Disaster Recovery

| Scenario | RTO | RPO | Procedure |
|---|---|---|---|
| Zone loss | 0 (automatic) | 0 | Automatic failover |
| Region loss (within sovereign domain having ≥ 2 regions) | ≤ 5 min (decision plane: 0) | C1: 0, C2: ≤ 1 s, C3: ≤ 5 s | Promote replicas; re-home aggregates; DNS/routing update; edge continues |
| Single-region sovereign domain loss | ≤ 4 h | ≤ 15 min | Restore in pre-approved in-domain DR site (cold/warm standby); edge sites continue on bundles |
| Cell corruption (software defect) | ≤ 1 h | Point-in-time before corruption | Halt writes; restore from point-in-time + replay outbox/events; reconcile with evidence |
| Provider loss (cloud/vendor) | ≤ 24 h | ≤ 15 min | Activate alternate provider cells (AC-09); migrate tenants via export/import |
| Key compromise (intermediate CA / signing key) | ≤ 1 h containment | — | Revoke; issue new keys; re-sign bundles; rotate tenant tokens; incident playbook |
| Root key compromise (Z0) | Hours–days | — | Constitutional emergency: pre-staged successor roots (cross-signed in advance, held offline) activated by quorum ceremony |
| Evidence integrity violation | Immediate detection | 0 | Freeze affected segment; forensic comparison against replicas & external anchors; restore from intact replica |

DR testing: zone failover monthly (automated game days), region failover quarterly, full sovereign DR annually, provider-migration drill annually, root-succession tabletop annually.

## 27.3 Backup

| Data | Method | Frequency | Retention | Protection |
|---|---|---|---|---|
| Aggregate stores | Continuous log shipping + snapshots | Continuous / daily | 35 days PITR; monthly 1 year | Encrypted with backup keys distinct from production keys; in-domain; immutable (WORM) copies |
| Evidence ledger | Replica + WORM archive copies | Continuous | Per evidence retention | Immutable; independent operator for archive |
| Registries & policies | Versioned exports (signed) | On change | Indefinite | Signed; multiple domains (meta-registries only) |
| Keys | Protected-module backup per vendor-neutral key backup procedure; Z0 keys via ceremony shards | On generation | Key life + retention | Quorum-protected; geographically split custodians |
| Configuration | Version-controlled, signed | On change | Indefinite | — |
| Workflow state | Engine snapshots | Continuous | 35 days | Encrypted |

Crypto-shredding interplay: erasure destroys subject keys; backups containing that subject's encrypted data become unreadable for that subject without restoring the key (keys are not backed up after destruction) — erasure propagates to backups by design.

## 27.4 Restore

1. **Declare** restore (incident commander, two-person authorization).
2. **Isolate** target (read-only mode; PEPs remain on bundles).
3. **Restore** to point-in-time into a quarantined environment.
4. **Verify**: schema validity; aggregate invariants; evidence reconciliation (every aggregate version must have matching evidence; differences enumerated).
5. **Replay** outbox/events after restore point (idempotent).
6. **Reconcile** revocations: re-publish all C1 states issued after restore point (from evidence) — revocations are never lost by a restore.
7. **Promote** to service; post-restore audit report (evidence).

Restore tests: monthly automated restore of sampled cells with invariant verification; results are compliance evidence (CCS-26).

## 27.5 Monitoring

| Layer | Monitored | Examples |
|---|---|---|
| User experience | Synthetic journeys per region & tenant tier | Login, registration, decision API, door unlock simulator, agent tool call |
| SLOs | Availability, latency, correctness | PDP p99, revocation propagation p99, evidence lag |
| Correctness | Determinism & integrity | Replay sampling (decisions reproduce), evidence chain verification, shadow-policy divergence |
| Security | Threat detections (§19.10) | Admin anomalies, token replay, partner anomalies |
| Edge | Sync freshness, offline durations, tamper events | Controllers out of sync > threshold |
| Business/ecosystem | Approval rates, step-up rates, abandonment, fraud loss | Risk model health |
| Compliance | Control test results | Posture changes |
| Capacity | Utilization & headroom | Per DU, per cell |

## 27.6 SRE Model

| Practice | Design |
|---|---|
| SLOs & error budgets | Per service & plane (§27.1); budget burn alerts (fast & slow burn) |
| Release gating | Error-budget-based freeze; progressive delivery with automatic rollback |
| Toil budget | ≤ 30% of SRE time; automation backlog prioritized |
| Zero standing privilege | SREs have no default production access; JIT via PAM with ticket linkage; tenant-data access impossible without break-glass + tenant notification (where contractually required) |
| Separation | Security analytics & evidence operations are separate teams from platform SRE (LAW 10) |
| Runbooks | Every alert links to a runbook; runbooks executable (automation-first) and evidence-producing |
| Game days | Monthly chaos experiments: zone loss, PDP partition, P0 lane saturation, edge disconnect, clock skew, provider API failures |
| Postmortems | Blameless; action items tracked; recurrence analysis |

## 27.7 Capacity Management

### 27.7.1 Demand Model (global envelope, AC-04)

| Driver | Planning Value | Notes |
|---|---|---|
| Principals | 10¹⁰ | Humans (≈10⁹–5×10⁹ accounts incl. CIAM), devices, workloads, agents |
| Relationships | 10¹² edges | Device graphs & households dominate |
| Decisions | 10⁷/s global peak | ≈ 0.5–2×10⁶/s per large region |
| Events | 10⁶/s per region | Signals dominate |
| Evidence | ~10⁶ records/s per region (full + digests) | Sampling policies critical |
| Edge sites | 10⁷ | Controllers & gateways |
| Agent tool calls | Planning: grows fastest; 10⁶/s global by W4 | Each requires online decision at L3+ |

### 27.7.2 Capacity Practices

- Per-DU capacity models (requests/s per instance at SLO) measured in load tests each release.
- Headroom: decision plane ≥ 2× peak per region (to absorb region failover); other planes ≥ 1.5×.
- Forecasting monthly; cell split triggers at 60% sustained utilization.
- PQ migration capacity impact assessed (signature/verification cost and sizes) before algorithm transitions.
- Tenant quotas prevent single-tenant exhaustion (AC-08).

## 27.8 Incident Response

### 27.8.1 Severity Levels

| Sev | Definition | Response |
|---|---|---|
| SEV1 | Safety impact (physical/autonomy), platform-wide decision outage, confirmed key compromise, evidence integrity violation, cross-tenant data exposure | Page immediately; incident commander; executive & security leadership; regulatory clock assessment |
| SEV2 | Regional outage, degraded revocation propagation, partner compromise, large-scale ATO campaign | Page; IC; security involvement |
| SEV3 | Single tenant/feature impact, elevated error rates | On-call during business priority |
| SEV4 | Minor, no customer impact | Ticket |

### 27.8.2 Incident Lifecycle

```
Detect → Triage (sev, scope, safety?) → Contain (automated playbooks) → Eradicate → Recover
  → Notify (tenants, regulators, data subjects per JUR deadlines via WF-CMP-BREACH)
  → Postmortem → Corrective actions → Evidence package
```

### 27.8.3 Containment Playbooks (automated, governed)

| Playbook | Actions |
|---|---|
| PB-ATO-WAVE | Raise risk weights for affected segment; force step-up; block IP/ASN clusters; notify affected users |
| PB-PARTNER-COMPROMISE | Partner kill-switch (reject assertions); revoke sessions from partner; notify |
| PB-KEY-COMPROMISE | Revoke key/cert; activate successor; re-sign bundles; revoke derived tokens |
| PB-TENANT-ISOLATION | Move tenant to quarantine mode; freeze admin changes; preserve evidence |
| PB-DEVICE-FLEET | Quarantine affected models/firmware; halt OTA; revoke operational credentials |
| PB-AGENT-ROGUE | Restrict/kill instances of affected class; revoke tool grants; notify principals |
| PB-PHYSICAL | Elevate threat level; revoke keys; dispatch security |
| PB-EVIDENCE-INTEGRITY | Freeze segment; forensic capture; compare replicas & anchors |

Every playbook execution is authorized (DEC), evidenced, and reversible where safe.

### 27.8.4 Communication

Status pages per sovereign domain; tenant notifications via admin channels and webhooks; regulator notifications prepared by compliance with legal approval; data-subject notifications localized.
