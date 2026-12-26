# SECTION 26 — DEPLOYMENT ARCHITECTURE

> One codebase, six deployment patterns. Every pattern uses the same contracts (§25) and deployment units (§24.8); patterns differ in placement, connectivity, operator, and key custody.

---

## 26.0 Deployment Building Blocks

| Block | Definition |
|---|---|
| **Cell** | Self-contained deployment of all DUs for a set of tenants in one sovereign domain and one region; failure-isolated; the unit of blast radius |
| **Region** | Geographic location with ≥ 3 failure zones (or equivalent independent failure domains) |
| **Sovereign Domain** | Set of regions/locations permitted for a jurisdictional boundary (§06.6.6) |
| **Global Control Services** | Minimal, non-personal-data services: meta-registries (types, schemas, algorithms, jurisdictions), cell directory, bundle templates, software distribution |
| **Edge Site** | Site controllers/gateways running edge runtime |
| **Embedded** | Devices running edge-lite runtime |

### 26.0.1 Tenant Isolation Tiers

| Tier | Isolation | Use |
|---|---|---|
| I1 Pooled | Shared cell; logical isolation; tenant keys | SMB, consumer apps |
| I2 Pooled+ | Shared cell; dedicated PDP & stream partitions; tenant keys | Mid-market |
| I3 Dedicated Cell | Dedicated cell in shared region | Large enterprise, regulated |
| I4 Dedicated Infrastructure | Dedicated hardware/accounts; tenant-held keys | Banks, healthcare, government |
| I5 Sovereign / Air-gapped | Separate operator, separate supply chain, no external connectivity | Defense, critical national infrastructure |

### 26.0.2 Global Routing

```
Client ─► Global Edge (anycast/geo DNS-equivalent, no personal data processing)
            │ resolves tenant → home cell (cell directory)
            ▼
        Home Cell (sovereign) ─► processes request
Cross-cell requests (federation, cross-sovereign) only via Federation APIs under transfer mechanisms.
```

---

## 26.1 Cloud (Multi-Region Public Cloud)

```
┌──────────────────────────── Sovereign Domain: EU ─────────────────────────────┐
│  Region EU-A                                    Region EU-B                    │
│  ┌──────────── Cell eu-a-01 ────────────┐       ┌──────────── Cell eu-b-01 ──┐ │
│  │ GW · PDP · TRS · RSK · GRAPH · domain│◄─────►│ (active-active decision &  │ │
│  │ services · EVD · WFL · CKM · STREAM  │ repl  │  domain replicas)          │ │
│  │ zones z1/z2/z3                        │       │                            │ │
│  └──────────────────────────────────────┘       └────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────── Sovereign Domain: IN ───────────────┐  ┌── Domain: US ──┐
│  Cells in-a-01, in-b-01 (same pattern)                       │  │  …             │
└──────────────────────────────────────────────────────────────┘  └────────────────┘
Global Control Services (no PII): registries, cell directory, artifact distribution
```

| Aspect | Design |
|---|---|
| Decision plane | Active-active across regions within sovereign domain |
| Domain writes | Per-aggregate home region (leader) with synchronous zone replication and asynchronous (or synchronous for critical classes) cross-region replication within the sovereign domain |
| Multi-cloud | Cells may run on different cloud providers; the same sovereign domain can span providers for AC-09 |
| Keys | Per-sovereign key domains in protected modules; tenant-held options |
| Scaling | Add cells for tenant growth; split cells by tenant migration (governed) |

## 26.2 Hybrid

```
  Customer Data Center / Private Cloud                     Platform Cloud Cell (tenant home or support)
  ┌───────────────────────────────────────┐   secure    ┌────────────────────────────────────┐
  │ Local PDP fleet + edge controllers     │◄──────────►│ Domain services (IDN, AUT, POL, …)  │
  │ Local PEPs (apps, data, doors)          │  sync      │ Trust/Risk, Governance, Evidence    │
  │ Local evidence buffer / ledger replica  │            │                                    │
  │ Optional: local IDN read replica        │            │                                    │
  └───────────────────────────────────────┘            └────────────────────────────────────┘
```

| Pattern | Description |
|---|---|
| H1 Local decisions | PDPs on-premises consume signed bundles; low-latency & resilient to WAN loss |
| H2 Local data plane, cloud control plane | Domain state in cloud; sensitive resource attributes stay on-prem via local PIP |
| H3 Cloud data plane, on-prem keys | Tenant KEKs in on-prem key manager via KeyManager contract adapter (HYOK) |
| H4 Split by domain | e.g., PAC + DEV on-prem; IDN + GOV in cloud |

Connectivity loss behavior: local PDPs operate on bundles up to `max_bundle_staleness`; evidence buffered; administrative changes queue in cloud until reconnection.

## 26.3 On-Premises

- Packaging profile P-ENTERPRISE (grouped DUs) or P-HYPERSCALE for very large organizations.
- Customer operates infrastructure providing all §25 contracts (qualified providers).
- Platform software delivered as signed artifacts with provenance; updates via controlled release channel.
- Customer holds all keys; platform vendor has no access by default; support via customer-mediated break-glass sessions (recorded, time-boxed).
- Meta-registries synchronized from the global registry via signed snapshots (manual or scheduled import).

## 26.4 Air-Gapped

```
 ┌───────────────────── Air-Gapped Enclave ─────────────────────┐
 │  Full platform (P-ENTERPRISE or P-SITE)                       │
 │  Local root of authority & CA hierarchy (own Z0 ceremony)     │
 │  Local registries (imported snapshots)                        │
 │  Local evidence ledger with local sealing                     │
 └──────────────▲───────────────────────────────▲────────────────┘
                │ one-way import (data diode/      │ controlled export (evidence digests,
                │ media transfer): software,       │ seal roots, reports) through
                │ registry snapshots, threat intel │ cross-domain review
        ┌───────┴──────────┐                ┌──────┴────────────┐
        │ Import Station   │                │ Export Station     │
        │ verify signatures│                │ human review, SoD  │
        └──────────────────┘                └────────────────────┘
```

| Concern | Design |
|---|---|
| Updates | Signed bundles transferred via media; signature + provenance verified at import station; two-person rule |
| Time | Local trusted time sources; drift monitoring |
| Crypto | Local algorithm registry snapshot; PQ readiness via imported updates |
| Trust & risk models | Imported as signed model packages; local recalibration allowed with local governance |
| External verification | Unavailable → proofing via in-person/local authoritative sources; screening lists imported periodically |
| Evidence anchoring | Local anchoring; optional export of seal roots for external notarization |
| Federation | Cross-domain trust via offline-exchanged trust lists/certificates |

## 26.5 Sovereign Cloud

Sovereign cloud = cloud deployment where **operations, keys, and data** are under the control of entities subject to a given jurisdiction.

| Control | Requirement |
|---|---|
| Operator sovereignty | Only operators on the Sovereign Operator Roster (citizenship/residency/clearance per jurisdiction) can hold operational roles; enforced by PAM policies |
| Key sovereignty | Key domain roots held in-jurisdiction (tenant/sovereign-held); platform vendor cannot decrypt |
| Data sovereignty | All storage/processing within domain; residency checks continuously verified (FF-RESIDENCY) |
| Supply chain | Artifacts built or verified (reproducible builds) by in-jurisdiction entity |
| Telemetry | Operational telemetry stays in-domain; only anonymized/aggregated health signals may leave, if permitted |
| Support | Vendor support via sovereign partner; no direct vendor access |
| Legal | Jurisdictional legal-process handling via Statutory Authority workflow; foreign requests rejected unless via recognized mutual legal assistance processes recorded in JUR |

## 26.6 Edge

### 26.6.1 Edge Tiers

```
 Tier E0  Regional cloud cell (online PDP)
    │
 Tier E1  Site/fleet edge (site controller, building gateway, depot server, vehicle head unit)
    │         edge PDP full; local evidence ledger; local status cache; local graph subset
    │
 Tier E2  Device edge (door controller, smart lock, robot controller, drone flight controller, IoT gateway)
    │         edge PDP-lite (compiled subset); key lists; evidence chain in secure storage
    │
 Tier E3  Constrained device (sensor, tag) — no decisions; authenticated via E2 gateway
```

### 26.6.2 Edge Synchronization

| Data | Direction | Mechanism | Freshness |
|---|---|---|---|
| Policy bundles | Down | Signed, sequenced deltas | On change; heartbeat validation |
| Status/revocation | Down | Deltas (P0 for revocations) | ≤ 5 s online; bounded offline |
| Key lists | Down | Deltas scoped to site/device | On change |
| Trust predicates | Down | Precomputed predicates per subject relevant to site (e.g., `trust ≥ T3 for PHYSICAL_ENTRY_L3`) with expiry | Per signal change |
| Evidence | Up | Chained segments; resumable upload; gap detection | Continuous; on reconnect |
| Telemetry | Up | Aggregated; signed | Continuous |

### 26.6.3 Edge Security

Secure boot & attestation of edge runtime; bundle verification with anti-rollback; tamper detection (local alarm + evidence); local admin disabled by default (remote, authorized commands only); safe/egress-only mode when staleness exceeds bound.

---

## 26.7 Deployment Pattern Selection Matrix

| Requirement | Cloud | Hybrid | On-Prem | Air-Gapped | Sovereign | Edge |
|---|---|---|---|---|---|---|
| Hyperscale CIAM | ●●● | ●● | ● | — | ●● | — |
| Workforce enterprise | ●●● | ●●● | ●● | ● | ●● | ● |
| Regulated finance/health | ●● (I3–I4) | ●●● | ●● | ● | ●●● | ● |
| Government / defense | ● | ●● | ●● | ●●● | ●●● | ●● |
| Physical access | ● (control) | ●●● | ●● | ●● | ●● | ●●● (enforcement) |
| Vehicles / robots / drones | ● (control) | ●● | ● | ● | ● | ●●● |
| AI agents | ●●● | ●● | ●● | ● | ●● | ● |

## 26.8 Release & Upgrade Across Patterns

- Same signed artifacts for all patterns; patterns differ in delivery channel.
- Cells upgraded progressively (canary cell → wave → all) with automatic halt on SLO burn.
- Schema migrations are expand/contract (backward-compatible) to allow mixed-version operation during rollout.
- Edge runtimes support N−2 bundle format versions; control plane supports N−2 edge runtime versions.
