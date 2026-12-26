# SECTION 22 — DEVICE & IoT ARCHITECTURE

> Devices are both **Principals** (they act: report telemetry, unlock doors, call APIs) and **Resources** (they are configured, updated, commanded). The architecture separates immutable **birth identity** from rotatable **operational identity**, grounds device trust in **hardware-rooted attestation**, and governs firmware change as a high-risk authorization.

---

## 22.1 Thing Identity

A **Thing** (§02.11) is anything identifiable that may not compute: a door, a pallet, a parcel, a container, a meter, a room.

| Aspect | Design |
|---|---|
| Identity | UID in Resource Registry (`RES.PHY.*`) with external identifiers (asset tag, RFID/EPC-like codes, barcode values, serial) |
| Representation | Optional `REPRESENTED_BY` edge to a Device (e.g., a smart tag) and `TWIN_OF` edge to a Digital Twin |
| Authority | Owner/custodian relationships (`OWNS`, `CUSTODIAN_OF`) — chain of custody for logistics |
| Trust | Things inherit evidence trust from the devices that observe them (sensor readings are signed by devices, not by things) |
| Lifecycle | Commission → in service → custody transfers → decommission |
| Constraint | A Thing cannot authenticate; claims about it are only as trustworthy as the observing device and its attestation |

## 22.2 Device Identity

### 22.2.1 Identity Layers

```
┌───────────────────────────────────────────────────────────────────────┐
│ Layer 4  Contextual / Pairwise identifiers  (per tenant or per RP)     │
├───────────────────────────────────────────────────────────────────────┤
│ Layer 3  Operational Identity  (tenant-issued cert/key; rotatable)     │
├───────────────────────────────────────────────────────────────────────┤
│ Layer 2  Platform UID  (urn:ucp:device:...) — stable within platform   │
├───────────────────────────────────────────────────────────────────────┤
│ Layer 1  Birth Identity (manufacturer-rooted, hardware-bound key,      │
│          endorsement certificate; immutable, never re-issued)          │
└───────────────────────────────────────────────────────────────────────┘
```

| Layer | Purpose | Rotation | Privacy |
|---|---|---|---|
| Birth | Prove genuine hardware of model M from manufacturer X | Never | Used only for enrollment & attestation; not exposed to relying parties (prevents cross-context tracking) |
| Platform UID | Registry anchor | Never | Internal |
| Operational | Day-to-day authentication to tenant services | 30 days–1 year (capability-dependent) | Tenant-scoped |
| Pairwise | Interaction with third parties | Per relationship | Unlinkable across RPs |

### 22.2.2 Device Classes & Capability Profiles

| Profile | Examples | Crypto | Attestation | Connectivity | Decision Capability |
|---|---|---|---|---|---|
| DP-A Rich | Laptops, phones, gateways, vehicles | Full, hardware-backed keys | Full platform attestation | Always/mostly online | Edge PDP |
| DP-B Embedded | Smart locks, controllers, cameras, appliances | Secure element | Firmware measurement attestation | Intermittent | Edge PDP-lite |
| DP-C Constrained | Sensors, tags, meters | Symmetric or lightweight asymmetric | Via gateway (delegated attestation) | Low-power, intermittent | None (gateway decides) |
| DP-D Safety-critical | Medical devices, robots, drones, industrial controllers | Secure element, certified modules | Attestation + safety certification | Varies | Mission-scoped authorization |

## 22.3 Device Trust

Device trust (§11 dimensions D-DIN, D-PRV, D-HIS) is computed from:

| Signal | Source | Weight Rationale |
|---|---|---|
| Hardware root verified (birth endorsement chains to a trust anchor) | ATT | Strong baseline; clone resistance |
| Boot/firmware measurement matches reference values | ATT | Integrity of running software |
| Firmware provenance (signed, SBOM, no known critical vulnerabilities) | IOT/ATT | Supply chain |
| Configuration compliance (encryption, screen lock, debug disabled) | Posture | Hygiene |
| Patch level & support status | DEV | Age of vulnerabilities |
| Behavioral consistency (traffic patterns, command patterns) | Analytics | Compromise detection |
| Location consistency (for fixed devices: moved unexpectedly ⇒ negative) | Telemetry | Theft/tamper |
| Tamper sensors | Device | Physical attack |
| Incident history | EVD | Reliability |

**Device Assurance Levels (DAL):**

| DAL | Criteria |
|---|---|
| DAL0 | Unknown device; no verifiable identity |
| DAL1 | Software-only identity (key in software) |
| DAL2 | Hardware-protected key, no attestation |
| DAL3 | Hardware-protected key + verified platform attestation |
| DAL4 | DAL3 + certified security module + continuous runtime attestation |

Policies reference DAL and fresh attestation (e.g., `attested("device_integrity", max_age=P1D) and device.dal >= DAL3`).

## 22.4 Device Authority

| Authority Type | Holder | Grants |
|---|---|---|
| Manufacturer authority | Manufacturer | Birth identity; firmware signing for its models (vendor key); safety recall authority (bounded) |
| Owner authority | Owner principal | Enrollment, configuration, sharing, transfer, decommission |
| Operator/custodian authority | Delegated by owner | Day-to-day operation, commands within scope |
| Tenant administrative authority | Tenant admins | Fleet policies, OTA approval |
| Device's own authority (as principal) | The device | Actions declared for its class (e.g., lock may report events, request bundles; gateway may attest children) |
| Regulatory authority | Jurisdictional regulator (via federation) | Recall, mandatory update, usage restriction (e.g., radio rules) |

Device-as-principal permissions are deliberately narrow and declared per Device Class in the Type Registry; a device can never obtain administrative authority over other devices except a gateway's bounded authority over its declared children.

**Command authorization:** every command to a device (`iot.command.*`) is a decision: `subject = commanding principal`, `action = device:<command>`, `resource = device`; safety-critical commands carry obligations (`REQUIRE_SECOND_PERSON`, `SAFETY_WINDOW`).

## 22.5 Device Lifecycle

See §07.17 (state machine) and §08.14 (lifecycle). Additional mechanics:

### 22.5.1 Supply-Chain Ownership Vouchers

```
Manufacturer ──voucher(sig_M)──► Distributor ──voucher(sig_D, prev)──► Reseller ──voucher(sig_R, prev)──► Owner
                                                                       │
Owner presents voucher chain to DEV.Claim ─────────────────────────────┘
DEV verifies: chain signatures, birth identity in manufacturer import, no conflicting claim, device not reported stolen
```

### 22.5.2 Zero-Touch Enrollment

Device boots → contacts rendezvous/enrollment endpoint (platform or configured) with birth credential → platform resolves owner via voucher/claim → issues bootstrap → attestation → operational credentials → configuration. No secrets typed by humans.

### 22.5.3 Ownership Transfer & Resale

Transfer initiates credential rotation, configuration reset, previous-owner data wipe (attested), and revocation of all keys/shares granted under the previous owner. A device reported stolen cannot be claimed (`LOST` / theft flag blocks claim) — anti-theft value.

### 22.5.4 Decommission

Wipe attestation (DP-A/B) or physical destruction evidence (custodian attestation + photo/serial evidence) → credentials revoked → birth identity marked RETIRED (never re-enrollable without manufacturer refurbishment process that issues a new endorsement record linked to the old).

## 22.6 Device Attestation

### 22.6.1 Roles (aligned with standard remote attestation role model)

| Role | Platform Component |
|---|---|
| Attester | Device (or gateway on behalf of constrained children) |
| Endorser | Manufacturer (endorsement certificates, reference values) |
| Reference Value Provider | Manufacturer / firmware publisher (signed measurements per firmware release) |
| Verifier | ATT domain |
| Relying Party | DEC (policies), DEV (state transitions), IOT (OTA gates) |

### 22.6.2 Attestation Flow

```
Verifier(ATT) ──nonce──► Attester(Device)
Attester: collects claims (boot measurements, firmware version digest, config, debug state, secure-element status)
          signs claims with attestation key (rooted in birth identity / endorsement)
Attester ──evidence──► Verifier
Verifier: validate signature chain → endorsement → trust anchor (manufacturer root in RGY-ANCHOR)
          compare measurements with Reference Value Set for (model, firmware release)
          check freshness (nonce), revocation status of endorsement
          appraise per AttestationPolicy → AttestationResult{status, claims_ok[], claims_failed[], DAL, expires_at}
Verifier ──result (signed)──► Relying Parties + TRS signal (D-DIN, D-PRV)
```

### 22.6.3 Attestation Policies

| Policy Element | Example |
|---|---|
| Required claims | secure boot enabled; debug disabled; firmware ∈ approved releases; secure element present |
| Freshness | DP-A: per session for high-risk; DP-B: daily; DP-D: per mission |
| Failure handling | QUARANTINED; revoke operational credentials if critical claims fail |
| Gateway delegation | Gateway attests itself (DAL ≥ 3) and vouches children with child measurements; child DAL ≤ gateway DAL |

## 22.7 OTA Governance

Firmware change is among the highest-risk actions in the platform: it changes what a trusted device *is*.

### 22.7.1 OTA Authorization Model

```
Action: iot:firmware.deploy    Resource: OTACampaign (target selector)
Required:
  - FirmwareRelease signed by vendor key (manufacturer authority) AND countersigned by tenant release key
    after tenant approval (dual-signature model)
  - Provenance attestation + SBOM present; vulnerability gate passed
  - Campaign approval by ≥ 2 approvers (SoD: neither is the release author)
  - min_rollback_version enforcement (anti-downgrade)
  - Safety window obligation for DP-D (vehicle parked, robot idle, drone landed, medical device not in therapy)
  - Staged rollout plan with health gates
```

### 22.7.2 Rollout Stages

| Stage | Population | Gate to Advance |
|---|---|---|
| Canary | ≤ 1% or named lab devices | 0 bricked; attestation of new firmware = 100%; error budget within limits; ≥ 24 h soak |
| Wave 1 | 5% | Failure rate < threshold; no P1 incidents |
| Wave 2 | 25% | Same + performance KPIs |
| Wave 3 | 100% | Same |
| Rollback | Any | Automatic on health-gate breach (where rollback permitted by min_rollback_version) |

### 22.7.3 Device-Side Enforcement

- Device verifies both signatures and version monotonicity before install.
- A/B partitions or equivalent for atomic update & recovery (where hardware allows).
- Post-update attestation required before device returns to ACTIVE.

### 22.7.4 Regulatory and Recall

Manufacturer safety recalls and regulator-mandated updates are modeled as **statutory/manufacturer authority grants** that can create campaigns for affected models, but still require tenant-side notification and, unless the jurisdiction mandates otherwise, tenant approval.

## 22.8 IoT Fleet Governance

| Function | Design |
|---|---|
| Fleets & groups | Static groups and dynamic groups (attribute predicates: model, firmware, location, posture) |
| Configuration profiles | Versioned desired state; drift detection; remediation commands |
| Telemetry trust | Signed telemetry; sequence numbers; clock validation; gateway aggregation signed by gateway |
| Command & control | Every command authorized; rate limits; dangerous commands need dual control |
| Data sovereignty | Device telemetry pinned to device's sovereign domain |
| Scale | Hierarchical fan-out of bundles/status via gateways and regional edge distribution |

## 22.9 Digital Twins

- Twin identity (`PRN.TWN`) bound to its physical counterpart by `TWIN_OF`, with authority ≤ the physical asset's authority (a twin cannot command what the asset owner could not).
- Twin state derived from signed telemetry; twin-originated commands are authorized against the physical asset as resource.
- Person twins are consent-gated (special category in many jurisdictions).

## 22.10 Device Interoperability

Onboarding, attestation, credential formats, and transport protocols are adapters in `RGY-PROTO` (categories DEVICE_ONBOARDING, MESSAGING, PHYSICAL_ACCESS). Canonical semantics (birth identity, vouchers, attestation evidence/results, operational credentials, bundles, signed telemetry) are fixed; adapters translate ecosystem-specific protocols (smart-home, industrial, automotive, medical) into them.
