# SECTION 19 — SECURITY ARCHITECTURE

> UCP-TRUST is itself the most valuable target in any ecosystem it serves: compromise of the trust platform is compromise of everything downstream. Security architecture therefore applies the platform's own Zero Trust principles to itself, with defense in depth, blast-radius containment, and crypto agility.

---

## 19.1 Zero Trust Architecture

### 19.1.1 Tenets Applied

| Tenet | Platform Realization |
|---|---|
| All data sources and computing services are resources | Every service, store, queue, key, device, agent is a registered Resource with policy. |
| All communication is secured regardless of network location | Mutual cryptographic authentication between all workloads; no trusted internal network. |
| Access is granted per session/request | Every request authorized by DEC (including platform-internal calls for privileged operations). |
| Access determined by dynamic policy | Trust + risk + posture + context in every decision. |
| Integrity and posture of assets are monitored | Attestation for workloads, devices, agents; continuous posture. |
| Authentication and authorization are dynamic and strictly enforced | Continuous session evaluation; short-lived credentials. |
| Collect as much information as possible to improve security posture | Telemetry (§28) and evidence (§06.9.4) feed analytics, within privacy constraints. |

### 19.1.2 Logical Zero Trust Architecture

```
                            ┌───────────────────────────────────────────────┐
                            │                CONTROL PLANE                  │
                            │  PDP fleet ◄── POL/AUT/ENT/RLN (PIPs)          │
                            │     ▲   ▲        TRS / RSK / ATT / CMP         │
                            │     │   └── Evidence ◄── all decisions         │
                            └─────┼─────────────────────────────────────────┘
                                  │ decisions (signed bundles, online checks)
  ┌──────────────┐   request   ┌──┴───────┐   allowed   ┌──────────────────────┐
  │   Subject    ├────────────►│   PEP    ├────────────►│  Resource (digital,  │
  │ (human/dev/  │◄── step-up ─┤ gateway/ │             │  physical, device,   │
  │  agent/wkld) │             │ sdk/lock │             │  agent tool)         │
  └──────┬───────┘             └──────────┘             └──────────────────────┘
         │ posture/attestation/behavior signals                   ▲
         └──────────────────────────► TRS/RSK ────────────────────┘ (continuous evaluation)
```

### 19.1.3 Platform Self-Protection Zones

| Zone | Contents | Access |
|---|---|---|
| Z0 — Root of Trust | Root keys (offline/quorum), constitutional signing keys, seal keys | Ceremony only; physical + multi-party |
| Z1 — Crypto Core | Key management service boundary, CA online issuers, token signers | Workload identities of CKM only; no human interactive access |
| Z2 — Decision Core | PDPs, trust/risk engines, policy bundles | Platform workloads; JIT break-glass for SRE |
| Z3 — Domain Services | IDN, AUT, ENT, … | Mutual auth; service-level authorization |
| Z4 — Data Stores | Per-domain stores (encrypted, tenant-keyed) | Owning service identity only |
| Z5 — Edge & Ingress | API gateways, federation endpoints, device gateways | Public-facing; WAF/bot defense; DoS protection |
| Z6 — Admin Plane | Admin consoles/APIs | AAL3 + compliant device + JIT + recorded |

### 19.1.4 Internal Authorization

Service-to-service calls carry: workload identity (attested), propagated **transaction context** (original subject, decision ref, purpose) as a signed, short-lived transaction token. Sensitive internal operations (key use, evidence read, cross-tenant operations) require decision checks against the propagated context — a compromised service cannot act outside the calling transaction's authority (**confused-deputy prevention**).

## 19.2 Threat Model

Methodology: asset-centric + attacker-centric, STRIDE per element, augmented with abuse cases for physical, autonomy and agent domains. Maintained as a living model per release; each threat → mitigations → tests (§29.4).

### 19.2.1 Assets (ranked)

| Rank | Asset | Impact of Compromise |
|---|---|---|
| A1 | Root of authority / CA / seal keys | Total platform forgery |
| A2 | Policy bundle signing keys & PAP | Arbitrary authorization |
| A3 | Token/assertion signing keys | Impersonation at scale |
| A4 | Authority graph & role data integrity | Privilege escalation |
| A5 | Authenticator verifier data | Account takeover |
| A6 | Evidence integrity | Undetectable abuse; legal invalidity |
| A7 | Personal & special-category data | Privacy harm; regulatory breach |
| A8 | Physical/autonomy authorization channels | Physical harm |
| A9 | Revocation/status distribution | Revoked access persists |
| A10 | Trust/risk models | Fraud enablement; discrimination |

### 19.2.2 Adversaries

| Actor | Capability | Motivation |
|---|---|---|
| Opportunistic attackers | Commodity tooling, credential stuffing, phishing kits | Financial |
| Organized fraud rings | Synthetic IDs, mule networks, device farms, deepfakes | Financial |
| Malicious insiders (tenant or platform) | Legitimate access, knowledge | Financial, revenge, coercion |
| Nation-state | Supply-chain, zero-days, long-term persistence, harvest-now-decrypt-later | Espionage, disruption |
| Compromised partner / IdP | Valid federation assertions | Lateral |
| Malicious / hijacked AI agents | Automated tool use, prompt injection, goal subversion | Varies |
| Physical intruders | Tailgating, cloning credentials, relay attacks | Theft, harm |
| Rogue device manufacturer / supply chain | Backdoored firmware, cloned birth identities | Persistence |

### 19.2.3 STRIDE Threat Catalog (excerpt of 120+ maintained threats)

| ID | Element | STRIDE | Threat | Mitigations |
|---|---|---|---|---|
| T-01 | Authentication | S | Phishing / AitM capturing credentials & session | Phishing-resistant authenticators (origin-bound); sender-constrained tokens; session binding; risk on new device |
| T-02 | Recovery | S | Account takeover via recovery (SIM swap, social engineering) | Recovery cool-down & notification; SIM-swap signal; re-proofing for high value; no SMS recovery for privileged |
| T-03 | Tokens | S/E | Token theft & replay | Short TTL; proof-of-possession binding; refresh rotation with replay detection (family revoke) |
| T-04 | Federation | S | Malicious/compromised IdP asserts arbitrary subjects | Per-partner FAL ceilings; subject namespace pinning; anomaly detection on assertion patterns; partner kill-switch |
| T-05 | PDP | T | Tampered policy bundle | Signed bundles; anti-rollback sequence; reproducible compilation; dual approval |
| T-06 | Authority graph | E | Insider grants self privileges | SoD; approval quorum; ceilings; grants to self prohibited; anomaly detection; evidence |
| T-07 | Evidence | T/R | Deletion/alteration to hide abuse | Hash chain; quorum-signed seals; external anchoring; WORM storage contract; separate operators |
| T-08 | Admin plane | E | Admin session hijack | AAL3; device posture; JIT; session recording; per-action step-up for critical ops |
| T-09 | Multi-tenancy | I | Cross-tenant data leakage | Tenant-scoped keys; tenant id in every query enforced at storage contract; isolation tests; cell architecture |
| T-10 | Directory | I | Account enumeration | Uniform responses; rate limits; risk scoring |
| T-11 | Decision API | D | DoS to force fail-open | Fail-closed defaults; edge caches; quotas; priority lanes; autoscaling |
| T-12 | Revocation | D/E | Blocking status distribution to keep revoked creds alive | Offline validity bounds; status freshness requirement; alarm on stale controllers |
| T-13 | Physical | S | NFC/BLE relay attack on digital key | Distance bounding (UWB ranging) where supported; short challenge windows; user verification for high-security zones |
| T-14 | Physical | S | Cloned legacy cards | Migration to cryptographic credentials; anomaly detection (impossible presence) |
| T-15 | Physical | E | Tailgating | Sensors; anti-passback; turnstiles in high zones; risk signal |
| T-16 | Device | S | Cloned device identity | Hardware-bound birth keys; attestation; duplicate-presence detection |
| T-17 | OTA | T | Malicious firmware push | Vendor + platform dual signatures; SoD approval; staged rollout; rollback protection |
| T-18 | Vehicle | E | Shared key escalated beyond constraints | Attenuation enforced in key format; vehicle-side constraint enforcement; telemetry checks |
| T-19 | Robot/Drone | T/D | Spoofed commands / GNSS spoofing | Authenticated command channel; mission tokens; sensor fusion & location attestation; safe-state on anomaly |
| T-20 | AI agent | E | Prompt injection causing unauthorized tool use | Tool gateway authorization independent of agent reasoning; mandate bounds; argument constraints; checkpoints on irreversible actions; injection classifiers as risk signal |
| T-21 | AI agent | S | Agent impersonation / model swap | Model binding digest attestation; state machine forces re-attestation on change |
| T-22 | AI agent | E | Sub-agent spawning to escape limits | Sub-mandate ⊆ remaining parent mandate; spawn is an authorized action; depth limits |
| T-23 | Trust model | T | Adversarial manipulation (vouching rings, slow-build trust) | Vouching budgets; sybil detection; upward-move rate limits; negativity amplifier |
| T-24 | Risk model | I | Model inversion revealing fraud rules | Requester-facing explanations minimal; rate-limited probing detection |
| T-25 | Consent | R | Disputed consent | Consent records with UI digest, template version, receipt, evidence |
| T-26 | Supply chain | T | Compromised dependency in platform build | SBOM; provenance attestations; reproducible builds; dependency pinning & review |
| T-27 | Crypto | I | Harvest-now-decrypt-later | Hybrid PQ key exchange for long-lived confidentiality; PQ signatures roadmap |
| T-28 | Insider (platform ops) | I | Operator reads tenant data | No standing access; tenant-held keys option; access via break-glass with tenant notification; sovereign operator rosters |
| T-29 | Deepfake | S | Synthetic face/voice defeating proofing | Presentation attack detection; injection attack detection (camera integrity); chip-read document; multi-signal |
| T-30 | Life safety | D | Attacker triggers lockdown/evacuation | Emergency authority restricted; dual control for all-clear; physical override panels; evidence & alerting |

## 19.3 Attack Surface Model

| Surface | Entry Points | Exposure | Primary Controls |
|---|---|---|---|
| Public authentication & registration | Login, registration, recovery, federation endpoints | Internet | Bot defense, rate limits, risk engine, phishing-resistant auth |
| Public APIs | Token, userinfo, status lists, VC verify | Internet | Sender-constrained tokens, quotas, schema validation |
| Decision API | PEP calls | Private/partner networks | PEP mutual auth, request signing, quotas |
| Admin APIs & consoles | Tenant/platform admin | Internet (restricted) | AAL3, device posture, JIT, IP/context policy, recording |
| Device gateways | Bootstrap, telemetry, bundle, OTA | Internet / private | Birth-credential mutual auth, attestation, per-device quotas |
| Edge PEPs (locks, vehicles, robots) | Physical proximity interfaces (NFC/BLE/UWB), local buses | Physical | Crypto challenge-response, tamper detection, secure elements |
| Agent tool gateway | Agent tool calls | Internet / private | Mandate-bound tokens, per-call decisions, argument validation |
| Federation partners | Assertions, signals, remote checks | Partner | Signed metadata, FAL ceilings, kill-switch |
| Event subscriptions / webhooks | Outbound | Internet | Signed deliveries, egress allow-lists, payload redaction |
| Operational access | SRE tooling | Private | Zero standing privilege, break-glass, session recording |
| Build & supply chain | Source, CI, artifact registry | Private | Signed commits, provenance, hermetic builds, two-person review |
| Data stores & backups | Storage contracts | Private | Encryption with tenant keys, access via service identity only, backup encryption with separate keys |

Attack surface governance: every new endpoint registers in the API registry with exposure class; exposure classes have mandatory control checklists verified in CI (§29).

## 19.4 Secrets Architecture

| Principle | Implementation |
|---|---|
| Eliminate secrets where possible | Workload identity via attestation; key-bound clients; no static API keys for new integrations |
| Never store secrets in code/config | Secrets fetched at runtime from Secret Store Contract with workload identity |
| Short-lived & dynamic | Dynamic credentials for databases/targets, leased with TTL |
| Brokered use | PAM injects credentials into sessions without revealing them to humans |
| Rotation | Automated rotation; after every human check-out; on personnel change |
| Envelope encryption | Secrets encrypted with data keys wrapped by key-domain KEKs |
| Detection | Secret scanning in repos, logs, tickets; leaked-secret auto-revocation |
| Separation | Secrets partitioned by tenant & sovereign domain; break-glass secrets sealed with quorum |

## 19.5 Key Architecture

### 19.5.1 Key Hierarchy

```
 Z0  Platform Root Keys (offline, quorum k-of-n, hybrid classical+PQ)
       ├── Constitutional Signing Key  (governance evidence, constitution)
       ├── Evidence Seal Root          → Regional Seal Keys (online, protected module, k-of-n threshold signing)
       ├── Platform Root CA            → Intermediate CAs (per sovereign domain, per purpose)
       │                                   ├── Workload CA (short-lived workload certs)
       │                                   ├── Device Operational CA
       │                                   ├── Agent Identity CA
       │                                   └── User Certificate CA
       ├── Policy Bundle Signing Root  → Per-region bundle signing keys
       └── Sovereign Key Domain Roots (one per sovereign domain; may be customer/sovereign-held)
              └── Tenant KEKs (per tenant; optionally tenant-held / external key manager adapter)
                    └── Data Encryption Keys (per object class / per subject for crypto-shredding)
                    └── Tenant Token Signing Keys (per tenant issuer)
```

### 19.5.2 Key Policies

| Key Class | Protection Minimum | Crypto-period (default) | Rotation | Custody |
|---|---|---|---|---|
| Platform roots | Offline protected module, quorum | 10–20 years | Ceremony; cross-signed successor | k-of-n custodians across jurisdictions |
| Intermediate CAs | Protected module | 3–5 years | Planned overlap | Platform security |
| Seal keys | Protected module, threshold | 1 year | Annual | Evidence operators (separate from SRE) |
| Bundle signing | Protected module | 1 year | Annual + on incident | Policy operations |
| Token signing (tenant) | Protected module | 90 days | Automatic with key-set overlap | Tenant/platform |
| Tenant KEK | Protected module or external tenant-held | 1–2 years | Re-wrap DEKs | Tenant (BYOK/HYOK options) |
| DEKs | Wrapped, in memory only when used | Per object policy | Re-encryption on schedule | Service |
| Subject shredding keys | Wrapped | Life of subject data | Destroyed on erasure | PRV |
| Device birth keys | Secure element, non-exportable | Device life | Never (identity) | Device |
| Device operational keys | Secure element where available | 30 days–1 year | Automatic | Device + CKM |
| Workload keys | In-memory / TEE | ≤ 24 h | Continuous | Workload |
| Agent identity keys | Protected module or TEE | ≤ 30 days | Automatic | Deployer runtime |
| Digital keys (holder) | Device secure element | Key validity | On re-issue | Holder device |

### 19.5.3 Key Ceremonies

Required for Z0 keys and intermediate CAs: scripted, witnessed, multi-jurisdiction custodians, tamper-evident media, recorded evidence (`crypto.ceremony.completed`), independent auditor attestation.

## 19.6 Certificate Architecture

| Aspect | Design |
|---|---|
| Hierarchy | Per-purpose intermediates; name constraints; path length constraints |
| Profiles | USER, DEVICE_BIRTH (imported, manufacturer-rooted), DEVICE_OPERATIONAL, WORKLOAD, AGENT, CODE_SIGNING, CA — each with algorithm, validity, extensions |
| Validity | Workload ≤ 24 h; agent ≤ 30 days; device operational ≤ 1 year (constrained: longer + revocation); user ≤ 1 year |
| Status | Short-lived certs rely on expiry; longer-lived via status lists / online status with stapling-equivalent |
| Transparency | Issuance logged to an append-only transparency log (internal, optionally public for public-facing certs) for detection of mis-issuance |
| Automation | Automated issuance/renewal protocols via adapters; renewal at 2/3 lifetime |
| Cross-certification | With external trust frameworks via bridge/trust-list mechanisms, scope-constrained |
| Agent certs | Bind agent instance UID, class, model digest, deployer; extensions carry autonomy ceiling |

## 19.7 Crypto Agility Architecture

### 19.7.1 Mechanisms

1. **Algorithm identifiers everywhere:** every `Digest`, `Signature`, `CryptoKey`, ciphertext header carries an algorithm id from the Algorithm Registry.
2. **Crypto Abstraction Layer:** services call `sign(key_ref, data)`, `verify(...)`, `encrypt(key_ref, ...)`, `kem_encapsulate(...)`; algorithm selection is by key metadata and policy, never hard-coded.
3. **Cryptographic inventory:** continuous inventory of keys, certs, protocols, stored ciphertexts by algorithm (from CKM + scanners + adapters).
4. **Policy-driven selection:** KEY_MANAGEMENT policies define permitted algorithms per context (sovereign domain, data class, device capability).
5. **Hybrid mode:** composite/hybrid signatures and key establishment (classical + post-quantum) supported as first-class algorithm entries.
6. **Migration campaigns** (`WF-CKM-PQ`): triggered by `crypto.algorithm.status_changed`; prioritize by data longevity and exposure.
7. **Negotiation with floors:** protocol adapters negotiate algorithms but never below policy floor; downgrade attempts are risk signals.
8. **Re-encryption & re-signing pipelines:** background re-encryption of long-lived data; evidence seals re-signed (countersigned) under new algorithms before old algorithms reach DEPRECATED (preserving the verifiability of historical evidence).

### 19.7.2 Algorithm Lifecycle

```
EXPERIMENTAL → APPROVED → LEGACY_ALLOWED (no new keys) → DEPRECATED (verify/decrypt only) → PROHIBITED
```
Security Review Board sets dates; emergency acceleration on credible cryptanalytic break.

## 19.8 Quantum Readiness

| Risk | Horizon | Measures |
|---|---|---|
| Harvest-now-decrypt-later of confidential data in transit | Now | Hybrid PQ key establishment on all platform channels carrying long-lived secrets/personal data, as soon as available in transport adapters |
| Long-lived signatures (roots, evidence, legal records) forgeable in future | Long-term | Hybrid signatures on roots, seals, governance evidence; periodic countersigning of seals with current algorithms; hash-based signatures considered for roots (stateful management via ceremony) |
| Device fleets with long lifetimes | Device life 10–20 yrs | Require crypto-agile firmware (algorithm update via OTA); secure elements with PQ capability for new models; gateway-mediated PQ for legacy |
| Credential formats | Medium | VC formats and certificate profiles with algorithm agility; dual-proof credentials during transition |
| Performance/size impacts | Now | Capacity planning for larger keys/signatures (§27); constrained-device profiles; caching of verification results |

**Quantum Readiness Levels (QRL)** tracked per component: QRL0 (inventory unknown) → QRL1 (inventoried) → QRL2 (agile: algorithm swappable via config) → QRL3 (hybrid deployed) → QRL4 (PQ-only capable). Target: all Z0–Z2 components QRL3 by W4.

## 19.9 Secure Development & Supply Chain (summary; details §29)

Threat modeling per feature; secure coding standards; mandatory review; SAST/DAST/dependency scanning; fuzzing of parsers (tokens, certificates, CPL, device protocols); SBOM for every artifact; signed provenance; reproducible builds for Z0–Z2 components; independent penetration testing and red teaming (including physical and AI-agent red teaming) per release wave.

## 19.10 Security Monitoring & Response

- Detection content mapped to the threat catalog (each T-xx has detections).
- Platform self-telemetry feeds the platform's own fraud/risk engines (dogfooding) and a separate security analytics plane operated by a team distinct from platform SRE (separation of duties).
- Automated responses: credential revocation, session family revoke, partner kill-switch, device quarantine, agent restrict/kill, tenant isolation — each a governed playbook with evidence.
- Incident response per §27.8.
