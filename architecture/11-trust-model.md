# SECTION 11 — TRUST MODEL

> Trust is a **continuous, multi-dimensional, purpose-specific, decaying, explainable** quantity (Axiom AX-5). This section defines the computation normatively so that independent implementations produce identical scores for identical inputs and model versions (P-17).

---

## 11.1 Trust Dimensions

| Code | Dimension | Measures | Primary Sources | Applies To | Half-life (default) |
|---|---|---|---|---|---|
| D-IDA | Identity Assurance | Confidence the subject is who/what it claims | Proofing, VC, registries, KYB | Humans, Orgs | 2 years (refreshed by re-proofing) |
| D-AUS | Authentication Strength | Strength & recency of current authentication | ATN | Sessions of all principals | 12 hours |
| D-DIN | Device Integrity | Hardware root, attestation, posture, patch level | ATT, DEV | Devices; sessions via device | 7 days |
| D-BEH | Behavioral Consistency | Consistency with historical behavior (typing, navigation, geo, time, tool use) | Behavior analytics, AIA monitoring | Humans, Agents, Machines | 30 days |
| D-REP | Reputation | Track record within ecosystem (disputes, chargebacks, ratings, abuse reports) | Transaction history, FRD | Humans, Orgs, Sellers, Agents | 180 days |
| D-CMP | Compliance Standing | Sanctions/PEP clear, KYC current, certifications current | Screening, CMP | Humans, Orgs, Agents | 90 days |
| D-REL | Relationship Strength | Strength of verified relationships to trusted entities | RLN | All | 180 days |
| D-HIS | Historical Reliability | Tenure, absence of incidents | Evidence history | All | 365 days |
| D-CPT | Competence | Certified ability to perform (pilot license, robot safety cert, agent eval scores) | Certification bodies, evals | Operators, Robots, Drones, Agents | Validity of certification |
| D-PRV | Provenance | Supply-chain integrity (firmware, model, code) | Attestation, SBOM, model attestations | Devices, Workloads, Agents | Until artifact changes |
| D-FIN | Financial Standing | Payment reliability, credit-like signals (where lawful) | External adapters | Humans, Orgs | 90 days |
| D-SOC | Social Vouching | Vouches from trusted principals | RLN VOUCHES_FOR | Humans, communities | 180 days |

Dimensions are registry entries (`RGY` Trust Dimension Registry); new dimensions are admitted without model redesign.

## 11.2 Trust Sources

| Source Class | Reliability Prior `ρ` (0–1) | Self-asserted? | Notes |
|---|---|---|---|
| Authoritative government registry / eDocument chip verification | 0.95 | No | Jurisdiction-specific accreditation |
| In-person supervised proofing | 0.95 | No | |
| Remote proofing with liveness + doc authenticity | 0.80 | No | Vendor-adapter calibrated |
| Accredited VC issuer | 0.85 | No | Bounded by issuer's accreditation scope |
| Federated IdP (by FAL) | 0.60–0.90 | No | Mapped from partner's certified level |
| Hardware attestation (verified chain to manufacturer anchor) | 0.95 | No | |
| Software-only posture agent | 0.50 | Partially | |
| Behavioral analytics model | 0.60 | No | Model-calibrated |
| Fraud engine confirmed case | 0.95 | No | Negative signals |
| Consortium signal | 0.50–0.80 | No | Framework-specific |
| Peer vouching | 0.30 | No | Capped transfer |
| Self-assertion | 0.20 | Yes | Capped at 0.3 per dimension (C-TR-2) |

Source reliability `ρ` is itself learned: it is periodically recalibrated by the Trust & Risk Board from outcome data (sources whose positive signals precede confirmed fraud lose reliability).

## 11.3 Trust Signals

A signal `s = ⟨subject, dimension d, polarity π ∈ {+1, −1}, magnitude m ∈ [0,1], source reliability ρ, observed_at t₀, expires_at, self_asserted⟩`.

Freshness factor at evaluation time `t`:

```
f(s, t) = 2^( −(t − t₀) / h_d )          if t < expires_at
        = 0                               otherwise
```
where `h_d` is the half-life of dimension `d` (purpose profiles may override).

Effective evidence weight:

```
e(s, t) = m · ρ · f(s, t) · κ
κ = 1 for normal signals; for self-asserted signals contributions are summed then capped so that the dimension score attributable to self-assertion ≤ 0.3
```

## 11.4 Trust Computation

### 11.4.1 Per-Dimension Score (Beta-evidence model)

Each dimension maintains Beta-distribution evidence:

```
α_d = α₀ + Σ_{s: π=+1} e(s, t)
β_d = β₀ + Σ_{s: π=−1} e(s, t) · ν_d
```

- Priors `α₀ = β₀ = 1` (uninformative) unless the type profile sets a prior (e.g., new device of an attested model starts with α₀ = 2 on D-DIN).
- `ν_d ≥ 1` is the **negativity amplifier** (default 3): negative evidence weighs more than positive (trust is slow to earn, fast to lose).

Score and confidence:

```
score_d      = α_d / (α_d + β_d)
evidence_d   = (α_d + β_d) − (α₀ + β₀)
confidence_d = evidence_d / (evidence_d + k_d)          k_d default = 2
```

### 11.4.2 Purpose-Specific Composite

Each **Trust Purpose Profile** (`LOGIN`, `PAYMENT_LOW`, `PAYMENT_HIGH`, `ADMIN`, `PHYSICAL_ENTRY_Ln`, `AGENT_AUTONOMY_Ln`, `ROBOT_MISSION`, `DRONE_FLIGHT`, `DATA_EXPORT`, …) defines:
- weights `w_d ≥ 0`,
- **floors** `φ_d` — minimum score required on gating dimensions,
- minimum confidence `c_min`.

```
composite_score = Σ_d (w_d · c_d · score_d) / Σ_d (w_d · c_d)          (confidence-weighted mean)
composite_conf  = Σ_d (w_d · c_d) / Σ_d w_d

gate_pass = ∀ d with φ_d defined: score_d ≥ φ_d ∧ c_d ≥ c_min_d
if ¬gate_pass:  composite_score := min(composite_score, min_{failed d} score_d)   (weakest-link cap)
```

Example purpose profile — `PAYMENT_HIGH`:

| Dimension | Weight | Floor |
|---|---|---|
| D-IDA | 0.25 | 0.70 |
| D-AUS | 0.25 | 0.80 (AAL2+ recent) |
| D-DIN | 0.15 | 0.50 |
| D-BEH | 0.20 | — |
| D-REP | 0.10 | — |
| D-CMP | 0.05 | 0.90 (no sanctions hit) |

### 11.4.3 Trust Levels

| Level | Composite score | Minimum composite confidence |
|---|---|---|
| T5 VERY_HIGH | ≥ 0.90 | ≥ 0.80 |
| T4 HIGH | ≥ 0.75 | ≥ 0.65 |
| T3 MODERATE | ≥ 0.55 | ≥ 0.50 |
| T2 LOW | ≥ 0.35 | ≥ 0.30 |
| T1 MINIMAL | ≥ 0.15 | any |
| T0 UNTRUSTED | < 0.15, or revoked | any |

If score qualifies for a level but confidence does not, the level is the highest whose confidence requirement is met.

### 11.4.4 Explanation

Every TrustScore stores the top-N contributing signals per dimension (`contributors`: source, polarity, effective weight, reason code) and the gating result. Explanations are rendered via localized templates (LAW 12).

### 11.4.5 Determinism

Inputs = signal set (by id+version) + model version + evaluation time. Computation uses fixed-point decimal arithmetic (≥ 9 fractional digits) to avoid cross-platform floating-point divergence.

## 11.5 Subject-Type Trust Profiles

| Subject Type | Required Dimensions | Typical Gating Purpose Profiles |
|---|---|---|
| Consumer | IDA, AUS, BEH, REP | LOGIN, PAYMENT_*, ACCOUNT_RECOVERY |
| Workforce | IDA, AUS, DIN, BEH, CMP | LOGIN, ADMIN, DATA_EXPORT, PHYSICAL_ENTRY |
| Organization / Seller / Vendor | IDA (KYB), CMP, REP, FIN | ONBOARD, PAYOUT, LISTING |
| Device | DIN, PRV, HIS | DEVICE_COMMAND, NETWORK_ACCESS |
| Workload | PRV, DIN (runtime attestation), HIS | SERVICE_CALL, DATA_ACCESS |
| AI Agent | PRV (model), CPT (evals), BEH (runtime), REP, HIS | AGENT_AUTONOMY_L1..L4, SPEND, EXTERNAL_COMMS |
| Robot / Drone / Vehicle | DIN, PRV, CPT (certification), HIS | MISSION, FLIGHT, DRIVE |
| Operator / Pilot / Driver | IDA, CPT (license), CMP | MISSION_OPERATOR |

## 11.6 Trust Decay

1. **Passive decay** — via freshness factor `f(s,t)`; absent new signals, `evidence_d → 0` hence `confidence_d → 0`, causing composite levels to fall due to confidence requirements, not because the subject is presumed bad.
2. **Event decay** — specific events apply immediate negative signals: authenticator compromise (D-AUS), posture failure (D-DIN), sanctions hit (D-CMP), dispute (D-REP), agent drift (D-BEH).
3. **Session trust decay** — D-AUS half-life is short (default 12 h; profile-tunable to minutes for ADMIN), driving step-up.
4. **Floor on decay of verified identity** — D-IDA from IAL3 proofing decays to a floor of 0.5 score with confidence ≥ 0.5 until assurance validity expiry (re-proofing is expensive; identity facts do not evaporate).

## 11.7 Trust Transfer

Trust is non-transitive by default (C-TR-1). Transfer occurs only via registered **Transfer Rules**:

| Rule | Formula | Constraints |
|---|---|---|
| Vouching | `e_transfer = T_voucher,d · w_vouch · δ` | δ ≤ 0.5; max hops 2; vouching budget per voucher per period; voucher accountable (negative outcome propagates negative signal to voucher with weight 0.5·e_transfer) |
| Org → Member | Member D-REL contribution = org composite × membership verification strength × 0.6 | Only for purposes declared in org's framework |
| Framework recognition | Issuer assertions mapped with framework's assurance mapping | Bounded by framework ceiling |
| Device → Session | Session D-DIN = device D-DIN score (if session bound to device) | Requires binding proof |
| Principal → Agent | Agent may **not** inherit the principal's trust; agent trust is computed on its own dimensions. The *authority* is delegated, the *trust* is not. | Prevents trust laundering via agents |
| Gateway → Child device | Child D-DIN ≤ gateway D-DIN | Constrained devices |
| Cross-tenant | Tenant B consumes Tenant A's score only via signed Trust Assertion under a framework, with discount δ_fw | Privacy: only levels/predicates, not raw signals |

## 11.8 Trust Revocation

| Trigger | Effect | Propagation |
|---|---|---|
| Confirmed fraud | All dimensions β += large; level → T0 for all purposes | Sessions revoked; grants requiring T≥n suspended |
| Credential/device compromise | Relevant dimension → floor 0; D-AUS reset | Sessions bound to compromised element revoked |
| Anchor removal | All signals rooted at anchor invalidated; recompute | Affected subjects recomputed (batch with priority) |
| Issuer revocation | Signals from issuer invalidated | Recompute |
| Model rollback | Recompute with prior model version | Versioned |

Revocation is immediate (event-driven); recomputation completes within the trust SLA (p99 ≤ 2 s for online subjects).

## 11.9 Continuous Trust

```
     signals (authn, device posture, behavior, fraud, attestation, relationship changes, agent telemetry)
            │
            ▼
   ┌─────────────────┐   incremental update of α_d, β_d   ┌───────────────────┐
   │ Signal Ingestion├───────────────────────────────────►│ Trust State Store │
   └─────────────────┘                                    └─────────┬─────────┘
                                                                    │ level change?
                                                                    ▼
                                                     trust.score.changed (event)
                                                                    │
                ┌─────────────────────┬─────────────────────┬───────┴─────────────┐
                ▼                     ▼                     ▼                     ▼
       Session continuous      Decision cache          Edge bundles          Agent autonomy
       evaluation (step-up,    invalidation            (trust predicates)    governor (reduce
       revoke)                                                               autonomy level)
```

- Updates are incremental (O(1) per signal per dimension).
- Level changes (not every score change) emit events, with hysteresis (±0.02) to prevent flapping.
- Shared-signals interoperability: trust-relevant changes may be transmitted to/received from federated partners via the signal-sharing adapter category (§09.1.8).

## 11.9a Model Versions in Use

| Model | Profile | Differences from the defaults above | Reason |
|---|---|---|---|
| `trust-workforce-1.0` | Workforce | Confidence constant k = 0.5 for every dimension (default 2); dimensions D-IDA, D-AUS, D-DIN, D-BEH; purposes ACCESS, ADMIN (floor D-AUS ≥ 0.60), LOGIN | With k = 2 a fully verified employee on a phishing-resistant session stays at T1, so no high-criticality action is ever reachable. With k = 0.5 new joiners reach T2 and established employees T3. |

Trust gate used with this model: LOW → T0, MEDIUM → T1, HIGH → T2, CRITICAL → T2 **and** a phishing-resistant session. Reference implementation: `modules/ucp/trust/service.py`, `modules/ucp/decision/service.py`.

## 11.10 Governance of the Trust Model

- Model versions (weights, floors, half-lives, priors, ν, k, transfer rules) are registered objects approved by the Trust & Risk Board.
- Changes are shadow-evaluated against ≥ 30 days of historical signals; impact report on level distribution per segment; fairness review across protected-attribute proxies where lawful to assess.
- Subjects have the right to an explanation of trust-driven adverse decisions and to contest (PRV right NO_AUTOMATED_DECISION / APPEAL where applicable).
