# SECTION 12 — RISK MODEL

> Risk is evaluated **per occurrence** (request, authentication, session, transaction, mission, agent action) as `Likelihood × Impact`, adjusted by Trust, mapped to a Risk Level and a Treatment. Entity risk profiles are aggregates of occurrence risk (AX-6).

---

## 12.1 Risk Factors

Factors are registry entries (`RGY` Risk Factor Registry). Each factor produces a normalized value `x ∈ [0,1]` (1 = most risky) and a reason code.

### 12.1.1 Likelihood Factors

| Code | Factor | Category | Normalization |
|---|---|---|---|
| F-GEO-01 | Impossible travel | Context | velocity > feasible ⇒ 1.0; scaled otherwise |
| F-GEO-02 | Unfamiliar location (country/region/city) | Context | 1 − historical frequency |
| F-GEO-03 | Sanctioned / high-risk jurisdiction | Compliance | Lookup (0/0.5/1) |
| F-NET-01 | Anonymizing network / proxy / hosting ASN | Network | Reputation feed |
| F-NET-02 | IP/ASN reputation | Network | Feed score |
| F-DEV-01 | New/unrecognized device | Device | 1 if first seen |
| F-DEV-02 | Device posture non-compliant / emulator / rooted | Device | Posture mapping |
| F-DEV-03 | Device shared across many principals | Device/Graph | `min(1, (n−1)/N_ref)` |
| F-BEH-01 | Behavioral biometrics deviation | Behavior | Model distance percentile |
| F-BEH-02 | Unusual time-of-day | Behavior | 1 − historical frequency |
| F-BEH-03 | Navigation/automation patterns (bot) | Behavior | Bot model |
| F-VEL-01 | Velocity of attempts per principal/IP/device | Velocity | Thresholded ramp |
| F-VEL-02 | Velocity of sensitive changes (email+phone+password within window) | Velocity | Count ramp |
| F-ACC-01 | Account age | History | Decreasing function |
| F-ACC-02 | Recent recovery / credential reset | History | 1 within cool-down, decaying |
| F-ACC-03 | Dormant account reactivation | History | Dormancy ramp |
| F-CRD-01 | Credential appears in breach corpus | Credential | 0/1 |
| F-CRD-02 | Weak/phishable method used | Credential | Tier mapping |
| F-TEL-01 | Recent SIM swap / number port | Telecom | Recency ramp |
| F-GRF-01 | Proximity to known fraud nodes | Graph | Path-distance decay |
| F-GRF-02 | Ring membership score | Graph | Model |
| F-TXN-01 | Amount deviation from norm | Transaction | Z-score → sigmoid |
| F-TXN-02 | New payee/counterparty | Transaction | 0/1 + age |
| F-TXN-03 | Counterparty risk | Transaction | Counterparty risk score |
| F-INS-01 | Insider indicators (resignation notice, unusual bulk access) | Insider | HR+behavior signals (lawful basis required) |
| F-PHY-01 | Anti-passback violation / tailgating suspicion | Physical | Sensor fusion |
| F-PHY-02 | Access outside normal schedule/zone | Physical | Historical frequency |
| F-AGT-01 | Agent goal drift | Agent | Drift model |
| F-AGT-02 | Prompt-injection indicators in agent input | Agent | Classifier |
| F-AGT-03 | Tool-call anomaly (sequence, frequency, arguments) | Agent | Sequence model |
| F-AGT-04 | Spend velocity vs mandate | Agent | Ratio to limit |
| F-AUT-01 | Autonomy safety (proximity to humans, weather, envelope margin) | Autonomy | Envelope margin inverse |
| F-CMP-01 | KYC stale / screening pending | Compliance | 0/0.5/1 |

### 12.1.2 Impact Factors

Impact `I ∈ [0,1]` is computed from the action, resource and transaction:

```
I = 1 − (1 − I_action)(1 − I_resource)(1 − I_amount)        (noisy-OR: never below the largest component)
```

| Component | Source | Examples |
|---|---|---|
| `I_action` | Action Registry `default_risk_impact` & side-effect class | READ_ONLY 0.1, REVERSIBLE 0.3, IRREVERSIBLE 0.6, FINANCIAL 0.6, ADMIN/GRANT 0.7, PHYSICAL (entry to high-security zone) 0.7, AUTONOMY near humans 0.9 |
| `I_resource` | Classification & security level | PUBLIC 0, INTERNAL 0.2, PERSONAL 0.4, SENSITIVE 0.6, REGULATED 0.7, SECRET 0.9; Zone security level L × 0.18 |
| `I_amount` | Transaction amount relative to tenant thresholds | `min(1, log₁₀(1 + amount/ref) / log₁₀(1 + max/ref))` |

### 12.1.3 Normalization Functions (normative)

Every likelihood factor is computed with one of the standard functions below. Parameters are defaults; tenants may change them only within ranges approved by the Trust & Risk Board, and every assessment records the parameter set version.

**Standard functions**

```
clamp(x, lo, hi)  = min(hi, max(lo, x))
ramp(x; a, b)     = clamp((x − a) / (b − a), 0, 1)                 a < b; 0 at or below a, 1 at or above b
decay(Δt; h)      = 2^(−Δt / h)                                     half-life h, same unit as Δt
novelty(c, N)     = 1 − (c + 1) / (N + 2)                           Laplace-smoothed share of history NOT matching; N = 0 ⇒ 0.5
rarity(c, N, B)   = 1 − clamp( ((c + 1) / (N + B)) · B, 0, 1 )      for histograms with B bins; 0 when the bin is at least average
logistic(z; z0, s) = 1 / (1 + e^(−(z − z0) / s))
lookup(v; table)  = table[v]                                        table is a registry entry; unknown v ⇒ missing-input value
```

**Per-factor definitions**

| Code | Inputs | Formula | Default parameters | Missing input ⇒ |
|---|---|---|---|---|
| F-GEO-01 | Previous and current location, Δt, location accuracy radii r₁, r₂ | v = max(0, dist − r₁ − r₂) / max(Δt, 60 s) in km/h; x = ramp(v; a, b) | a = 600, b = 1000 | 0 |
| F-GEO-02 | Count c of successful authentications from the same region in window; total N | x = novelty(c, N); region = city when accuracy ≤ 50 km, else country | window 90 d | 0.5 |
| F-GEO-03 | Jurisdiction risk class from JUR parameter `GEO_RISK_CLASS` | x = lookup(class; LOW 0, ELEVATED 0.5, HIGH 1.0); a confirmed comprehensive-sanctions jurisdiction is a hard indicator | — | 0.5 |
| F-NET-01 | Network classification from feeds | x = lookup(class; NONE 0, CONSUMER_VPN 0.3, HOSTING 0.6, ANONYMIZER 1.0) | — | 0.3 |
| F-NET-02 | Reputation r_i ∈ [0,1] (1 = bad) from feed i with reliability ρ_i | x = max_i(ρ_i · r_i) | — | 0 |
| F-DEV-01 | Days d since device first seen for this principal | x = 1 if never seen, else decay(d; h) | h = 7 d | 1 |
| F-DEV-02 | Device posture | x = lookup(posture; COMPLIANT 0, UNKNOWN 0.5, NON_COMPLIANT 0.7, EMULATED_OR_ROOTED 0.9); confirmed COMPROMISED is a hard indicator | — | 0.5 |
| F-DEV-03 | Distinct principals n on the device in window, excluding verified household members | x = ramp(n; a, b) | window 30 d, a = 2, b = 6 | 0 |
| F-BEH-01 | Percentile p of behavioral distance against the principal's own baseline | x = ramp(p; a, b); if baseline has fewer than 20 sessions, x = 0.3 | a = 0.80, b = 0.99 | 0.3 |
| F-BEH-02 | Count c in the request's hour-of-week bin (168 bins) over window, total N | x = rarity(c, N, 168) | window 90 d | 0.3 |
| F-BEH-03 | Calibrated bot probability b from registered model | x = b | — | 0.3 |
| F-VEL-01 | Attempt counts c_k in sliding window for keys k ∈ {principal, source address, device} | x = max_k ramp(c_k; a_k, b_k) | window 5 min; principal (3, 10), source (20, 100), device (5, 20) | 0 |
| F-VEL-02 | Distinct sensitive changes k (email, phone, password, authenticator add, recovery) in window | x = ramp(k; a, b) | window 24 h, a = 1, b = 3 | 0 |
| F-ACC-01 | Account age a in days | x = decay(a; h) | h = 30 d | 0.5 |
| F-ACC-02 | Days d since last completed recovery | x = decay(d; h) if d ≤ 30, else 0 | h = 7 d | 0 |
| F-ACC-03 | Days D of dormancy before this activity | x = ramp(D; a, b) | a = 90, b = 365 | 0 |
| F-CRD-01 | Credential matched in breach corpus | x = 1 if matched, else 0; a credential confirmed compromised is a hard indicator | — | 0 |
| F-CRD-02 | Tier of authenticator used | x = lookup(tier; HARDWARE_BOUND_ATTESTED 0, HARDWARE_BOUND 0, PHISHING_RESISTANT 0.1, STANDARD 0.4, RESTRICTED 0.8) | — | 0.4 |
| F-TEL-01 | Days d since SIM swap or number port | x = decay(d; h) if d ≤ 14, else 0 | h = 3 d | 0 |
| F-GRF-01 | Shortest path length L to a node in a confirmed fraud case via shared-element edges (device, payment instrument, address), depth ≤ 3 | x = 0.5^(L−1) if L ≤ 3, else 0 | depth 3 | 0 |
| F-GRF-02 | Ring-membership probability g from registered model | x = g; membership in a confirmed ring is a hard indicator | — | 0 |
| F-TXN-01 | Amount A, mean μ and standard deviation σ of ln(amount) over window (segment baseline if fewer than 5 transactions) | z = (ln A − μ) / max(σ, 0.1); x = logistic(z; z0, s) | window 90 d, z0 = 2, s = 0.5 | 0.5 |
| F-TXN-02 | Days d since first payment to this payee | x = 1 if new, else decay(d; h) | h = 14 d | 1 |
| F-TXN-03 | Counterparty risk: RiskProfile percentile if a known principal, else feed score | x = percentile or feed score | — | 0.5 |
| F-INS-01 | Insider indicator scores i_j (lawful basis required per jurisdiction) | x = 1 − Π_j(1 − i_j) | indicators registered in Risk Factor Registry | 0 |
| F-PHY-01 | Anti-passback result and tailgating sensor confidence κ | x = max(APB_hard ? 1 : APB_soft ? 0.7 : 0, κ) | — | 0 |
| F-PHY-02 | Count c of entries to this zone in the request's hour-of-week bin over window, total N | x = rarity(c, N, 168) | window 90 d | 0.3 |
| F-AGT-01 | Jensen–Shannon divergence D between the run's tool distribution and the class baseline | x = ramp(D; a, b) | a = 0.1, b = 0.4 | 0.3 |
| F-AGT-02 | Injection classifier score s on inputs consumed in this step | x = s | — | 0 |
| F-AGT-03 | Percentile p of the tool-call sequence's negative log-likelihood under the baseline model | x = ramp(p; a, b) | a = 0.90, b = 0.995 | 0.3 |
| F-AGT-04 | Ratio r of spend in the mandate period to the mandate limit, including this action | x = ramp(r; a, b) | a = 0.5, b = 1.0 | 1 |
| F-AUT-01 | Margin m = min over envelope parameters of (limit − measured) / limit | x = 1 − clamp(m / 0.2, 0, 1) | margin of 20% or more ⇒ 0 | 1 |
| F-CMP-01 | KYC and screening state | x = lookup(state; CURRENT 0, DUE_WITHIN_30D 0.2, OVERDUE 0.5, SCREENING_PENDING 0.7, HIT_UNRESOLVED 1.0) | — | 0.7 |

**Missing inputs.** When an input is unavailable (feed timeout, no history, offline edge), the factor takes the value in the last column. These values are conservative: they never make a request look safer than an average one. The assessment records which factors used missing-input values.

**Hard indicators** (set `L_raw := 1`, §12.3.1): confirmed credential compromise, confirmed device compromise, confirmed sanctions match on subject or counterparty, comprehensive-sanctions jurisdiction, membership in a confirmed fraud ring, and detected session-token replay. The list is held in the Risk Factor Registry (`hard_indicator = true`).

## 12.2 Risk Weights

Default **rule-layer** weights (tenant- and profile-tunable within Trust & Risk Board-approved bounds):

| Factor Group | Default Weight `w` | Allowed Range |
|---|---|---|
| Context (GEO) | 1.2 | 0.5–2.5 |
| Network | 0.8 | 0.3–2.0 |
| Device | 1.5 | 0.5–3.0 |
| Behavior | 1.3 | 0.5–3.0 |
| Velocity | 1.6 | 0.5–3.0 |
| History | 0.9 | 0.3–2.0 |
| Credential | 1.4 | 0.5–3.0 |
| Telecom | 1.2 | 0.5–2.5 |
| Graph | 1.8 | 0.5–3.5 |
| Transaction | 1.5 | 0.5–3.0 |
| Insider | 1.5 | 0–3.0 (0 where lawful basis absent) |
| Physical | 1.4 | 0.5–3.0 |
| Agent | 1.7 | 0.5–3.5 |
| Autonomy | 2.0 | 1.0–4.0 |
| Compliance | 2.5 | 1.0–5.0 |

Within a group, the group value is `x_group = 1 − Π(1 − x_i)` (noisy-OR), so multiple weak indicators accumulate without exceeding 1.

## 12.3 Risk Calculations

### 12.3.1 Likelihood

Two calibrated estimators are combined:

**Rule estimator (always available, explainable, edge-deployable):**
```
z_rule = b₀ + Σ_g w_g · x_g                 (b₀ default −4.0)
L_rule = σ(z_rule) = 1 / (1 + e^(−z_rule))
```

**Model estimator (optional, per-tenant/profile; registered ML models):**
```
L_model = calibrated probability from registered model (calibration: isotonic or Platt, validated on holdout)
```

**Ensemble:**
```
L_raw = 1 − (1 − L_rule)^(a) · (1 − L_model)^(1−a)          a default 0.5; if no model, L_raw = L_rule
```

**Hard indicators** (registry-flagged factors, e.g., confirmed-compromised credential, sanctions confirmed hit, confirmed device compromise) set `L_raw := 1`.

### 12.3.2 Trust Adjustment

Trust reduces likelihood but never below a floor, and never neutralizes hard indicators:

```
L = max( L_floor, L_raw · (1 − λ · T_c) )
   T_c = composite trust score × composite confidence for the matching purpose
   λ   = 0.5 (default), L_floor = 0.001
```

### 12.3.3 Risk Score

```
R = L × I                          ∈ [0,1]
```

### 12.3.4 Worked Example

Consumer high-value transfer; new device (F-DEV-01=1), unfamiliar city (F-GEO-02=0.7), amount 4× norm (F-TXN-01=0.8), new payee (F-TXN-02=1).
- Device group = 1.0 → 1.5; Context = 0.7 → 0.84; Transaction group = 1−(0.2)(0) = 1.0 → 1.5.
- `z = −4.0 + 1.5 + 0.84 + 1.5 = −0.16` → `L_rule = 0.46`. No model → `L_raw = 0.46`.
- Trust `T_c = 0.72 × 0.8 = 0.576` → `L = 0.46 × (1 − 0.288) = 0.33`.
- Impact: FINANCIAL 0.6, resource FINANCIAL account 0.7, amount 0.5 → `I = 1 − 0.4·0.3·0.5 = 0.94`.
- `R = 0.33 × 0.94 = 0.31` → **R2 MEDIUM** → treatment: **CHALLENGE** (step-up to AAL2 phishing-resistant + payee confirmation) per matrix below.

## 12.4 Risk Thresholds

| Level | Score Range (default) |
|---|---|
| R0 NEGLIGIBLE | R < 0.05 |
| R1 LOW | 0.05 ≤ R < 0.15 |
| R2 MEDIUM | 0.15 ≤ R < 0.40 |
| R3 HIGH | 0.40 ≤ R < 0.70 |
| R4 CRITICAL | R ≥ 0.70 or any hard indicator |

Thresholds are tenant-tunable within bounds; each tenant records a **Risk Appetite Statement** (per action class: maximum level auto-permitted, maximum level permitted with step-up, review-required band).

## 12.5 Risk Decisions

### 12.5.1 Risk → Treatment Matrix (defaults)

| Action Criticality \ Risk | R0 | R1 | R2 | R3 | R4 |
|---|---|---|---|---|---|
| **Low** (read non-sensitive) | PERMIT | PERMIT | PERMIT + monitor | CHALLENGE | DENY |
| **Medium** (write, personal data) | PERMIT | PERMIT | CHALLENGE | CHALLENGE (phishing-resistant) | DENY |
| **High** (financial, admin, export) | PERMIT | CHALLENGE | CHALLENGE (phishing-resistant) + obligations | DEFER (review) or DENY | DENY |
| **Critical** (root, irreversible, autonomy near humans, high-security zone) | PERMIT + obligations | CHALLENGE (AAL3) | DEFER (dual control) | DENY | DENY + alert |
| **Life-safety egress** | PERMIT | PERMIT | PERMIT | PERMIT + alert | PERMIT + alert (LAW 13) |

### 12.5.2 Treatment Semantics

| Treatment | Effect in Decision Model |
|---|---|
| PERMIT + monitor | Outcome PERMIT with obligation `LOG_ENHANCED` |
| CHALLENGE | Outcome CHALLENGE with required AAL / methods / confirmation |
| Obligations | e.g., `LIMIT_AMOUNT`, `DELAY_EXECUTION(cool_down)`, `NOTIFY_OWNER`, `REQUIRE_SECOND_PERSON`, `RECORD_SESSION` |
| DEFER | Outcome DEFER; creates human task (review queue) with SLA; default on timeout = DENY |
| DENY | Outcome DENY; reason code (non-revealing to requester for fraud cases) |
| ESCALATE | DENY + fraud alert / incident |

### 12.5.3 Session-Level Risk

Session risk = max over recent occurrence risk (window W, default 15 min) with exponential decay; session risk ≥ R3 triggers continuous evaluation (step-up or revoke).

### 12.5.4 Entity Risk Profile

`RiskProfile(subject) = { rolling percentile of occurrence risk, open fraud cases, compliance flags, trend }` — used as an **input factor** (F-HIS group), never as a sole basis for adverse action without explanation.

## 12.6 Risk Model Governance

- All models (rule weights and ML) are versioned and registered; decisions record the version (§13).
- Performance monitoring: precision/recall at operating points, false-positive rate by segment, approval rate, step-up abandonment, loss rate.
- Drift monitoring: population stability on factor distributions; alert on threshold breach.
- Fairness: disparate impact checks across lawful proxy segments; documented mitigations.
- Explainability: every risk assessment stores factor contributions (`w_g · x_g`) and model reason codes (feature attributions) in the explanation.
- Human oversight: high-impact automated denials provide a contest path where required by jurisdiction.
- Edge risk: edge devices evaluate the rule estimator only, using locally available factors; missing factors default to policy-declared conservative values.
