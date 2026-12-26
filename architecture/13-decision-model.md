# SECTION 13 — DECISION MODEL

> One decision model governs every access in the universe of the platform: an API call, a database row, a stream on a TV, a bank transfer, a door, a car ignition, a robot mission, a drone take-off, an AI agent tool call.

```
Decision = PDP( Request, Context, Policy, Trust, Risk, Compliance )
         → ⟨ Outcome, Obligations, Constraints, Explanation ⟩  + Evidence
         → enforced by PEP
```

---

## 13.1 Actors in the Decision Architecture

| Role | Responsibility |
|---|---|
| **PEP** — Policy Enforcement Point | Intercepts action; builds Request; enforces Outcome, Obligations, Constraints. Embedded in gateways, services, data layers, door controllers, vehicles, robot controllers, agent tool gateways. |
| **PDP** — Policy Decision Point | Evaluates; online (regional) or edge (embedded). |
| **PIP** — Policy Information Point | Supplies attributes: IDN, RLN graph, ENT, DEV posture, JUR, CNS, external adapters. |
| **PAP** — Policy Administration Point | POL domain (authoring, approval, distribution). |
| **TRS / RSK engines** | Supply trust and risk assessments. |
| **CMP gate** | Supplies compliance constraints (consent, residency, sanctions, regulatory). |
| **EVD** | Records decisions. |

## 13.2 Request

Canonical structure — `DecisionRequest` (§06.4.3). Normalization steps:

1. **Authenticate the PEP** (PEP is a registered workload/device principal; requests are signed or mutually authenticated).
2. **Resolve subject**: principal, session, persona/profile, acting agent, on-behalf-of, delegation chain. Validate session state ACTIVE and binding proof (when supplied).
3. **Resolve action**: must exist in Action Registry; else `DENY(UNREGISTERED_ACTION)`.
4. **Resolve resource**: by UID (Resource Registry) or descriptor (type + attributes supplied by PEP; PEP-supplied attributes are tagged `source=PEP` and trusted only to the PEP's assurance level).
5. **Assign idempotency**: `request_id`; duplicate requests within TTL return the cached decision.

## 13.3 Context

`ContextSnapshot` dimensions:

| Dimension | Fields | Source |
|---|---|---|
| Temporal | instant, timezone of resource, calendar (holiday), schedule membership | PEP clock (verified skew) + JUR calendars |
| Spatial | geo (claimed/attested), zone (physical), network location, jurisdiction set | PEP, ATT (location attestation), JUR |
| Device | device ref, posture, attestation freshness, DAL | DEV, ATT |
| Network | IP, ASN reputation, channel binding, anonymizer flags | PEP, feeds |
| Channel | web, mobile, API, voice, physical reader, vehicle, agent | PEP |
| Transaction | amount, currency, counterparty, item, quantity | PEP |
| Session | auth context (AAL, methods, age), session risk | ATN |
| Environmental | threat level (physical), incident mode, weather/airspace (autonomy) | PAC, external adapters |
| Agent | run id, step number, goal digest, spend so far, autonomy level | AIA |
| Delegation | chain, mandate limits remaining | AUT |

Context enrichment is **lazy**: attributes are fetched only if a candidate rule references them (determined at compile time — §15.3).

## 13.4 Policy

Applicable policy set = resolution of all policies whose **target** matches, across layers, with inheritance along scope ancestors (§14.3–14.5). The PDP evaluates the compiled **Policy Bundle** for the request's (tenant, sovereign domain, scope), pinned by bundle version.

## 13.5 Trust

Trust input = `TrustScore(subject, purpose(action))` where purpose is derived from the Action Registry's `trust_purpose` mapping. For delegated/agent requests, trust is evaluated for **each** principal in the chain:

```
TrustGate passes iff:
   trust(acting_agent, purpose) ≥ required_level(agent)  AND
   trust(on_behalf_of, purpose) ≥ required_level(principal)  AND
   ∀ intermediate delegates: trust ≥ delegation_min_level
```

## 13.6 Risk

Risk input = `RiskAssessment(occurrence)` (§12) computed synchronously within the latency budget; if risk engine unavailable: use rule estimator locally (degraded mode); if no estimator available: risk := policy-declared default for degraded mode (typically R2 for non-critical, R4 for critical actions).

## 13.7 Compliance

The compliance gate evaluates, in order:

| Check | Source | Failure Outcome |
|---|---|---|
| Sanctions / embargo | CMP + JUR | DENY (hard) |
| Purpose & lawful basis (for personal data) | CNS | DENY(NO_LAWFUL_BASIS) |
| Residency / transfer | SOV | DENY(RESIDENCY) or PERMIT with `PROCESS_IN_REGION` constraint |
| Regulatory constraints (e.g., minors, age-restricted goods, licensed professions) | Regulatory policy layer | DENY / CHALLENGE (age verification) |
| Contractual constraints | CTR | DENY / constraints |
| Legal hold / freeze orders | PRV / FOR | DENY destructive actions |

## 13.8 Decision

### 13.8.1 Evaluation Pipeline (normative order)

```
 1. Normalize request                    (13.2)
 2. Constitutional pre-checks            (LAW 13 life-safety, LAW 14 override channels always permitted)
 3. Subject state check                  (principal/session/agent ACTIVE; else DENY)
 4. Authority check                      (grant chain valid; delegation attenuation; ceilings)
 5. Compliance gate (hard parts)         (13.7: sanctions, residency, lawful basis)
 6. Policy evaluation                    (rules → combined effect, obligations)   (§14, §15)
 7. Trust gate                           (13.5)
 8. Risk evaluation & treatment          (13.6, §12.5)
 9. Outcome combination                  (13.8.2)
10. Obligation feasibility check         (PEP capabilities)
11. Explanation assembly
12. Evidence emission (async-durable)    (13.11)
13. Response (+ ttl, cache key)
```

Short-circuit: any step yielding a hard DENY ends evaluation (evidence still recorded; explanation records the deciding step). Steps 4–8 may execute in parallel where data-independent; combination is deterministic regardless of completion order.

### 13.8.2 Outcome Combination

Let `P` = policy effect (PERMIT / DENY / NOT_APPLICABLE / INDETERMINATE), `T` = trust gate (PASS / FAIL / CHALLENGEABLE), `R` = risk treatment, `C` = compliance gate.

```
if any hard DENY (steps 2–5)               → DENY
if P = DENY                                → DENY
if P = NOT_APPLICABLE                      → DENY (default-deny) unless constitutional default-permit applies (life-safety egress)
if P = INDETERMINATE                       → apply Fail-Safe Profile (13.10)
if T = FAIL and not challengeable          → DENY
if R = DEFER or P = DEFER                  → DEFER
if T = CHALLENGEABLE or R = CHALLENGE      → CHALLENGE (merge requirements: highest AAL; allowed methods = intersection
                                              of every rule's allowed methods; an empty intersection ⇒ DENY)
if R = DENY                                → DENY
otherwise                                  → PERMIT or PERMIT_WITH_OBLIGATIONS (if obligations ≠ ∅)
```

Obligations are unioned from policy, risk treatment and compliance; conflicting obligation parameters resolve to the **most restrictive** value (e.g., min of amount limits, max of logging level).

## 13.9 Obligations and Constraints

| Concept | Definition | Example |
|---|---|---|
| **Obligation** | An action the PEP MUST perform for the decision to be valid | Record session; notify owner; mask fields; require escort; watermark; speed limit 80 km/h; geofence; human approval at checkpoint |
| **Advice** | Optional recommendation | Show security tip; suggest passkey enrollment |
| **Constraint** | A bound on the permitted action | `max_amount`, `valid_for=30s`, `field_mask`, `rows_filter` (partial evaluation output), `max_speed`, `allowed_zones` |

Rule: if a PEP cannot fulfill an obligation (not in `requested_obligation_support`), the decision converts to DENY with reason `OBLIGATION_UNSUPPORTED`. PEPs report obligation fulfillment (or failure) back as evidence.

## 13.10 Enforcement

### 13.10.1 PEP Classes

| PEP Class | Enforcement Mechanism | Offline Mode |
|---|---|---|
| API Gateway | Allow/deny, constraints as header/claims, rate limits | Cached decisions within TTL |
| Service SDK | In-process check, partial-eval filters for data queries | Local bundle |
| Data Layer | Row/column filters, masking | Local bundle |
| Identity Provider (token issuance) | Claim release, scope down-scoping | No |
| Door Controller / Lock | Unlock actuation, dwell time, alarms | Signed bundle + key lists; evidence buffered |
| Vehicle Key Unit | Unlock/start; enforce speed/geofence via vehicle systems | Key validity window; offline revocation bound |
| Robot Controller | Mission start, envelope enforcement, e-stop | Mission-scoped authorization |
| Drone Flight Controller | Takeoff/geofence/RTH | Mission-scoped authorization + geofence data |
| Agent Tool Gateway | Tool invocation allow/deny, argument constraints, spend metering, checkpoint routing | No (online required for L3+ autonomy unless pre-authorized bounded mandate) |

### 13.10.2 Fail-Safe Profiles

| Profile | INDETERMINATE / PDP unreachable behavior |
|---|---|
| FAIL_CLOSED (default digital) | DENY |
| FAIL_CACHED | Use last valid decision within `max_stale`; else DENY |
| FAIL_EDGE | Evaluate local bundle; else DENY |
| LIFE_SAFETY | Physical egress: PERMIT (always); ingress: FAIL_EDGE then DENY |
| SAFE_STATE (autonomy) | Command the asset to its declared safe state (stop, hover/land, return-home, pull over) |

### 13.10.3 Edge Decision Grants

For offline-capable PEPs, the PDP issues **Edge Decision Grants**: signed, compiled, scope-limited policy bundles plus status snapshots, with:
- `bundle_version`, `issued_at`, `not_after` (≤ `max_offline_window`),
- the subset of subjects/keys relevant to that PEP,
- monotonic sequence number (anti-rollback),
- evidence buffer requirements (upload on reconnect; tamper-evident local chain).

## 13.11 Evidence

Each decision emits an Evidence Record (class DECISION) containing:

```
{ request_id, inputs_digest, subject chain, action, resource, outcome, deciding_step,
  matched_rules[], obligations[], constraints[], trust {level, score, confidence, model_v},
  risk {level, score, top_factors[], model_v}, compliance {checks[]},
  versions {bundle, registry_snapshot, engine}, pep_ref, latency, timestamp(HLC) }
```

**Sampling:** PERMIT decisions for low-impact actions MAY be recorded as digests with periodic aggregates (tenant policy); all DENY, CHALLENGE, DEFER, privileged, financial ≥ threshold, physical, autonomy and agent actions are recorded in full.

**Replay:** given an evidence record, `Replay(decision)` re-evaluates using the recorded versions and inputs (from evidence payload and as-of registry snapshots) and MUST reproduce the outcome (P-17). Replay is used for audit, dispute and policy simulation.

## 13.12 Explanation

`Explanation = { summary: LocalizedText, deciding_step, reasons[ {code, text, weight} ], matched_rules[ {policy, version, rule_id, effect} ], unmet_requirements[], remediation[] }`

Two audiences:
- **Requester-facing** (minimal disclosure; no fraud-model internals; offers remediation: "Verify with your security key").
- **Administrator/auditor-facing** (full detail).

## 13.13 Decision Performance Architecture

| Technique | Purpose |
|---|---|
| Compiled bundles (decision DAG, pre-indexed targets) | O(rules matching) not O(all rules) |
| Attribute prefetch plans per rule set | Minimize PIP round-trips |
| Decision cache keyed by `(inputs_digest, versions)` with event invalidation | Hot paths |
| Graph check with consistency tokens | Correct ReBAC under concurrency |
| Partial evaluation → query filters | "List what I can see" without N checks |
| Batch evaluation | UI rendering of many resources |
| Regional PDP fleets; edge PDPs | Latency AC-01 |

## 13.14 Special Decision Patterns

| Pattern | Model |
|---|---|
| **Two-person rule** | Obligation `REQUIRE_SECOND_PERSON{role, within: 30s}` — PEP collects second authentication; second decision evaluated; both evidenced and linked. |
| **Dual control (financial)** | DEFER → approval task to approver set satisfying SoD; on approval, Decision issued with `valid_for` window. |
| **Break-glass** | Separate policy layer; PERMIT with obligations `RECORD_SESSION`, `NOTIFY_SECURITY`, `POST_REVIEW`; requires unsealed break-glass credential. |
| **Agent action** | Subject chain = [agent, (sub-agents...), principal-of-record]; mandate limits as constraints; checkpoint as DEFER to principal; irreversible side-effects require checkpoint unless mandate pre-authorizes with bounded limits. |
| **Household streaming** | Action `media:title.stream`; ReBAC household path; quota `concurrent_streams`; obligation `LOCATION_CONSISTENCY_CHECK` (privacy-preserving). |
| **Cloud resource policy** | Identity policy ∩ resource policy ∩ ceilings ∩ session policy; explicit deny anywhere wins. |
| **Seller sub-user** | ReBAC (member-of seller with role) ∩ seller entitlement products (contract-derived) ∩ marketplace policy layer. |
| **Emergency physical** | Threat level overlay modifies policy set; LAW 13 egress always permit. |
