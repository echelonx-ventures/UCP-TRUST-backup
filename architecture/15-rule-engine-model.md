# SECTION 15 — RULE ENGINE MODEL

> The Rule Engine is the evaluation core shared by authorization (§13), risk rules (§12), fraud rules, compliance control tests, workflow routing, and edge decisions. It is specified as a deterministic, total, bounded evaluator over the Canonical Policy Language (CPL).

---

## 15.1 Rule Structure

### 15.1.1 Rule Anatomy

```
Rule := ⟨ id, version, owner_policy, priority, salience_class,
          target          : TargetExpression   (indexable predicates: equality / set membership on registry codes)
          condition       : Expression          (full CPL, three-valued)
          effect          : Effect              (PERMIT | DENY | CHALLENGE | DEFER | OBLIGATE | SCORE(+x) | EMIT(signal))
          obligations     : [ObligationSpec]
          bindings        : [let var = Expression]
          explanation     : LocalizedTemplate
          cost_budget     : { max_attribute_fetches, max_path_depth, max_eval_μs }
          determinism     : { time_source: REQUEST_TIME, randomness: NONE } ⟩
```

### 15.1.2 Rule Families Using the Same Engine

| Family | Effects Used | Evaluation Mode |
|---|---|---|
| Authorization | PERMIT, DENY, CHALLENGE, DEFER, OBLIGATE | Synchronous, per request |
| Risk rules | SCORE(+x), EMIT(signal) | Synchronous within risk engine |
| Fraud rules | SCORE, EMIT(alert) | Streaming (windowed) |
| Compliance tests | PASS/FAIL (mapped from PERMIT/DENY) | Scheduled / continuous over evidence |
| Workflow routing | ROUTE(target) (OBLIGATE variant) | On workflow step |
| Edge | PERMIT/DENY/OBLIGATE | Compiled subset |

## 15.2 Rule Compilation

```
CPL source ─parse─► AST ─typecheck (Attribute/Action/Function registries)─► Typed AST
  ─normalize (NNF, constant folding, inline lets)─► Normalized IR
  ─analyze (termination bounds, cost, attribute dependency set, conflicts)─►
  ─index targets (discrimination tree / decision diagram on target predicates)─►
  ─emit Bundle { rule IR, target index, attribute fetch plans, explanation tables, signatures }─►
  ─edge profile: prune to PEP-relevant targets, strip unavailable PIP dependencies (fail if required)─► Edge Bundle
```

Bundle invariants: content-addressed (digest = version id), signed, reproducible from source + registry snapshot + compiler version.

## 15.3 Rule Evaluation

### 15.3.1 Algorithm

```
evaluate(request, bundle):
  1. candidates ← target_index.match(request.normalized_keys)            -- O(log n + k)
  2. plan ← union(attribute_fetch_plan(r) for r in candidates)
  3. attrs ← fetch(plan) in parallel, with per-PIP timeouts; missing ⇒ UNKNOWN
  4. for r in candidates (grouped by policy, ordered per combining algorithm):
        v ← eval3(r.condition, request ⊕ attrs)                          -- TRUE/FALSE/UNKNOWN
        result[r] ← (v == TRUE)  ? r.effect
                  : (v == FALSE) ? NOT_APPLICABLE
                  :                INDETERMINATE(r.effect)                -- carries "would-be" effect
        if combining algorithm can short-circuit: break
  5. policy_results ← combine(result, per policy algorithm)
  6. layer_results  ← combine per layer
  7. return layer-combined result + obligations + matched rules trace
```

### 15.3.2 Three-Valued Semantics

| A | B | A and B | A or B | not A |
|---|---|---|---|---|
| T | U | U | T | F |
| F | U | F | U | T |
| U | U | U | U | U |

`INDETERMINATE(effect)` handling follows extended-indeterminate semantics: INDETERMINATE{D} (would-have-denied) is treated as DENY under deny-overrides; INDETERMINATE{P} (would-have-permitted) is treated as NOT_APPLICABLE under deny-overrides (fail-closed).

### 15.3.3 Cost Bounds

| Bound | Default | Enforcement |
|---|---|---|
| Max candidate rules per request | 512 | Compile-time warning; runtime cap → INDETERMINATE |
| Max attribute fetches | 32 | Compile-time |
| Max path depth | 6 | Compile-time |
| Max path fan-out | 10 000 edges visited | Runtime cap → UNKNOWN |
| Max eval time | 2 ms (online), 1 ms (edge) | Runtime → INDETERMINATE |

### 15.3.4 Temporal Semantics

- `now` is fixed at request normalization (`context.time`), never re-read.
- Schedules evaluated in the resource's timezone unless the rule specifies otherwise.
- `as_of` path queries use the request time or the consistency token's snapshot.

### 15.3.5 Reference Semantics for Unknown Values and Merging (normative)

Fixed by the reference engine (`policy/engine`) and enforced by the conformance vectors:

1. **Unknown conditions.** A rule whose condition is UNKNOWN counts as fired when its effect is restrictive (DENY, CHALLENGE, DEFER, OBLIGATE) and as not fired when its effect is PERMIT. Conditions never "fail open".
2. **Unknown targets.** A policy whose target is UNKNOWN contributes only its restrictive results.
3. **One precedence order.** Everywhere results are compared: DENY > DEFER > CHALLENGE > PERMIT > NOT_APPLICABLE.
4. **Challenge merging.** Highest AAL wins; allowed methods are the intersection of every fired rule's allowed methods (a rule without `methods` does not restrict); an empty intersection is unsatisfiable and becomes DENY.
5. **Deferral merging.** Queues are unioned.
6. **Obligations.** Obligations of every fired rule with the winning effect are attached; `OBLIGATE` rules and policy-level obligations attach only to a PERMIT. An obligation's `if` condition includes it when TRUE or UNKNOWN. Identical obligations are de-duplicated.
7. **Mandatory permits.** A CONSTITUTIONAL rule with salience S0 and effect PERMIT whose condition is definitely TRUE decides PERMIT regardless of any other result.
8. **Overrides.** A layer's DENY is overridden only if every policy contributing to it is `overridable`, each one's `override_constraints` (if any) is definitely TRUE, and a lower layer's result is PERMIT.
9. **Relationship queries.** A negative edge (BLOCKED, EXCLUDED_FROM, CONFLICTS_WITH) directly between the two endpoints makes `related` FALSE; otherwise a path of 1..max_depth verified, currently valid edges matching the edge-type expression makes it TRUE. Missing endpoints or a missing graph give UNKNOWN.
10. **Arithmetic and comparison.** Division by zero, values in different currencies, and comparisons across level scales give UNKNOWN. `matches` is a full-string match. `distance` returns whole metres.

## 15.4 Rule Resolution

Resolution determines **which** rules participate and **in what order**:

1. **Target match** (indexed).
2. **Scope applicability** (bound scope is an ancestor of the resource scope).
3. **Mode filter** (ENFORCE contributes; MONITOR shadow-evaluated).
4. **Jurisdiction filter** (rule's jurisdiction ∩ request's jurisdiction set ≠ ∅, or rule is jurisdiction-agnostic).
5. **Validity window** (rule/policy valid at request time).
6. **Ordering key** = `(layer precedence, scope depth desc, policy priority desc, rule salience asc, rule priority desc, declaration order)` — total order, deterministic.

## 15.5 Rule Conflicts

| Conflict Type | Detection | Resolution |
|---|---|---|
| Effect conflict within policy | Static (target-space overlap + satisfiable conjunction of conditions) | Policy combining algorithm |
| Effect conflict across policies same layer | Static + runtime | Layer's combining algorithm |
| Cross-layer conflict | Runtime | Layer Combining Rule (§14.6.2) |
| Obligation parameter conflict | Runtime | Most restrictive parameter; if incomparable (e.g., two different geofences) ⇒ intersection; if intersection empty ⇒ DENY |
| Obligation type conflict (mutually exclusive obligations) | Static (Obligation Registry exclusivity) | Higher-layer obligation wins; if same layer ⇒ DENY + conflict event |
| Mandatory-permit vs deny | Constitutional rules flagged `mandatory` | Mandatory permit wins (life-safety egress, kill/override channels) |

## 15.6 Rule Priorities

### 15.6.1 Salience Classes

| Class | Purpose | Examples |
|---|---|---|
| S0 MANDATORY | Constitutional mandatory permits/denies | Life-safety egress; override/kill channel; sanctions deny |
| S1 PROHIBITION | Hard denies | Lockdown; suspended principal; revoked key |
| S2 COMPLIANCE | Regulatory constraints | Lawful basis; residency |
| S3 SECURITY | Trust/risk requirements | AAL requirements; posture |
| S4 BUSINESS | Business access rules | Role permissions; schedules |
| S5 PREFERENCE | Principal preferences | "Notify me", tighter limits |

Within a layer, salience class orders evaluation **before** numeric priority; across layers the Layer Combining Rule dominates. Salience S0 rules are evaluated first in all modes including edge.

### 15.6.2 Numeric Priority

Integer `[−1000, 1000]`; ties broken by declaration order (determinism). Priority only matters for `first-applicable` and obligation ordering.

## 15.7 Streaming Rules (Fraud / Risk / Continuous Compliance)

```
StreamingRule := Rule + { window: TUMBLING|SLIDING|SESSION(duration), group_by: keys,
                          aggregates: [count, sum, distinct_count, max, rate], having: Expression,
                          emit: SIGNAL|ALERT|CONTROL_FAIL, dedup: duration }
```

Example: `count(authn.attempt.failed) by ip over sliding 5m having count > 50 and distinct_count(principal) > 20 ⇒ EMIT signal F-VEL-01 for ip (credential stuffing)`.

Determinism for streaming rules: event-time processing with watermarks; late events up to allowed lateness re-trigger evaluation; outputs are idempotent (keyed by window + group).

## 15.8 Rule Testing and Verification

| Technique | Required For |
|---|---|
| Unit tests (request → expected outcome & obligations) | All rules |
| Mutation testing (alter conditions; tests must fail) | Critical & regulatory policies |
| Property checks (SMT over bounded domains) | Critical policies, ceilings, life-safety |
| Differential testing (online engine vs edge engine vs reference interpreter) | Every engine release |
| Historical replay | Every policy change |
| Fuzzing (random requests; invariants: no crash, bounded time, determinism) | Engine releases |

## 15.9 Engine Conformance

Every engine implementation (online, edge, embedded device, alternate runtime) MUST pass the **Rule Engine Conformance Suite** in `policy/conformance`: 13,700 generated vectors (18 families: comparisons, three-valued logic, arithmetic, lists and quantifiers, strings, time, money, defaults, relationship paths, combining algorithms, layer combination, obligations, challenge merging, seed functions, modes and jurisdictions, plus targeted families for negative edges, exact path depth and layer overrides) whose expected results come from oracles written independently of the engine, plus 112 hand-written vectors covering parse errors, every static rule SR-1..SR-9, explanation rendering, policy sets and the §14.1.3 examples. The reference engine in `policy/engine` passes all 13,812; deliberately planted defects in precedence, three-valued logic, unknown-condition handling, negative edges, challenge merging, path depth, overrides, currency handling and purpose checks are each detected by the suite. Conformance results are recorded in the Protocol/Component registry; non-conformant engines cannot receive signed bundles.
