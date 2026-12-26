# APPENDIX A — READINESS SCORECARD

> Scores this corpus against the nine targets in the generation brief. Every score states how it was measured. Measured on corpus version 1.0.4; the v1.0.6 column and A.6–A.7 were updated on 2026-10-06.
>
> **What the measurements check.** Specification coverage figures are structural: they confirm that each required element exists in the required form. Executable figures come from running the reference code and its conformance suites. Neither certifies that every design choice is right for a given deployment; that is the job of design review and of real providers passing the suites.

---

## A.1 Summary

| Target | Required | v1.0.1 | v1.0.2 | v1.0.3 | v1.0.4 | v1.0.6 | Met? |
|---|---|---|---|---|---|---|---|
| Architectural Completeness | 100% | Depth 27–56% | 100% | 100% | 100% | 100% | Yes |
| Capability Completeness | 100% | L2 deps 20% | 100% | 100% | 100% | 100% | Yes |
| Implementation Blueprint | 100% | 100% | 100% | 100% | 100% | 100% | Yes |
| Engineering Readiness | ≥ 98% | ≈ 56% | ≈ 90% | ≈ 95% | **100%** by the A.4 method | 100% | Yes, with the caveats in A.5 |
| Technology Agnosticism | 100% | 0 product names | 0 | 0 | 0 | 0 in the specification; products appear only in adapters | Yes |
| Vendor Neutrality | 100% | By design | By design | By design | Suites run; two reference providers pass for 3 of 8 contracts | 8 of 9 contracts pass on two independently developed products; compute on one (Docker Engine) plus the reference runtime | Demonstrated locally for 8 of 9; compute needs a second engine |
| Cloud Neutrality | 100% | By design | By design | By design | As above | Not run on any cloud | By design only |
| Database Neutrality | 100% | By design | By design | By design | Storage, ledger and stream suites pass on an in-memory store and on an embedded SQL database | PostgreSQL and MySQL pass every storage suite; the full platform runs on each | Yes, for these two |
| Protocol Extensibility | 100% | By design | By design | By design | By design | By design | Yes, by design |

## A.2 Architectural Completeness

All 30 mandated sections and every named sub-item exist. Depth requirements, as measured in v1.0.2:

| Requirement | Result |
|---|---|
| §02 Ontology: Definition, Meaning, Relationships, Constraints for 24 concepts | 96/96 |
| §06 Full specification for every object | 139/139 (109 core + 30 supporting), no undefined references |
| §07 State machine for every stateful object | 139/139 mapped in §07.33 |
| §08 Lifecycle for every object | 139/139 |
| §09 Six aspects for every registry | 46/46 named registries, plus one shared spec for all code-list registries |
| §28 Telemetry for every domain | 38/38 |

## A.3 Capability Completeness

49/49 L1 capabilities and 165/165 L2 sub-capabilities have owner, dependencies and maturity targets.

## A.4 Engineering Readiness

**Definition used:** the share of what an engineering team needs before writing production code that the corpus specifies precisely enough to implement without further design decisions, with executable conformance where the spec calls for it. Weights unchanged since v1.0.1.

| Component | Weight | v1.0.1 | v1.0.2 | v1.0.3 | v1.0.4 | Basis (v1.0.4) |
|---|---|---|---|---|---|---|
| Bounded contexts, ownership, dependencies | 10% | 100% | 100% | 100% | 100% | §05 |
| Object schemas | 20% | 27% | 100% | 100% | 100% | §06 |
| State machines | 15% | 56% | 100% | 100% | 100% | §07 |
| API contracts | 15% | ~40% | ~95% | 100% | 100% | §17.12–17.14 |
| Event payloads | 10% | ~70% | 100% | 100% | 100% | §18.4 |
| Core algorithms | 10% | ~95% | ~95% | 100% | 100% | §11–§13, §12.1.3 |
| Policy language | 5% | ~60% | ~95% | 100% | 100% | Grammar plus reference engine |
| Infrastructure contracts | 10% | ~70% | ~70% | ~70% | 100% | Executable interfaces and suites for all 8 contracts (§25.10) |
| Conformance test vectors | 5% | 0% | 0% | ~70% | 100% | Rule engine 13,812 vectors; CT-ENC 222 vectors |
| **Total** | 100% | **≈ 56%** | **≈ 90%** | **≈ 95%** | **100%** | |

## A.5 What 100% Does and Does Not Mean

It means the corpus leaves no open design decisions for the parts it covers, and the parts that must behave identically across implementations (policy evaluation, encodings, infrastructure behaviour) have executable suites that are known to catch defects.

It does not mean:
- **Production readiness.** Load, chaos, red-team and fairness suites have now run on one machine (`reports/test-program/REPORT.md`), with real PostgreSQL, Redis, MySQL, NATS, OpenBao and Docker. Nothing has run under production load, multi-zone failure, an external attacker or real users.
- **Proven neutrality everywhere.** §25.9 asks for two qualified providers of different origin per contract. Eight contracts now pass on two independently developed products each, and the whole platform runs on both product sets; the compute runtime has one real engine (Docker), no provider has been qualified on a public cloud, and qualification for production also needs the providers' own operational review.
- **Compliance.** §20 mappings still need the deploying organization's counsel and an independent assessor (§20.11–§20.13).
- **Correctness of judgment calls.** Default weights, thresholds, retention periods and latency targets are starting values to be tuned with real data.

## A.6 Executable Evidence

| Suite | Location | Result | Defect detection (planted one at a time in fresh copies) |
|---|---|---|---|
| Policy engine (CPL) | `policy/conformance` | 13,812 / 13,812 | 9 of 9 engine defects caught; weakest now caught by 6 vectors (was 1) |
| Encodings (CT-ENC) | `conformance/encoding` | 222 / 222 | 11 of 11 codec defects caught |
| Infrastructure, memory | `conformance/infrastructure` | 41 / 41 | 21 of 21 provider defects caught across both provider sets |
| Infrastructure, SQLite | `conformance/infrastructure` | 17 / 17 | (included above) |
| Infrastructure, production (PostgreSQL, Redis, SoftHSM) — v1.0.6 | `conformance/infrastructure run.py production` | 45 / 45 | |
| Infrastructure, second vendor (MySQL, NATS JetStream, OpenBao, Docker Engine) — v1.0.6 | `conformance/infrastructure run.py alt` | 49 / 49 | Two genuine provider defects found while qualifying and fixed: rate-limit buckets shared across deployments (namespace added), and an upgrade path where a tenant created by an earlier version could not compile its policy bundle (actions are now registered on first use) |

Policy-engine sensitivity before and after the W-14 targeted vectors:

| Planted defect | v1.0.3 failing vectors | v1.0.4 failing vectors |
|---|---|---|
| Unknown-condition PERMIT counted as fired | 233 | 233 |
| Challenge takes the lowest AAL | 223 | 223 |
| DEFER and CHALLENGE precedence swapped | 142 | 142 |
| Money comparison ignores currency | 89 | 89 |
| Kleene AND: UNKNOWN and FALSE gives UNKNOWN | 42 | 42 |
| Negative relationship edges ignored | 4 | 116 |
| Path depth off by one | 4 | 89 |
| Override constraints ignored | 3 | 57 |
| Attribute purpose check skipped | 1 | 6 |

Defects found in the reference code by the suites while building them, all fixed: Greek digraph transliteration in the search provider (CT-SRCH-03); unchecked `reason` arguments in CHALLENGE and DEFER rules (hand-written vector HW-S25f). One weak test was found by planted defects and rewritten: CT-MSG-02 could not detect a consumer that never redelivers.

## A.7 Remaining Work

| # | Work Item | Status (2026-10-06) |
|---|---|---|
| R-1 | Qualify real providers for each §25 contract against `conformance/infrastructure` (at least two of different origin each) | **Done locally for 8 of 9 contracts.** PostgreSQL, Redis and a PKCS#11 token (45/45) and MySQL, NATS JetStream, OpenBao Transit and Docker Engine (49/49) pass the same suites, and every end-to-end suite runs on both product sets. Open: a second compute engine; qualification on the target cloud; the providers' operational review (backups, upgrades, HA). |
| R-2 | Build production services from §24 | **Every service named in §24.4 now has a working implementation** at reference quality (single region, not hardened): in addition to the workforce, customer, physical, device, agent and workload slices, privileged access (JIT and break-glass), compliance (library, applicability, control tests, posture, signed reports), audit (engagements, packages, continuous rules), contracts with derived entitlements and quotas, schema registry and snapshots, configuration and feature governance, households, and decision simulation and reverse queries. Not yet built: some internals §24.4 lists (EvaluateBatch, a decision cache, the model-serving port, tenant isolation tiers), the breach-notification workflow (CCS-18), tokenization (CCS-37) and SIEM integration. |
| R-3 | Run the §29.4 test program (performance, chaos, red team, fairness) | **Run on one machine** with real infrastructure; `scripts/test_program.py` writes `reports/test-program/REPORT.md`. Open: production-sized load, multi-zone and region failover, an external penetration test, manual red-team exercises. |
| R-4 | Counsel review of §20.12 items and an independent assessment | **Prepared, not done.** The legal and security packages are current (CR-01–CR-28), a briefing orders the work, and signed decisions can be recorded and verified (`ucp/assurance/signoff.py`, `review/sign.py`). The review itself needs qualified counsel and an independent assessor; no compliance claim can be made until they sign. |

## A.8 Change History

### Changes in 1.0.6

| Item | Change |
|---|---|
| R-1 | Second-vendor adapters: MySQL (aggregate store, ledger, search, graph, workflow, rate limiter), NATS JetStream (event stream), OpenBao/Vault Transit (key manager), Docker Engine (compute runtime). `alt` provider set and container profile; `scripts/devinfra.py start-alt` |
| R-2 | Services: privileged access, compliance, audit, agreements (contracts, plans, quotas), registry, configuration and feature flags, households, decision simulation and reverse queries, review sign-off; 72 new API routes; `tests/test_governance_plus.py` |
| R-3 | `scripts/test_program.py` and `reports/test-program/` |
| R-4 | Counsel questions CR-23–CR-28, counsel briefing, signed sign-off intake |
| Fixes | Tenants created by an earlier version could not compile their policy bundle once new platform actions existed (all decisions failed); access through just-in-time and break-glass roles now carries RECORD_SESSION |

### Changes in 1.0.5

| Item | Change |
|---|---|
| Workforce slice | `modules/`: tenancy, identity, JML, authentication (password, TOTP, device key, step-up, lockout, timeouts), authority with signed chains and cascade revocation, roles and SoD, access-request workflow, policy lifecycle, decision pipeline with trust and risk, evidence ledger, outbox events, HTTP API; 15 tests, including one end-to-end scenario covering the whole workforce lifecycle, passing on both provider profiles |
| §11.9a | Trust model `trust-workforce-1.0` and its trust gate recorded |
| Contracts | Workflow activity error types moved into the contracts so domain code needs no provider import |

### Changes in 1.0.4

| Item | Change |
|---|---|
| W-15 | UCB reference codec and signed-artifact verifier (`kernel/ucp_kernel/ucb.py`); CT-ENC suite of 222 vectors; Ed25519 and ChaCha20-Poly1305 reference implementations verified against RFC 8032 and RFC 8439 |
| W-10b | The eight §25 contracts as executable interfaces; in-memory providers for all eight; SQLite providers for aggregate store, ledger and event stream; 41 conformance tests (§25.10) |
| W-14 | Targeted rule-engine families for negative edges, exact path depth and layer overrides (900 vectors) and five more purpose-check vectors |
| Spec fixes | Map keys in UCB are bare varuints; KEY_REQUEST proof of possession is the field-0 signature (field 7 removed) |
| Repository | Top-level `README.md` and `conformance/run_all.py` run every suite with one command |

### Changes in 1.0.3

| Item | Change |
|---|---|
| W-11 | Exact formulas, default parameters and missing-input values for all 33 likelihood factors; list of hard indicators (§12.1.3). Impact formula wording corrected to noisy-OR only. |
| W-13 | UCP Canonical Binary encoding and layouts for 13 signed artifacts: edge bundles, status and key-list deltas, digital keys, access challenge/response, evidence segments, telemetry, attestation evidence, key requests, OTA manifests, mission and run tokens (§17.14) |
| W-12 | Reference CPL engine in `policy/engine`: lexer, parser, type checker (SR-1..SR-9), seed functions, three-valued evaluator, combining and layer logic |
| W-10a | Rule-engine conformance suite in `policy/conformance`: 12,800 generated and 107 hand-written vectors, all passing |
| Spec fixes found while implementing | Added `if`, `scope`, `salience` to the keyword list; edge predicates accept codes; new SR-9 (no year/month durations); `deny-overrides` and the decision pipeline now use one precedence order (DENY > DEFER > CHALLENGE > PERMIT); challenge merging defined as intersection of allowed methods; a layer result of CHALLENGE or DEFER no longer falls to default deny; rule ties broken by declaration order; new §15.3.5 fixing unknown-value semantics; §14.1.3 examples corrected to use `action.code`, `subject.uid` and `resource.uid` as the grammar requires |

### Changes in 1.0.2

| Item | Change |
|---|---|
| W-1 | Meaning, Relationships, Constraints added to all ontology concepts (§02) |
| W-2 | 114 objects specified with full field tables; 30 supporting objects added (§06.13); §06.12 purpose and relationship index |
| W-3 | Generic governed-definition state machine (§07.31), 19 specific machines (§07.32), coverage index (§07.33), lifecycle rows (§08.30) |
| W-4 | Registry specification matrix (§09.8) and code-list registries (§09.9); Authority, Relationship, Function, Model and Trust Purpose registries now defined |
| W-5 | Dependency and target columns on all 165 sub-capabilities; platform capabilities expanded (§04) |
| W-6 | Contract conventions (§17.12) and endpoint catalog (§17.13), adding physical access, digital keys, vehicles, robots, drones, fleet updates, federation and subscription endpoints |
| W-7 | Payload field type dictionary (§18.4); renamed four fields that reused one name with different types (`amount`/`remaining` in quota events, `value` in flag and drift events, threat-level fields) |
| W-8 | Formal grammar, token rules, type system, static rules and function registry for the policy language (§14.1.4–14.1.7); examples rewritten to parse under it |
| W-9 | Domain metrics for tenancy, machine identity, jurisdiction and sovereignty, localization, and contracts (§28.2.16–28.2.20) |
