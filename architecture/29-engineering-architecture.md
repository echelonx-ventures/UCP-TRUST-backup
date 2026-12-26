# SECTION 29 — ENGINEERING ARCHITECTURE

> How the platform is built, tested, versioned, released and governed as software — so that the constitution's laws are enforced by the engineering system, not by memory.

---

## 29.1 Repository Structure

Monorepo or polyrepo are both permitted; the **logical structure** below is mandatory. (Recommended: monorepo for contracts, kernel, and conformance suites to guarantee atomic contract evolution; domain modules may live in separate repositories that depend on published contract versions.)

```
ucp-trust/
├── constitution/                     # Normative architecture (this corpus), ADRs, RFCs, amendments
│   ├── architecture/                 # sections 00–30
│   ├── adr/                          # ADR-nnnn-title.md
│   └── rfc/                          # proposals under review
├── kernel/                           # Canonical Kernel: UID, Timestamp/HLC, Digest, Signature, LocalizedText,
│                                     #   Ref, Expression AST, error taxonomy, CallContext
├── contracts/
│   ├── objects/                      # COM schemas (§06) — versioned
│   ├── events/                       # event schemas (§18)
│   ├── apis/                         # API contracts (§17): resource, query, event, device, agent, federation
│   ├── infrastructure/               # §25 contract interfaces
│   └── registries/                   # seed registry entries (types, actions, purposes, algorithms, jurisdictions)
├── policy/
│   ├── cpl/                          # Canonical Policy Language spec & grammar
│   ├── compiler/                     # CPL → bundle
│   ├── engine/                       # reference rule engine
│   ├── seed-policies/                # constitutional, platform, industry-profile policies
│   └── conformance/                  # rule engine conformance vectors (≥10k)
├── modules/                          # one per bounded context (§05), hexagonal layout (§24.3)
│   ├── identity/ registration/ authentication/ federation/ machine-identity/ tenancy/
│   ├── decision/ authority/ entitlements/ relationships/ policy-admin/
│   ├── trust/ risk/ fraud/ attestation/
│   ├── governance/ compliance/ consent/ privacy/ contracts/
│   ├── jurisdiction/ sovereignty/ localization/ language/
│   ├── devices/ iot/ physical-access/ digital-keys/ vehicles/ robots/ drones/
│   ├── agents/ ai-agents/
│   ├── evidence/ audit/ forensics/
│   ├── continuity/ succession/ inheritance/
│   └── registry/ workflow/ notification/ crypto/
├── adapters/                         # infrastructure & protocol adapters (each with conformance results)
│   ├── infrastructure/<contract>/<provider>/
│   └── protocols/<category>/<protocol>/
├── edge/                             # edge runtime & edge-lite profiles
├── workflows/                        # workflow definitions (§16), versioned
├── industry-profiles/                # bundles of registry entries, policies, workflows (§05.41)
├── sdks/                             # PEP SDKs, client SDKs (generated from contracts)
├── experience/                       # end-user, admin, auditor, developer UIs (API clients only)
├── conformance/                      # cross-cutting suites: infrastructure (CT-*), protocol, fitness functions
├── deploy/                           # deployment profiles (§26) as declarative descriptors
├── ops/                              # runbooks (executable), playbooks, SLO definitions, dashboards
├── security/                         # threat models, detections, crypto policies, ceremony scripts
└── tools/                            # linters, architecture tests, generators
```

## 29.2 Modular Boundaries

| Rule | Enforcement |
|---|---|
| MB-1 Domain core has no infrastructure imports | Architecture test (FF-NEUTRAL) fails build |
| MB-2 Modules interact only via `contracts/` | Dependency analyzer; forbidden-import rules |
| MB-3 No shared persistence across modules | Infrastructure descriptors validated: one owner per store |
| MB-4 State changes only via state machines | Static check: `state` field setter private to state machine; mutation tests |
| MB-5 Every command authorizes via DEC | Generated command handlers include authorization step; architecture test asserts presence |
| MB-6 Every transition emits event + evidence | Unit-of-work API requires outbox entries; tests assert |
| MB-7 Personal fields annotated | Schema linter: fields without classification fail |
| MB-8 Enumerations from registries | Linter forbids hardcoded enum lists for registry-governed types |
| MB-9 Localizable text | Linter forbids user-facing literal strings outside catalogs |
| MB-10 Crypto via Crypto Port only | Forbidden direct crypto library use outside `crypto` module adapters |

## 29.3 Versioning Strategy

| Artifact | Scheme | Compatibility Rule |
|---|---|---|
| Constitution & corpus | SemVer (§01.9.2) | MAJOR → 12-month migration window |
| Object schemas | `major.minor.patch` | Minor: additive optional fields; Major: new schema id, dual-write period, converters |
| Event schemas | Same as objects | Consumers must ignore unknown fields; producers dual-publish during major transitions |
| APIs | Major in path; minor additive | ≥ 12 months deprecation for majors; sunset headers |
| CPL language | `cpl/<major>.<minor>` | Bundles declare CPL version; engines support N−1 major |
| Policy bundles | Content digest + monotonic sequence | Edge supports N−2 bundle formats |
| Trust/risk models | `model-name-x.y.z` | Recorded in every decision |
| Workflow definitions | Integer versions | Running instances pinned |
| Registry entries | Entry version + registry snapshot version | Codes immutable |
| Adapters | SemVer + contract version declared | Must pass conformance of declared contract version |
| Edge runtime | SemVer | Control plane supports N−2 |
| Deployable artifacts | Immutable digests; release trains named by date | Signed provenance |

Schema evolution workflow: propose change → compatibility check (Schema Registry) → consumer impact report (from subscriptions registry) → approval → publish → generate SDKs.

## 29.4 Testing Strategy

### 29.4.1 Test Pyramid & Specialized Suites

| Layer / Suite | Scope | Gate |
|---|---|---|
| Unit | Domain logic, invariants, state machine guards | Every commit |
| Property-based | Invariants: attenuation (child ⊆ parent), trust bounds, risk monotonicity, combining algorithm laws | Every commit (domain, decision, authority modules) |
| Contract tests | Producer/consumer for APIs & events | Every commit |
| State machine tests | Every legal transition succeeds; every illegal transition rejected (generated from §07 tables) | Every commit |
| Rule engine conformance | ≥ 10 000 vectors; differential online/edge/reference | Every engine change |
| Policy tests | Per policy test suites; mutation testing for critical policies; SMT property checks | Every policy change |
| Infrastructure conformance (CT-*) | Each adapter against §25 suites | Every adapter release |
| Integration | Module + real adapters in ephemeral environment | Every merge |
| End-to-end journeys | Registration→login→decision; access request; door unlock (simulated controller); vehicle share; robot mission; agent tool call with checkpoint | Every release candidate |
| Determinism | Replay sampled decisions across engine versions | Every release |
| Performance | Latency budgets per DU (§24.7.2), throughput per instance | Every release candidate |
| Scale | Cell-level load at 1.5× planned peak; graph super-node scenarios | Each wave |
| Chaos/resilience | Zone/region loss, partitions, clock skew, P0 lane saturation, edge disconnect | Monthly + pre-release |
| Security | SAST, dependency & secret scanning, DAST, fuzzing (token/cert/CPL/device protocol parsers), threat-model regression tests | Continuous |
| Red team | Digital, physical (locks/readers), device firmware, AI-agent (prompt injection, mandate escape) | Each release wave |
| Privacy tests | Classification coverage, erasure propagation end-to-end, purpose enforcement, telemetry scrubbing | Every release |
| Compliance tests | Control tests executed in staging with synthetic evidence | Every release |
| Accessibility & localization | WCAG-conformant UIs; RTL, pluralization, long strings, script coverage | Every UI release |
| Fairness | Proofing & risk outcome disparities on evaluation datasets | Every model version |
| Fitness functions | FF-* from §01.9.5 | Continuous (CI + production) |

### 29.4.2 Test Data

Synthetic identities, devices, graphs and evidence generated by a governed generator; production data never used in non-production environments, except via privacy-approved, anonymized datasets for model evaluation.

### 29.4.3 Conformance Program

Third-party adapters, edge runtimes, and PEP SDK integrations obtain **UCP Conformance Certificates** (registered in `RGY-PROTO`), required before production use.

## 29.5 Release Strategy

| Element | Design |
|---|---|
| Trunk-based development | Short-lived branches; feature flags for incomplete features |
| Build | Hermetic, reproducible (mandatory for Z0–Z2 components); SBOM + signed provenance per artifact |
| Promotion pipeline | Build → test suites → staging cells → canary cell (internal tenants) → wave 1 (low-risk cells) → wave 2 → all |
| Health gates | SLO burn, error rates, decision replay mismatches (must be 0), evidence lag, security detections |
| Automatic rollback | On gate breach; database changes are expand/contract to allow rollback |
| Feature activation | Per tenant/profile/sovereign domain via feature governance; regulated features require compliance sign-off |
| Policy & model releases | Separate pipelines from code (§14.7, §12.6) with shadow phases |
| Edge releases | OTA governance (§22.7) for edge runtimes |
| Release notes | Machine-readable change manifests: schema changes, API deprecations, policy defaults, model versions |
| Cadence | Continuous for services (multiple per day, progressive); monthly release train for on-prem/air-gapped bundles; quarterly LTS for sovereign/air-gapped |
| Emergency fixes | Expedited path with Security Review Board approval; still signed, still progressive (faster waves) |

## 29.6 Governance Strategy (Engineering)

| Mechanism | Purpose |
|---|---|
| ADRs | Every significant decision recorded: context, options, decision, consequences, links to sections |
| RFCs | Cross-domain changes, new registries, contract majors; public comment period internally |
| Architecture Council review | ADRs touching kernel, contracts, decision plane, security zones |
| CODEOWNERS-equivalent | Domain owners approve changes to their modules; security owners on crypto, CKM, EVD, DEC |
| Two-person review | All changes; Z0–Z2 components require security reviewer |
| Fitness function dashboard | FF-* status visible; regressions block release |
| Tech debt register | Linked to fitness functions & SLOs; budgeted per quarter |
| Dependency governance | Approved dependency list; license policy; vulnerability SLAs (critical ≤ 7 days) |
| Engineering metrics | Lead time, deployment frequency, change failure rate, MTTR, plus platform-specific: replay mismatch rate, evidence completeness, revocation SLO attainment |
| Documentation as code | Corpus and runbooks versioned with code; drift detection between contracts and docs |
| Inner-source for adapters | Contribution model for protocol/infrastructure adapters with conformance gates |

## 29.7 Delivery Roadmap (by Release Wave, §04.0.2)

| Wave | Engineering Scope | Exit Criteria |
|---|---|---|
| W1 Foundation | Kernel, contracts, registries, IDN, ATN (passkey/password/OTP), TEN, AUT, ENT, POL, DEC (online), EVD, CKM, WFL, NTF, OBS; 2 infrastructure providers per contract; P-ENTERPRISE packaging | Fitness functions green; decision SLOs met at 10⁵ dps per cell; evidence completeness 100% |
| W2 Enterprise & Consumer | FED, REG (proofing/KYC/AML), IGA, PAM, TRS, RSK, FRD, CNS, PRV, JUR, SOV, L10N, CMP; industry profiles: workforce, CIAM, banking, streaming, e-commerce, cloud IAM | Compliance control tests for GDPR/SOC2/ISO mappings automated; multi-region active-active |
| W3 Physical & Machine | DEV, IOT, ATT, MID (attested workloads), PAC, DKY, VEH, edge runtime (E1/E2), OTA governance | Edge offline SLOs; physical red-team passed; life-safety profile enforcement verified |
| W4 Autonomy & Ecosystem | AIA, AGN (full), ROB, DRN, DID/VC, cross-sovereign trust frameworks, hybrid PQ in Z0–Z2 | Agent red-team (injection/mandate escape) passed; kill-path tests; QRL3 for Z0–Z2 |
| W5 Optimization | Formal verification of critical policies & combining algorithms; adaptive thresholds; M5 core | Core at M5 per §04 |
