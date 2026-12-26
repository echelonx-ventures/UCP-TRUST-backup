# SECTION 17 — API ARCHITECTURE

> APIs are **contract-first**, **versioned**, **resource-oriented**, and **protocol-neutral**. The canonical contracts below are expressed in an abstract notation; concrete bindings (request/response over HTTP, graph query, RPC, messaging, constrained-device protocols) are generated adapters that MUST preserve semantics. All examples use an HTTP-style binding for readability.

---

## 17.0 API Principles

| ID | Principle |
|---|---|
| API-1 | Every capability is reachable by API; UIs are API clients (AC-10). |
| API-2 | Contract-first: schemas in Schema Registry; code generated from contracts. |
| API-3 | Versioning: major in path/namespace (`/v1`); additive changes within major; deprecations ≥ 12 months. |
| API-4 | Every call is authenticated (client + subject), authorized by DEC, and evidenced when state-changing. |
| API-5 | Idempotency keys on all mutating operations. |
| API-6 | Optimistic concurrency via `version`/ETag. |
| API-7 | Pagination by opaque cursor; max page sizes enforced. |
| API-8 | Errors: canonical error model (17.10). |
| API-9 | Tenancy explicit: tenant derived from credentials; cross-tenant calls only via federation APIs. |
| API-10 | Sovereign routing: requests routed to the object's sovereign domain; global APIs return redirects/pointers, never cross-border data, unless a transfer mechanism permits. |
| API-11 | Purpose declaration: queries returning personal data require `purpose` parameter checked by CNS/PRV. |
| API-12 | Rate limits & quotas per client, tenant, principal; returned as standard headers. |
| API-13 | Localized messages via `Accept-Language`; machine codes stable. |

## 17.1 API Surface Map

```
┌────────────────────────────────────────────────────────────────────────────┐
│ Public APIs (relying parties, end users, developers)                       │
│   authn · tokens · userinfo · self-service · consent · wallet/VC · status  │
├────────────────────────────────────────────────────────────────────────────┤
│ Decision APIs (PEPs)   evaluate · batch · partial · reverse · simulate     │
├────────────────────────────────────────────────────────────────────────────┤
│ Admin APIs (tenant & platform admins)                                      │
│   identity · org/scope · roles · grants · policies · governance · registry │
├────────────────────────────────────────────────────────────────────────────┤
│ Device APIs   enrollment · attestation · bundles · telemetry · OTA         │
├────────────────────────────────────────────────────────────────────────────┤
│ Agent APIs    registration · mandates · tool gateway · runs · kill         │
├────────────────────────────────────────────────────────────────────────────┤
│ Federation APIs  partner metadata · assertions · signals · trust lists     │
├────────────────────────────────────────────────────────────────────────────┤
│ Event APIs   subscriptions · webhooks · streams (§18)                      │
├────────────────────────────────────────────────────────────────────────────┤
│ Graph Query API (read-only, purpose-scoped)                                │
└────────────────────────────────────────────────────────────────────────────┘
```

## 17.2 REST (Resource-Oriented) API — Canonical Resources

Base: `/{api-version}/tenants/{tenant}/…` (tenant implicit for tenant-scoped credentials).

### 17.2.1 Identity

| Method | Path | Contract |
|---|---|---|
| POST | `/principals` | `CreatePrincipalRequest{principal_type, identifiers[], attributes[], persona?}` → `Principal` (PENDING) |
| GET | `/principals/{uid}` | → `Principal` (attributes filtered by purpose & caller authority) |
| PATCH | `/principals/{uid}` | merge-patch of mutable fields; `If-Match` required |
| POST | `/principals/{uid}:activate` / `:suspend` / `:reactivate` / `:deactivate` | `TransitionRequest{reason_code, comment}` → `Principal` |
| POST | `/principals:merge` | `{survivor, merged, justification}` → `MergeRecord` (SoD approval may DEFER → 202 + approval ref) |
| GET | `/principals:resolve?namespace=&value=` | → `{uid}` or 404 (rate-limited; enumeration-resistant) |
| POST | `/principals/{uid}/identifiers` | `{namespace, value}` → `Identifier` (UNVERIFIED) |
| POST | `/principals/{uid}/identifiers/{id}:verify` | `{challenge_response}` |
| PUT | `/principals/{uid}/attributes/{attr_code}` | `{value, source, evidence_ref?}` |
| GET/POST | `/principals/{uid}/personas` | Persona |
| GET/POST | `/accounts`, `/accounts/{id}/profiles` | Account, Profile |
| POST | `/accounts/{id}/profiles/{pid}:restrict` | `{maturity_rating_max, spend_limit, pin}` |
| POST | `/principals/{uid}:pairwise?rp={partner}` | → pairwise identifier |
| GET | `/principals/{uid}/history?as_of=` | Bi-temporal history (auditor scope) |

### 17.2.2 Registration & Proofing

| Method | Path | Contract |
|---|---|---|
| POST | `/registrations` | `{journey, channel, locale, context}` → `RegistrationSession{id, next_step}` |
| POST | `/registrations/{id}/steps/{step}` | step payload → `{next_step | completed}` |
| POST | `/proofing-cases` | `{principal, target_ial, jurisdiction}` → `ProofingCase{required_evidence[]}` |
| POST | `/proofing-cases/{id}/evidence` | `{evidence_type, payload_ref | presentation}` |
| GET | `/proofing-cases/{id}` | status, assurance |
| POST | `/screenings` | `{subject, lists[]}` → `ScreeningCase` |
| POST | `/screenings/{id}/hits/{hit}:disposition` | `{decision, rationale}` (SoD) |

### 17.2.3 Authentication & Sessions

| Method | Path | Contract |
|---|---|---|
| POST | `/authn/transactions` | `{client, login_hint?, requested_aal, context}` → `{txn_id, challenges[]}` |
| POST | `/authn/transactions/{id}/responses` | `{method, response}` → `{status, next_challenges? , session?}` |
| GET/POST/DELETE | `/principals/{uid}/authenticators` | enroll (2-phase: options → attestation), list, revoke |
| GET | `/sessions?principal=` | list |
| DELETE | `/sessions/{sid}` | revoke (`?scope=family` revokes descendants) |
| POST | `/sessions/{sid}:step-up` | → challenge |
| POST | `/recovery-cases` | start recovery |

Token endpoints follow the registered federation protocol adapters (§17.8); canonical operations: `issue`, `refresh`, `exchange`, `introspect`, `revoke`.

### 17.2.4 Authorization (Decision API)

| Method | Path | Contract |
|---|---|---|
| POST | `/decisions` | `DecisionRequest` → `Decision` (p99 ≤ 10 ms target) |
| POST | `/decisions:batch` | `{requests[] ≤ 1000}` → `{decisions[]}` |
| POST | `/decisions:partial` | `{subject, action, resource_type, context}` → `{filter: ResidualExpression}` (translate to query predicates) |
| POST | `/decisions:reverse` | `{action, resource}` → `{subject_selectors[]}` (paged; admin scope) |
| POST | `/decisions:simulate` | `{requests[] | replay_window, policy_overrides (draft versions)}` → `{diff report}` |
| POST | `/decisions:explain` | `{decision_ref}` → `Explanation` (audience-scoped) |
| POST | `/checks:relationship` | `{subject, relation, object, consistency_token?}` → `{allowed, token}` |

**Decision request example:**
```json
{
  "request_id": "urn:ucp:req:eu1:acme:01J8...",
  "subject": { "principal_ref": "urn:ucp:principal:eu1:acme:01H...", "session_ref": "urn:ucp:session:eu1:acme:01J...",
               "acting_agent_ref": null },
  "action": "bank:account.transfer",
  "resource": { "resource_ref": "urn:ucp:resource:eu1:acme:acct-01H..." },
  "context": { "time": "2026-10-04T10:15:02.120Z", "channel": "MOBILE",
               "transaction": { "amount": "12500.00", "currency": "EUR", "counterparty_ref": "..." },
               "device_ref": "urn:ucp:device:eu1:acme:01G...", "geo": { "country": "DE" } },
  "purpose": "SERVICE_DELIVERY",
  "pep_ref": "urn:ucp:workload:eu1:acme:payments-gw",
  "requested_obligation_support": ["NOTIFY_OWNER", "LIMIT_AMOUNT", "LOG_ENHANCED"]
}
```
**Decision response example:**
```json
{
  "outcome": "CHALLENGE",
  "challenge": { "required_aal": "AAL2", "methods": ["PASSKEY", "HW_SECURITY_KEY"], "reason": "HIGH_VALUE_NEW_PAYEE" },
  "obligations": [{ "type": "NOTIFY_OWNER", "fulfillment": "AFTER" }],
  "ttl": "PT0S",
  "explanation": { "summary": "Additional verification is required for this transfer.", "deciding_step": "RISK" },
  "versions": { "policy_bundle": "sha256:9f…", "trust_model": "trust-4.2.0", "risk_model": "risk-7.1.3" },
  "evidence_ref": "urn:ucp:evidence:eu1:acme:01J8..."
}
```

### 17.2.5 Authority, Entitlements, Relationships

| Method | Path | Contract |
|---|---|---|
| POST | `/roots-of-authority` | ceremony-backed (platform/tenant admin + quorum) |
| POST | `/grants` | `{grantee_selector, grant_type, payload_ref, scope, constraints, valid_until, redelegable}` → `AuthorityGrant` (201 or 202 pending approval) |
| GET | `/grants/{id}/chain` | → ordered chain with validity of each link |
| POST | `/grants/{id}:revoke` | `{reason, cascade: true}` |
| GET | `/principals/{uid}/effective-authority?scope=` | computed, explainable |
| POST | `/delegations` | Mandate payload → Delegation (OFFERED) |
| POST | `/delegations/{id}:accept` / `:revoke` / `:pause` |  |
| CRUD | `/roles`, `/roles/{id}/versions` | Role definitions (versioned) |
| POST | `/role-assignments` | assign (time-bound) |
| CRUD | `/entitlement-products`, `/entitlement-grants` | plans, memberships |
| POST | `/entitlement-grants/{id}/quota:consume` | `{feature, amount, idempotency}` → remaining |
| CRUD | `/relationships` | typed edges; `:accept`, `:verify`, `:end` |
| CRUD | `/households`, `/households/{id}/members` |  |
| CRUD | `/groups`, `/groups/{id}/members` |  |
| CRUD | `/scopes` (org/OU/account/project tree), `/scopes/{id}:move` (governed), `/scopes/{id}/ceiling` |  |

### 17.2.6 Policy & Governance

| Method | Path | Contract |
|---|---|---|
| CRUD | `/policies`, `/policies/{id}/versions` | CPL source + metadata |
| POST | `/policies/{id}/versions/{v}:validate` | → findings |
| POST | `/policies/{id}/versions/{v}:simulate` | → impact report |
| POST | `/policies/{id}/versions/{v}:submit` / `:approve` / `:activate` / `:rollback` |  |
| GET | `/bundles/{scope}?since=` | signed bundle / delta (PDP & edge) |
| CRUD | `/access-requests` (+ `:approve`, `:reject`, `:cancel`) | IGA |
| CRUD | `/certification-campaigns`, `/certification-items/{id}:decide` |  |
| CRUD | `/sod-rules`, GET `/sod-violations` |  |
| POST | `/elevations` (+ `:approve`, `:activate`, `:end`) | PAM JIT |
| POST | `/break-glass/{id}:unseal` (quorum) / `:reseal` |  |
| CRUD | `/change-requests` |  |

### 17.2.7 Trust, Risk, Fraud

| Method | Path | Contract |
|---|---|---|
| GET | `/trust/{subject}?purpose=` | TrustScore (with explanation per caller scope) |
| POST | `/trust/signals` | ingest TrustSignal (trusted sources only) |
| POST | `/risk/assessments` | `{occurrence}` → RiskAssessment |
| CRUD | `/risk/threshold-sets`, `/risk/appetite` |  |
| GET/POST | `/fraud/alerts`, `/fraud/cases`, `/fraud/cases/{id}:disposition` |  |

### 17.2.8 Consent, Privacy, Compliance, Jurisdiction

| Method | Path | Contract |
|---|---|---|
| GET | `/consent/requirements?context=` | which consents needed |
| POST | `/consents` | ConsentRecord → receipt |
| POST | `/consents/{id}:withdraw` | partial/full |
| GET | `/consents?subject=` | preference center |
| POST | `/dsr` | DataSubjectRequest |
| GET | `/dsr/{id}` | status & deadline |
| CRUD | `/data-assets`, `/processing-activities`, `/retention-schedules`, `/legal-holds` |  |
| GET | `/compliance/posture?scope=&framework=` | posture |
| GET | `/compliance/controls/{id}/results` |  |
| GET | `/jurisdictions/{code}`, POST `/jurisdictions:resolve` | applicable set |

### 17.2.9 Credentials & Keys

| Method | Path | Contract |
|---|---|---|
| POST | `/keys` | generate in boundary (`algorithm`, `purpose`, `protection`) |
| POST | `/keys/{id}:rotate` / `:sign` / `:verify` / `:encrypt` / `:decrypt` (data-plane, workload-only) |  |
| POST | `/certificates` (CSR) | issue per profile |
| POST | `/certificates/{id}:revoke` |  |
| GET | `/status/{list-id}` | public status list (cacheable, signed) |
| POST | `/credentials/vc:issue` / `:revoke` / `:verify-presentation` |  |

### 17.2.10 Evidence, Audit, Forensics

| Method | Path | Contract |
|---|---|---|
| GET | `/evidence/{id}` | record (payload per authority) |
| GET | `/evidence/{id}/proof` | inclusion proof to seal |
| GET | `/evidence?subject=&from=&to=&class=` | query (auditor/investigator scope; access evidenced) |
| GET | `/evidence/seals/{segment}` | seals |
| POST | `/audit/packages` | build export package (signed) |
| CRUD | `/investigations` (+ legal hold) |  |
| POST | `/decisions/{id}:replay` | deterministic replay |

## 17.3 GraphQL-Style Query API (read-optimized, purpose-scoped)

Schema excerpt (abstract SDL):

```graphql
type Principal { uid: ID!, type: PrincipalType!, state: State!, displayName(locale: String): String
  identifiers(purpose: Purpose!): [Identifier!]!
  attributes(codes: [String!], purpose: Purpose!): [Attribute!]!
  roles(scope: ID): [RoleAssignment!]!
  grants(direction: GrantDirection, state: GrantState): [AuthorityGrant!]!
  relationships(types: [RelationshipType!], depth: Int = 1): [Relationship!]!
  devices: [Device!]!  sessions(active: Boolean): [Session!]!
  trust(purpose: TrustPurpose!): TrustScore
  effectiveAuthority(scope: ID!): EffectiveAuthority! }
type Device { uid: ID!, class: DeviceClass!, state: State!, posture: Posture!, owner: Principal, accountableParties: [Principal!]! }
type AgentInstance { uid: ID!, class: AgentClass!, deployer: Principal!, mandates: [Mandate!]!, toolGrants: [ToolGrant!]!, runs(last: Int): [AgentRun!]! }
type Query { principal(uid: ID!): Principal  device(uid: ID!): Device  agent(uid: ID!): AgentInstance
  whoCan(action: String!, resource: ID!): [SubjectSelector!]!
  accessReview(scope: ID!): AccessReviewView! }
```

Rules: field-level authorization via DEC (each resolver issues batch decisions); query cost analysis (depth ≤ 6, complexity budget per client); persisted queries for production clients; no mutations through the graph API (mutations via REST/RPC commands to preserve command semantics & evidence).

## 17.4 Event APIs

| Operation | Contract |
|---|---|
| `POST /subscriptions` | `{event_types[], filter (CPL predicate on envelope), delivery: {webhook|stream|queue}, format, secret/key ref}` |
| Webhook delivery | Signed payload (`signature` over canonical bytes + timestamp); at-least-once; retries with backoff ≥ 24h; dead-letter accessible via API |
| Stream delivery | Ordered per partition key (subject uid); consumer offsets managed by client |
| `GET /subscriptions/{id}/dead-letters` / `:replay?from=` | Recovery |
| Security event sharing | Federation signal adapter (transmit/receive) |

Events carry the envelope defined in §18.0; payload schemas versioned in Schema Registry.

## 17.5 Public APIs

| Group | Operations |
|---|---|
| End-user self-service | profile, identifiers, authenticators, sessions, devices, consents, data export (DSR), delegations, household, keys sharing, connected agents & their mandates |
| Relying party integration | federation protocol endpoints (via adapters), userinfo (claims by consent), token introspection, logout |
| Developer | client registration (dynamic, policy-gated), API keys (restricted-tier), sandbox tenants |
| Verifier | status lists, issuer metadata, VC verification, trust lists |

## 17.6 Admin APIs

Platform admin (platform tenant only) and tenant admin. All admin APIs:
- require AAL3 (phishing-resistant, hardware-bound) sessions with device posture COMPLIANT;
- emit governance evidence;
- support `dry_run=true` to simulate effects;
- support bulk operations with per-item results and transactional semantics declared (all-or-nothing vs best-effort).

## 17.7 Device APIs

| Operation | Notes |
|---|---|
| `POST /devices:import-birth-identities` | Manufacturer-signed batches |
| `POST /devices:claim` | Voucher/claim code |
| `POST /devices/{id}/bootstrap` | Birth-credential mutual auth → attestation nonce |
| `POST /devices/{id}/attestations` | Evidence → AttestationResult |
| `POST /devices/{id}/credentials:issue` | Operational cert (CSR) |
| `GET /devices/{id}/bundle?since_seq=` | Signed edge bundle / delta (policy, key lists, status) |
| `POST /devices/{id}/evidence:upload` | Buffered evidence (chained, signed) |
| `POST /devices/{id}/telemetry` | Signed telemetry (posture, safety) |
| `GET /devices/{id}/ota/next` | OTA manifest (signed, campaign-scoped) |
| `POST /devices/{id}/commands/{cmd}:ack` | Command execution evidence |

Constrained-device binding: compact binary encoding, connectionless transport adapters, payloads ≤ device MTU, pre-shared bootstrap via birth identity; same canonical semantics.

## 17.8 Federation APIs

| Operation | Notes |
|---|---|
| Partner metadata publish/consume | Signed metadata; key rollover |
| Assertion/token issuance (as IdP) | Via protocol adapters registered in `RGY-PROTO` |
| Assertion acceptance (as RP) | ACL claim mapping; FAL ceiling |
| Trust list publication / consumption | Signed lists; anchors & issuers |
| Cross-tenant remote checks | `POST /federation/checks` signed request/response for cross-partition ReBAC |
| Shared security signals | Transmit/receive session revocation, credential compromise, account disabled |
| VC issuance/verification | Format & DID-method adapters |

## 17.9 Agent APIs

| Operation | Notes |
|---|---|
| `POST /agent-classes` / `:certify` | Governance |
| `POST /agents` | Instance with deployer & model binding |
| `POST /agents/{id}/attestations` | Runtime/model attestation |
| `POST /agents/{id}/mandates` | Principal issues mandate (human step-up) |
| `POST /agents/{id}/tool-grants` | Tool owner/admin |
| `POST /tool-gateway/invoke` | **The** runtime PEP for agent actions: `{agent, run, tool, action, args_digest, args (policy-visible subset)}` → decision + constraints; or DEFER with checkpoint id |
| `GET /checkpoints/{id}` / `POST /checkpoints/{id}:approve|reject` | Principal approval |
| `POST /agents/{id}/runs` / `GET /runs/{id}` | Run lifecycle & evidence |
| `POST /agents/{id}:pause|resume|restrict|kill` | LAW 14 — kill requires only accountable party or principal-of-record authority; never requires the agent's cooperation |
| `GET /agents/{id}/mandate-credential` | Presentable mandate for external RPs |

## 17.10 Canonical Error Model

```json
{ "error": { "code": "AUTHZ_DENIED", "http_status": 403, "message": "<localized>",
  "reason_codes": ["POLICY_DENY"], "correlation_id": "…", "retryable": false,
  "remediation": { "type": "STEP_UP", "methods": ["PASSKEY"] }, "docs": "<link>" } }
```

| Code | Meaning |
|---|---|
| `INVALID_REQUEST`, `SCHEMA_VIOLATION` | Validation |
| `UNAUTHENTICATED`, `STEP_UP_REQUIRED` | Authentication |
| `AUTHZ_DENIED`, `AUTHZ_DEFERRED`, `OBLIGATION_UNSUPPORTED` | Authorization |
| `CONFLICT_VERSION`, `ILLEGAL_TRANSITION`, `GUARD_FAILED` | State |
| `SOD_VIOLATION`, `APPROVAL_REQUIRED` | Governance |
| `CONSENT_REQUIRED`, `NO_LAWFUL_BASIS`, `RESIDENCY_VIOLATION` | Privacy/sovereignty |
| `RATE_LIMITED`, `QUOTA_EXCEEDED` | Limits |
| `LEGAL_HOLD` | Retention |
| `DEPENDENCY_UNAVAILABLE` | Degraded |

## 17.11 API Security

- Client authentication: key-bound (mutual crypto or signed assertions); bearer-only static secrets are restricted-tier.
- Sender-constrained tokens (proof-of-possession) required for admin, agent, device, and financial APIs.
- Request signing for webhooks, device uploads, decision requests from PEPs.
- Input canonicalization before signature verification; strict schema validation; size limits.
- Anti-enumeration on resolution endpoints (uniform responses, rate limits, risk scoring).
- All APIs pass through the Decision Model for authorization of the API action itself (`ucp:<resource>.<operation>`).

---

## 17.12 Contract Conventions (normative)

These conventions make every endpoint in §17.13 fully specified by reference to the Canonical Object Model (§06).

| Convention | Rule |
|---|---|
| **Create<X>Request** | All fields of object X (§06) except system-managed fields: `uid`, `kind`, `version`, `state`, `created_at/by`, `updated_at/by`, `evidence_ref`, `etag`, and any field the object spec marks "system-maintained". Cardinality and constraints as in §06. |
| **Patch<X>** | Merge-patch over the mutable subset of Create<X>Request. Immutable fields named in §06 are rejected with `INVALID_REQUEST`. Requires `If-Match: <etag>`. |
| **Page<T>** | `{items: List<T>, next_cursor: String<512>?}`. Request params `cursor`, `limit` (default 50, max 500). |
| **TransitionRequest** | `{reason_code: Enum<ReasonCodeRegistry>, comment: LocalizedText?, effective_at: Timestamp?}` |
| **Pending** | When an approval policy applies, the response is `202 {status: PENDING_APPROVAL, approval_ref: UID, object_ref: UID}` and the object is in its PROPOSED/IN_REVIEW state. |
| **Headers** | `Idempotency-Key` (UID) required on every POST/PUT/PATCH/DELETE; `If-Match` on PATCH and on transitions of versioned objects; `X-Purpose` (Enum<PurposeRegistry>) on reads returning personal data; `Accept-Language` for localized fields. |
| **CRUD** | Expands to: `POST /x` (Create<X>Request → 201 X), `GET /x` (filter params + paging → Page<X>), `GET /x/{id}` (→ X), `PATCH /x/{id}` (Patch<X> → X), `DELETE /x/{id}` (→ 204; for governed objects this retires rather than deletes). |
| **Authz action** | Each operation is itself authorized as `ucp:<resource>.<operation>` (e.g. `ucp:principal.create`). Listed in §17.13 where not obvious. |
| **Errors** | Every endpoint may return the common errors `INVALID_REQUEST`, `SCHEMA_VIOLATION`, `UNAUTHENTICATED`, `STEP_UP_REQUIRED`, `AUTHZ_DENIED`, `RATE_LIMITED`, `QUOTA_EXCEEDED`, `DEPENDENCY_UNAVAILABLE`, `CONFLICT_VERSION` (writes). §17.13 lists only endpoint-specific errors. |

## 17.13 Endpoint Contract Catalog

### 17.13.1 Identity

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /principals` | Create<Principal>Request + `identifiers: List<{namespace, value}>` | 201 Principal (PENDING) | `CONFLICT` (identifier in use), `ILLEGAL_TRANSITION` |
| `GET /principals/{uid}` | header X-Purpose | Principal (attributes filtered by purpose and caller authority) | `NOT_FOUND` |
| `PATCH /principals/{uid}` | Patch<Principal> | Principal | — |
| `POST /principals/{uid}:activate` · `:suspend` · `:reactivate` · `:deactivate` | TransitionRequest | Principal | `ILLEGAL_TRANSITION`, `GUARD_FAILED` |
| `POST /principals:merge` | `{survivor_ref: UID, merged_ref: UID, justification: LocalizedText}` | 201 MergeRecord `{survivor_ref, merged_ref, evidence_ref}` or 202 Pending | `SOD_VIOLATION`, `LEGAL_HOLD` |
| `POST /principals/{uid}:split` | `{new_principals: List<Create<Principal>Request>, reattribution: List<{evidence_ref: UID, to_index: Int}>}` | 201 `{new_refs: List<UID>}` | `SOD_VIOLATION` |
| `GET /principals:resolve` | query `namespace: Enum<IdentifierNamespaceRegistry>`, `value: String<1024>` | `{uid: UID}` | `NOT_FOUND` (uniform timing) |
| `POST /principals/{uid}/identifiers` | `{namespace, value, is_login_identifier: Boolean}` | 201 Identifier (UNVERIFIED) | `CONFLICT` |
| `POST /principals/{uid}/identifiers/{id}:send-verification` | `{channel: Enum<ChannelRegistry>}` | 202 `{expires_at: Timestamp}` | `RATE_LIMITED` |
| `POST /principals/{uid}/identifiers/{id}:verify` | `{challenge_response: String<256>}` | Identifier (VERIFIED) | `GUARD_FAILED` (expired/invalid) |
| `DELETE /principals/{uid}/identifiers/{id}` | — | 204 | `GUARD_FAILED` (last login identifier) |
| `PUT /principals/{uid}/attributes/{attr_code}` | `{value: Document, source: Enum<TrustSourceRegistry>, evidence_ref: UID?}` | Attribute | `SCHEMA_VIOLATION` (value type), `NO_LAWFUL_BASIS` |
| `DELETE /principals/{uid}/attributes/{attr_code}` | — | 204 | `LEGAL_HOLD` |
| `GET /principals/{uid}/personas` · `POST` | — · Create<Persona>Request | Page<Persona> · 201 Persona | — |
| `GET /accounts` · `POST /accounts` · `GET/PATCH /accounts/{id}` | filters `holder`, `type` · Create<Account>Request · Patch<Account> | Page<Account> · 201 Account · Account | `GUARD_FAILED` (no OWNER) |
| `POST /accounts/{id}:freeze` · `:unfreeze` · `:close` · `:memorialize` | TransitionRequest (+ `authority_ref: UID` for freeze) | Account | `ILLEGAL_TRANSITION`, `LEGAL_HOLD` |
| `GET /accounts/{id}/profiles` · `POST` · `DELETE /…/{pid}` | — · Create<Profile>Request | Page<Profile> · 201 Profile · 204 | `QUOTA_EXCEEDED` (profiles_max) |
| `POST /accounts/{id}/profiles/{pid}:restrict` | `{maturity_rating_max: Code?, spend_limit: Money?, purchase_requires_approval: Boolean?, pin: String<12>?}` | Profile | `AUTHZ_DENIED` (not guardian/owner) |
| `POST /principals/{uid}:pairwise` | query `rp: UID` | `{pairwise_identifier: String<512>}` | `NOT_FOUND` (rp) |
| `GET /principals/{uid}/history` | query `as_of: Timestamp`, `tx_as_of: Timestamp?` | Principal (as of) + `versions: List<{version, valid_from, recorded_at}>` | — |

### 17.13.2 Registration & Proofing

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /registrations` | `{journey, channel, locale, context: ContextSnapshot, invite_ref: UID?}` | 201 RegistrationSession + `next_step: {step, form_schema_ref}` | `AUTHZ_DENIED` (bot/risk) |
| `POST /registrations/{id}/steps/{step}` | Document validated against the step's `form_schema_ref` | `{next_step?, completed: Boolean, principal_ref?}` | `SCHEMA_VIOLATION`, `CONSENT_REQUIRED` |
| `POST /proofing-cases` | `{principal_ref, target_ial: Enum<IAL>, jurisdiction_refs: List<UID>}` | 201 ProofingCase + `required_evidence: List<Enum<EvidenceTypeRegistry>>` | `NO_LAWFUL_BASIS` |
| `POST /proofing-cases/{id}/evidence` | `{evidence_type, payload_ref: UID? , presentation: Document?}` (exactly one) | ProofingCase | `INVALID_REQUEST` |
| `GET /proofing-cases/{id}` | — | ProofingCase | — |
| `POST /screenings` | `{subject_ref, lists: List<Enum<ScreeningListRegistry>>}` | 201 ScreeningCase | — |
| `POST /screenings/{id}/hits/{hit}:disposition` | `{decision: Enum{CLEARED, CONFIRMED}, rationale: LocalizedText}` | ScreeningCase | `SOD_VIOLATION` |

### 17.13.3 Authentication & Sessions

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /authn/transactions` | `{client_ref, login_hint: String<256>?, requested_aal: Enum<AAL>, context: ContextSnapshot}` | 201 `{txn_id, challenges: List<{method, challenge: Document, expires_at}>}` | `RATE_LIMITED` |
| `POST /authn/transactions/{id}/responses` | `{method: Enum<AuthnMethodRegistry>, response: Document}` | `{status: Enum{SUCCEEDED, CHALLENGED, FAILED, LOCKED}, next_challenges?, session?: {session_ref, tokens: Document}}` | `GUARD_FAILED` (expired challenge) |
| `GET /principals/{uid}/authenticators` | — | Page<Authenticator> | — |
| `POST /principals/{uid}/authenticators:begin` | `{method}` | `{enrollment_id, options: Document}` | `STEP_UP_REQUIRED` (session AAL too low) |
| `POST /principals/{uid}/authenticators:complete` | `{enrollment_id, attestation: Document}` | 201 Authenticator | `GUARD_FAILED` (attestation tier) |
| `DELETE /principals/{uid}/authenticators/{id}` | — | 204 | `GUARD_FAILED` (no recovery path left) |
| `GET /sessions` | query `principal: UID` | Page<Session> | — |
| `DELETE /sessions/{sid}` | query `scope: Enum{SESSION, FAMILY}` | 204 | — |
| `POST /sessions/{sid}:step-up` | `{required_aal: Enum<AAL>}` | `{txn_id, challenges}` | — |
| `POST /recovery-cases` | `{principal_hint: String<256>, trigger: Code, context: ContextSnapshot}` | 201 RecoveryCase (path selected) | `RATE_LIMITED` |
| `POST /recovery-cases/{id}/verification` | `{method, response: Document}` | RecoveryCase | `GUARD_FAILED` |
| `POST /recovery-cases/{id}:object` | `{channel_ref: UID}` | RecoveryCase (CANCELLED) | — |

### 17.13.4 Decisions

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /decisions` | DecisionRequest (§06.4.3) | Decision (§06.4.4) | `OBLIGATION_UNSUPPORTED` is returned as a DENY decision, not an error |
| `POST /decisions:batch` | `{requests: List<DecisionRequest>}` (≤ 1000) | `{decisions: List<Decision>}` (same order) | `INVALID_REQUEST` (> 1000) |
| `POST /decisions:partial` | `{subject, action, resource_type: Code, context: ContextSnapshot}` | `{filter: Expression, unknowns: List<String<128>>}` | — |
| `POST /decisions:reverse` | `{action, resource_ref, cursor?}` | Page<SubjectSelector> | `AUTHZ_DENIED` (admin scope only) |
| `POST /decisions:simulate` | `{requests: List<DecisionRequest>? , replay_window: {start, end}?, policy_overrides: List<{policy_ref, version}>}` | SimulationReport | — |
| `POST /decisions:explain` | `{decision_ref: UID, audience: Enum{REQUESTER, ADMIN, AUDITOR}}` | Explanation | `AUTHZ_DENIED` (audience) |
| `POST /decisions/{id}:replay` | — | `{original: Decision, replayed: Decision, match: Boolean}` | `NOT_FOUND` |
| `POST /checks:relationship` | `{subject: UID, relation: String<256>, object: UID, consistency_token: String<256>?}` | `{allowed: Boolean, consistency_token}` | — |

### 17.13.5 Authority, Entitlements, Relationships, Tenancy

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /roots-of-authority` | Create<RootOfAuthority>Request + `ceremony_evidence_ref: UID` | 201 RootOfAuthority (CEREMONY_PENDING or ACTIVE) | `APPROVAL_REQUIRED` |
| `POST /grants` | Create<AuthorityGrant>Request (chain computed by server) | 201 AuthorityGrant or 202 Pending | `GUARD_FAILED` (attenuation, ceiling, chain depth) |
| `GET /grants/{id}/chain` | — | `{links: List<{grant: AuthorityGrant, valid: Boolean}>, root: RootOfAuthority}` | — |
| `POST /grants/{id}:revoke` | TransitionRequest + `cascade: Boolean` (default true) | `{grant: AuthorityGrant, orphaned_count: Int64}` | — |
| `GET /principals/{uid}/effective-authority` | query `scope: UID` | `{permissions: List<PermissionStatement>, derivation: List<{grant_ref, path: List<UID>}>}` | — |
| `POST /delegations` | Create<Delegation>Request | 201 Delegation (OFFERED) | `GUARD_FAILED` (attenuation) |
| `POST /delegations/{id}:accept` · `:pause` · `:resume` · `:revoke` | TransitionRequest | Delegation | `ILLEGAL_TRANSITION` |
| `POST /accountable-parties` · `:accept` · `:transfer` · `:end` | Create<AccountablePartyBinding>Request · TransitionRequest · `{to_ref: UID}` · TransitionRequest | AccountablePartyBinding | `GUARD_FAILED` (coverage gap) |
| CRUD `/roles`; `POST /roles/{id}/versions` | Create<Role>Request · new version body | Role | `GUARD_FAILED` (cycle) |
| `POST /role-assignments` · `DELETE /role-assignments/{id}` | Create<RoleAssignment>Request | 201 RoleAssignment or 202 Pending · 204 | `SOD_VIOLATION` |
| CRUD `/entitlement-products`, `/entitlement-grants` | Create<EntitlementProduct>Request · Create<EntitlementGrant>Request | EntitlementProduct · EntitlementGrant | `GUARD_FAILED` (source missing) |
| `POST /entitlement-grants/{id}/quota:consume` | `{feature: Enum<FeatureRegistry>, quantity: Decimal(18,6)}` | `{remaining_quantity: Decimal(18,6)}` | `QUOTA_EXCEEDED` |
| `POST /entitlement-grants/{id}/members` · `DELETE …/{member}` | `{principal_ref}` | EntitlementGrant | `QUOTA_EXCEEDED` (max members) |
| CRUD `/relationships`; `POST /relationships/{id}:accept` · `:verify` · `:end` | Create<Relationship>Request · TransitionRequest | Relationship | `GUARD_FAILED` (types) |
| CRUD `/households`, `/households/{id}/members` | Create<Household>Request · `{principal_ref, member_role}` | Household | `QUOTA_EXCEEDED`, `GUARD_FAILED` (location policy) |
| CRUD `/groups`, `/groups/{id}/members` | Create<Group>Request · `{principal_ref}` | Group | `GUARD_FAILED` (FROZEN, cycle) |
| CRUD `/tenants` (platform admin) | Create<Tenant>Request | Tenant | `GUARD_FAILED` (< 2 root admins) |
| CRUD `/scopes`; `POST /scopes/{id}:move` | Create<ScopeNode>Request · `{new_parent_ref, simulation_ref}` | ScopeNode or 202 Pending | `GUARD_FAILED` (cycle, non-empty delete) |
| `PUT /scopes/{id}/ceiling` | Create<AuthorityCeiling>Request | AuthorityCeiling or 202 Pending | `GUARD_FAILED` (exceeds parent) |

### 17.13.6 Policy & Governance

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| CRUD `/policies`; `POST /policies/{id}/versions` | Create<Policy>Request (`source_text` in CPL) | Policy (DRAFT) | `SCHEMA_VIOLATION` (CPL parse error with line/column) |
| `POST /policies/{id}/versions/{v}:validate` | — | `{findings: List<{code, severity, rule_id?, message: LocalizedText}>}` | — |
| `POST /policies/{id}/versions/{v}:simulate` | `{replay_window: {start, end}}` | SimulationReport | — |
| `POST /policies/{id}/versions/{v}:submit` · `:approve` · `:reject` · `:activate` · `:rollback` | TransitionRequest (+ `mode: Enum{MONITOR, ENFORCE}` for activate) | Policy | `SOD_VIOLATION`, `GUARD_FAILED` (tests failing) |
| `GET /bundles/{scope}` | query `since_seq: Int64?` | `{bundle_ref, seq: Int64, digest, signature, payload_ref | delta_ref}` | — |
| CRUD `/access-requests`; `:approve` · `:reject` · `:cancel` | Create<AccessRequest>Request · TransitionRequest | AccessRequest | `SOD_VIOLATION` |
| CRUD `/certification-campaigns`; `POST /certification-items/{id}:decide` | Create<CertificationCampaign>Request · `{decision, comment?}` | CertificationCampaign · CertificationItem | `ILLEGAL_TRANSITION` (closed) |
| CRUD `/sod-rules`; `GET /sod-violations` | Create<SoDRule>Request · filters | SoDRule · Page<{principal_ref, rule_ref, status}> | — |
| `POST /elevations`; `:approve` · `:activate` · `:end` | Create<Elevation>Request · TransitionRequest | Elevation | `GUARD_FAILED` (not eligible) |
| `POST /break-glass/{id}:unseal` · `:reseal` · `:review` | `{custodian_approvals: List<ApprovalRecord>}` · TransitionRequest · `{outcome, comment}` | BreakGlassAccount | `GUARD_FAILED` (quorum) |
| `GET /privileged-sessions` · `POST /privileged-sessions/{id}:terminate` | filters · TransitionRequest | Page<PrivilegedSession> · PrivilegedSession | — |
| CRUD `/change-requests`; `:approve` · `:implement` · `:verify` | Create<ChangeRequest>Request · TransitionRequest | ChangeRequest | `SOD_VIOLATION` |

### 17.13.7 Trust, Risk, Fraud

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `GET /trust/{subject}` | query `purpose: Enum<TrustPurposeRegistry>` | TrustScore (explanation depth by caller scope) | — |
| `POST /trust/signals` | Create<TrustSignal>Request | 202 `{signal_ref}` | `AUTHZ_DENIED` (unregistered source) |
| `POST /risk/assessments` | `{occurrence: DecisionRequest | Document}` | RiskAssessment | — |
| CRUD `/risk/threshold-sets`; `GET/PUT /risk/appetite` | `{levels: Map<Enum<RiskLevel>, Score>}` · `{action_class: Code, max_auto: Enum<RiskLevel>, max_with_step_up: Enum<RiskLevel>}[]` | ThresholdSet · Appetite | `GUARD_FAILED` (outside Board bounds) |
| `GET /fraud/alerts` · `POST /fraud/alerts/{id}:triage` | filters · `{action: Enum{ESCALATE, DISMISS, MERGE}, target_ref?, reason?}` | Page<FraudAlert> · FraudAlert | — |
| CRUD `/fraud/cases`; `POST /fraud/cases/{id}:disposition` | Create<FraudCase>Request · `{disposition, loss_amount?, label: Enum<FraudLabelRegistry>, usable_for_training: Boolean}` | FraudCase | `SOD_VIOLATION` (assignee is subject) |

### 17.13.8 Consent, Privacy, Compliance, Jurisdiction

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `GET /consent/requirements` | query `subject: UID`, `purposes: List<Code>`, `context: Code` | `{required: List<{purpose, template_ref, locale}>}` | — |
| `POST /consents` | Create<ConsentRecord>Request | 201 ConsentRecord + ConsentReceipt | `GUARD_FAILED` (age/guardian), `INVALID_REQUEST` (bundled purposes) |
| `POST /consents/{id}:withdraw` | `{purposes: List<Code> | ALL}` | ConsentRecord + `propagation_job_ref` | — |
| `GET /consents` | query `subject: UID` | Page<ConsentRecord> | — |
| CRUD `/consent-templates`, `/lawful-bases` | Create<ConsentTemplate>Request · Create<LawfulBasisRecord>Request | ConsentTemplate · LawfulBasisRecord | `GUARD_FAILED` (missing locale) |
| `POST /dsr` · `GET /dsr/{id}` · `POST /dsr/{id}:extend` · `:respond` | Create<DataSubjectRequest>Request · — · `{reason, new_deadline}` · `{outcome, response_ref?, reason_code?}` | DataSubjectRequest | `GUARD_FAILED` (extension beyond maximum) |
| CRUD `/data-assets`, `/processing-activities`, `/retention-schedules`, `/legal-holds`, `/pias` | Create<X>Request for each | X | `GUARD_FAILED` (unclassified field, missing basis) |
| `POST /legal-holds/{id}:release` | TransitionRequest | LegalHold | `AUTHZ_DENIED` (not placing authority) |
| `GET /compliance/posture` | query `scope: UID`, `framework: Code` | `{score: Score, controls: List<{control_ref, status}>, findings_open: Int}` | — |
| `GET /compliance/controls/{id}/results` | query `from`, `to` | Page<{test_ref, result, at, result_digest}> | — |
| CRUD `/regulations`, `/compliance-obligations`, `/controls`, `/control-tests`, `/findings`, `/compliance-exceptions` | Create<X>Request for each | X | `GUARD_FAILED` (§07.31 guards) |
| `GET /jurisdictions/{code}` · `POST /jurisdictions:resolve` | — · `{subject_ref?, data_categories?, resource_ref?, context: ContextSnapshot}` | Jurisdiction · `{jurisdictions: List<UID>, conflicts: List<{rule_ref, jurisdictions}>}` | — |
| CRUD `/transfer-mechanisms` | Create<TransferMechanism>Request | TransferMechanism | — |

### 17.13.9 Credentials & Keys

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /keys` | `{algorithm: Enum<AlgorithmRegistry>, purpose: Set<Code>, protection: Code, key_domain: Code}` | 201 CryptoKey (public material only) | `GUARD_FAILED` (algorithm not permitted) |
| `POST /keys/{id}:rotate` | — | `{new_key: CryptoKey}` | — |
| `POST /keys/{id}:sign` · `:verify` | `{data_digest: Digest}` · `{data_digest, signature}` | `{signature: Signature}` · `{valid: Boolean}` | `ILLEGAL_TRANSITION` (key not ACTIVE) |
| `POST /keys/{id}:encrypt` · `:decrypt` | `{plaintext: Bytes, aad: Bytes?}` · `{ciphertext: Bytes, aad: Bytes?}` | `{ciphertext}` · `{plaintext}` | `AUTHZ_DENIED` (workload only) |
| `POST /certificates` | `{csr: Bytes, profile: Enum<CertificateProfileRegistry>, subject_ref}` | 201 Certificate | `GUARD_FAILED` (profile constraints) |
| `POST /certificates/{id}:revoke` | TransitionRequest | Certificate | — |
| `GET /status/{list-id}` | — | Signed status list (public, cacheable) | `NOT_FOUND` |
| `POST /credentials/vc:issue` | `{schema_ref, subject_identifier, claims: Document, format, holder_binding?}` | 201 VerifiableCredential | `AUTHZ_DENIED` (issuer not accredited) |
| `POST /credentials/vc:revoke` · `:suspend` | `{credential_ref}` + TransitionRequest | VerifiableCredential | — |
| `POST /credentials/vc:verify-presentation` | `{presentation: Document, challenge: String<256>, required_claims: List<Code>}` | `{valid: Boolean, disclosed_claims: List<Code>, issuer_ref, status}` | — |
| CRUD `/secrets` (metadata) · `POST /secrets/{path}:lease` | Create<Secret>Request · — | Secret · `{lease_ref, expires_at}` | `AUTHZ_DENIED` (non-allowed workload) |

### 17.13.10 Evidence, Audit, Forensics

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `GET /evidence/{id}` | header X-Purpose | EvidenceRecord (payload included only with authority) | `NOT_FOUND` |
| `GET /evidence/{id}/proof` | — | `{seal: EvidenceSeal, path: List<Digest>, position: Int64}` | `NOT_FOUND` (not yet sealed) |
| `GET /evidence` | query `subject`, `from`, `to`, `class` | Page<EvidenceRecord> | `AUTHZ_DENIED` (auditor/investigator scope) |
| `GET /evidence/seals/{segment}` | query paging | Page<EvidenceSeal> | — |
| `POST /audit/packages` | `{scope_selector: Document, framework: Code?, period: {start, end}}` | 202 `{package_ref}`; later `GET /audit/packages/{id}` → `{digest, blob_ref, signature}` | — |
| CRUD `/investigations`; `POST /investigations/{id}/captures` · `/captures/{c}:transfer-custody` | Create<Investigation>Request · `{source, digest, blob_ref}` · `{to_ref}` | Investigation | `LEGAL_HOLD` |

### 17.13.11 Devices & IoT

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /devices:import-birth-identities` | `{manufacturer_ref, model_ref, batch: List<{identifier, endorsement_cert: Bytes}>, batch_signature: Signature}` | 202 `{batch_ref, accepted: Int64, rejected: List<{index, reason}>}` | `GUARD_FAILED` (signature) |
| `POST /devices:claim` | `{voucher_chain: List<Document> | claim_code: String<64>, owner_ref}` | Device (ENROLLED) | `GUARD_FAILED` (stolen, conflicting claim) |
| `POST /devices/{id}/bootstrap` | mutually authenticated with birth credential; `{device_nonce}` | `{attestation_nonce, server_time}` | `UNAUTHENTICATED` |
| `POST /devices/{id}/attestations` | `{evidence: Bytes, nonce}` | AttestationResult | `GUARD_FAILED` (stale nonce) |
| `POST /devices/{id}/credentials:issue` | `{csr: Bytes}` | Certificate (DEVICE_OPERATIONAL) | `GUARD_FAILED` (attestation not PASS) |
| `GET /devices/{id}/bundle` | query `since_seq: Int64` | `{seq, bundle_or_delta: Bytes, signature, not_after: Timestamp}` | — |
| `POST /devices/{id}/evidence:upload` | `{segment: List<Bytes>, chain_head: Digest, prev_head: Digest}` | `{accepted_through: Digest, gap_detected: Boolean}` | `CONFLICT` (chain mismatch) |
| `POST /devices/{id}/telemetry` | `{records: List<{seq: Int64, at: Timestamp, payload: Document}>, signature}` | 202 | — |
| `GET /devices/{id}/ota/next` | — | `{campaign_ref, release_ref, artifact_url_ref, digest, vendor_signature, tenant_countersignature, install_window}` or 204 | — |
| `POST /devices/{id}/commands/{cmd}:ack` | `{result: Code, at: Timestamp, signature}` | 204 | — |
| `POST /devices/{id}/commands` | `{command: Enum<CommandRegistry>, parameters: Document}` | Decision-backed `{command_ref, status}` | `AUTHZ_DENIED`, `APPROVAL_REQUIRED` (dual control) |
| `POST /devices/{id}:suspend` · `:report-lost` · `:transfer` · `:decommission` | TransitionRequest (+ `to_owner_ref` for transfer) | Device | `ILLEGAL_TRANSITION` |
| CRUD `/device-models`, `/firmware-releases`, `/ota-campaigns`; `POST /ota-campaigns/{id}:approve` · `:start` · `:pause` · `:rollback` | Create<X>Request · TransitionRequest | X | `SOD_VIOLATION`, `GUARD_FAILED` (health gate) |

### 17.13.12 Physical Access & Digital Keys

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| CRUD `/sites`, `/buildings`, `/floors`, `/zones`, `/rooms`, `/portals`, `/access-schedules` | Create<X>Request | X | `GUARD_FAILED` (life-safety conflict, cycle) |
| `POST /sites/{id}:commission` · `:restrict` · `:decommission` (also for other spatial nodes) | TransitionRequest | X | `GUARD_FAILED` (§07.32.11) |
| `GET /zones/{id}/egress-paths` | — | `{paths: List<List<UID>>}` | — |
| `PUT /threat-levels/{scope}` | `{level: Enum<ThreatLevelRegistry>, reason: LocalizedText}` | ThreatLevelState | `AUTHZ_DENIED` (no EMERGENCY authority), `SOD_VIOLATION` (all-clear by declarer) |
| `POST /digital-keys` | `{target_refs: List<UID>, holder_ref, permissions: ActionSelector, constraints, offline_validity: Duration, grant_ref?}` | 201 DigitalKey | `GUARD_FAILED` (offline_validity > lock max) |
| `POST /digital-keys/{id}:bind` | `{holder_public_key: Document, device_attestation: Document?}` | DigitalKey (ACTIVE) | `GUARD_FAILED` (attestation required for L3+) |
| `POST /digital-keys/{id}:share` | `{recipient_ref, permissions, constraints, window}` | 201 DigitalKey (child) | `GUARD_FAILED` (attenuation, sharing depth) |
| `POST /digital-keys/{id}:suspend` · `:revoke` | TransitionRequest | `{key: DigitalKey, cascade_count: Int64}` | — |
| `POST /visits` · `:approve` · `:check-in` · `:check-out` · `:deny` | Create<Visit>Request · TransitionRequest | Visit | `GUARD_FAILED` (zones exceed host access) |
| `GET /occupancy/{zone}` | — | `{occupancy: Int, max: Int}` | — |
| `GET /muster/{scope}` | — | `{accounted: Int, unaccounted: List<UID>}` (emergency responders only) | `AUTHZ_DENIED` |

### 17.13.13 Vehicles, Robots, Drones

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| CRUD `/vehicles`, `/robots`, `/drones`, `/safety-envelopes` | Create<X>Request | X | — |
| `POST /vehicles/{id}:bind-owner` · `/robots/{id}:commission` · `/drones/{id}:commission` · `:ground` · `:transfer` · `:retire` | TransitionRequest (+ ownership proof for bind-owner) | X | `GUARD_FAILED` (§07.32.12) |
| `POST /vehicles/{id}/driver-authorizations` · `:revoke` | Create<DriverAuthorization>Request | DriverAuthorization (+ DigitalKey) | `GUARD_FAILED` (licence invalid) |
| `POST /missions` | Create<MissionAuthorization>Request | 201 MissionAuthorization (REQUESTED → PRE_CHECKED or PENDING_EXTERNAL) | `GUARD_FAILED` (asset not IN_SERVICE, operator competence) |
| `POST /missions/{id}:start` · `:suspend` · `:resume` · `:complete` · `:abort` | TransitionRequest | MissionAuthorization | `ILLEGAL_TRANSITION` |
| `POST /missions/{id}/airspace` | `{airspace_cells, altitude_band, window}` | AirspaceAuthorization (PENDING_AUTHORITY) | `DEPENDENCY_UNAVAILABLE` (authority adapter) |
| `POST /robots/{id}:estop` · `/drones/{id}:recall` | `{channel: Code}` | 202 | none: always permitted for accountable parties and operators (LAW 14) |

### 17.13.14 Agents

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /agent-classes` · `:submit` · `:certify` · `:suspend` · `:decertify` | Create<AgentClass>Request · TransitionRequest | AgentClass | `GUARD_FAILED` (missing evaluations) |
| `POST /agents` | Create<AgentInstance>Request | 201 AgentInstance (REGISTERED) | `GUARD_FAILED` (autonomy > class max) |
| `POST /agents/{id}/attestations` | `{evidence: Bytes, model_digest: Digest}` | AttestationResult | `GUARD_FAILED` (digest mismatch) |
| `POST /agents/{id}/mandates` | Create<Delegation>Request (mandate_kind AGENT_TASK) | 201 Delegation | `STEP_UP_REQUIRED`, `GUARD_FAILED` (attenuation) |
| `POST /agents/{id}/tool-grants` · `DELETE …/{grant}` | Create<ToolGrant>Request | ToolGrant or 202 Pending | `GUARD_FAILED` (side-effect class not declared) |
| CRUD `/tools`, `/autonomy-profiles` | Create<ToolRegistration>Request · Create<AutonomyProfile>Request | X | — |
| `POST /tool-gateway/invoke` | `{agent_ref, run_ref, tool_ref, action: ActionCode, args: Document, args_digest: Digest}` with key-bound run token | `{outcome: Enum{PERMIT, DENY, DEFER}, constraints?, checkpoint_ref?, result?: Document, decision_ref}` | `AUTHZ_DENIED` returned as structured DENY |
| `GET /checkpoints/{id}` · `POST /checkpoints/{id}:approve` · `:reject` | — · `{signature: Signature, comment?}` | `{checkpoint, run_ref, requested_action, summary: LocalizedText}` · Checkpoint | `AUTHZ_DENIED` (approver not principal-of-record or delegate) |
| `POST /agents/{id}/runs` · `GET /runs/{id}` | `{trigger, goal_digest, mandate_ref?}` · — | AgentRun | `GUARD_FAILED` (agent not ACTIVE) |
| `POST /agents/{id}:pause` · `:resume` · `:restrict` · `:kill` | TransitionRequest | AgentInstance | `kill` never fails for accountable party or principal-of-record (LAW 14) |
| `GET /agents/{id}/mandate-credential` | query `mandate_ref` | VerifiableCredential (format AGENT_MANDATE_VC) | — |

### 17.13.15 Federation

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| CRUD `/federation/partners`; `POST /federation/partners/{id}:rotate-keys` · `:kill-switch` | Create<FederationPartner>Request · `{key_ids}` · TransitionRequest | FederationPartner | `GUARD_FAILED` (metadata signature) |
| `GET /federation/metadata` | — | Signed platform metadata (issuer keys, endpoints, supported protocols) | — |
| `POST /federation/assertions:accept` | `{partner_ref, assertion: Bytes}` | `{subject_link_ref, mapped_attributes: List<Attribute>, fal: Enum<FAL>}` | `AUTHZ_DENIED` (partner suspended), `GUARD_FAILED` (signature, audience, replay) |
| `GET /federation/trust-lists/{id}` · `POST /federation/trust-lists:import` | — · `{list: Bytes, signature}` | Signed trust list · `{anchors_added, anchors_removed}` | `GUARD_FAILED` |
| `POST /federation/checks` | `{subject, relation, object, requester_partner_ref, signature}` | `{allowed: Boolean, signature}` | `AUTHZ_DENIED` |
| `POST /federation/signals` (receive) · `POST /federation/signals:transmit` | `{signal_type: Enum<SharedSignalTypeRegistry>, subject_digest: Digest, payload: Document, signature}` | 202 | `GUARD_FAILED` (signature) |

### 17.13.16 Events

| Operation | Request | Response | Specific Errors |
|---|---|---|---|
| `POST /subscriptions` | `{event_types: List<String<128>>, filter: Expression?, delivery: Enum{WEBHOOK, STREAM, QUEUE}, endpoint: String<1024>?, format: Code, key_ref: UID}` | 201 `{subscription_ref, status}` | `AUTHZ_DENIED` (classification exceeds subscriber), `GUARD_FAILED` (endpoint not on egress allow-list) |
| `GET /subscriptions/{id}` · `DELETE` | — | Subscription · 204 | — |
| `GET /subscriptions/{id}/dead-letters` | paging | Page<{event_id, attempts, last_error}> | — |
| `POST /subscriptions/{id}:replay` | `{from: Timestamp | offset: Int64}` | 202 | — |

---

## 17.14 Canonical Binary Encodings (normative)

Edge devices, controllers, vehicles and agents exchange signed binary artifacts with the platform. This section fixes one canonical encoding for each artifact so that signatures are reproducible and conformance can be tested. Protocol adapters may translate to and from ecosystem formats, but the canonical form is what gets signed, verified, stored and tested.

### 17.14.1 UCP Canonical Binary (UCB)

A deterministic type-length-value encoding. Every value is `type (1 byte) ‖ body`.

| Type byte | Value | Body |
|---|---|---|
| `0x01` | Unsigned integer | Minimal-length big-endian, prefixed by its length in one byte (0–8); zero is length 0 |
| `0x02` | Negative integer | As `0x01`, encoding `−1 − n` |
| `0x03` | Byte string | `len (varuint) ‖ bytes` |
| `0x04` | Text string | `len (varuint) ‖ UTF-8 bytes`, NFC-normalized |
| `0x05` | Array | `count (varuint) ‖ values` |
| `0x06` | Map | `count (varuint) ‖ (key (varuint) ‖ value)*`; keys are unsigned integers encoded as bare varuints, strictly ascending, no duplicates |
| `0x07` | Boolean false · `0x08` Boolean true · `0x09` Null | — |
| `0x0A` | Decimal | `scale (1 byte, 0–18) ‖ signed integer value` (value × 10^−scale); no trailing zeros in value unless scale = 0 |
| `0x0B` | Timestamp | Unsigned integer nanoseconds since 1970-01-01T00:00:00Z (UTC) |
| `0x0C` | Digest / Signature / Key | `algorithm id (text) ‖ bytes`, algorithm id from the Algorithm Registry |

`varuint` is unsigned LEB128 with no redundant trailing groups. There are no floating-point values, no indefinite lengths and no optional encodings, so each logical value has exactly one byte sequence. Decoders reject any input that is not in canonical form.

**Signing rule.** An artifact is a UCB map. Its signature covers the canonical bytes of the map with field `0` (the signature field) removed. The signature is then placed in field `0`.

### 17.14.2 Artifact Layouts

Field numbers are the map keys. All artifacts carry field `1` = format version (unsigned integer, currently 1) and field `2` = artifact type (text).

| Artifact (type text) | Fields | Signed by |
|---|---|---|
| `EDGE_BUNDLE` | 3 bundle_ref (text) · 4 seq (uint) · 5 scope (text) · 6 issued_at (timestamp) · 7 not_after (timestamp) · 8 cpl_version (text) · 9 compiled_rules (bytes, engine IR) · 10 attribute_snapshot (map) · 11 obligation_support (array of text) · 12 previous_digest (digest) | Policy bundle signing key (§19.5) |
| `STATUS_DELTA` | 3 list_ref (text) · 4 from_seq (uint) · 5 to_seq (uint) · 6 changes (array of maps {1 index: uint, 2 status: text}) · 7 issued_at (timestamp) | Status issuer key |
| `KEY_LIST_DELTA` | 3 target_scope (text) · 4 from_seq · 5 to_seq · 6 added (array of maps {1 key_id, 2 holder_key_digest: digest, 3 constraints: map, 4 not_after: timestamp}) · 7 removed (array of key_id text) | Site key-issuing key |
| `DIGITAL_KEY` | 3 key_id · 4 target_refs (array of text) · 5 permissions (array of action codes) · 6 constraints (map) · 7 not_before · 8 not_after · 9 holder_public_key (key) · 10 parent_key_id (text or null) · 11 max_uses (uint or null) | Site key-issuing key |
| `ACCESS_CHALLENGE` | 3 nonce (bytes, ≥ 16) · 4 portal_ref (text) · 5 lock_time (timestamp) · 6 lock_seq (uint) | Not signed (freshness only) |
| `ACCESS_RESPONSE` | 3 key_id · 4 challenge_digest (digest of ACCESS_CHALLENGE bytes) · 5 user_verified (bool) · 6 digital_key (embedded DIGITAL_KEY, offline locks only) | Holder key |
| `EVIDENCE_SEGMENT` | 3 producer_ref (text) · 4 prev_head (digest) · 5 records (array of maps {1 seq: uint, 2 at: timestamp, 3 event: text, 4 subject_ref: text, 5 outcome: text, 6 payload_digest: digest, 7 record_hash: digest}) · 6 head (digest) | Producer device or workload key |
| `TELEMETRY_BATCH` | 3 device_ref · 4 records (array of maps {1 seq, 2 at, 3 metric: text, 4 value: decimal}) · 5 boot_counter (uint) | Device operational key |
| `ATTESTATION_EVIDENCE` | 3 attester_ref · 4 nonce (bytes) · 5 evidence_format (text, from Attestation Platform Registry) · 6 evidence (bytes, platform-native, opaque to UCB) · 7 claims (map {1 firmware_digest, 2 secure_boot: bool, 3 debug_enabled: bool, 4 config_digest}) | Attestation key |
| `KEY_REQUEST` (CSR envelope) | 3 subject_ref · 4 public_key (key) · 5 profile (text) · 6 attestation_ref (text or null) | The requested key: the field-0 signature is the proof of possession |
| `OTA_MANIFEST` | 3 campaign_ref · 4 release_ref · 5 artifact_digest (digest) · 6 size (uint) · 7 min_rollback_version (text) · 8 install_window (map) · 9 vendor_signature (signature) · 10 tenant_countersignature (signature) | Platform campaign key (outer); vendor and tenant signatures inside |
| `MISSION_TOKEN` | 3 mission_ref · 4 subject_ref · 5 operator_ref · 6 zones_or_geo (array) · 7 window_start · 8 window_end · 9 envelope (map) · 10 abort_conditions (array of text) | ROB/DRN mission signing key |
| `RUN_TOKEN` (agents) | 3 agent_ref · 4 run_ref · 5 mandate_ref · 6 agent_key_digest (digest) · 7 not_after (timestamp, ≤ 15 min) | Tool gateway issuer key |

### 17.14.3 Rules

1. Unknown fields: decoders ignore unknown map keys ≥ 64 and reject unknown keys below 64 (reserved for this specification).
2. Size limits: `EDGE_BUNDLE` ≤ 4 MiB; `EVIDENCE_SEGMENT` ≤ 256 KiB; all others ≤ 16 KiB. Constrained devices may declare lower limits in their DeviceModel.
3. Algorithms in field types `0x0C` must have status APPROVED or LEGACY_ALLOWED; verifiers reject PROHIBITED.
4. Anti-rollback: `seq` fields must strictly increase per target; verifiers persist the last accepted value.
5. Conformance: the CT-ENC suite (`conformance/encoding`, 222 vectors) covers 32 primitive encodings with hand-derived bytes, 19 non-canonical inputs every decoder must reject, and 171 signed-artifact cases across all 13 types (valid, tampered, wrong key, missing signature, prohibited algorithm, missing or mistyped field, reserved field, ignored extension field, unsupported version, trailing bytes, unsorted map, expired, not yet valid, rolled back, oversized). The kernel reference codec (`kernel/ucp_kernel/ucb.py`) passes all 222.
