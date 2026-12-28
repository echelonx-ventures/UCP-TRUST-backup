# Workforce Access — First Vertical Slice

A working end-to-end implementation of workforce identity and access, built from the architecture in
`architecture/`. It covers Release Wave 1 for the workforce industry profile (§29.7).

## What it does

| Capability | What is implemented | Architecture |
|---|---|---|
| Tenancy | Tenant bootstrap with signing, evidence and data keys; scope tree (organization → OU → environment); authority ceilings | §05.6, §06.10 |
| Identity | Principals, unique identifiers, attributes with source and assurance, state machine | §05.1, §07.1 |
| Joiner / mover / leaver | HR events from a machine client; birthright roles by department; mover review items; leaver revokes sessions, grants and authenticators in one step | §08.2, §16.13 |
| Authentication | Passwords (scrypt, check against known leaks by a service set up on screen, no username), TOTP (RFC 6238, replay-protected), origin-bound device keys (phishing-resistant), enrollment codes, guessing stopped per browser without locking the owner out, idle and absolute session timeouts, step-up | §05.3, §07.3–07.6 |
| Authority | Root of authority per tenant; signed grants with chains to the root; attenuation (scope, actions, lifetime, depth); no self-granting; cascade revocation; tamper detection | §02.3, §07.8, LAW 2–3 |
| Entitlements | Action registry, versioned roles compiled to policy, role assignments as grants, segregation-of-duties rules | §05.9 |
| Access requests | Workflow with manager and (for high-risk roles) role-owner approval; requesters and beneficiaries cannot approve; SoD checked up front | §16.6 |
| Policy | Tenant policies in the Canonical Policy Language with validate → submit → approve (not by the author) → activate → rollback | §14, §07.12 |
| Decisions | Full §13.8 pipeline: subject state, authority, residency, trust (§11), risk (§12), policy, combination, obligation feasibility, explanation, evidence | §13 |
| Evidence & events | Every change and decision in a hash-chained, sealed ledger; personal details shreddable without breaking the chain; events delivered through a transactional outbox | §06.9, §18, LAW 5 |
| API | HTTP/JSON; every route authorized through the decision service; canonical error model | §17 |

## Technology-agnostic by construction

- Domain modules (`ucp/<domain>/`) depend only on the abstract contracts in `contracts/infrastructure`.
- `ucp/app/container.py` is the only file that picks providers. Two profiles ship: `memory` (everything in
  process memory) and `sqlite` (every contract persisted to disk, including the graph, workflows and keys).
- The FF-NEUTRAL fitness test fails the build if any domain module imports a concrete provider.
- The end-to-end test passes unchanged on both profiles.
- `tests/test_restart.py` stops the `sqlite` profile halfway through a two-step approval, opens a new container on
  the same files, and finishes it: sessions, signing keys, sealed TOTP secrets, graph edges, the workflow and the
  evidence chain all carry over.

Moving to production infrastructure means writing adapters for your chosen database, message bus, key manager,
graph store and workflow engine, passing `conformance/infrastructure` with them, and selecting them in the container.

## Run

```
# tests, several files at a time (add file names to run only those)
python3 scripts/run_tests.py

# server (Python 3.10 or newer; keep both keys: ./data cannot be read with another master key)
export UCP_PLATFORM_KEY=$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')
export UCP_MASTER_KEY=$(python3 -c 'import secrets;print(secrets.token_hex(32))')   # keep it outside ./data
python3 modules/serve.py --profile sqlite --data ./data --port 8080 --jobs-interval 60
```

The same tests run on GitHub for every push (`.github/workflows/tests.yml`): on Python 3.10 and 3.13, on PostgreSQL, Redis and a key
module, in Chrome, and against the container image. They need no secrets and deploy nothing.

Create a tenant (returns admin enrollment codes and machine-client secrets once):

```
curl -s -X POST localhost:8080/v1/platform/tenants -H "X-Platform-Key: $UCP_PLATFORM_KEY" \
  -d '{"name":"Acme","sovereign":"eu","admins":[{"email":"ada@acme.test","display_name":"Ada"},{"email":"bo@acme.test","display_name":"Bo"}]}'
```

## Operator console

Open `/ui/#operator` on your server. The first time, enter your name and the platform key (`UCP_PLATFORM_KEY`), then create your own
account under *Operators*, sign in with it and switch the key off. If every owner is ever locked out, start the server once with
`UCP_PLATFORM_KEY_RECOVERY=1`. While the key is off, the `X-Platform-Key` examples below do not work either. Everything commercial is set there;
nothing about it is in the code or in files:

| Tab | What you set |
|---|---|
| Companies | See, suspend and resume companies; give one a trial, or bill it outside the platform |
| Payment providers | Add Stripe, Razorpay, Paddle or another provider, enter its keys, test them, turn it on. Copy the webhook address shown there to the provider |
| Plans & prices | Names, prices, currency, period, per-person or flat, limits on people, free plans |
| Billing rules | Trial, days of grace, reminders, when access stops, and what an unpaid company can no longer do |
| Email | Your email service (SMTP) with a test message |
| Sign-up | Let companies create their own organization, and the address of your terms |
| Sign-in services | Google, Microsoft or any OpenID Connect service. Each organization then allows it under *Sign-in options* |
| Identity checks | The service that checks ID documents (Stripe Identity, or describe another). Until one is on, checks are refused |
| Screening | The service that searches sanctions lists (OpenSanctions, or describe another). Until one is on, screening is refused |
| Monitoring | Where security events are sent (SIEM), and from which severity |
| Name & support | The product name and support link people see |
| Messages | Every email the platform sends, in any language |
| Limits | How many requests are accepted |
| Data clean-up | How long finished sign-ins, earlier versions, events, key-use logs and evidence details are kept |
| Browser access | Websites whose pages may call the API directly |
| Operators | The people who run the platform: owner, manager or viewer, each with an authenticator app |

Keys are encrypted with the server's key module and are never shown again. Changing a service's address deletes its keys.

A sign-in through another service counts as one factor, like a password. Google vouches for email addresses, so people are matched
by their verified address. Microsoft does not: each person signs in another way once and connects the account on the Account page.

**Another payment provider** needs no code: choose "Another provider" and describe its API as data (addresses, the fields of the
checkout request, where the subscription's state is in its answers, and how it signs webhooks). It works for providers with an https
API, a payment page they host, subscriptions, and webhooks signed with HMAC. The three templates show how, and can be edited the same way.

The server checks every subscription with the provider itself: a webhook only tells it to look. Run the scheduled jobs, or trial
reminders, people counts and lost webhooks are not handled.

Email and sign-up can also be set with `UCP_SMTP_HOST`, `UCP_SMTP_FROM`, `UCP_SMTP_USERNAME`, `UCP_SMTP_PASSWORD`, `UCP_SMTP_SECURITY`
(`starttls` or `tls`), `UCP_SIGNUP` and `UCP_SIGNUP_TERMS_URL`; what is set on screen wins. `serve.py --send-test-email you@example.com`
tests the environment's settings.

Rescue a tenant whose root administrators are all locked out. The new code goes to that administrator's verified email, so check
who is asking first:

```
curl -s -X POST localhost:8080/v1/platform/tenants/<tenant>/sign-in-reset -H "X-Platform-Key: $UCP_PLATFORM_KEY" \
  -d '{"operator":"your-name","email":"ada@acme.test","reason":"how you confirmed it is them"}'
```

Everyone else is reset by the tenant's own administrators, on the People page of the console.

Decide a tenant's request for a higher isolation tier (its own administrators can ask, only the operator can grant):

```
curl -s localhost:8080/v1/platform/tenants/<tenant>/isolation/changes -H "X-Platform-Key: $UCP_PLATFORM_KEY"
curl -s -X POST localhost:8080/v1/platform/tenants/<tenant>/isolation/changes/<change>/approve -H "X-Platform-Key: $UCP_PLATFORM_KEY" \
  -d '{"operator":"your-name"}'          # or /reject with a "reason"
```

`tests/test_workforce_e2e.py` is the best guide to the API: it walks through setup, joiners, sign-in, access requests,
step-up, policies, SoD, delegation, movers, leavers, lockout and evidence verification.

## Upgrades, threads and clean-up

- **Database upgrades.** A new release upgrades the PostgreSQL or MySQL database when it starts. To decide the moment yourself, set
  `UCP_AUTO_MIGRATE=off` and run `serve.py --migrate` before starting the new release. The previous release goes on working on the
  upgraded database unless a step is marked `breaking`. To change a table, append a `Step` to the provider's list; never edit one.
- **Threads and connections.** Each process works on `UCP_WORKER_THREADS` requests at once (16) and uses at most one database connection
  per thread, plus a few for background work. Keep the total over all processes below your database's limit.
- **Clean-up** is one of the scheduled jobs and runs once a day per company. It skips earlier versions and evidence details of a
  company with an active legal hold. Deleted data cannot be brought back.

## Accounts

- **Sign-in address.** Each organization gets one from its name (`acme`) and can change it under *Administrators*. Earlier ones stay reserved for it.
- **Administrators** are added and removed there as well, always by two people. At least two remain.
- **Email address.** Customers change their own on the Account page. For staff, two administrators do it with a sign-in reset; for a root
  administrator the operator can, with `new_email` in the call above.
- **Tokens for applications** are signed with RS256 unless you choose EdDSA when registering one (`token_alg`). Existing applications keep EdDSA.

## Not production-ready yet

- **Providers.** The SQLite key manager is a software keystore (keys sealed under `UCP_MASTER_KEY`), not a protected
  module; the SQLite profile scales to the processes of one host, and the production and second-vendor profiles to many.
- **Testing on one machine.** Load, chaos, red-team and fairness suites run (`scripts/test_program.py` writes a dated
  report), but on a single host: no multi-zone or region failover, no production-sized hardware, no external penetration test.
- **No legal sign-off.** The review packages and the sign-off mechanism exist; qualified counsel and assessors have not
  reviewed them, so no compliance claim can be made.

## Added since the first slice

- **Durable `sqlite` profile:** the graph, workflow engine and key manager are now on disk as well, with keys sealed under `UCP_MASTER_KEY`. `tests/test_restart.py` proves a half-approved request survives a restart.
- **Single sign-on (OpenID Connect):** register applications at `POST /v1/federation/partners`. Each one gets its own sign-in action (`sso:<slug>.sign_in`), so roles, birthright, the leaver flow and policy control who can sign in. Supported: authorization code with mandatory PKCE, refresh-token rotation with reuse detection, re-checking access on every refresh, introspection, revocation, RP-initiated single logout, pairwise subjects, and EdDSA tokens. `tests/test_sso.py` acts as the relying party. Not built: SAML, delivery of back-channel logout notices.
- **`production` profile:** PostgreSQL (`ucp_postgres`), Redis Streams (`ucp_redis`) and a PKCS#11 HSM (`ucp_pkcs11`). For a local setup, run `pip install -r adapters/infrastructure/requirements.txt` in `.venv`, then `python3 scripts/devinfra.py start` and `eval "$(python3 scripts/devinfra.py env)"`.
- **Console (`/ui/`):** a dependency-free web console served by the same server under a strict content security
  policy (`'self'` only, no inline code or styles). It covers enrollment (password, authenticator app, and a
  WebCrypto Ed25519 device key kept non-extractable in the browser), sign-in, automatic device-key step-up for
  administration, account, approvals, access reviews, access requests, people and role assignment, roles, actions,
  separation-of-duties rules, birthright, policies (draft → validate → submit → approve → activate), applications
  (SSO), scopes and ceilings, and evidence. When an application sends someone to sign in, the console signs them in
  and hands the session to the SSO endpoints as an HttpOnly cookie. `tests/test_console_browser.py` runs all of this
  in Chrome (needs `pip install playwright`) and fails on any script error or CSP violation. Run the server with
  `--origin` set to the URL people use, because device-key signatures are bound to it (default `http://<host>:<port>`).

## Customer identity (§05.2, §05.15, §05.16, §05.32, §20)

| Capability | What is implemented |
|---|---|
| Self-registration | Email code (hashed, 10 minutes, 5 attempts); no account enumeration (an existing address gets the same response and an "account exists" message); password hashed at capture; principal created only on completion; birthright for the customer department |
| Minors | Jurisdiction decides the age; a guardian confirms by code, becomes a principal, and gives consent through a `GUARDIAN_OF` relationship |
| Fraud | Velocity per network, disposable domains, credential stuffing (many accounts failing from one network); alerts → cases (analyst not a subject) → confirmation suspends accounts and ends sessions → immutable labels (training use needs a lawful basis); open alerts are risk factors in every decision |
| Consent | Versioned, per-purpose notices (locales required by jurisdiction); records with Ed25519-signed receipts anyone can verify; per-purpose withdrawal published to processors; lawful-basis records (legitimate interest needs an assessment) |
| LAW 7 gate | A decision about a data subject's personal data must declare a purpose and is denied without consent or another lawful basis |
| Proofing | ICAO 9303 passport MRZ checks, liveness/face match through a vendor contract, IAL2 with expiry, grey band to manual review (reviewer ≠ subject or assisting operator); no raw document or biometric is stored |
| Screening | Sanctions/PEP list search with transliteration; hits disposed by someone other than the operator; a confirmed hit suspends the account |
| Data-subject rights | Access/portability (encrypted export), erasure, rectification, restriction/objection/opt-out; proportional verification (two-factor session, or email code); statutory deadlines per jurisdiction, extensions within limits, breach detection; external processors tracked until confirmed |
| Erasure | Hard-deletes personal documents with their version history, leaves a pseudonymized stub, releases the email for reuse, crypto-shreds evidence details while the hash chain still verifies; a legal hold (released only by whoever placed it) exempts everything in scope |

Jurisdiction parameters (`ucp/jurisdiction/service.py`) are configuration, not legal advice. The identity-verification and
screening adapters in `ucp_memory/integrations.py` are references: the MRZ check is real, liveness is simulated, and the
screening list is fictional. Production plugs vendors in through the same contracts.

## Physical access and digital keys (§21, §05.22–05.23)

| Capability | What is implemented |
|---|---|
| Spatial model | Sites, buildings, floors and zones (L0–L5) are scope-tree nodes, so roles, ceilings and JML apply to buildings; schedules with time zones and closures; egress-path queries |
| Life safety (LAW 13) | Egress-route portals must allow free egress and fail safe; L4+ readers need PIN/biometric; L5 decides online only; a site cannot be commissioned while any zone lacks a free-egress path; egress is granted without a credential in every mode, including lockdown |
| Least privilege across nesting | Access never flows into a nested zone of higher security: a role must sit on that zone or on an enclosing space of at least its level (emergency responders excepted) |
| Digital keys | `DIGITAL_KEY` artifacts (§17.14) signed by the site's key in the key manager and bound to the holder's device key; issuance asks the decision engine; L3+ binding needs device attestation; offline locks bound key validity; attenuated sharing (targets, window, uses, verification) with depth and recipient limits; cascade revocation; signed `KEY_LIST_DELTA`s for locks |
| Reference edge lock | `ucp/physical/edge.py` (kernel-only, firmware-portable): single-use challenges, holder-bound signature, challenge binding against relays, deny list, threat level, schedule, user verification, uses, escort window, hard anti-passback, hash-chained local evidence exported as signed `EVIDENCE_SEGMENT`s |
| Online decisions | For ONLINE/L5 portals: nonce replay cache, key and holder state, policy, threat, schedule, occupancy, anti-passback, escort, and the two-person rule (two different holders within 30 s) |
| Emergencies | Threat levels as signed `STATUS_DELTA`s, controller acknowledgements and missing-ack alarms, responder keys active only in emergencies, all-clear by a second person, alarm panels as machine principals, muster lists only during evacuation |
| Evidence | Lock segments must be signed by the lock and continue its chain; gaps, replays and tampering raise integrity alerts; valid records join the ledger and update presence and occupancy |
| Visits | Hosts invite only to zones they can enter; secure-zone visits need approval by someone else and an ID check; visitors are activated at reception; guest keys carry an escort obligation and end at check-out |
| Digital ↔ physical | Suspension, deactivation, leavers and confirmed fraud revoke keys immediately; signing in from outside the site's networks while badged in raises risk (F-PRES-01) |

## Devices, IoT, vehicles, robots and drones (§22, §05.20–05.26, §05.31)

| Capability | What is implemented |
|---|---|
| Birth identity | Manufacturer trust anchors; endorsements (serial → attestation key) and reference values (firmware/config digests per release) accepted only when signed by the anchor |
| Ownership | Voucher chains from the manufacturer through resellers to this tenant; lost or already-claimed devices cannot be claimed |
| Attestation | `ATTESTATION_EVIDENCE` answering a single-use nonce, signed by the endorsed key, appraised for secure boot, debug off, known firmware and configuration, support status; signed results with DAL (DAL3, DAL4 with a valid certification, capped at DAL2 past end of support); gateways attest constrained children (child DAL ≤ 2 and ≤ gateway) |
| Zero-touch onboarding | Device binds its new operational key into a passing attestation (field 64), then sends a `KEY_REQUEST` (proof of possession) to receive a signed operational credential; afterwards every API call is signed over method, full target, timestamp and body, with replay protection |
| Lifecycle | MANUFACTURED → ENROLLED → PROVISIONED → ACTIVE; failed attestation or a tamper report quarantines, re-attestation restores; lost/found; compromise; transfer to a new owner rotates credentials and ends rights granted under the old one; decommission requires wipe evidence signed by the birth key and answering a nonce, then RETIRED |
| Telemetry | `TELEMETRY_BATCH` signed by the operational key; boot counter and sequence must advance; clock skew bounded; feeds the digital twin and observers |
| Commands | Each command is a decision (`iot:device.command`); dangerous commands need a second authorized person; LAW 14 overrides (`estop`, `recall`, `safe_state`, `suspend_operation`) reach the device in any live state |
| Digital keys (L3+) | The holder's own device must attest now (DAL3+) and bind the holder key; replaces the earlier test stub |
| OTA | Releases need the vendor signature, SBOM, provenance and a clean vulnerability scan; two approvers who did not author it add the tenant countersignature; campaigns need two non-author approvals; deterministic waves; safety windows for safety-critical models; `OTA_MANIFEST` signed by the platform; devices refuse missing signatures and rollbacks; trust returns only after post-update attestation; health gates and automatic rollback |
| Vehicles | VIN principals; driver authorizations limited by licence validity and category, backed by a `DIGITAL_KEY` the car's key unit verifies (the reference edge lock with `veh:vehicle.drive`); key lists over device-signed requests; speed violations recorded |
| Robots and drones | Safety envelopes and safe states; missions need an assigned and certified operator, an attestation within the hour, zones inside the envelope; drones in controlled airspace wait for the aviation authority; signed `MISSION_TOKEN`s; envelope breaches suspend and command the safe state; abort conditions abort; recall is a LAW 14 override |

Simplifications: manufacturer anchors and endorsements are registered per tenant rather than in a shared platform registry;
evidence uses a reference format (`UCP-REFERENCE-1`) — vendor formats (TPM quotes, Android/Apple key attestation, DICE)
plug in as adapters that produce the same appraisal inputs; licence checks are structural until verifiable credentials
(item 6) supply licence VCs.

## AI and software agents (§23, §05.27–05.28)

| Capability | What is implemented |
|---|---|
| Identity | Classes (developer, declared side-effect capabilities, max autonomy, allowed model families, evaluations, liability profile; L5 prohibited; third-party classes need admission; certification by someone other than the developer). Instances are principals accountable to their deployer, bound to a model the provider attests, activated by a second person, with a ≤ 30-day identity certificate binding the runtime key; GAL1–3 |
| Model changes | Re-binding forces re-approval and suspends every mandate until its delegator reconfirms; runs started on the old model stop |
| Mandates | Issued by people with a two-factor session; actions, per-run and per-period spend, checkpoint thresholds and argument allow-lists; signed and holder-bound to the agent key; attenuated sub-mandates (actions ⊆, limits ≤, allow-lists narrowed) to the agent's own sub-agents, depth ≤ 3, spend aggregated at the root |
| Tool gateway | Agent-signed requests + `RUN_TOKEN` (≤ 15 min) → tool grant → argument schema → mandate → the delegator's current authority (or the agent's own role) via the decision engine → spend and step caps → checkpoint → signed execution ticket (constraints, `AI_DISCLOSURE` for external communication). Refusals carry a code and plain message, never policy internals |
| Autonomy | L0–L4 profiles; earned autonomy (effective level limited by the agent's own trust: L3 needs T3, L4 needs T4); runs wait while a person decides a checkpoint, and the approval covers only that exact call |
| Invariants | Agents never approve checkpoints, grant themselves authority, or change mandates; kill is always available to the deployer and kill-path owners and ends runs, mandates and tool grants (LAW 14) |
| Trust and drift | Agent trust model (`trust-agent-1.0`: provenance, history, compliance, reputation, behaviour); repeated out-of-bounds attempts in a run restrict the agent to read-only until reviewed |
| Audit | Each run is a hash chain of steps (actor, on-behalf-of, tool, action, argument digest, decision); steps also enter the evidence ledger; signed auditor export with chain verification |

## Machine and workload identity (§05.5, §19.1.4, §25.2)

| Capability | What is implemented |
|---|---|
| Assurance levels | WAL0 static secret (legacy, flagged restricted tier) · WAL2 key-bound client · WAL3 attested workload |
| Services | `PRN.MCH.SERVICE` principals in the tenant's trust domain (`ucp://<tenant>.<sovereign>.ucp/<name>`), accountable to an owner, with an attestation policy (platforms, artifact digests, placements) and a credential TTL ≤ 24 h |
| Attested credentials | The compute platform's attestation (registered key) must answer a single-use nonce and name an allowed artifact and placement; the workload proves possession of its key over that evidence; credentials are short-lived and renewed by attesting again; revocation and service retirement take effect at once |
| Signed requests | Workloads (`Workload …`) and key-bound clients (`KeyClient …`) sign method, full target, timestamp and body; replays and wrong keys are refused. New machine clients are key-bound unless explicitly registered as legacy |
| Transaction tokens | A service acting for a person gets a signed token (subject, purpose, audience, call chain) only with that person's session or an upstream token addressed to it; downstream tokens keep the purpose; sensitive operations accept only tokens for that subject, purpose and calling service (confused-deputy prevention) |
| Federation | Another trust domain's issuer key and service mapping, approved by a second person; foreign credentials (issuer signature, holder proof) become local ones that never outlive them or exceed the federation's WAL cap |
| Secrets | Envelope-encrypted under the tenant data key with the path as associated data; readable only by workloads of allowed services at the required WAL; reads are evidence (path digest, never the value) |

## Verifiable credentials, wallets, trust frameworks and SAML (§05.4, §06.9.3, §09.4, §17.8)

| Capability | What is implemented |
|---|---|
| Format | SD-JWT VC with EdDSA: salted selective disclosures, holder key binding (`cnf`), key-binding JWT over audience, nonce and exactly what was presented; Token Status Lists for revocation |
| Issuance | Credential types (vct, claim schema, validity, assurance); OpenID4VCI-style pre-authorized offers redeemed once; key proof (`openid4vci-proof+jwt`) bound to the issuer and its nonce; pairwise subject, never the platform UID; claims held encrypted only until issuance, then deleted with their history |
| Wallet | Reference holder wallet: obtains credentials, presents only the requested claims |
| Verification | Presentation requests (types, claims, purpose, nonce); checks issuer accreditation for that type, signature, validity, status, disclosures, key binding; the relying party receives only the claims it asked for (LAW 15) and over-disclosure is flagged; results bound to the signed-in presenter when present |
| Trust frameworks | Admission by two people; trust lists signed by the operator with anti-rollback; issuers limited to the framework's accepted types; de-listed issuers suspended; direct accreditation with assurance ceilings |
| Integrations | A HIGH-assurance PID credential presented by the subject establishes IAL2 in proofing; driver authorizations accept a licence credential presented by the driver |
| SAML 2.0 IdP | Metadata with a self-signed X.509 certificate (RSA-2048 key held by the key manager, HSM-backed in production); SP-initiated HTTP-Redirect requests (ACS and issuer checks, freshness, replay, no DOCTYPE/ENTITY); signed assertions over HTTP-POST (RSA-SHA256, exclusive C14N, audience, recipient, pairwise or email NameID, attributes, authentication context); same access decision and assurance rules as OIDC applications; verified independently with `signxml` |

RSA-2048 (RSASSA-PKCS1-v1_5, SHA-256) was added to the kernel and to all three key managers for SAML; its signatures and
certificates verify in OpenSSL and Python `cryptography`. Not built: SAML single logout and encrypted assertions.

## Continuity, succession and inheritance, forensics, notifications, localization and jurisdiction rules (§05.17, §05.18, §05.35, §05.38–05.40)

| Capability | What is implemented |
|---|---|
| Jurisdiction rules | Registry of supranational, national, subnational and regulatory jurisdictions with a parent hierarchy. Parameters such as DSR deadline, guardian age, breach notification and succession waiting period. Tenant overrides are bi-temporal (`valid_from`/`valid_until`, no overlaps) and take effect only after a second person approves them. Nexus rules (residency, establishment, data location) with strictest-value conflict resolution. Holiday calendars are computed from rules (Easter-relative, n-th weekday, US observed dates); tenants can add dates |
| Localization | BCP 47 negotiation (exact, then same language), locale date and number formats, text direction |
| Legal texts | `LegalTextVariant` per document kind, jurisdiction, locale and version, identified by a SHA-256 text digest. Approved by someone other than the author; a new version supersedes the old. Never served from another jurisdiction: fails closed, or falls back to the jurisdiction's own required locale. A gap report lists missing required locales |
| Notifications | Templates per locale and category (SECURITY, LEGAL, TRANSACTIONAL, MARKETING); secret parameters are never stored in clear. Contact endpoints are stored encrypted, verified by code, and suspended on hard bounce. Preferences: opt-outs (security and legal notices cannot be switched off), quiet hours with time-zone offset, locale. A delivery record per endpoint goes QUEUED → SENT → DELIVERED / BOUNCED / FAILED, with back-off retries for transient failures. Rendering data is hard-deleted once a delivery settles. Provider callbacks (delivered, bounces, complaints) are handled. Endpoints and preferences are erased with the person |
| SMTP | `adapters/infrastructure/smtp/ucp_smtp`: a `MessageChannel` over SMTP (STARTTLS and authentication, Message-ID as the provider id, CR/LF header-injection guard). Relay outages are reported as retryable `Unavailable`; refused recipients and 5xx errors as permanent `Invalid`. Tested against a local SMTP server |
| Continuity | Plans for critical roles: minimum coverage of at least 2, ordered successors, an exercise at least yearly, approval by a second person. Coverage assessment raises gaps and notifies the owner. Activating cover assigns the role to the first eligible successor (skips the absent person, existing holders and SoD conflicts) for at most 30 days through the IGA authority, so the cover expires by itself |
| Succession | Signed plan made by the holder (needs AAL2): nominees (EXECUTOR, BENEFICIARY, STEWARD), activation events, a waiting period no shorter than the jurisdiction's minimum, and dispositions (TRANSFER, DELETE, MEMORIALIZE, ARCHIVE, DELIVER_COPY). Life-event claims (never about yourself; one open claim per holder) need authoritative evidence or multi-party evidence. Authoritative evidence is a HIGH-assurance death record or incapacity order from an accredited issuer that matches the holder's verified attributes. Multi-party evidence is two attesters, independent of claimant and holder, each with a recorded relationship to the holder. Then a waiting period during which the holder is notified: a two-factor sign-in rejects the claim, a weaker sign-in pauses it for review. Contest by the holder, a nominee or a relative; adjudication by someone not party to the claim. On execution, death memorializes the account (sessions, authenticators and grants ended; nominee copies delivered first; deletions respect legal holds). Incapacity suspends the account, records ATTORNEY_FOR for the executor, and can be reversed |
| Forensics | Investigations open with an automatic legal hold on every subject, which is released on close. Lead and members are never subjects. Captures (evidence, an aggregate now or as of a past time, sessions, external artifacts) are limited to the subjects, sealed with the data key, and have their digest re-checked on every read. Hash-chained chain of custody covers capture, access, hand-over and export. Referral needs a second person's approval. The export bundle is signed with the evidence key and checked by `verify_bundle` with only the public key |

`tests/test_continuity.py` covers all of this on the memory, SQLite and production profiles. Mutation checks were run against the
defences (SoD rules, scopes, holds, waiting periods, digests, opt-outs); every mutation is caught. Default parameter values
are configuration, not legal advice; counsel confirms them.

## Provisioning to downstream applications (SCIM 2.0, §05.12, §08.6, §13)

| Capability | What is implemented |
|---|---|
| Contract | `ProvisioningConnector` in `ucp_contracts`: accounts, groups and memberships with neutral attributes. Errors: NotFound, Conflict (uniqueness, stale ETag), Invalid, Permission, retryable Unavailable |
| SCIM client | `adapters/infrastructure/scim/ucp_scim`: RFC 7643/7644 core User plus the enterprise extension; PATCH of changed attributes with If-Match; `externalId` filter; paging; Groups with member add and remove; https only (loopback http only with an explicit development flag) |
| Reference application | `ucp_memory.scim_server.ReferenceScimServer`: a SCIM 2.0 service provider over real HTTP (filters, paging, PATCH, ETags, uniqueness, fault injection), used by the tests and for local development |
| Targets | The entitling role, optional scope, an allow-list of attributes (only those leave the platform), role → group mapping, and deprovisioning (DISABLE, then DELETE after a retention period, or DELETE). The credential is stored sealed. A second person must approve a target, and approval registers it as an external data asset |
| Convergence | Desired state per principal (active, entitled, mapped attributes, groups), pushed at once on grant, revocation, suspension, reactivation, leaver, mover and rename. The trigger never blocks the change that caused it. `externalId` = principal UID, so an account left by an interrupted push is adopted rather than duplicated. Every operation is recorded. Unavailable/429 are retried with back-off; 4xx are not. Repeated failures mark the target DEGRADED until resumed |
| Reconciliation | Reports orphans (active accounts nobody is entitled to), drift (changed values, or attributes the application must not hold) and missing accounts; `fix` disables orphans, re-pushes drifted accounts and recreates missing ones |
| Privacy | Erasure (a data-subject request, or a succession DELETE) deletes the account in every application before the local records go, and the request records each application's outcome |

`tests/test_provisioning.py` runs all of this over HTTP on the memory, SQLite and production profiles. Every mutation of
these defences is caught.

## Operations: packaging, health, metrics, tracing, jobs and backups (§26–28)

| Capability | What is implemented |
|---|---|
| Image | `deploy/Dockerfile`: multi-stage, Debian trixie slim, uid 10001, works with a read-only root filesystem, no capabilities, healthcheck; `INSTALL_SOFTHSM=true` adds a development HSM (the entrypoint initializes its token). `deploy/smoke.py` builds it and checks probes, metrics auth, trace continuation, non-root, read-only filesystem, JSON logs without secrets, jobs, backup drill and SIGTERM; `--compose` also runs the production stack |
| Compose | `deploy/compose.yaml`: PostgreSQL 17, Redis with a password and AOF, the server with SoftHSM, a scheduled-jobs container and an OpenTelemetry collector; every secret comes from an env file (`deploy/env.example`) |
| Kubernetes | Helm chart `deploy/helm/ucp-trust`: Deployment (non-root, read-only filesystem, all capabilities dropped, RuntimeDefault seccomp, no service-account token, startup/liveness/readiness probes, zone spread); Service; PodDisruptionBudget and HPA (production); optional Ingress with certificates; NetworkPolicy; ServiceMonitor, alerts and a Grafana dashboard (`deploy/RUNBOOK.md` says what to do about each alert); CronJobs for jobs, nightly backup with an off-site copy and weekly restore drill. Secrets come only from an existing Secret. The chart refuses sqlite with more than one replica, and an origin that is not https |
| Health | `GET /v1/health` (liveness) and `GET /v1/ready`: readiness probes every provider (aggregates, ledger, keys, graph, events) and returns 503 naming the failing one |
| Metrics | `GET /metrics` in Prometheus format: requests and latency by route template (never raw IDs), decisions by outcome, outbox relay by domain and evidence class, job runs, span export, build info. Needs `UCP_METRICS_TOKEN` as a bearer token, or loopback if no token is set |
| Tracing | W3C Trace Context: incoming `traceparent` is continued, or a trace is started (parent-based sampling, `UCP_TRACE_SAMPLE_RATIO`); `traceparent` is returned on every response. Server, decision and job spans. The trace id becomes the correlation id on events and evidence. OTLP/HTTP JSON export (`adapters/infrastructure/otlp`, `UCP_OTLP_ENDPOINT`) in batches; export failures are counted, never fail requests |
| Logs | `UCP_LOG_FORMAT=json`: one structured access line per request (route template, status, duration, trace id), no client IPs or tokens |
| Jobs | `ucp/app/jobs.py`: notification dispatch, succession confirmation, expired-offer purge, DSR deadline checks, provisioning sync, continuity test overdue, evidence sealing. Each runs per tenant and in isolation (one failure doesn't stop the others). Run with `serve.py --jobs-interval N` (single replica) or `--run-jobs-once` (CronJob) |
| Backups | `modules/backup.py create / verify / restore / drill / fetch`. With `--report` each backup is copied to the S3-compatible storage set up in the operator console, and the result is shown there. SQLite uses the online backup API; production uses `pg_dump` of the data and key-catalog schemas, plus optionally the SoftHSM token. Files are encrypted with ChaCha20-Poly1305 in authenticated 1 MiB chunks (reorder and truncation detected), under an HMAC-authenticated manifest with per-file SHA-256 (detects a file rolled back from an older backup). Everything is verified before anything is restored; restores never overwrite existing data. `drill` restores into a scratch directory or a new database, starts the platform on it and verifies every tenant's evidence chain |

Redis streams are transport and are not backed up. Hardware-HSM keys use the vendor's key backup. `UCP_MASTER_KEY`
(SQLite) and `UCP_BACKUP_KEY` are escrowed apart from the backups. `tests/test_operations.py` covers telemetry,
readiness, jobs, archive integrity, SQLite and PostgreSQL restore drills, and the chart; every mutation of these
defences is caught.

## Test program: load, chaos, red team, fairness (§29.4)

Each suite found real defects, and the fixes are in the code:

| Suite | What it does | What it found and fixed |
|---|---|---|
| Load (`modules/loadtest.py`, `tests/test_load.py`) | Seeds a tenant (people from HR, roles, a 1,500-report super-node manager, sessions) and starts the server as a separate process. Open-loop mix of decisions, reads and password sign-ins, timed from the scheduled send so queueing is counted. Gates: in-process decision p99 ≤ 10 ms (§24.7.2), graph p99 ≤ 2 ms, error rate ≤ 0.1 %, HTTP decision p99, achieved rate. `--find-capacity` steps the rate up until an SLO breaks | (1) Every PEP call ran scrypt on a 256-bit client secret: generated secrets now use a salted SHA-256 verifier, and old verifiers upgrade on use. (2) Grant signatures were re-verified with pure-Python Ed25519 on every decision: verified signatures are memoized, keyed by signed bytes, signature and key. (3) The compiled policy bundle was rebuilt from every role, policy and action per decision: it is now cached by a shared catalog generation, with a 30 s TTL as backstop. (4) Store queries scanned whole kinds: memory and SQLite now keep equality indexes (CT-AGG-06). Result at 2,000 users: in-process decision p50 1.0 ms / p99 1.9 ms (was 8 / 17); one process sustains 202 rps within SLOs (was 90) with 0 errors at 303 rps |
| Chaos (`tests/test_chaos.py`) | Provider faults, a full lane and a stream outage, a crash between evidence append and acknowledgement, stream failover, clock skew and replay, edge-lock disconnect; on production, killed PostgreSQL backends and Redis connections | (1) One full lane blocked the whole outbox and failed the request whose change had committed: the relay now defers per subject (events and evidence separately), never fails the request, and copies revocations to a priority lane `events.p0`. (2) A crash between append and acknowledgement duplicated evidence: the relay checks the ledger tail for the outbox id. (3) Networked locks had no staleness bound (§24.7.4): key-list deltas carry a signed issue time (UCB extension field 64), the controller issues heartbeat deltas, and a lock without signed contact within its offline window refuses ingress (egress stays free). A delta held back and delivered late does not refresh it. (4) PostgreSQL connections killed while idle broke the next request: connections are validated on borrow after 5 s idle |
| Red team (`tests/test_redteam.py`, `conformance/redteam/catalog.json`) | 54 catalogued attacks across digital, physical, device, AI-agent, privacy and supply-chain surfaces, each tied to the test and line that demonstrates the control (the catalog is checked against the suite). HTTP fuzzing of every route, signed in and anonymous, with handler-specific fields mistyped. Parser fuzzing of CPL, SAML redirect (including a 200 MB deflate bomb), UCB, JOSE, SD-JWT, MRZ, trace context and signed-request headers; `UCP_FUZZ_SEED` explores further | Non-UTF-8 bodies and mistyped fields caused 500s (now 400, with typed validation on pre-authentication routes). The SAML deflate bomb inflated fully before the size check (now bounded). MRZ accepted Unicode digits and letters in dates. JOSE and SD-JWT crashed on JSON of the wrong shape. Device-key enrollment crashed on non-hex keys. The roles endpoint answered 200 for another tenant's principal (now 404). NUL bytes reached PostgreSQL (now refused at the edge, and in every store: CT-AGG-07) |
| Fairness (`ucp/assurance`, `tests/test_fairness.py`, `POST /v1/fairness/evaluations`) | Disparate-impact ratio (four-fifths rule) and adverse-outcome gap (≤ 5 points) with Wilson intervals, two-proportion tests and minimum sample sizes; TPR/FPR gaps with labels. Governed synthetic datasets (seeded, fictional) run through the real screening matcher, proofing service and risk factor. Each evaluation is stored as compliance evidence | Screening flagged innocent people with Korean-pattern names in 78 % of checks without a birth date and 43 % with one (0 % for Anglo-pattern names). Fixed with rarity-weighted matching, birth dates treated as evidence, and no partial-name hits without corroboration: every origin now passes, with 100 % recall under spelling variants. Proofing auto-rejected genuine applicants whose vendor scores run lower for their group: a biometric shortfall with a valid document now goes to a person with alternative paths, and clear attacks still fail. The unusual-hour factor was both unfair to on-call and shift workers and nearly insensitive (0.19 for a 3 a.m. Sunday sign-in by a day worker): it now uses the person's own time-density (≥ 0.9 there, low on their own routine) |

`deploy/smoke.py` and `tests/test_chaos.py` run against real containers and infrastructure. Manual red-team exercises
(social engineering, physical intrusion, hardware tampering) are not automated; they are planned in the review package.

## Security: TLS, passkeys (WebAuthn), rate limits (§19)

| Capability | What is implemented |
|---|---|
| TLS | `serve.py --tls-cert/--tls-key` (or `UCP_TLS_CERT/KEY`). TLS 1.2 minimum, 1.3 preferred; ECDHE with AES-GCM or ChaCha20 only (no CBC, no static RSA); no compression or renegotiation; HSTS. Optional mutual TLS (`--tls-client-ca`, `--tls-require-client-cert`). Certificate files are re-read when they change (cert-manager or ACME renewals need no restart), and a half-written rotation keeps the last good certificate. Each handshake runs in the request's thread; idle connections are dropped. The Helm chart mounts a TLS Secret and probes over HTTPS |
| Passkeys | Registration and authentication per WebAuthn Level 2, in pure-Python kernel code with no new dependencies: strict CBOR, ECDSA P-256 (cross-checked against OpenSSL), and X.509 chain validation. EdDSA, ES256 and RS256 (≥ 2048) credentials. Attestation formats none, packed (self or x5c, with the FIDO AAGUID extension checked) and fido-u2f; chains must lead to roots the tenant lists for that AAGUID (`POST /v1/webauthn/trust-anchors`), and policy `TRUSTED_ONLY` refuses unattested authenticators. Checks: challenge (single use, 5 minutes, bound to whoever asked for it), type, origin, cross-origin, RP ID hash, user presence and verification, credential uniqueness, user handle, signature. A signature counter that does not increase suspends the credential (clone detection). Discoverable sign-in (no username), step-up, and console support |
| AAL3 | A passkey whose attestation chains to a root marked HARDWARE and that is not backup-eligible (device-bound) gives AAL3; synced passkeys are phishing-resistant AAL2 (NIST SP 800-63B-4) |
| Rate limits | `RateLimiter` contract (token buckets) with memory, SQLite (shared by the processes on a host) and Redis (atomic Lua, shared by every replica) providers, CT-RL-01..03. Buckets: per address for sign-in, enrollment, registration and token endpoints; per username for password sign-in; per address for other anonymous calls; per signed-in principal; per machine client; per tenant. 429 with `Retry-After` and `RateLimit-Policy`. Health, readiness and metrics are exempt. `X-Forwarded-For` is believed only from `UCP_TRUSTED_PROXIES`. If the limiter is unreachable, requests are served (access decisions still apply) and counted. A clock that lags never earns a refill. Concurrent password hashing is capped (`UCP_HASH_CONCURRENCY`); excess requests get 503 instead of exhausting the CPUs |

`tests/test_security.py` covers all of this (rate limits, TLS on a real socket, passkeys with a software authenticator,
and the kernel parsers against hostile input). `tests/test_console_browser.py` adds passkeys created by Chrome itself
(CDP virtual authenticator): enrollment, sign-in without a username, step-up for administration. Every mutation of
these defences is caught, except two that are defended twice.

## Independent review packages (legal review, external security assessment)

The authors cannot review their own work independently. `review/build.py` prepares what an outside counsel and an
outside security tester need, generated from the code so it never drifts. Run `python3 review/build.py --run` to write
`review/out/`:

| Package | Contents |
|---|---|
| `legal/` | The 42 common controls with the authors' status (implemented / partial / not implemented / organizational), the code and the tests behind each (`review/evidence_map.json`; the build stops if a cited file or test no longer exists). Every regulation table of architecture §20 (GDPR, CCPA/CPRA, DPDP, HIPAA, PCI DSS, ISO 27001, SOC 2, NIST) with a computed repository-status column and a counsel column. Every default legal parameter with its basis, placeholders flagged. The counsel review register plus ten questions that arose while implementing (succession evidence, forensics, fairness proxies, screening without birth dates, biometric fallback, downstream processors, legal-text approval, notice categories, automated rate limits). A sign-off sheet |
| `security/` | Scope, rules of engagement and a reproducible test environment. Trust boundaries. The attack surface: every route with its authentication mode, the administrative action it authorizes, and its rate-limit bucket. Crypto and dependency inventories. The architecture's STRIDE excerpt with the 54-entry red-team catalog. Results of every automated suite (with `--run`). Known limitations and residual risks. A findings template (CVSS 4.0) |
| `manifest.json` | SHA-256 of every source file and a tree digest: the exact version that was reviewed, for retests |

`tests/test_review.py` checks that the packages cover every route, control, parameter, question and catalog entry,
and that a stale evidence map stops the build. The packages are not opinions or certifications. Counsel and the
assessors decide; their sign-offs and findings go back into the platform as governance evidence.

## Scale: indexed directory search, several server processes

| Capability | What is implemented |
|---|---|
| Search index | `SearchIndex` providers for memory (inverted index with sorted tokens), SQLite and PostgreSQL (token tables; prefix terms are index range scans, "C" collation in PostgreSQL). Normalization (case, diacritics, Cyrillic and Greek transliteration) lives in the kernel (`ucp_kernel/text.py`), so every provider matches the same way. CT-SRCH-05 checks prefixes, every-term matching, limits and re-indexing; CT-SRCH-06 compares results with a brute-force model on random data |
| Directory search | `identity.search` uses the index: each write (create, rename, attribute change, erasure) updates it. Every hit is re-checked against the live record, so a stale entry can only miss someone, never return the wrong person. An unreachable index never fails the change: the tenant is marked and the `identity.reindex_if_needed` job rebuilds it (and back-fills deployments that predate the index). On 4,000 people, results equal a brute-force scan, with p95 well under the 250 ms gate |
| Several processes | `serve.py --workers N` (sqlite or production profile): a pre-fork supervisor binds once, workers share the socket (non-blocking, so the workers that lose the race for a connection do not hang), build their own container after the fork, are restarted if they die, and stop gracefully on SIGTERM. Worker 0 runs the in-process jobs. Responses carry `X-UCP-Instance` |
| Outbox across processes | One process relays a tenant at a time: a lease in the aggregate store (compare-and-set, renewed during long passes, given up when lost, hard-deleted on release so it stays one row), plus one relaying thread per tenant inside each process. A new holder re-reads the ledger tail, so evidence is never appended twice; a one-second ticker relays tenants that were busy elsewhere |
| Concurrent first start | SQLite connections wait for locks and retry the switch to WAL; PostgreSQL schema creation runs under an advisory lock (it is not race-free on its own); SQLite stream publishing checks and appends under one write lock |

`tests/test_scale.py` runs a 3-worker server on SQLite and on the production profile under concurrent writes. It
checks that requests spread across workers, kills a worker (which is replaced), stops cleanly, and then verifies the
shared store: an intact evidence chain, no evidence appended twice, an empty outbox, and everyone findable. It also
covers directory search at scale and concurrent publishers sharing one stream. Every mutation of these defences is caught.

## Second-vendor providers: every contract on two independent products (R-1, §25.9)

`python3 scripts/devinfra.py start-alt` starts MySQL 8.4, NATS 2.10 with JetStream and OpenBao 2.3 in Docker (data under
`.devinfra`, unusual ports, nothing else touched). The `alt` profile (`--profile alt`, `UCP_PROFILE=alt`) runs the whole
platform on them, with no change to domain code:

| Contract | Production profile | Second-vendor profile |
|---|---|---|
| Aggregate store, ledger, search, graph, workflow | PostgreSQL | MySQL (`adapters/infrastructure/mysql`): InnoDB row locks, triggers for ledger immutability, named locks for workflow claims, a field index table for equality queries |
| Event stream | Redis Streams | NATS JetStream (`adapters/infrastructure/nats`): a stream per partition, durable pull consumers with cumulative acknowledgement, key-value buckets for idempotency |
| Key manager | PKCS#11 (SoftHSM; any HSM) | OpenBao / Vault Transit (`adapters/infrastructure/openbao`): keys never leave the engine unless created exportable; catalog and audit trail in KV v2 |
| Rate limiter | Redis (Lua) | MySQL (row-locked buckets) |
| Compute runtime | — | Docker Engine (`adapters/infrastructure/docker`): signed artifacts only, sovereign placement, attestation measures the artifact inside the running container |

`conformance/infrastructure/run.py alt` runs the same CT suites as every other provider set (52 checks). The end-to-end
suites run on the `alt` profile too. Upgrading a tenant created by an earlier version registers the platform actions it
lacks the first time its policy bundle is built (`Container.ensure_platform_actions`).

## Governance services: privileged access, compliance, audit, contracts, registry, configuration, households (R-2, §24.4)

All behind the HTTP API (`ucp/api/governance_routes.py`), authorized through the decision service, recorded as evidence.
`tests/test_governance_plus.py` drives every one end to end.

| Service | What it does |
|---|---|
| Privileged access (`ucp/privileged`) | Just-in-time elevation to HIGH/CRITICAL roles: eligibility lists, approval by someone else, SoD checked first, grants that expire by themselves; access through an elevated role carries RECORD_SESSION, and an application that cannot record is refused. Break-glass: custodians and a quorum of at least two, no self-approval, time-limited grants with the SoD waiver recorded, custodians notified, mandatory independent review within 72 hours, overdue reviews reported |
| Compliance (`ucp/compliance`) | Regulation library (11 automated controls mapped to GDPR, CCPA, DPDP, HIPAA, PCI DSS, ISO 27001, SOC 2, NIST 800-53), applicability from the tenant's jurisdictions, industries and certifications, control tests on live state with the failing items named, per-regime posture, signed reports verifiable offline (with a disclaimer: evidence, not certification) |
| Audit (`ucp/audit`) | Auditor engagements proposed and approved by two administrators, time-boxed and scoped to evidence classes and a period; every read is evidence. Self-verifying packages (records, chain links, seal, signed manifest). Continuous audit rules raise findings per actor and window, closed by someone else |
| Contracts and quotas (`ucp/agreements`) | Plans with features and quota meters; contracts signed by counterparties (Ed25519 over the terms digest), approved by a second person and countersigned; entitlements derived only while a contract is in effect; atomic, idempotent quota consumption |
| Registry (`ucp/registry`) | Schema registry with BACKWARD / FORWARD / FULL compatibility checks and payload validation; signed registry snapshots (actions, roles, policies, schemas, bundle digest) and diffs |
| Configuration (`ucp/config`) | Versioned settings and feature flags; changes approved by someone other than their author; rollback through approval; percentage rollouts stable per person, allow lists, profile restrictions; a kill switch without approval |
| Households (`ucp/relationships/household.py`) | A head, adults, minors and dependants; every minor and dependant has a guardian among the adults; the last guardian cannot leave; `may_act_for` reads the graph with a consistency token |
| Decision service | `simulate` (a draft policy against requests, before vs after), `who_can` (reverse query) and `actions_for`, all evaluated by the engine with no evidence or side effects |
| Review sign-off (`ucp/assurance/signoff.py`) | Counsel and assessors registered with their own Ed25519 keys (activated by a second administrator); decisions signed offline (`review/sign.py`), bound to the reviewed tree digest, verified and kept as evidence; the sign-off sheet is rendered from them |
