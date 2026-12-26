# Threat model

## From the architecture (§19.2.3, excerpt)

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

## Automated adversarial scenarios (red-team catalog)

Each scenario names the test that demonstrates the control; the catalog is checked against the test suite.

| ID | Surface | Technique | Control | Test | References |
|---|---|---|---|---|---|
| RT-DIG-01 | digital | Use a session from tenant A against tenant B | Sessions are bound to their tenant and sovereign; lookups are per tenant | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V3.2, ATT&CK T1550 |
| RT-DIG-02 | digital | Ordinary user calls administrative endpoints or self-elevates | Every admin route authorizes against an authority chain; no implicit admin | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V4.1, ATT&CK T1078 |
| RT-DIG-03 | digital | User session impersonates the policy enforcement point | /v1/decisions accepts only client principals holding ucp:decision.evaluate | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V4.2 |
| RT-DIG-04 | digital | Reuse a session after logout; guess a token | Server-side revocation; 256-bit random tokens stored hashed | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V3.3 |
| RT-DIG-05 | digital | Enumerate accounts through sign-in responses | Identical errors and equalized hashing work for unknown accounts | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V2.2.1, ATT&CK T1589 |
| RT-DIG-06 | digital | Online password guessing | Lockout after the failure threshold; fraud velocity rules | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V2.2.1, ATT&CK T1110 |
| RT-DIG-07 | digital | Mass assignment of protected fields (source, approvals, signature) | Handlers pass named fields only; grants are built and signed server-side | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V5.1.2 |
| RT-DIG-08 | digital | Administrator grants administrative authority to themselves | Self-grant of ADMIN_AUTHORITY is refused by the authority service | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V4.1.3 |
| RT-DIG-09 | digital | Path traversal through the console's static files | Allow-listed file names only; CSP default-src 'self' | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V12.3 |
| RT-DIG-10 | digital | Oversized or deeply nested bodies | 256 KiB body limit; JSON errors are 400 | `tests.test_redteam.RedTeam.test_digital_attacks` | ASVS V13.1 |
| RT-DIG-11 | digital | alg=none and foreign-key tokens at the OIDC userinfo endpoint | EdDSA only, verified against the tenant's key | `tests.test_redteam.RedTeam.test_digital_attacks` | RFC 8725 |
| RT-DIG-12 | digital | Forged ID token (payload changed, signature kept) | Relying parties verify signatures; the platform never accepts unsigned claims | `tests.test_sso.SsoE2E.test_sso` | RFC 8725 |
| RT-DIG-13 | digital | Authorization code replay | A replayed code revokes everything it produced | `tests.test_sso.SsoE2E.test_sso` | RFC 6749 §10.5 |
| RT-DIG-14 | digital | Open redirect through redirect_uri | Exact match against registered URIs; errors are not redirected | `tests.test_sso.SsoE2E.test_sso` | RFC 9700 |
| RT-DIG-15 | digital | PKCE downgrade | S256 PKCE is mandatory | `tests.test_sso.SsoE2E.test_sso` | RFC 9700 |
| RT-DIG-16 | digital | Refresh token replay | Rotation with reuse detection revokes the family | `tests.test_sso.SsoE2E.test_sso` | RFC 9700 §4.14 |
| RT-DIG-17 | digital | SAML assertion tampering / signature wrapping | Exclusive C14N signature over the assertion; verified independently with signxml | `tests.test_saml.Saml.test_saml` | SAML 2.0 security considerations |
| RT-DIG-18 | digital | SAML AuthnRequest replay | Each request ID is answered once | `tests.test_saml.Saml.test_saml` |  |
| RT-DIG-19 | digital | Verifiable presentation replay | Nonce and audience binding in the key-binding JWT | `tests.test_credentials.Credentials.test_credentials` | SD-JWT VC |
| RT-DIG-20 | digital | Stolen credential presented from another wallet | Holder key binding (cnf) must match the presenter | `tests.test_credentials.Credentials.test_credentials` |  |
| RT-DIG-21 | digital | Issuer payload altered | Issuer signature verified against accredited keys | `tests.test_credentials.Credentials.test_credentials` |  |
| RT-DIG-22 | digital | Trust list rollback | Signed trust lists with monotonic sequence | `tests.test_credentials.Credentials.test_credentials` |  |
| RT-DIG-23 | digital | Workload runs a tampered artifact | Attested artifact digest must be in policy | `tests.test_workloads.Workloads.test_workloads` | SLSA |
| RT-DIG-24 | digital | Forged platform attestation | Only the platform's attestation key is accepted | `tests.test_workloads.Workloads.test_workloads` |  |
| RT-DIG-25 | digital | Confused deputy between services | Transaction tokens bind subject and purpose | `tests.test_workloads.Workloads.test_workloads` |  |
| RT-DIG-26 | digital | Signed request replay and clock skew | Timestamp window of 5 minutes and strictly increasing timestamps | `tests.test_chaos.Chaos.test_5_clock_skew_and_replay` |  |
| RT-DIG-27 | digital | Deflate bomb in the SAML redirect binding | Bounded inflation (≤ 64 KiB) before parsing | `tests.test_redteam.RedTeam.test_parser_fuzz` | CWE-409 |
| RT-DIG-28 | digital | Malformed and mistyped input on every route | No 500s; typed validation on pre-authentication routes | `tests.test_redteam.RedTeam.test_http_fuzz` | ASVS V5 |
| RT-DIG-29 | digital | Hostile input to parsers (CPL, UCB, JOSE, SD-JWT, MRZ, trace context, signed requests) | Only defined errors, bounded time | `tests.test_redteam.RedTeam.test_parser_fuzz` |  |
| RT-PHY-01 | physical | Replay a captured door response | Single-use, short-lived lock challenges | `tests.test_physical.PhysicalAccess.test_physical_access` | ATT&CK ICS T0843 |
| RT-PHY-02 | physical | Cloned key on another phone | Key bound to the holder's device key | `tests.test_physical.PhysicalAccess.test_physical_access` |  |
| RT-PHY-03 | physical | Relay attack (response for another challenge) | Response signs the exact challenge digest | `tests.test_physical.PhysicalAccess.test_physical_access` |  |
| RT-PHY-04 | physical | Replay or drop lock evidence segments | Hash-chained segments; gaps raise an integrity alert | `tests.test_physical.PhysicalAccess.test_physical_access` |  |
| RT-PHY-05 | physical | Cut the controller link to keep a revoked key working | Networked locks stop admitting after the offline window; egress stays free | `tests.test_chaos.Chaos.test_6_edge_disconnect` |  |
| RT-PHY-06 | physical | Bind someone else's key to my phone | Only the holder binds | `tests.test_physical.PhysicalAccess.test_physical_access` |  |
| RT-PHY-07 | physical | Leaver keeps door access | Keys revoked with the HR leaver event | `tests.test_physical.PhysicalAccess.test_physical_access` |  |
| RT-DEV-01 | device | Attestation nonce reuse | Single-use attestation challenges | `tests.test_devices.Devices.test_devices` |  |
| RT-DEV-02 | device | Replay a signed device request | Monotonic timestamps per device | `tests.test_devices.Devices.test_devices` |  |
| RT-DEV-03 | device | Replay a telemetry batch | Batch sequence and digest checks | `tests.test_devices.Devices.test_devices` |  |
| RT-DEV-04 | device | Firmware rollback or unsigned firmware | Dual signatures, two approvers, anti-rollback | `tests.test_devices.Devices.test_devices` | NIST SP 800-193 |
| RT-AGT-01 | ai-agent | Forged model provider attestation | Provider attestation verified before binding | `tests.test_agents.Agents.test_agents` | OWASP LLM05 |
| RT-AGT-02 | ai-agent | Agent approves its own checkpoint | Checkpoints are decided by humans only | `tests.test_agents.Agents.test_agents` | OWASP LLM08 |
| RT-AGT-03 | ai-agent | Swap arguments after approval (prompt-injected follow-up) | Approval binds the exact arguments | `tests.test_agents.Agents.test_agents` | OWASP LLM01 |
| RT-AGT-04 | ai-agent | Spend beyond the mandate | Budgets checked before any side effect | `tests.test_agents.Agents.test_agents` | OWASP LLM08 |
| RT-AGT-05 | ai-agent | Call a tool with a forged ticket | Tools verify gateway-signed tickets | `tests.test_agents.Agents.test_agents` |  |
| RT-PRV-01 | privacy | Enumerate customers through registration | Identical responses; the existing owner is mailed instead | `tests.test_ciam.CustomerIdentity.test_customer_identity` | GDPR Art. 32 |
| RT-PRV-02 | privacy | Credential stuffing | Network risk raised; fraud case suspends the account | `tests.test_ciam.CustomerIdentity.test_customer_identity` | ATT&CK T1110.004 |
| RT-PRV-03 | privacy | Recover erased data from version history | Hard delete removes history; evidence details are shredded | `tests.test_ciam.CustomerIdentity.test_customer_identity` | GDPR Art. 17 |
| RT-PRV-04 | privacy | Erased person's account survives in a downstream application | Erasure deletes provisioned accounts first | `tests.test_provisioning.Provisioning.test_provisioning` |  |
| RT-PRV-05 | privacy | Tamper with forensic captures or custody | Digest re-checked on read; hash-chained custody; signed export | `tests.test_continuity.Continuity.test_continuity` |  |
| RT-PRV-06 | privacy | Erase a subject under investigation | Legal hold placed at opening blocks erasure | `tests.test_continuity.Continuity.test_continuity` |  |
| RT-SUP-01 | supply-chain | Ship a domain module that depends on a concrete provider | FF-NEUTRAL fitness function | `tests.test_units.FitnessFunctions.test_ff_neutral_domain_modules_use_contracts_only` |  |
| RT-SUP-02 | supply-chain | Restore a backup with one file rolled back from an older backup | Per-file SHA-256 in an HMAC-authenticated manifest | `tests.test_operations.Backups.test_sqlite_backup_restore_drill` |  |
| RT-SUP-03 | supply-chain | Tamper with a stored authority grant | Grants are signed; validity re-verifies the signature | `tests.test_units.AuthorityAndState.test_tampered_grant_is_invalid` |  |
