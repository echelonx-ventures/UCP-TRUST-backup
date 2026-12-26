# Architecture and trust boundaries

- **Clients → HTTP API** (`modules/ucp/api/http.py`): sessions (Bearer), machine clients (static secret or signed
  requests), devices, workloads and agents (Ed25519-signed requests with timestamps), platform key for tenant creation.
  TLS terminates in the server or at an ingress. Rate limits and input validation at this boundary.
- **API → domain services** (`modules/ucp/*`): every administrative call is authorized by the decision service against
  signed authority chains; tenant and sovereign travel in every call context.
- **Domain → providers** through contracts only (`contracts/infrastructure/ucp_contracts.py`; fitness function
  FF-NEUTRAL): aggregate store, ledger, event stream, graph, workflow engine, key manager, rate limiter, message channel,
  provisioning connector, span exporter. Production providers: PostgreSQL, Redis, PKCS#11 HSM.
- **Edge**: door locks and vehicle key units verify site-signed UCB artifacts offline; their freshness is bounded by
  signed key-list deltas.
- **External relying parties**: OIDC and SAML applications, credential verifiers, SCIM targets (outbound), SMTP relays.

Design documents: `architecture/19-security-architecture.md` (threat model, keys, crypto agility),
`architecture/24-implementation-architecture.md`, `architecture/25-infrastructure-contracts.md`.
