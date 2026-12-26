# External security assessment package — UCP-TRUST 0.9.0

Repository version `399a77662ffd156e` (`../manifest.json`). Prepared for an independent penetration test and
design review. The authors cannot assess their own work independently; this package makes an external assessment fast
and repeatable.

## Scope

- The HTTP API and console (323 routes, `02-attack-surface.md`), including OIDC, SAML, OpenID4VCI/VP endpoints.
- Authentication: passwords, TOTP, device keys, passkeys (WebAuthn with attestation), sessions, step-up, rate limits.
- Authorization: authority chains, roles, policies (CPL), decisions, tenant isolation.
- Edge and device protocols: UCB artifacts for digital keys and locks, device attestation, OTA, agent tool tickets.
- Cryptography and key handling (`03-crypto-inventory.md`); backups and restores.
- Deployment artifacts: container image, Compose stack, Helm chart.

Out of scope unless agreed: denial-of-service volume testing against shared infrastructure, social engineering, physical
intrusion, third-party services (SMTP relays, SCIM targets, OTLP collectors).

## Test environment

```
python3 scripts/devinfra.py start && eval "$(python3 scripts/devinfra.py env)"     # PostgreSQL, Redis, SoftHSM
docker compose -f deploy/compose.yaml --env-file <your .env> up --build              # or: the production stack in containers
python3 deploy/smoke.py --compose                                                     # confirms the stack before testing
```

Create a tenant with `POST /v1/platform/tenants` (platform key from your env file). Test accounts are enrolled with the
enrollment codes it returns. Use the production profile for findings that depend on storage or key handling.

## Rules of engagement (to agree before starting)

- Test only the environment above, not shared or production systems.
- Report critical findings (authentication bypass, cross-tenant access, key exposure, evidence tampering) immediately.
- Record each finding with `08-findings-template.md`; attach requests and responses. Do not include real personal data.

## Deliverables we ask for

A report with findings rated by CVSS 4.0 and by impact on the platform's laws (tenant isolation, evidence integrity,
least privilege), reproduction steps, and a retest after fixes.
