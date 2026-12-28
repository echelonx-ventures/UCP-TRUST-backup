# UCP-TRUST: what is missing before it can go live and earn money

Review date: 27 December 2026. Code reviewed: commit `2114ac6`. Everything marked "Fixed" was fixed on 27 and 28 December; the rest is open.

**Verdict: not ready to launch.** The access-control core is real and well built. But nothing
is hosted yet, billing has not been tried with a real payment provider, and the legal documents and outside security test are missing.

How to read this list:

- **Proven** = I ran it and saw it. **Read** = I found it in the code but did not run it.
- **Size**: S = small fix, M = a feature, L = a project, EXT = needs an outside party or a business decision.
- P0 = blocks any launch. P1 = blocks the first paying customers. P2 = needed to grow or to sell to larger companies.

## 1. Defects

| # | Pri | Defect | Effect | Where | Basis | Size |
|---|---|---|---|---|---|---|
| D1 | ~~P0~~ **Fixed** | The security-event exporter locks itself when 500 events have built up: it calls `flush()` while holding the lock that `flush()` needs. | After 499 failed sign-ins, every later failed sign-in, refused or challenged request and metrics scrape hangs. Anyone can cause it without an account. Health and readiness still answer 200, so Kubernetes will not restart the server. | `modules/ucp/ops/siem.py:86`, `:132` | Proven over HTTP (rate limits raised to speed the test up) | S |
| D2 | ~~P0~~ **Fixed** | In the Helm setup, scheduled jobs run in a separate process, but the events sit in the web server's memory, so no job ever empties them. | D1 is reached by slow build-up, with no attack. A restart loses the events. | `modules/ucp/app/jobs.py:27`, `deploy/helm/ucp-trust/templates/cronjobs.yaml` | Read | M |
| D3 | ~~P0~~ **Fixed** | Access decisions are cached for 10 seconds and nothing calls the per-user invalidation. | Removed access keeps working, and new access is refused, for up to 10 seconds. An application sign-in was still refreshed after access was removed. Four test files fail with the cache on and pass with it off. | `modules/ucp/decision/cache.py:87` | Proven | S–M |
| D4 | ~~P0~~ **Fixed: refused until set up** | In the production profile, identity checks use the demo verifier, which trusts the liveness and face-match scores sent by the person being checked. | With a well-formed passport number line, anyone can "prove" any identity. | `adapters/infrastructure/memory/ucp_memory/integrations.py:103`, `modules/ucp/api/http.py:1078` | Verifier proven; full path read | EXT |
| D5 | ~~P0~~ **Fixed: refused until set up** | Sanctions and politically-exposed-person screening uses three made-up names in production. | Every real sanctioned person passes. | same file, `FICTIONAL_LIST` | Proven (class loaded in production) | EXT |
| D6 | ~~P1~~ **Fixed** | A password-only account cannot add a second factor: adding one needs a session that already has one. | Self-registered customers can never turn on an authenticator app or passkey, so they can never do anything that needs one. | `modules/ucp/authentication/service.py:84` | Proven | S |
| D7 | ~~P1~~ **Fixed** | A tenant's own two administrators can raise its service tier, up to 100 times the rate limit. | Customers can give themselves the most expensive plan free. | `modules/ucp/api/production_routes.py:192` | Read | S |
| D8 | P1 | Tiers I3–I5 (dedicated keys) do not work on the production key manager. The API also ignores the tier when creating a tenant, and "re-key complete" only clears a flag. | The premium isolation tiers cannot be sold. | `modules/ucp/tenancy/service.py:72`, `adapters/infrastructure/pkcs11/ucp_pkcs11/keys.py:37` | Creation proven; the rest read | M |
| D9 | ~~P1~~ **Fixed** | Each request runs in a new thread and opens new PostgreSQL connections: about 3 for a simple read. There is no pool and no thread limit. | The database runs out of connections under modest load. | `adapters/infrastructure/postgres/ucp_postgres/providers.py:54`, `modules/ucp/api/http.py:2135` | Proven | M |
| D10 | ~~P1~~ **Fixed** | `DELETE` and `OPTIONS` are not implemented by the server. | The "clear decision cache" endpoint returns 501, and browser apps on another domain cannot call the API or the sign-in token endpoint. | `modules/ucp/api/http.py:2130` | Proven | S |
| D11 | ~~P2~~ **Fixed** | An unsupported region returns a 500 and leaves a half-made tenant behind. | Confusing failures and junk records. | `modules/ucp/app/container.py:459` | Proven | S |
| D12 | ~~P2~~ **Fixed** | Deeply nested JSON returns 500 instead of 400 on Python 3.13, the version in the Docker image. | Error noise; one red-team test fails. | `modules/ucp/api/http.py:60` | Proven | S |
| D13 | ~~P2~~ **Fixed** | The platform key is compared with `!=`, not a constant-time comparison. | A small timing leak on the most powerful secret. | `modules/ucp/api/http.py:535` | Read | S |
| D14 | ~~P2~~ **Fixed** | When several failed sign-ins arrive at once from a new network, one can return 409 instead of 401. The fraud counter does not handle two requests creating it together. | Wrong error; that attempt is missing from the fraud count. | `modules/ucp/fraud/service.py:52` | 409 seen once in 700 on the production stack; cause read | S |
| D15 | ~~P2~~ **Fixed** | The container start script is executable only by its owner in this folder, and the image runs as another user. | An image built from this folder will not start. One built from a fresh Git checkout does. | `deploy/docker-entrypoint.sh`, `deploy/Dockerfile` | Proven | S |
| D16 | ~~P2~~ **Fixed** | With several server processes, stopping the server just after one of them has crashed can hang the stop. | A restart waits until the host kills it by force. | `modules/serve.py` (`supervise`) | Seen twice in 8 tries, on the original code and the new code | S |
| D17 | ~~P2~~ **Fixed** | A crashed server process can keep the event-queue lease for up to 10 seconds. | Events and evidence are delayed, not lost. `test_scale` waits only 2.5 seconds, so it fails now and then on a busy machine. | `modules/ucp/app/relay.py:39` | Proven on the original code | S |
| D18 | ~~P0~~ **Fixed** | On PostgreSQL, requests of one company fought over the end of its evidence record. | With 120 requests at once, about two of three answered 500. Found while testing the connection limit. | `modules/ucp/evidence/service.py` | Proven | S |
| D19 | ~~P1~~ **Fixed** | A password that was refused as too weak used the enrollment code up. | A new person was stuck after one mistake and needed a new code. | `modules/ucp/authentication/service.py` | Proven | S |
| D20 | ~~P1~~ **Fixed** | Tokenization (replacing card or ID numbers with stand-ins) asked for a key in a place that does not exist. | Every use failed with a 500. It had no tests; found while setting up the automated tests. | `modules/ucp/privacy/tokenization.py` | Proven | S |
| D21 | ~~P1~~ **Fixed** | Signing in again with the password forgot the wrong authenticator codes. | Whoever knew a password could go on guessing the code, held back only by the rate limits. | `modules/ucp/authentication/service.py` | Read, then tested | S |

**What was fixed.** D1 and D2: requests no longer send security events themselves; each server process has a background
thread that does. D3: every change to access now takes effect at once in every server process, cached entries end when a
grant expires, and personal-data decisions are never cached. The same work fixed evidence records of cached decisions,
which named the calling application instead of the person. Tests: `modules/tests/test_freshness.py`. The cost: each change to
access writes a little more, so adding 200 people took about a third longer in a small test (about 2.1 s against 1.5 s).

D6: a customer with only a password can add an authenticator app or passkey after entering a code sent to their verified
email. The email step is there so that a stolen password alone is not enough. It needs email
to be set up (U1). Employees still need an enrollment code. D7: a tenant can only ask for a tier; you grant it with the
platform key. Tests: `modules/tests/test_account_safety.py`.

U1: a server without email settings starts with a warning, because email is now set up on screen. Wrong credentials and
temporary refusals used to throw the message away; now it is retried (4 tries over about 36 minutes). Failures are logged
without addresses or codes, and counted in `ucp_messages_total`. Tests: `modules/tests/test_email.py`.

U2: a reset link replaces only the password, so someone who gets into a mailbox still cannot pass a second factor. An
administrator never sees the code a reset sends, and resetting another administrator needs a second one. If the email
cannot be sent, nothing changes. Tests: `modules/tests/test_recovery.py`.

D4 and D5: a live server no longer uses the demo checks. It refuses identity checks and screening until you set up a service in
the operator console. A service that is down or changes its answer counts as a failure, never as "passed" or "nobody found".
Templates exist for Stripe Identity and OpenSanctions, not yet tried with real accounts. Tests: `modules/tests/test_services.py`.

D9 and D18: a fixed number of threads (16 per process, `UCP_WORKER_THREADS`) does the work and each keeps one database connection.
Three processes used 51 connections with 120 clients at once, and answered all 12,375 requests in 12 seconds; before the fix of
D18 most failed. This was one Mac and one kind of request, so it is not a capacity figure (O10). If the database refuses a
connection, people get "busy, try again" (503) instead of an error. D10: browser apps can use sign-in from the addresses registered for
them, and the API only from websites the operator lists. D16 and D17: workers that crash or hang no longer block a stop, and the
event queue is taken over at once. Tests: `modules/tests/test_upkeep.py`, and new checks in `conformance/infrastructure`.

## 2. Missing: people cannot use it end to end

| # | Pri | Gap | Basis | Size |
|---|---|---|---|---|
| U1 | ~~P0~~ **Fixed in code** | Email goes out through any SMTP service, set in the operator console. **Still needed from you:** an account with an email service, a sender address on your own domain, and that domain's SPF, DKIM and DMARC records. Bounce reports from the service are not connected yet; the API to receive them exists. | Proven on the production stack with a local mail server | S |
| U2 | ~~P0~~ **Fixed** | People reset a forgotten password by email. Administrators reset the sign-in of someone who lost their phone or let their code expire, and you can rescue a tenant whose main administrators are all locked out. | Proven on the production stack and in Chrome | M |
| U13 | ~~P1~~ **Fixed** | Customers change their own address: password or second factor, then a code sent to the new address. For staff who lost their mailbox, two administrators move the account; the old address is always told. Tests: `modules/tests/test_accounts.py`. | Proven | S–M |
| U14 | ~~P2~~ **Fixed** | Changing the password while signed in ends every other session. | Proven | S |
| U15 | ~~P1~~ **Fixed** | New page "Administrators": adding or removing one needs a second administrator, at least two always remain, and roles they had given to others stay. | Proven | S–M |
| U16 | ~~P2~~ **Fixed** | A bot check from Cloudflare Turnstile, hCaptcha, Google reCAPTCHA or another service is set up in the operator console and protects sign-up, registration, password reset and "find my organization". The limits per network and mailbox stay. Turnstile was tried with its public test keys; the other two only against a stand-in. | Proven | S |
| U17 | ~~P1~~ **Fixed** | Operators have their own accounts, always with an authenticator app, as owner, manager or viewer. An owner can switch the platform key off. | Proven | M |
| U18 | P2 | **Mostly fixed.** Sign-in services, identity checks, screening, monitoring, message texts, product name, support link and limits are now set on screen. Still only through the API or files: legal notices per country, the languages of the screens themselves (English only), logo and colours, and the model server. The database, the key module and the platform key must stay in the server's own settings. | Proven | M |
| U3 | ~~P0~~ **Fixed** | Companies can create their own organization at `/ui/#signup`, after confirming their email. It is off until you set `UCP_SIGNUP=on` and the address of your terms, which do not exist yet (S3). | Proven on the production stack and in Chrome | M |
| U4 | P2 | **Mostly fixed.** The operator console lists, suspends and resumes companies and shows their billing. Still missing: closing a company for good and exporting its data. | Proven | M |
| U5 | ~~P1~~ **Mostly fixed** | Every company has a short sign-in address such as `acme`, and people can have their organizations mailed to them. Still missing: a customer's own web domain and logo. | Proven | M |
| U6 | ~~P1~~ **Built, not yet tried with real accounts** | People can sign in with Google, Microsoft or any OpenID Connect service you set up in the operator console, once their organization allows it. Sign-in through a customer's own identity provider set up by that customer, and SAML for that, are still missing. | Proven with a local stand-in | M |
| U7 | P1 | **Mostly fixed.** Administrators invite and remove people in the console and import them from a CSV file, which is checked before anyone is added. Still missing: ready-made HR connectors and inbound SCIM. | Proven | M |
| U8 | P1 | The console covers 26 of 102 API areas. No screens for privileged access, compliance, audit, contracts, devices, buildings, AI agents, provisioning or breach handling. | Counted | L |
| U9 | ~~P1~~ **Fixed** | New applications get RS256 tokens unless you choose EdDSA; both keys are published. | Proven | S–M |
| U10 | P2 | The console is English only, and authenticator setup shows a text key instead of a QR code. | Read | S–M |
| U11 | P2 | No mobile apps, wallet app, SMS or push. Digital keys, vehicles and locks have reference code only, with no real hardware integration. | Read | L |
| U12 | P2 | No accessibility audit (WCAG), which many public-sector and enterprise buyers ask for. | Not assessed | M |

## 3. Missing: it cannot earn money

| # | Pri | Gap | Size |
|---|---|---|---|
| R1 | ~~P0~~ **Built, not yet tried with a real provider** | Payment providers, keys, plans, prices, trials, reminders, grace periods and limits are set in the operator console at `/ui/#operator`. Stripe, Razorpay and Paddle have ready-made templates written from their documentation, and any similar provider can be added by describing its API there. They were tested against a local stand-in only: try each with the provider's test mode first. | M |
| R2 | ~~P0~~ **Fixed** | Companies choose a plan, pay on the provider's page, cancel, and open the provider's invoice page where it has one. | M |
| R3 | P2 | **Partly fixed.** People are counted, limited by plan and reported for per-person prices. Decisions, applications and storage are not metered. | M |
| R4 | P1 | **Partly fixed.** Unpaid companies are limited step by step. Still missing: switching plans without cancelling first, features that differ by plan, coupons, and refunds from the console (use the provider's own). | M |
| R5 | P0 | No chosen product or buyer. The code spans workforce sign-in, customer identity, buildings, vehicles, drones, AI agents and inheritance. | EXT |
| R6 | P1 | No website, pricing page, product docs, OpenAPI file, SDKs, integration guides, support desk or status page. | L |
| R7 | P1 | No product analytics, so sign-up and conversion cannot be measured. | S |

## 4. Partial: hosting and operations

| # | Pri | Gap | Basis | Size |
|---|---|---|---|---|
| O1 | P0 | Nothing is deployed: no domain, cloud environment or image registry. The Helm chart now has an ingress with HTTPS certificates; it was rendered, not installed. | Read | M |
| O2 | P0 | **Partly fixed.** `.github/workflows/tests.yml` runs all tests on GitHub for every push: on Python 3.10 and 3.13, on PostgreSQL, in Chrome and in the container image. Speed limits are five times looser there, because the machines are shared. Still missing: a release pipeline, and a rule on GitHub that blocks a merge when tests fail. | Proven | S–M |
| O3 | P0 | The production profile needs a hardware security module. Helm's default points at SoftHSM, which its default image does not include. A cloud KMS or HSM must be chosen and tested. | Read | M, EXT |
| O4 | ~~P1~~ **Fixed** | Databases are upgraded in recorded steps when a new release starts, or by hand (`UCP_AUTO_MIGRATE=off`, then `serve.py --migrate`). The previous release keeps working on the upgraded database. | Proven | M |
| O5 | ~~P1~~ **Fixed** | Old sign-ins, old versions, events and key-use logs are deleted daily, with periods set on screen. Evidence records stay for ever by design; their details can be deleted after a set time. | Proven | M–L |
| O6 | ~~P1~~ **Mostly fixed** | Searching and erasing a person's evidence use an index: 0.006 s instead of 5.8 s with 20,000 records on PostgreSQL. Continuous audit rules read only what is new. Verifying the whole record still reads all of it, because that is its purpose. | Proven | M |
| O7 | P1 | "EU", "US" and "India" tenants share one database. The region is a label, so no data-residency promise can be made. | Proven (US tenant on the same stack) | L |
| O8 | P1 | **Mostly fixed.** Each backup is encrypted and copied to any S3-compatible storage set up in the operator console, which also shows the last backup and restore test. Still needed: an account with a storage provider (tried against a stand-in only) and a managed database with point-in-time recovery. A tested regional failover is missing. | Proven | M |
| O9 | P1 | **Partly fixed.** The Helm chart has nine alerts and a Grafana dashboard, and `deploy/RUNBOOK.md` says what to do about each. Still needed: a monitoring system that runs them, people on call, and a trace store. | Rules checked with Prometheus's own tool | M |
| O10 | P1 | Load was measured only on SQLite on one Mac: 150 requests per second passed and 225 failed. The production stack has no load result. | Existing report | M |
| O11 | P2 | The Helm network policy allows outbound traffic only to `10.0.0.0/8`, so public SCIM and KMS services are blocked by default. Email now has its own rule. The chart renders and passes its tests, but has never been installed in a cluster. | Read | S |
| O12 | P2 | Dependencies are version ranges with no lock file. No vulnerability scan, software bill of materials or signed images. | Read | S |

## 5. Partial: security, legal and trust

| # | Pri | Gap | Size |
|---|---|---|---|
| S1 | P0 | No outside penetration test. For a product that guards other companies' access, buyers will ask first. | EXT |
| S2 | P0 | 28 legal questions (CR-01 to CR-28) are open and the sign-off sheet is blank. No compliance claim can be made. | EXT |
| S3 | P0 | No terms of service, privacy policy, data-processing agreement, subprocessor list, service-level agreement or license file. | EXT |
| S4 | P1 | No SOC 2 or ISO 27001 programme. Larger buyers usually require one. | EXT |
| S5 | P1 | Jurisdiction rules cover the EU, California and India only. Every US tenant gets California's rules. "All types of users" is not legally covered. | EXT |
| S6 | ~~P1~~ **Fixed** | New passwords are checked against known data leaks once the operator turns the service on; Have I Been Pwned needs no account and was tried for real. Only five characters of a hash leave the server. If the service is down, only the short built-in list applies. | S |
| S7 | ~~P1~~ **Mostly fixed** | Sign-up has a bot check (U16). Guessing at a password no longer locks the account: people stay signed in, and can sign in from a browser they used before or with a passkey. Only sign-in with a password from an unknown browser pauses for 15 minutes; an attacker can still keep that paused. | S–M |
| S8 | P2 | No application back-channel logout, SAML logout or encrypted SAML assertions. | M |
| S9 | P2 | Privileged sessions are marked "must be recorded" but nothing records them. | L |
| S10 | P2 | The project's own readiness documents are out of date: they list breach handling and tokenization as not built, though both now exist, and the test counts are old. | S |

## 6. What works

| Check | Result |
|---|---|
| Policy engine and encoding checks | 13,812 of 13,812 and 222 of 222 pass |
| Storage checks, in-memory and SQLite | 49 of 49 and 45 of 45 pass |
| Test files | All 36 pass (16 of 23 at the first review); all but the Chrome tests also pass on PostgreSQL, Redis and a software key module. `test_scale` can fail on a very busy machine, from D17. |
| Console in real Chrome | 13 of 13 pass |
| Container image | All 12 checks pass, including backup and restore |
| Production stack (PostgreSQL, Redis, SoftHSM) | Starts, reports ready, creates tenants and signs people in |

Not run: the full test suites on the second-vendor stack, load on the production stack, and anything on a
cloud. I read the core, sign-in, billing-related and deployment code closely, and sampled the devices, buildings, agents,
succession and forensics modules, so those may hold defects not listed here.

## 7. Recommended order

1. **Make it safe (P0 defects).** D1, D2, D3, D6 and D7 are done. Get the automated tests running on GitHub (O2) so they stay fixed.
2. **Pick one product.** I recommend workforce sign-in plus access approvals and audit evidence, for small and mid-size
   companies. It is the most complete path and already has console screens. Turn off identity proofing, screening,
   buildings, vehicles, drones and inheritance until they have real vendors. That removes D4 and D5 from the launch.
3. **Make it usable.** Done, apart from what is still open in section 2; you need the email account and domain.
4. **Make it run.** Hosting, KMS, alerts and off-site backups (O1, O3, O8, O9), then a load test on the real stack.
5. **Make it sell.** Per-user pricing, hosted checkout and invoices through a payment provider, plan limits, legal
   documents, a website and docs (R1–R6, S3).
6. **Pilot, then open up.** Run a few supervised companies while the penetration test and legal review happen. Open
   public sign-up after both.

Start S1, S2 and the payment-provider account early: they depend on other people and cannot be sped up by coding.
