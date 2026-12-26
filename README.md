# UCP-TRUST Ω∞

Universal Trust, Identity, Authority, Governance & Access Platform.

This repository holds the architecture specification and the reference code that makes its hardest
parts executable and testable. The reference code is for conformance and clarity, not production use.

## Layout

| Path | Contents |
|---|---|
| `architecture/` | The specification: sections 00–30 and the readiness scorecard (A1). Start with `00-README.md`. |
| `policy/` | Reference engine for the Canonical Policy Language (CPL 1.0) and its conformance suite (13,812 vectors). |
| `kernel/` | Canonical kernel: UCP Canonical Binary codec and signed-artifact verification; Ed25519 and ChaCha20-Poly1305 reference implementations. |
| `contracts/infrastructure/` | The eight abstract infrastructure contracts of architecture §25 as executable interfaces. |
| `adapters/infrastructure/` | Providers for every contract: in-memory and SQLite (reference); PostgreSQL, Redis and PKCS#11 (production profile); MySQL, NATS JetStream, OpenBao and Docker Engine (second-vendor profile); SCIM, SMTP and OTLP integrations. |
| `conformance/` | CT-ENC encoding vectors (222) and the infrastructure suites CT-AGG … CT-CMP. |
| `modules/` | The platform services behind an HTTP API: workforce and customer identity, physical access, devices, agents, workloads, privileged access, compliance, audit, contracts, registry, configuration (see `modules/README.md`). |
| `review/` | Packages for outside counsel and security assessors, the counsel briefing, and the offline signing tool for their decisions. |
| `reports/` | Dated results of the §29.4 test program. |
| `scripts/` | Local infrastructure (`devinfra.py`), the narrated demo (`demo.py`, see `DEMO.md`) and the test program (`test_program.py`). |

## Run every suite

Requires Python 3.10 or later; the reference suites need no third-party packages. Suites for the production and
second-vendor providers run when their infrastructure is up (`python3 scripts/devinfra.py start`, `start-alt`, then
`eval "$(python3 scripts/devinfra.py env)"`) and are skipped otherwise. For a guided tour, see `DEMO.md`.

```
python3 conformance/run_all.py
```

Expected output with all infrastructure up (timings vary; suites whose infrastructure is down show SKIP):

```
PASS  Policy engine (CPL)                      13812/13812 vectors passed
PASS  Encodings (CT-ENC)                       CT-ENC: 222/222 vectors passed
PASS  Infrastructure, memory providers         49/49 passed
PASS  Infrastructure, SQLite providers         45/45 passed
PASS  Infrastructure, production providers     45/45 passed
PASS  Infrastructure, second-vendor providers  49/49 passed
PASS  Slice tests (unit + end-to-end)          72 tests in …s — OK
PASS  Slice tests on production profile        51 tests in …s — OK
PASS  Slice tests on second-vendor profile     41 tests in …s — OK
PASS  Console in a real browser (Chrome)       3 tests in …s — OK
PASS  Container image (Docker)                 container smoke passed
```

## How the suites were checked

Each suite was tested by planting defects one at a time in a fresh copy of the code under test and
confirming the suite fails: 9 defects in the policy engine, 11 in the codec and 21 in the providers
were all detected. Details are in `architecture/A1-readiness-scorecard.md`.
