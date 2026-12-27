"""Builds the independent-review packages from the repository, so they always describe the code as it is.

  python3 review/build.py [--out review/out] [--run]

- legal/: for counsel. Every common control with its implementation status, code and tests; the regulation mappings of
  architecture §20 with a computed "repository status" column; every default legal parameter with its stated basis;
  the questions that need a legal determination; a sign-off sheet.
- security/: for an external security assessment. Scope, rules of engagement and environment; trust boundaries; an
  attack surface generated from the live route table; crypto and dependency inventories; the threat model mapped to the
  red-team catalog; results of the automated suites (--run executes them now); known limitations; a findings template.
- manifest.json: SHA-256 of every source file and a tree digest, which identifies the exact version that was reviewed.

The packages prepare reviews; they are not reviews. Status values are the authors' claims for reviewers to test.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib
import inspect
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "modules"))

import ucp  # noqa: E402,F401
from ucp.api.http import AUTH_PREFIXES, AUTH_ROUTES, LIMIT_EXEMPT, Api  # noqa: E402
from ucp.app.container import ADMIN_ACTIONS, RATE_LIMITS, VERSION, Container  # noqa: E402
from ucp.jurisdiction.service import REGISTRY  # noqa: E402

STATUSES = ("IMPLEMENTED", "PARTIAL", "NOT_IMPLEMENTED", "ORGANIZATIONAL")
RANK = {s: i for i, s in enumerate(STATUSES)}
SOURCE_DIRS = ("contracts", "kernel", "adapters", "modules", "policy", "deploy", "conformance", "scripts", "review")
SKIP = ("__pycache__", "/out/", ".pyc")


class PackageError(Exception):
    pass


# ---- helpers -------------------------------------------------------------------------------------------------------
def md_table(header: list[str], rows: list[list]) -> str:
    esc = lambda v: str(v).replace("|", "\\|").replace("\n", " ")  # noqa: E731
    return "\n".join(["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows])


def test_exists(ref: str) -> bool:
    mod, cls, meth = ref.rsplit(".", 2)
    cwd = os.getcwd()
    try:
        os.chdir(os.path.join(ROOT, "modules"))
        m = importlib.import_module(mod)
        return hasattr(getattr(m, cls, None), meth)
    except ImportError:
        return False
    finally:
        os.chdir(cwd)


def manifest() -> dict:
    files = {}
    for d in SOURCE_DIRS:
        for base, _, names in os.walk(os.path.join(ROOT, d)):
            for n in sorted(names):
                p = os.path.join(base, n)
                rel = os.path.relpath(p, ROOT)
                if any(s in "/" + rel for s in SKIP):
                    continue
                with open(p, "rb") as f:
                    files[rel] = hashlib.sha256(f.read()).hexdigest()
    tree = hashlib.sha256("".join(f"{k}\0{v}\n" for k, v in sorted(files.items())).encode()).hexdigest()
    return {"ucp_version": VERSION, "tree_sha256": tree, "files": dict(sorted(files.items()))}


# ---- legal ---------------------------------------------------------------------------------------------------------
def load_evidence() -> dict:
    with open(os.path.join(ROOT, "review", "evidence_map.json")) as f:
        ev = json.load(f)
    problems = []
    for ccs, e in ev.items():
        if e["status"] not in STATUSES:
            problems.append(f"{ccs}: unknown status {e['status']}")
        for c in e["code"]:
            if not os.path.exists(os.path.join(ROOT, c)):
                problems.append(f"{ccs}: missing code path {c}")
        for t in e["tests"]:
            if not test_exists(t):
                problems.append(f"{ccs}: missing test {t}")
        if e["status"] in ("IMPLEMENTED", "PARTIAL") and not e["tests"]:
            problems.append(f"{ccs}: {e['status']} without a test")
    if problems:
        raise PackageError("evidence map is out of date:\n  " + "\n  ".join(problems))
    return ev


def compliance_sections() -> list[tuple[str, list[str], list[list[str]]]]:
    """(heading, header, rows) for every table in architecture §20.1–20.8."""
    with open(os.path.join(ROOT, "architecture", "20-compliance-architecture.md")) as f:
        lines = f.read().splitlines()
    out, heading, i = [], None, 0
    while i < len(lines):
        ln = lines[i]
        m = re.match(r"^#{2,3} (20\.[1-8](?:\.\d+)? .*)", ln)
        if m:
            heading = m.group(1)
        if heading and ln.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[-| :]+\|$", lines[i + 1]):
            header = [c.strip() for c in ln.strip("|").split("|")]
            rows = []
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip("|").split("|")])
                i += 1
            out.append((heading, header, rows))
            continue
        i += 1
    return out


def repo_status(controls: str, ev: dict) -> str:
    codes = [f"CCS-{int(n):02d}" for n in re.findall(r"(\d+)", controls.replace("CCS-", "")) if n.isdigit()] if "CCS" in controls else []
    if not codes:
        return "—"
    statuses = [ev[c]["status"] for c in codes if c in ev]
    if not statuses:
        return "—"
    worst = max(statuses, key=lambda s: RANK[s])
    return worst if len(set(statuses)) == 1 else f"{worst} (" + ", ".join(f"{c} {ev[c]['status'].lower()}" for c in codes if c in ev) + ")"


EXTRA_QUESTIONS = [
    ("CR-13", "Evidentiary standard for life-event claims: is a verified death or incapacity record, or two attestations from related persons plus a waiting period, sufficient in each jurisdiction? Who may contest?", "ucp/succession, succession_waiting_days"),
    ("CR-14", "Rights of executors and beneficiaries to a deceased person's data (copies, transfer, memorialization) per jurisdiction; conflicts with the deceased's own instructions", "ucp/succession dispositions"),
    ("CR-15", "Forensic captures and referral to authorities: legal basis, data minimization, chain-of-custody requirements for admissibility", "ucp/forensics"),
    ("CR-16", "Use of name-origin and skin-tone proxy segments on synthetic data for fairness evaluation; any use on real data", "ucp/assurance/fairness.py"),
    ("CR-17", "Screening without a birth date flags exact namesakes more for some naming traditions; is requiring a second identifier acceptable for each sanctions regime used?", "ucp_memory ReferenceScreeningList, proofing"),
    ("CR-18", "Biometric shortfall routed to human review with alternative paths instead of automatic rejection: consistency with Art 22 GDPR and ADMT rules", "ucp/proofing"),
    ("CR-19", "Downstream provisioning (SCIM): processor agreements, attribute minimization lists, deletion timelines after leavers (default 30 days)", "ucp/provisioning"),
    ("CR-20", "Legal texts: which notices need which locales; approval authority for legal text variants and parameter overrides", "ucp/localization, ucp/jurisdiction"),
    ("CR-21", "Security and legal notice categories cannot be switched off by people; confirm per jurisdiction (marketing law, ePrivacy)", "ucp/notifications"),
    ("CR-22", "Rate limits and lockouts as automated measures affecting access; disclosure duties", "ucp/api rate limits"),
    ("CR-23", "Break-glass: is waiving segregation of duties for a time-limited emergency grant, with custodian notification and an independent review within 72 hours, acceptable for the regimes in scope (HIPAA 164.312(a)(2)(ii) emergency access, SOX ITGC, PCI DSS 8.2.2)? Who must be told, and when?", "ucp/privileged"),
    ("CR-24", "External auditor engagements read evidence that contains personal data: role of the audit firm (processor or independent controller), confidentiality terms, cross-border access, and whether data subjects must be told", "ucp/audit"),
    ("CR-25", "Signed compliance posture reports: is the stated disclaimer sufficient, and does sharing a report with customers create representations or warranties?", "ucp/compliance"),
    ("CR-26", "Contracts signed with Ed25519 over a SHA-256 digest of the terms: which e-signature level does this meet (eIDAS simple vs advanced; ESIGN/UETA; Indian IT Act 2000 s.3A), and is that enough for the agreements in scope?", "ucp/agreements"),
    ("CR-27", "Households: what evidence of parental responsibility or guardianship must exist before a household head records someone as a guardian, per jurisdiction, including adults with dependants?", "ucp/relationships/household.py"),
    ("CR-28", "Just-in-time elevation carries a session-recording obligation: notice and consultation duties for recording administrators' sessions (workplace monitoring, works councils)", "ucp/privileged, RECORD_SESSION"),
]
PARAM_FLAGS = {
    ("US-CA-CCPA", "breach_notification_hours"): "Placeholder (720 h). California requires notice 'in the most expedient time possible and without unreasonable delay' (Cal. Civ. Code §1798.82); counsel to set an internal target.",
    ("US-CA-CCPA", "succession_waiting_days"): "Platform policy, not a statutory period.",
    ("EU-GDPR", "succession_waiting_days"): "Platform policy, not a statutory period.",
    ("IN-DPDP", "succession_waiting_days"): "Platform policy; DPDP s.8(2)/nomination rules to be checked.",
    ("EU-GDPR", "dsr_days"): "Art 12(3) says one month; approximated as 30 days. Counsel to confirm the calendar-month rule.",
    ("EU-GDPR", "dsr_extension_days"): "Art 12(3): two further months where necessary; approximated as 60 days.",
    ("EU-GDPR", "guardian_below_age"): "16 is the GDPR default; member states may set 13–16 (Art 8(1)).",
    ("IN-DPDP", "dsr_days"): "Placeholder pending the DPDP Rules' timelines for grievance redressal.",
    ("EU-GDPR", "proofing_validity_days"): "Platform policy (re-proofing interval).",
    ("US-CA-CCPA", "proofing_validity_days"): "Platform policy (re-proofing interval).",
    ("IN-DPDP", "proofing_validity_days"): "Platform policy (re-proofing interval).",
}


def build_legal(out: str, ev: dict, man: dict) -> None:
    d = os.path.join(out, "legal")
    os.makedirs(d, exist_ok=True)
    counts = {s: sum(1 for e in ev.values() if e["status"] == s) for s in STATUSES}
    with open(os.path.join(d, "00-README.md"), "w") as f:
        f.write(f"""# Legal review package — UCP-TRUST {VERSION}

Prepared for counsel reviewing the platform's compliance mappings. This package is generated from repository version
`{man['tree_sha256'][:16]}` (full digest and per-file hashes in `../manifest.json`).

## What we ask

1. Confirm or correct each **regulation mapping** in `02-regulation-mappings.md`: is the requirement summarized correctly,
   is the responsibility split (P platform / S shared / O organizational) right, and does the mechanism address it?
2. Confirm or set every **default legal parameter** in `03-parameters.md` (deadlines, ages, notification windows). They
   are configuration, not legal advice; several are placeholders and are marked as such.
3. Decide the **open questions** in `04-questions.md`.
4. Record decisions. Each one is signed with a key only you hold (`review/sign.py`) and submitted to the platform, which
   verifies it, binds it to this package's tree digest and keeps it as governance evidence; `05-signoff.md` is the blank
   sheet, and the platform renders the completed one from the recorded decisions. `06-briefing.md` suggests an order.

## How to read the status columns

`01-control-evidence.md` lists the 42 common controls with the authors' implementation status, the code that
implements each, and the automated tests that demonstrate it. Statuses: IMPLEMENTED {counts['IMPLEMENTED']},
PARTIAL {counts['PARTIAL']}, NOT IMPLEMENTED {counts['NOT_IMPLEMENTED']}, ORGANIZATIONAL {counts['ORGANIZATIONAL']}. The
regulation tables show, per requirement, the weakest status among the controls it relies on. A security reviewer can
re-run every referenced test (see `../security/06-automated-results.md`).

## What this package is not

It is not a legal opinion and not a compliance certification. Mappings were written by engineers from the regulations'
text; they need counsel's review before anyone relies on them.
""")
    rows = [[k, e["status"].replace("_", " ").lower(), e["note"], "<br>".join(f"`{c}`" for c in e["code"]) or "—",
             "<br>".join(f"`{t}`" for t in e["tests"]) or "—"] for k, e in sorted(ev.items())]
    with open(os.path.join(d, "01-control-evidence.md"), "w") as f:
        f.write("# Common controls: implementation evidence\n\n" + md_table(["Control", "Status", "What exists", "Code", "Tests"], rows) + "\n")
    parts = ["# Regulation mappings (architecture §20) with repository status\n",
             "Source: `architecture/20-compliance-architecture.md`. The last column is computed from the controls each row "
             "relies on (`01-control-evidence.md`).\n"]
    for heading, header, rows in compliance_sections():
        ci = next((i for i, h in enumerate(header) if h.lower().startswith("control")), None)
        parts.append(f"\n## {heading}\n")
        parts.append(md_table(header + ["Repository status", "Counsel"],
                              [r + [repo_status(r[ci], ev) if ci is not None and ci < len(r) else "—", "☐ agree ☐ amend"] for r in rows]))
    with open(os.path.join(d, "02-regulation-mappings.md"), "w") as f:
        f.write("\n".join(parts) + "\n")
    prow = []
    for code, j in REGISTRY.items():
        for name, value in sorted(j.get("params", {}).items()):
            prow.append([code, j.get("basis", "—"), name, value, PARAM_FLAGS.get((code, name), ""), "☐ confirm ☐ change to: ____"])
    with open(os.path.join(d, "03-parameters.md"), "w") as f:
        f.write("# Default legal parameters\n\nFrom `modules/ucp/jurisdiction/service.py` (REGISTRY). Tenants may override "
                "a parameter for a period, approved by a second person; overrides are bi-temporal and evidenced.\n\n" +
                md_table(["Regime", "Basis cited", "Parameter", "Default", "Note", "Counsel"], prow) + "\n")
    with open(os.path.join(ROOT, "architecture", "20-compliance-architecture.md")) as f:
        text = f.read()
    cr = re.findall(r"^\| (CR-\d+) \| (.+?) \| (.+?) \|$", text, re.M)
    with open(os.path.join(d, "04-questions.md"), "w") as f:
        f.write("# Questions that need a legal determination\n\nCR-01 to CR-12 come from the architecture's counsel review register "
                "(§20.12); CR-13 onwards arise from decisions made while implementing.\n\n" +
                md_table(["ID", "Question", "Affects", "Decision"], [[a, b, c, ""] for a, b, c in cr] + [[a, b, c, ""] for a, b, c in EXTRA_QUESTIONS]) + "\n")
    regimes = [h for h, _, _ in compliance_sections() if re.match(r"20\.\d ", h)]
    brief = os.path.join(ROOT, "review", "counsel-briefing.md")
    if os.path.exists(brief):
        with open(brief) as src, open(os.path.join(d, "06-briefing.md"), "w") as f:
            f.write(src.read())
    with open(os.path.join(d, "05-signoff.md"), "w") as f:
        f.write("# Sign-off\n\nOne row per regime and per question. Conditions and amendments go in the notes; the platform records "
                "each signed row as governance evidence.\n\n" +
                md_table(["Item", "Reviewer", "Decision (approve / approve with conditions / reject)", "Date", "Notes"],
                         [[h.split(" — ")[0], "", "", "", ""] for h in sorted(set(regimes))] +
                         [[q, "", "", "", ""] for q, _, _ in cr] + [[q, "", "", "", ""] for q, _, _ in EXTRA_QUESTIONS]) + "\n")


# ---- security ------------------------------------------------------------------------------------------------------
def route_rows(api: Api) -> list[list]:
    rows = []
    for method, _, fn, auth, template in api.routes:
        src = inspect.getsource(fn)
        actions = sorted(set(re.findall(r'_authz\(req, "([^"]+)"', src)))
        if template in LIMIT_EXEMPT:
            limit = "exempt"
        elif (template in AUTH_ROUTES or template.startswith(AUTH_PREFIXES)) and auth != "session":
            limit = "ip_auth" + (" + user_auth" if template == "/v1/auth/login" else "")
        elif auth in (None, "tenant", "optional", "platform"):
            limit = "ip_anon (unauthenticated) / principal"
        else:
            limit = "tenant + principal/client"
        rows.append([method, f"`{template}`", auth or "none", ", ".join(f"`{a}`" for a in actions) or "—", limit, fn.__name__])
    return rows


CRYPTO = [
    ["Ed25519", "Authority grants, evidence seals, consent and succession receipts, UCB artifacts (keys, locks, devices), OIDC/VC tokens, device keys, passkeys (EdDSA)", "kernel/ucp_kernel/crypto/ed25519.py (reference) + KeyManager providers"],
    ["ECDSA P-256 / SHA-256", "Passkeys (ES256), attestation certificates, test PKI", "kernel/ucp_kernel/crypto/p256.py (verify only)"],
    ["RSA-2048 PKCS#1 v1.5 / SHA-256", "SAML assertions and metadata certificate; RS256 passkeys", "kernel/ucp_kernel/crypto/rsa.py; HSM-backed in production"],
    ["ChaCha20-Poly1305", "Tenant data keys (sealed claims, addresses, exports, captures), backup archives", "kernel/ucp_kernel/crypto/chacha20poly1305.py; `cryptography` when present (backups)"],
    ["SHA-256 / HMAC-SHA256", "Evidence hash chain, digests, backup manifest MAC, user handles, salted client-secret verifiers", "hashlib / hmac"],
    ["scrypt (N=2^14, r=8, p=1)", "Human passwords (concurrency-capped)", "modules/ucp/authentication/factors.py"],
    ["TOTP (RFC 6238, SHA-1)", "Authenticator apps", "modules/ucp/authentication/factors.py"],
    ["TLS 1.2/1.3 (ECDHE + AES-GCM / ChaCha20)", "Server transport, optional mutual TLS", "modules/ucp/api/http.py (Python ssl / OpenSSL)"],
    ["PKCS#11 HSM", "Key storage in the production profile (SoftHSM in development)", "adapters/infrastructure/pkcs11"],
]


def build_security(out: str, man: dict, results: dict | None) -> None:
    d = os.path.join(out, "security")
    os.makedirs(d, exist_ok=True)
    api = Api(Container(platform_key="review"))
    routes = route_rows(api)
    with open(os.path.join(d, "00-README.md"), "w") as f:
        f.write(f"""# External security assessment package — UCP-TRUST {VERSION}

Repository version `{man['tree_sha256'][:16]}` (`../manifest.json`). Prepared for an independent penetration test and
design review. The authors cannot assess their own work independently; this package makes an external assessment fast
and repeatable.

## Scope

- The HTTP API and console ({len(routes)} routes, `02-attack-surface.md`), including OIDC, SAML, OpenID4VCI/VP endpoints.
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
""")
    with open(os.path.join(d, "01-architecture.md"), "w") as f:
        f.write("""# Architecture and trust boundaries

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
""")
    with open(os.path.join(d, "02-attack-surface.md"), "w") as f:
        f.write(f"# Attack surface: {len(routes)} HTTP routes\n\nGenerated from the live route table. `Admin action` is what the "
                "handler authorizes against the caller's authority chain; services enforce further rules (SoD, ownership, state).\n\n" +
                md_table(["Method", "Route", "Authentication", "Admin action", "Rate limit", "Handler"], routes) +
                "\n\n## Rate-limit buckets (defaults, tokens per second / burst)\n\n" +
                md_table(["Bucket", "Rate", "Burst"], [[k, v[0], v[1]] for k, v in RATE_LIMITS.items()]) +
                "\n\n## Administrative actions and their criticality\n\n" + md_table(["Action", "Criticality"], [[f"`{a}`", c] for a, c in ADMIN_ACTIONS]) + "\n")
    with open(os.path.join(d, "03-crypto-inventory.md"), "w") as f:
        f.write("# Cryptography inventory\n\n" + md_table(["Algorithm", "Used for", "Implementation"], CRYPTO) +
                "\n\nThe kernel's pure-Python primitives are reference implementations (not constant-time); production keys live in "
                "the HSM behind the KeyManager contract, and verification of public data is the only kernel use on hot paths.\n")
    reqs = []
    for p in ("adapters/infrastructure/requirements.txt", "deploy/requirements-runtime.txt"):
        with open(os.path.join(ROOT, p)) as fh:
            reqs += [[p, ln.split("#")[0].strip(), (ln.split("#", 1)[1].strip() if "#" in ln else "")] for ln in fh if ln.strip() and not ln.startswith("#")]
    with open(os.path.join(d, "04-dependencies.md"), "w") as f:
        f.write("# Dependencies\n\nDomain modules, the kernel and the memory/SQLite providers use only the Python standard library. "
                "Third-party packages are confined to production adapters and tests:\n\n" + md_table(["File", "Requirement", "Purpose"], reqs) +
                "\n\nNo SBOM or signed build provenance is produced yet (see `07-known-limitations.md`).\n")
    with open(os.path.join(ROOT, "conformance", "redteam", "catalog.json")) as fh:
        cat = json.load(fh)
    with open(os.path.join(ROOT, "architecture", "19-security-architecture.md")) as fh:
        sec = fh.read()
    stride = sec[sec.index("### 19.2.3"):sec.index("## 19.3")] if "### 19.2.3" in sec else ""
    with open(os.path.join(d, "05-threat-model.md"), "w") as f:
        f.write("# Threat model\n\n## From the architecture (§19.2.3, excerpt)\n\n" + stride.split("\n", 1)[1].strip() +
                "\n\n## Automated adversarial scenarios (red-team catalog)\n\nEach scenario names the test that demonstrates the control; "
                "the catalog is checked against the test suite.\n\n" +
                md_table(["ID", "Surface", "Technique", "Control", "Test", "References"],
                         [[a["id"], a["surface"], a["technique"], a["control"], f"`{a['test']}`", ", ".join(a.get("references", []))] for a in cat["attacks"]]) + "\n")
    with open(os.path.join(d, "06-automated-results.md"), "w") as f:
        if results:
            f.write(f"# Automated results\n\nRun at {results['at']} on this repository version.\n\n```\n{results['summary']}\n```\n")
        else:
            f.write("# Automated results\n\nNot run while building this package. Run `python3 review/build.py --run` (or "
                    "`python3 conformance/run_all.py`) and attach the output.\n")
        f.write("""
Suites: CPL policy engine vectors, CT-ENC encodings, infrastructure conformance for memory, SQLite and production
providers (CT-AGG, CT-LED, CT-MSG, CT-GRF, CT-WFL, CT-KMS, CT-RL, …), unit and end-to-end slice tests on the memory and
production profiles, Chrome console tests (including passkeys made by Chrome), and a container smoke test. The slice
tests include load gates, chaos, red team and fuzzing, fairness, and security (TLS, passkeys, rate limits). Mutation
checks were run against the defences while building them (see each README section).
""")
    with open(os.path.join(d, "07-known-limitations.md"), "w") as f:
        f.write("""# Known limitations and residual risks

- No SAST, dependency-vulnerability scanning, SBOM or signed build provenance in this repository.
- Kernel cryptography is pure Python (reference): not constant-time. Signing keys belong in the HSM in production; review
  any deployment that signs with software keys (memory and SQLite profiles).
- Session recording for privileged sessions is signalled as a decision obligation but not performed.
- No breach-notification workflow, retention-schedule engine, tokenization service, digital break-glass, or contest path
  for automated customer decisions.
- Rate limits fail open when the limiter store is unreachable (requests are still authorized); the event is counted.
- Attestation trust anchors are entered by administrators; there is no FIDO Metadata Service import.
- The reference identity verifier and screening list are simulations; real vendors bring their own error profiles
  (fairness evaluations should be repeated with them).
- The SQLite profile scales to several processes on one host; multi-host deployments use the production profile.
""")
    with open(os.path.join(d, "08-findings-template.md"), "w") as f:
        f.write("""# Finding

- **ID / title**:
- **Severity** (CVSS 4.0 vector and score):
- **Platform law or control affected** (e.g. tenant isolation, evidence integrity, least privilege, CCS-xx):
- **Component / route**:
- **Preconditions** (accounts, roles, profile):
- **Steps to reproduce** (requests and responses):
- **Impact**:
- **Recommended fix**:
- **Retest result** (date, version digest from manifest.json):
""")


def run_suites() -> dict:
    r = subprocess.run([sys.executable, os.path.join(ROOT, "conformance", "run_all.py")], capture_output=True, text=True, cwd=ROOT)
    return {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "summary": r.stdout.strip(), "ok": r.returncode == 0}


def build(out: str, run: bool = False) -> dict:
    ev = load_evidence()
    man = manifest()
    os.makedirs(out, exist_ok=True)
    results = run_suites() if run else None
    build_legal(out, ev, man)
    build_security(out, man, results)
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump({**man, "built_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "suites_ok": results["ok"] if results else None},
                  f, indent=1)
    return man


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "review", "out"))
    ap.add_argument("--run", action="store_true", help="run every suite now and include the results")
    a = ap.parse_args()
    try:
        man = build(a.out, a.run)
    except PackageError as e:
        sys.exit(str(e))
    print(f"review packages written to {a.out} (version {man['tree_sha256'][:16]}, {len(man['files'])} files)")


if __name__ == "__main__":
    main()
