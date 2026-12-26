# Local demo

Everything runs on this machine. Requirements: Python 3.10+, and for the production-like profiles PostgreSQL, Redis and
SoftHSM (Homebrew) plus Docker for the second-vendor containers. The drivers live in `.venv`
(`.venv/bin/pip install -r adapters/infrastructure/requirements.txt`).

## 1. Narrated walkthrough (about a minute)

```
python3 scripts/demo.py                         # SQLite, nothing else needed
```

It starts the server, creates a tenant, onboards people from HR and walks through, over HTTP:

1. a critical database role that nobody holds standing;
2. **just-in-time elevation** — eligibility, a refused request that would break segregation of duties, approval, an
   access decision that carries `RECORD_SESSION`, a tool that cannot record being refused, ending early;
3. **break-glass** — a quorum of two custodians, no access after one approval, review refused to an approver and done
   by someone uninvolved;
4. **compliance** — regimes derived from where the tenant operates, eleven control tests on live state (a standing
   critical grant is caught and named), per-regime posture, a signed report that verifies;
5. **audit** — an engagement approved by a second administrator, a self-verifying evidence package for the auditor,
   and tamper detection when one record is edited;
6. **contracts** — a customer contract signed by the customer's key, approved and countersigned, the entitlements it
   derives, and quota metering until the limit refuses the fourth call;
7. **schema registry** — an incompatible change refused with the reason;
8. **feature flags** — second-person approval, rollout with an allow list, the kill switch;
9. **policy simulation** — what a change freeze would do, before activating it, and who can approve changes today;
10. verification of the whole evidence ledger.

`✓` marks an outcome that was allowed and `✗` one that was refused, as the demo expects. Add `--keep-running` to leave the server up and sign in to the console at the printed URL.

## 2. The same walkthrough on real infrastructure

```
python3 scripts/devinfra.py start               # PostgreSQL, Redis, SoftHSM under ./.devinfra
python3 scripts/devinfra.py start-alt           # MySQL, NATS JetStream, OpenBao in Docker
eval "$(python3 scripts/devinfra.py env)"

python3 scripts/demo.py --profile production    # PostgreSQL + Redis Streams + PKCS#11 HSM
python3 scripts/demo.py --profile alt           # MySQL + NATS JetStream + OpenBao Transit
```

Same domain code, two independent product stacks: that is R-1's point.

## 3. The evidence behind each roadmap item

| Item | Show | Command |
|---|---|---|
| R-1 providers | The same 49 contract checks on the second-vendor stack, and 45 on the production stack | `.venv/bin/python conformance/infrastructure/run.py alt` (and `production`) |
| R-2 services | The governance services end to end | `cd modules && python3 -m unittest tests.test_governance_plus -v` |
| R-3 test program | Load, chaos, red team and fairness with every number | `reports/test-program/REPORT.md` (regenerate: `python3 scripts/test_program.py`) |
| R-4 legal review | The current package, the briefing, and how counsel signs | `review/out/legal/` (`00-README.md`, `04-questions.md`, `06-briefing.md`), `review/sign.py` |
| Everything | Every suite in the repository | `python3 conformance/run_all.py` |

## What the demo does not show

- Legal sign-off. The package and the signing mechanism are ready; the decisions must come from qualified counsel and an
  independent assessor. The sign-off sheet in `review/out/legal/05-signoff.md` is intentionally blank.
- Production scale and multi-zone failure. Capacity was measured on one machine; see the report's "Not covered here".

Stop the infrastructure with `python3 scripts/devinfra.py stop` and `python3 scripts/devinfra.py stop-alt`.
