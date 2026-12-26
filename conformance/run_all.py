"""Runs every conformance suite in the repository and prints a one-line summary per suite.

Usage: python3 conformance/run_all.py     (exit status 0 only if every suite that ran passed)

Suites for the production adapters (PostgreSQL, Redis, PKCS#11) run when their infrastructure is configured
(python3 scripts/devinfra.py start; eval "$(python3 scripts/devinfra.py env)") and the drivers are
installed in .venv (pip install -r adapters/infrastructure/requirements.txt); otherwise they are skipped.
Suites for the second-vendor adapters (MySQL, NATS JetStream, OpenBao, Docker Engine) run the same way once
`python3 scripts/devinfra.py start-alt` has started their containers.
"""
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VENV = os.path.join(ROOT, ".venv", "bin", "python")
PROD_ENV = ("UCP_PG_DSN", "UCP_REDIS_URL", "UCP_PKCS11_MODULE")
ALT_ENV = ("UCP_MYSQL_DSN", "UCP_NATS_URL", "UCP_BAO_ADDR", "UCP_BAO_TOKEN")
UNIT = ["-m", "unittest", "discover", "-s", "tests"]                 # the browser test skips itself without playwright
BROWSER = ["-m", "unittest", "tests.test_console_browser"]
E2E = ["-m", "unittest", "tests.test_workforce_e2e", "tests.test_sso", "tests.test_restart", "tests.test_ciam", "tests.test_physical", "tests.test_devices", "tests.test_agents", "tests.test_workloads", "tests.test_credentials", "tests.test_saml", "tests.test_continuity", "tests.test_provisioning", "tests.test_operations", "tests.test_chaos", "tests.test_redteam", "tests.test_fairness", "tests.test_security", "tests.test_scale", "tests.test_governance_plus"]
ALT_E2E = [m for m in E2E if m not in ("tests.test_restart", "tests.test_scale", "tests.test_operations")]   # those three exercise
# PostgreSQL- and SQLite-specific operations (restart on the same files, pre-fork workers, pg_dump backups)
SUITES = [  # (name, args, needs: None | "production" | "alt" | "browser" | "docker")
    ("Policy engine (CPL)", ["policy/conformance/run.py"], None),
    ("Encodings (CT-ENC)", ["conformance/encoding/run.py"], None),
    ("Infrastructure, memory providers", ["conformance/infrastructure/run.py", "memory"], None),
    ("Infrastructure, SQLite providers", ["conformance/infrastructure/run.py", "sqlite"], None),
    ("Infrastructure, production providers", ["conformance/infrastructure/run.py", "production"], "production"),
    ("Infrastructure, second-vendor providers", ["conformance/infrastructure/run.py", "alt"], "alt"),
    ("Slice tests (unit + end-to-end)", UNIT, None),
    ("Slice tests on production profile", E2E, "production"),
    ("Slice tests on second-vendor profile", ALT_E2E, "alt"),
    ("Console in a real browser (Chrome)", BROWSER, "browser"),
    ("Container image (Docker)", ["deploy/smoke.py"], "docker"),
]


def production_ready():
    missing = [v for v in PROD_ENV if not os.environ.get(v)]
    if missing:
        return f"set {', '.join(missing)} (scripts/devinfra.py)"
    if not os.path.exists(VENV):
        return "no .venv with the adapter drivers"
    return None


def alt_ready():
    missing = [v for v in ALT_ENV if not os.environ.get(v)]
    if missing:
        return f"set {', '.join(missing)} (scripts/devinfra.py start-alt)"
    if not os.path.exists(VENV):
        return "no .venv with the adapter drivers"
    return None


def browser_ready():
    if not os.path.exists(VENV):
        return "no .venv"
    r = subprocess.run([VENV, "-c", "import playwright"], capture_output=True)
    return None if r.returncode == 0 else "playwright not installed in .venv (pip install playwright; uses installed Chrome)"


def docker_ready():
    r = subprocess.run(["docker", "info"], capture_output=True) if shutil.which("docker") else None
    return None if r is not None and r.returncode == 0 else "Docker is not running"


failed = 0
for name, cmd, needs in SUITES:
    env, python = dict(os.environ), sys.executable
    if needs == "browser":
        why = browser_ready()
        if why:
            print(f"SKIP  {name:40} {why}")
            continue
        python = VENV
    if needs == "docker":
        why = docker_ready()
        if why:
            print(f"SKIP  {name:40} {why}")
            continue
    if needs == "production":
        why = production_ready()
        if why:
            print(f"SKIP  {name:40} {why}")
            continue
        python = VENV
        env.update(UCP_PROFILE="production", UCP_PG_SCHEMA=f"run_{int(time.time())}")
    if needs == "alt":
        why = alt_ready()
        if why:
            print(f"SKIP  {name:40} {why}")
            continue
        python = VENV
        env.update(UCP_PROFILE="alt", UCP_MYSQL_SCHEMA=f"run_{int(time.time())}")
    is_unittest = cmd[0] == "-m"
    args = cmd if is_unittest else [os.path.join(ROOT, cmd[0]), *cmd[1:]]
    r = subprocess.run([python, *args], capture_output=True, text=True, env=env, cwd=os.path.join(ROOT, "modules") if is_unittest else ROOT)
    lines = [l.strip() for l in r.stdout.splitlines() if "passed" in l]
    if is_unittest:
        ran = [l for l in r.stderr.splitlines() if l.startswith("Ran ")]
        lines = [f"{ran[-1][4:]} — {'OK' if r.returncode == 0 else 'FAILED'}"] if ran else lines
    summary = lines[-1] if lines else (r.stderr.strip().splitlines() or ["no output"])[-1]
    status = "PASS" if r.returncode == 0 else "FAIL"
    failed += r.returncode != 0
    print(f"{status}  {name:40} {summary}")
sys.exit(1 if failed else 0)
