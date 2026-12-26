"""Local production-like infrastructure for development and conformance testing.

  python3 scripts/devinfra.py start     # PostgreSQL, Redis and a SoftHSM token under ./.devinfra
  python3 scripts/devinfra.py env       # prints the environment variables the production profile reads
  python3 scripts/devinfra.py stop
  python3 scripts/devinfra.py start-alt # second-vendor providers in Docker: MySQL, NATS JetStream, OpenBao
  python3 scripts/devinfra.py stop-alt

Everything runs on non-default ports with its own data directories, so existing local servers are not
touched. The SoftHSM token stands in for a hardware security module: the provider talks to it through the
same PKCS#11 interface an HSM exposes. This is a developer setup (trust authentication on localhost,
fixed PINs); production uses managed services and real secrets.
"""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
D = os.path.join(ROOT, ".devinfra")
PG_PORT, REDIS_PORT = 55432, 56379
MYSQL_PORT, NATS_PORT, BAO_PORT = 53306, 54222, 58200
MYSQL_PASSWORD = "ucp-dev"
ALT = {"ucp-devinfra-mysql": "mysql:8.4", "ucp-devinfra-nats": "nats:2.10-alpine", "ucp-devinfra-openbao": "openbao/openbao:2.3"}
SOFTHSM_LIBS = ["/opt/homebrew/lib/softhsm/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so",
                "/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"]
TOKEN, USER_PIN, SO_PIN = "ucp-dev", "1234", "0000"


def env() -> dict:
    lib = next((p for p in SOFTHSM_LIBS if os.path.exists(p)), "")
    return {"UCP_PG_DSN": f"postgresql://{os.environ.get('USER', 'postgres')}@127.0.0.1:{PG_PORT}/ucp",
            "UCP_REDIS_URL": f"redis://127.0.0.1:{REDIS_PORT}/0",
            "UCP_PKCS11_MODULE": lib, "UCP_PKCS11_TOKEN": TOKEN, "UCP_PKCS11_PIN": USER_PIN,
            "SOFTHSM2_CONF": os.path.join(D, "softhsm", "softhsm2.conf"), **alt_env()}


def _alt_running() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True)
    return r.returncode == 0 and all(n in r.stdout.split() for n in ALT)


def alt_env() -> dict:
    """Second-vendor providers (R-1): only reported while their containers run."""
    if not _alt_running():
        return {}
    init = os.path.join(D, "openbao", "init.json")
    token = json.load(open(init))["root_token"] if os.path.exists(init) else ""
    return {"UCP_MYSQL_DSN": f"mysql://root:{MYSQL_PASSWORD}@127.0.0.1:{MYSQL_PORT}/",
            "UCP_NATS_URL": f"nats://127.0.0.1:{NATS_PORT}", "UCP_BAO_ADDR": f"http://127.0.0.1:{BAO_PORT}", "UCP_BAO_TOKEN": token,
            "UCP_DOCKER_RUNTIME": "1"}


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def start():
    for tool in ("initdb", "pg_ctl", "redis-server", "softhsm2-util"):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found: install PostgreSQL, Redis and SoftHSM first")
    pg = os.path.join(D, "pg")
    if not os.path.exists(os.path.join(pg, "PG_VERSION")):
        run("initdb", "-D", pg, "-A", "trust", "-U", os.environ.get("USER", "postgres"), "--no-instructions")
    if subprocess.run(["pg_ctl", "-D", pg, "status"], capture_output=True).returncode != 0:
        run("pg_ctl", "-D", pg, "-l", os.path.join(D, "pg.log"), "-o", f"-p {PG_PORT} -k {pg} -h 127.0.0.1", "-w", "start")
    if "ucp" not in run("psql", "-h", "127.0.0.1", "-p", str(PG_PORT), "-d", "postgres", "-Atc", "SELECT datname FROM pg_database").stdout.split():
        run("createdb", "-h", "127.0.0.1", "-p", str(PG_PORT), "ucp")

    rd = os.path.join(D, "redis")
    os.makedirs(rd, exist_ok=True)
    if subprocess.run(["redis-cli", "-p", str(REDIS_PORT), "ping"], capture_output=True, text=True).stdout.strip() != "PONG":
        run("redis-server", "--port", str(REDIS_PORT), "--bind", "127.0.0.1", "--dir", rd, "--appendonly", "yes",
            "--appendfsync", "everysec", "--daemonize", "yes", "--logfile", os.path.join(rd, "redis.log"))
        for _ in range(50):
            if subprocess.run(["redis-cli", "-p", str(REDIS_PORT), "ping"], capture_output=True, text=True).stdout.strip() == "PONG":
                break
            time.sleep(0.1)

    hsm = os.path.join(D, "softhsm")
    os.makedirs(os.path.join(hsm, "tokens"), exist_ok=True)
    conf = os.path.join(hsm, "softhsm2.conf")
    with open(conf, "w") as f:
        f.write(f"directories.tokendir = {hsm}/tokens\nobjectstore.backend = file\nlog.level = ERROR\n")
    e = dict(os.environ, SOFTHSM2_CONF=conf)
    if TOKEN not in run("softhsm2-util", "--show-slots", env=e).stdout:
        run("softhsm2-util", "--init-token", "--free", "--label", TOKEN, "--so-pin", SO_PIN, "--pin", USER_PIN, env=e)
    print("started; export these to use the production profile or run its conformance suite:")
    show()


def stop():
    pg = os.path.join(D, "pg")
    if os.path.exists(pg):
        subprocess.run(["pg_ctl", "-D", pg, "-m", "fast", "stop"], capture_output=True)
    subprocess.run(["redis-cli", "-p", str(REDIS_PORT), "shutdown"], capture_output=True)
    print("stopped (data kept in .devinfra; delete it to start from scratch)")


def _docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def _wait(what, probe, seconds=120):
    for _ in range(seconds * 2):
        if probe():
            return
        time.sleep(0.5)
    sys.exit(f"{what} did not become ready")


def _bao(method, path, body=None, token=None):
    import urllib.request
    req = urllib.request.Request(f"http://127.0.0.1:{BAO_PORT}/v1/{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Vault-Token": token} if token else {})
    with urllib.request.urlopen(req, timeout=5) as r:
        raw = r.read()
        return json.loads(raw) if raw else {}


def start_alt():
    """MySQL 8.4, NATS 2.10 with JetStream and OpenBao 2.3 (file storage, initialized and unsealed here) in containers.
    Data lives under .devinfra so a restart keeps it; the OpenBao unseal key and root token are a developer convenience."""
    if not shutil.which("docker") or _docker("info", check=False).returncode != 0:
        sys.exit("Docker is not running")
    existing = _docker("ps", "-a", "--format", "{{.Names}}").stdout.split()
    for sub in ("mysql", "nats", "openbao/file", "openbao/config"):
        os.makedirs(os.path.join(D, sub), exist_ok=True)
    with open(os.path.join(D, "openbao", "config", "bao.hcl"), "w") as f:
        f.write('storage "file" { path = "/openbao/file" }\nlistener "tcp" { address = "0.0.0.0:8200"\n tls_disable = true }\n'
                'disable_mlock = true\napi_addr = "http://127.0.0.1:8200"\nui = false\n')
    runs = {
        "ucp-devinfra-mysql": ["-p", f"127.0.0.1:{MYSQL_PORT}:3306", "-e", f"MYSQL_ROOT_PASSWORD={MYSQL_PASSWORD}",
                               "-v", f"{D}/mysql:/var/lib/mysql", ALT["ucp-devinfra-mysql"]],
        "ucp-devinfra-nats": ["-p", f"127.0.0.1:{NATS_PORT}:4222", "-v", f"{D}/nats:/data", ALT["ucp-devinfra-nats"],
                              "-js", "-sd", "/data"],
        "ucp-devinfra-openbao": ["-p", f"127.0.0.1:{BAO_PORT}:8200", "-v", f"{D}/openbao/file:/openbao/file",
                                 "-v", f"{D}/openbao/config:/openbao/config", "--cap-add", "IPC_LOCK", ALT["ucp-devinfra-openbao"],
                                 "server", "-config=/openbao/config/bao.hcl"],
    }
    for name, args in runs.items():
        if name in existing:
            _docker("start", name)
        else:
            _docker("run", "-d", "--name", name, "--label", "ucp.devinfra=1", *args)
    _wait("MySQL", lambda: _docker("exec", "ucp-devinfra-mysql", "mysql", "-uroot", f"-p{MYSQL_PASSWORD}", "-h127.0.0.1",
                                   "-e", "SELECT 1", check=False).returncode == 0, 180)
    _wait("NATS", lambda: "Server is ready" in _docker("logs", "ucp-devinfra-nats", check=False).stderr)

    def bao_up():
        try:
            _bao("GET", "sys/seal-status")
            return True
        except Exception:  # noqa: BLE001
            return False
    _wait("OpenBao", bao_up)
    init = os.path.join(D, "openbao", "init.json")
    if not _bao("GET", "sys/init")["initialized"]:
        out = _bao("POST", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        with open(os.open(init, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"unseal_key": out["keys_base64"][0], "root_token": out["root_token"]}, f)
    if _bao("GET", "sys/seal-status")["sealed"]:
        _bao("POST", "sys/unseal", {"key": json.load(open(init))["unseal_key"]})
    token = json.load(open(init))["root_token"]
    mounts = _bao("GET", "sys/mounts", token=token)
    if "transit/" not in mounts.get("data", mounts):
        _bao("POST", "sys/mounts/transit", {"type": "transit"}, token)
    if "ucp-kv/" not in mounts.get("data", mounts):
        _bao("POST", "sys/mounts/ucp-kv", {"type": "kv", "options": {"version": "2"}}, token)
    print("second-vendor providers started; export these (they are also printed by `env` while the containers run):")
    show()


def stop_alt():
    for name in ALT:
        _docker("stop", name, check=False)
    print("stopped (data kept in .devinfra)")


def show():
    for k, v in env().items():
        print(f"export {k}={v}")


if __name__ == "__main__":
    {"start": start, "stop": stop, "env": show, "start-alt": start_alt, "stop-alt": stop_alt}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
