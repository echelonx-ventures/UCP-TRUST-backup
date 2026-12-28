"""Container smoke test: builds the image and checks it the way an orchestrator would run it.

  python3 deploy/smoke.py              # image: hardened run, probes, metrics auth, trace context, non-root, read-only, SIGTERM, backup
  python3 deploy/smoke.py --compose    # also the production stack (PostgreSQL, Redis, SoftHSM, OTel collector): tenant, traces,
                                       # backup and restore drill into a fresh database

Everything it starts is removed at the end.
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
IMAGE = "ucp-trust:smoke"
PORT = 18080
failures = []


def sh(*cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:4])}… failed: {r.stderr[-800:]}")
    return r


def http(path, headers=None, method="GET", body=None, port=PORT):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method, headers=headers or {},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'}  {name}{'' if ok else '  ' + str(detail)[:300]}")
    if not ok:
        failures.append(name)


def wait_healthy(port=PORT, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if http("/v1/health", port=port)[0] == 200:
                return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


def image_smoke():
    sh("docker", "build", "-f", "deploy/Dockerfile", "-t", IMAGE, ".")
    name, vol = "ucp-smoke-image", "ucp-smoke-image-data"
    sh("docker", "rm", "-f", name, check=False)
    sh("docker", "volume", "rm", vol, check=False)
    metrics, pk = secrets.token_hex(16), secrets.token_hex(16)
    try:
        sh("docker", "run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-v", f"{vol}:/data", "-p", f"127.0.0.1:{PORT}:8080", "-e", "UCP_PROFILE=sqlite", "-e", f"UCP_PLATFORM_KEY={pk}",
           "-e", f"UCP_MASTER_KEY={secrets.token_hex(32)}", "-e", f"UCP_METRICS_TOKEN={metrics}", "-e", "UCP_LOG_FORMAT=json",
           "-e", "UCP_RP_ORIGIN=https://id.example.test", IMAGE)
        check("starts and answers /v1/health", wait_healthy())
        s, body, _ = http("/v1/ready")
        check("ready: every provider reachable", s == 200 and json.loads(body)["ready"], body)
        s, _, _ = http("/v1/platform/tenants", {"X-Platform-Key": pk, "Content-Type": "application/json"}, "POST",
                       {"name": "Smoke", "sovereign": "eu", "admins": [{"email": "a@s.test", "display_name": "A"},
                                                                       {"email": "b@s.test", "display_name": "B"}]})
        check("creates a tenant", s == 201, s)
        check("metrics need the token", http("/metrics")[0] == 401)
        s, body, h = http("/metrics", {"Authorization": f"Bearer {metrics}"})
        check("metrics with the token", s == 200 and b'route="/v1/platform/tenants",status="201"' in body, body[:200])
        tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        h = http("/v1/health", {"traceparent": tp})[2]
        check("continues the caller's trace", h.get("traceparent", "").startswith("00-0af7651916cd43dd8448eb211c80319c-"), h)
        check("runs as uid 10001", sh("docker", "exec", name, "id", "-u").stdout.strip() == "10001")
        check("root filesystem is read-only", sh("docker", "exec", name, "touch", "/app/x", check=False).returncode != 0)
        r = sh("docker", "exec", name, "python", "/app/modules/serve.py", "--run-jobs-once", check=False)
        check("scheduled jobs run once", r.returncode == 0, r.stderr[-300:])
        r = sh("docker", "exec", "-e", f"UCP_BACKUP_KEY={secrets.token_hex(32)}", name, "sh", "-c",
               "python /app/modules/backup.py create --profile sqlite --data /data --out /tmp/b && "
               "python /app/modules/backup.py verify --in /tmp/b && python /app/modules/backup.py drill --in /tmp/b", check=False)
        check("backup, verify and restore drill in the container", r.returncode == 0 and "drill passed" in r.stdout, r.stdout + r.stderr)
        logs = sh("docker", "logs", name).stdout + sh("docker", "logs", name).stderr
        check("logs are JSON lines without secrets", all(json.loads(ln) for ln in logs.splitlines() if ln.strip()) and pk not in logs
              and metrics not in logs)
        t0 = time.time()
        sh("docker", "stop", "-t", "20", name)
        code = sh("docker", "inspect", "--format", "{{.State.ExitCode}}", name).stdout.strip()
        check("stops promptly and cleanly on SIGTERM", code == "0" and time.time() - t0 < 10, (code, time.time() - t0))
    finally:
        sh("docker", "rm", "-f", name, check=False)
        sh("docker", "volume", "rm", vol, check=False)


def compose_smoke():
    env = {k: secrets.token_hex(32) for k in ("POSTGRES_PASSWORD", "REDIS_PASSWORD", "UCP_PKCS11_PIN", "UCP_PKCS11_SO_PIN", "UCP_PLATFORM_KEY",
                                               "UCP_METRICS_TOKEN", "UCP_BACKUP_KEY")}
    with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
        f.write("".join(f"{k}={v}\n" for k, v in env.items()))
        envfile = f.name
    base = ["docker", "compose", "-f", "deploy/compose.yaml", "--env-file", envfile, "-p", "ucp-smoke"]
    try:
        sh(*base, "up", "-d", "--build", "ucp", "otel-collector")
        check("production stack starts", wait_healthy(8080, 180))
        s, body, _ = http("/v1/ready", port=8080)
        check("production providers ready", s == 200, body)
        s, _, _ = http("/v1/platform/tenants", {"X-Platform-Key": env["UCP_PLATFORM_KEY"], "Content-Type": "application/json"}, "POST",
                       {"name": "Acme", "sovereign": "eu", "admins": [{"email": "a@a.test", "display_name": "A"},
                                                                      {"email": "b@a.test", "display_name": "B"}]}, port=8080)
        check("tenant on PostgreSQL, Redis and the HSM", s == 201, s)
        time.sleep(7)
        logs = sh(*base, "logs", "otel-collector").stdout
        check("traces reach the OpenTelemetry collector", '"data_type": "traces"' in logs, logs[-300:])
        r = sh(*base, "exec", "-T", "ucp", "sh", "-c", "python /app/modules/backup.py create --profile production --out /tmp/b --report --keep 2 && "
               "python /app/modules/backup.py drill --in /tmp/b", check=False)
        check("production backup and restore drill", r.returncode == 0 and "drill passed" in r.stdout, r.stdout + r.stderr)
    finally:
        sh(*base, "down", "-v", check=False)
        os.unlink(envfile)


if __name__ == "__main__":
    image_smoke()
    if "--compose" in sys.argv:
        compose_smoke()
    print("container smoke passed" if not failures else f"FAILED: {failures}")
    sys.exit(1 if failures else 0)
