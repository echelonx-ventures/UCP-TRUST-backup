"""Runs the workforce-access API over HTTP.

  UCP_PLATFORM_KEY=change-me UCP_MASTER_KEY=<64 hex chars> python3 modules/serve.py --profile sqlite --data ./data

--profile memory keeps everything in process memory; --profile production uses PostgreSQL, Redis Streams
and a PKCS#11 HSM configured from the environment; --profile sqlite keeps all state (aggregates, evidence,
events, graph, workflows and keys) in SQLite files, so the server can be restarted. Keys are sealed at rest
under UCP_MASTER_KEY. Production deployments select their own providers in ucp/app/container.py.
"""
import argparse
import concurrent.futures
import hashlib
import json
import logging
import os
import signal
import socket
import sys
import threading
import time

if sys.version_info < (3, 10) or not hasattr(hashlib, "scrypt"):
    sys.exit(f"this server needs Python 3.10 or newer; this is {sys.version.split()[0]} ({sys.executable}). Start it with e.g. python3.13")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ucp  # noqa: E402,F401
from ucp.api.http import ReloadingTLS, serve  # noqa: E402
from ucp.app import jobs  # noqa: E402
from ucp.app.container import Container, message_channel_from_env, signup_from_env  # noqa: E402
from ucp_contracts import ContractError, Ctx  # noqa: E402

STOP_S = 25                              # how long workers may finish what they are doing (Kubernetes gives 30 s)


class JsonFormatter(logging.Formatter):
    def format(self, r):
        out = {"ts": self.formatTime(r, "%Y-%m-%dT%H:%M:%S"), "level": r.levelname, "logger": r.name}
        msg = r.getMessage()
        try:
            out.update(json.loads(msg)) if r.name == "ucp.access" else out.update(msg=msg)
        except ValueError:
            out["msg"] = msg
        if r.exc_info:
            out["exc"] = self.formatException(r.exc_info)
        return json.dumps(out)


def main():
    ap = argparse.ArgumentParser(description="UCP-TRUST workforce access API")
    ap.add_argument("--profile", choices=["memory", "sqlite", "production", "alt"], default=os.environ.get("UCP_PROFILE", "memory"),
                    help="production reads UCP_PG_DSN, UCP_REDIS_URL and UCP_PKCS11_* (needs the adapter drivers)")
    ap.add_argument("--data", default=os.environ.get("UCP_DATA_DIR", "./data"), help="data directory for the sqlite profile")
    ap.add_argument("--host", default=os.environ.get("UCP_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("UCP_PORT", "8080")))
    ap.add_argument("--tls-cert", default=os.environ.get("UCP_TLS_CERT"), help="PEM certificate chain: serve HTTPS (reloaded when the file changes)")
    ap.add_argument("--tls-key", default=os.environ.get("UCP_TLS_KEY"), help="PEM private key for --tls-cert")
    ap.add_argument("--tls-client-ca", default=os.environ.get("UCP_TLS_CLIENT_CA"), help="CA bundle for client certificates (mutual TLS)")
    ap.add_argument("--tls-require-client-cert", action="store_true", default=os.environ.get("UCP_TLS_REQUIRE_CLIENT_CERT") == "1")
    ap.add_argument("--jobs-interval", type=int, default=int(os.environ.get("UCP_JOBS_INTERVAL", "0")),
                    help="run scheduled jobs every N seconds in this process (one replica only; 0 = off)")
    ap.add_argument("--workers", type=int, default=int(os.environ.get("UCP_WORKERS", "1")),
                    help="server processes sharing the port (sqlite or production profile); worker 0 also runs --jobs-interval")
    ap.add_argument("--run-jobs-once", action="store_true", help="run every scheduled job once and exit (Kubernetes CronJob)")
    ap.add_argument("--migrate", action="store_true", help="upgrade the database to this release and exit (needed with UCP_AUTO_MIGRATE=off)")
    ap.add_argument("--send-test-email", metavar="ADDRESS", help="send one message with the UCP_SMTP_* settings and exit")
    ap.add_argument("--origin", default=os.environ.get("UCP_RP_ORIGIN"),
                    help="public origin of this server (device-key signatures and token issuers are bound to it); "
                         "defaults to http://<host>:<port>, set it to the https URL users reach in production")
    args = ap.parse_args()
    try:
        args.channel = message_channel_from_env()
        if args.send_test_email:
            mid = args.channel.send(Ctx("platform", "eu"), "EMAIL", args.send_test_email, "Test message from UCP-TRUST",
                                    "Email is working: this server can send sign-up and security codes.")
            return print(f"accepted by the mail server as {mid}; check the inbox (and the spam folder)")
    except (ValueError, ContractError) as e:
        sys.exit(f"email: {e}")
    try:
        signup_from_env()
    except ValueError as e:
        sys.exit(f"sign-up: {e}")
    if bool(args.tls_cert) != bool(args.tls_key):
        sys.exit("--tls-cert and --tls-key go together")
    args.scheme = "https" if args.tls_cert else "http"
    args.origin = (args.origin or f"{args.scheme}://{'localhost' if args.host == '127.0.0.1' else args.host}:{args.port}").rstrip("/")
    if not os.environ.get("UCP_PLATFORM_KEY"):
        sys.exit("set UCP_PLATFORM_KEY to a long random secret (it protects tenant creation)")
    if args.profile == "sqlite" and len(os.environ.get("UCP_MASTER_KEY", "")) != 64:
        sys.exit("set UCP_MASTER_KEY to 64 hex characters (32 random bytes); it seals keys at rest. Keep it outside --data.")
    handler = logging.StreamHandler()
    if os.environ.get("UCP_LOG_FORMAT") == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    if args.migrate:
        os.environ["UCP_AUTO_MIGRATE"] = "on"
        Container(profile=args.profile, data_dir=args.data, rp_origin=args.origin, channel=args.channel, reference_checks=False)
        return logging.info("the database is up to date")
    if type(args.channel).__name__ == "NoMessageChannel":
        logging.warning("no email settings in the environment: unless email is set up in the operator console (%s/ui/#operator), no codes or links can be sent", args.origin)
    if args.workers > 1 and not args.run_jobs_once:
        if args.profile == "memory":
            sys.exit("the memory profile keeps state inside one process; use --profile sqlite or production with --workers")
        return supervise(args)
    run_worker(args, 0, None)


def supervise(args):
    """Pre-fork supervisor: binds once, starts N workers that share the socket, restarts a worker that dies, and on
    SIGTERM stops them all gracefully. Each worker builds its own container after the fork (no shared connections)."""
    sock = socket.create_server((args.host, args.port), backlog=512)
    sock.set_inheritable(True)
    children, stopping = {}, threading.Event()

    signals = {signal.SIGTERM, signal.SIGINT}

    def spawn(i):
        """The stop signals wait until the new worker is on the list (parent) or has given up the supervisor's handler
        (child). Otherwise a stop arriving in between would miss the worker, and the supervisor would wait for it for ever."""
        signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        pid = os.fork()
        if pid == 0:
            for sig in signals:
                signal.signal(sig, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
            code = 0
            try:
                run_worker(args, i, sock)
            except BaseException:  # noqa: BLE001 — report why this worker died, then let the supervisor restart it
                logging.exception("worker %d failed", i)
                code = 1
            finally:
                logging.shutdown()
                os._exit(code)
        children[pid] = i
        signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)

    def tell(sig):
        for pid in list(children):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass

    def stop(signum, frame):
        stopping.set()
        tell(signal.SIGTERM)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    for i in range(args.workers):
        spawn(i)
    logging.info("supervisor %d: %d workers on %s:%d", os.getpid(), args.workers, args.host, args.port)
    deadline = None
    while children:
        if stopping.is_set() and deadline is None:
            deadline = time.monotonic() + STOP_S
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid == 0:
            if deadline is not None and time.monotonic() > deadline:
                logging.error("%d worker(s) did not stop within %d s; ending them", len(children), STOP_S)
                tell(signal.SIGKILL)
                deadline = float("inf")
            stopping.wait(0.2) if deadline is None else time.sleep(0.05)
            continue
        i = children.pop(pid, None)
        if i is not None and not stopping.is_set():
            logging.warning("worker %d (pid %d) exited with status %d; restarting", i, pid, status)
            if not stopping.wait(0.5):
                spawn(i)
    sock.close()


def run_worker(args, index: int, sock):
    c = Container(profile=args.profile, data_dir=args.data, rp_origin=args.origin, channel=args.channel, reference_checks=False)
    if args.run_jobs_once:
        report = jobs.run_once(c)
        c.tracer.flush()
        errors = [f"{t}:{j}" for t, out in report.items() for j, v in out.items() if str(v).startswith("error")]
        logging.info("jobs ran for %d tenant(s)%s", len(report), f"; failed: {errors}" if errors else "")
        sys.exit(1 if errors else 0)
    tls = ReloadingTLS(args.tls_cert, args.tls_key, args.tls_client_ca, args.tls_require_client_cert) if args.tls_cert else None
    background = concurrent.futures.ThreadPoolExecutor(2, thread_name_prefix="ucp-deferred")
    c.defer = background.submit
    httpd = serve(c, args.host, args.port, tls, sock=sock)
    stop = threading.Event()

    def shutdown(signum, frame):            # SIGTERM from the orchestrator: finish in-flight requests, then exit
        logging.info("signal %d: shutting down", signum)
        stop.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    def relay_ticker():                      # entries another worker was relaying when we flushed are picked up here
        while not stop.wait(1.0):
            try:
                c.relay.retry_deferred()
            except Exception:  # noqa: BLE001
                logging.exception("relay retry failed")
    threading.Thread(target=relay_ticker, daemon=True, name="ucp-relay").start()
    threading.Thread(target=c.siem.run, args=(stop,), daemon=True, name="ucp-siem").start()    # its buffer is this process's
    if args.jobs_interval > 0 and index == 0:
        def loop():
            while not stop.wait(args.jobs_interval):
                jobs.run_once(c)
        threading.Thread(target=loop, daemon=True, name="ucp-jobs").start()
    logging.info("listening on %s://%s:%d (profile=%s); console at %s/ui/", args.scheme, args.host, args.port, args.profile, args.origin)
    httpd.serve_forever()
    httpd.server_close()
    background.shutdown(wait=True)           # password-reset mails already promised
    c.siem.wake()
    c.siem.flush()                           # what the last requests produced
    c.tracer.flush()


if __name__ == "__main__":
    main()
