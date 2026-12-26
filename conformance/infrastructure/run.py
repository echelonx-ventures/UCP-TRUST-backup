"""Runs the infrastructure conformance suites against a provider set.

Usage: python3 run.py [memory|sqlite|production|alt|all]

`production` is PostgreSQL, Redis and a PKCS#11 token; `alt` is a second, independently developed provider for every
contract (MySQL, NATS JetStream, OpenBao, Docker Engine), so each contract is qualified on two origins (§25.9).
"""
import os
import secrets
import sys
import tempfile
import traceback

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for p in ("contracts/infrastructure", "kernel", "adapters/infrastructure/memory", "adapters/infrastructure/sqlite",
          "adapters/infrastructure/postgres", "adapters/infrastructure/redis", "adapters/infrastructure/pkcs11",
          "adapters/infrastructure/mysql", "adapters/infrastructure/nats", "adapters/infrastructure/openbao", "adapters/infrastructure/docker",
          "conformance/infrastructure"):
    sys.path.insert(0, os.path.join(ROOT, p))

import suites  # noqa: E402
from ucp_memory.messaging import MemoryEventStream  # noqa: E402
from ucp_memory.ratelimit import MemoryRateLimiter  # noqa: E402
from ucp_memory.search_graph import MemoryGraphStore, MemorySearchIndex  # noqa: E402
from ucp_memory.security_compute import MemoryComputeRuntime, MemoryKeyManager  # noqa: E402
from ucp_memory.storage import MemoryAggregateStore, MemoryLedgerStore  # noqa: E402
from ucp_memory.workflow import MemoryWorkflowEngine  # noqa: E402
from ucp_sqlite.durable import SqliteGraphStore, SqliteKeyManager, SqliteWorkflowEngine  # noqa: E402
from ucp_sqlite.providers import SqliteAggregateStore, SqliteEventStream, SqliteLedgerStore, SqliteRateLimiter, SqliteSearchIndex  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="ucp-ct-")


def _db_for(store: dict) -> str:
    """Engines built on the same `store` share one database file, as a restarted process would."""
    return store.setdefault("db", os.path.join(_TMP, f"wf-{secrets.token_hex(4)}.db"))

PROVIDERS = {
    "memory": {
        "AGG": lambda **kw: MemoryAggregateStore(**kw),
        "LED": lambda **kw: MemoryLedgerStore(),
        "MSG": lambda **kw: MemoryEventStream(),
        "SRCH": lambda **kw: MemorySearchIndex(),
        "GRF": lambda **kw: MemoryGraphStore(**kw),
        "WFL": lambda **kw: MemoryWorkflowEngine(kw["store"], kw["activities"]),
        "KMS": lambda **kw: MemoryKeyManager(),
        "CMP": lambda **kw: MemoryComputeRuntime(kw["trusted_signers"]),
        "RL": lambda **kw: MemoryRateLimiter(),
    },
    "sqlite": {
        "AGG": lambda **kw: SqliteAggregateStore(**kw),
        "LED": lambda **kw: SqliteLedgerStore(),
        "MSG": lambda **kw: SqliteEventStream(),
        "GRF": lambda **kw: SqliteGraphStore(**kw),
        "WFL": lambda **kw: SqliteWorkflowEngine(_db_for(kw["store"]), kw["activities"]),
        "KMS": lambda **kw: SqliteKeyManager(master_key=secrets.token_bytes(32)),
        "RL": lambda **kw: SqliteRateLimiter(os.path.join(_TMP, f"rl-{secrets.token_hex(4)}.db")),
        "SRCH": lambda **kw: SqliteSearchIndex(),
    },
}


def _production():
    """PostgreSQL, Redis Streams and a PKCS#11 token, configured from the environment (scripts/devinfra.py env).
    Each provider instance gets its own schema / key prefix, so every test starts from empty state."""
    need = ("UCP_PG_DSN", "UCP_REDIS_URL", "UCP_PKCS11_MODULE")
    missing = [v for v in need if not os.environ.get(v)]
    if missing:
        return None, f"set {', '.join(missing)} (python3 scripts/devinfra.py start; eval \"$(python3 scripts/devinfra.py env)\")"
    try:
        from ucp_postgres.providers import PostgresAggregateStore, PostgresGraphStore, PostgresLedgerStore, PostgresSearchIndex, PostgresWorkflowEngine
    except ImportError as ex:
        return None, f"driver missing ({ex}); run with .venv/bin/python"
    from ucp_pkcs11.keys import Pkcs11KeyManager
    from ucp_redis.ratelimit import RedisRateLimiter
    from ucp_redis.stream import RedisEventStream
    dsn = os.environ["UCP_PG_DSN"]
    fresh = lambda: "ct_" + secrets.token_hex(6)  # noqa: E731
    kms = lambda: Pkcs11KeyManager(os.environ["UCP_PKCS11_MODULE"], os.environ.get("UCP_PKCS11_TOKEN", "ucp-dev"),  # noqa: E731
                                   os.environ.get("UCP_PKCS11_PIN", ""), os.path.join(_TMP, fresh() + "-catalog.db"))
    return {
        "MSG": lambda **kw: RedisEventStream(os.environ["UCP_REDIS_URL"], prefix=fresh()),
        "RL": lambda **kw: RedisRateLimiter(os.environ["UCP_REDIS_URL"], prefix=fresh()),
        "KMS": lambda **kw: kms(),
        "AGG": lambda **kw: PostgresAggregateStore(dsn, fresh(), **kw),
        "SRCH": lambda **kw: PostgresSearchIndex(dsn, fresh()),
        "LED": lambda **kw: PostgresLedgerStore(dsn, fresh()),
        "GRF": lambda **kw: PostgresGraphStore(dsn, fresh(), **kw),
        "WFL": lambda **kw: PostgresWorkflowEngine(dsn, kw["activities"], kw["store"].setdefault("schema", fresh())),
    }, None


def _alt():
    """Second-origin providers, configured from the environment (scripts/devinfra.py start-alt)."""
    need = ("UCP_MYSQL_DSN",)
    missing = [v for v in need if not os.environ.get(v)]
    if missing:
        return None, f"set {', '.join(missing)} (python3 scripts/devinfra.py start-alt; eval \"$(python3 scripts/devinfra.py env)\")"
    try:
        from ucp_mysql.providers import (MySqlAggregateStore, MySqlGraphStore, MySqlLedgerStore, MySqlRateLimiter, MySqlSearchIndex,
                                         MySqlWorkflowEngine)
    except ImportError as ex:
        return None, f"driver missing ({ex}); run with .venv/bin/python"
    dsn = os.environ["UCP_MYSQL_DSN"]
    fresh = lambda: "ct_" + secrets.token_hex(6)  # noqa: E731
    prov = {
        "AGG": lambda **kw: MySqlAggregateStore(dsn, fresh(), **kw),
        "LED": lambda **kw: MySqlLedgerStore(dsn, fresh()),
        "SRCH": lambda **kw: MySqlSearchIndex(dsn, fresh()),
        "GRF": lambda **kw: MySqlGraphStore(dsn, fresh(), **kw),
        "WFL": lambda **kw: MySqlWorkflowEngine(dsn, kw["activities"], kw["store"].setdefault("schema", fresh())),
        "RL": lambda **kw: MySqlRateLimiter(dsn, fresh()),
    }
    if os.environ.get("UCP_NATS_URL"):
        from ucp_nats import NatsEventStream
        prov["MSG"] = lambda **kw: NatsEventStream(os.environ["UCP_NATS_URL"], prefix=fresh())
    if os.environ.get("UCP_BAO_ADDR"):
        from ucp_openbao import OpenBaoKeyManager
        prov["KMS"] = lambda **kw: OpenBaoKeyManager(os.environ["UCP_BAO_ADDR"], os.environ["UCP_BAO_TOKEN"], prefix=fresh())
    if os.environ.get("UCP_DOCKER_RUNTIME"):
        from ucp_docker import DockerComputeRuntime
        prov["CMP"] = lambda **kw: DockerComputeRuntime(kw["trusted_signers"])
    return prov, None


def run(name):
    if name in ("production", "alt"):
        prov, why = (_production if name == "production" else _alt)()
        if prov is None:
            print(f"== provider set: {name}\n  SKIPPED: {why}")
            return 0
    else:
        prov = PROVIDERS[name]
    passed = failed = 0
    print(f"== provider set: {name}")
    for contract, tests in suites.TESTS.items():
        if contract not in prov:
            continue
        for cid, fn in tests:
            try:
                fn(prov[contract])
                passed += 1
                print(f"  PASS {cid}")
            except Exception as ex:  # noqa: BLE001
                failed += 1
                print(f"  FAIL {cid}: {type(ex).__name__}: {ex}")
                if os.environ.get("CT_TRACE"):
                    traceback.print_exc()
    print(f"  {passed}/{passed + failed} passed")
    return failed


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    names = [*PROVIDERS, "production", "alt"] if which == "all" else [which]
    sys.exit(1 if sum(run(n) for n in names) else 0)
