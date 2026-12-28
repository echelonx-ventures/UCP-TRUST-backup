"""Makes the repository's contract, kernel, adapter and policy-engine packages importable."""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
for rel in ("contracts/infrastructure", "kernel", "adapters/infrastructure/memory", "adapters/infrastructure/sqlite",
            "adapters/infrastructure/postgres", "adapters/infrastructure/redis", "adapters/infrastructure/pkcs11", "adapters/infrastructure/smtp", "adapters/infrastructure/webapi", "adapters/infrastructure/s3", "adapters/infrastructure/scim", "adapters/infrastructure/otlp",
            "adapters/infrastructure/modelhttp", "adapters/infrastructure/siem",
            "adapters/infrastructure/mysql", "adapters/infrastructure/nats", "adapters/infrastructure/openbao", "adapters/infrastructure/docker", "policy/engine", "modules"):
    p = os.path.join(ROOT, rel)
    if p not in sys.path:
        sys.path.insert(0, p)
