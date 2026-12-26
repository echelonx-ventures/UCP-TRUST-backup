# Dependencies

Domain modules, the kernel and the memory/SQLite providers use only the Python standard library. Third-party packages are confined to production adapters and tests:

| File | Requirement | Purpose |
|---|---|---|
| adapters/infrastructure/requirements.txt | psycopg[binary]>=3.2 | ucp_postgres, and the PKCS#11 catalog when it is kept in PostgreSQL |
| adapters/infrastructure/requirements.txt | redis>=5.0 | ucp_redis |
| adapters/infrastructure/requirements.txt | python-pkcs11>=0.7 | ucp_pkcs11 |
| adapters/infrastructure/requirements.txt | pymysql>=1.1 | ucp_mysql (second-vendor profile) |
| adapters/infrastructure/requirements.txt | nats-py>=2.9 | ucp_nats (second-vendor profile); ucp_openbao and ucp_docker need only the standard library |
| adapters/infrastructure/requirements.txt | cryptography>=42 | ucp_pkcs11 (Ed25519 verification outside the module) |
| adapters/infrastructure/requirements.txt | playwright>=1.45 | tests/test_console_browser.py (drives the installed Chrome) |
| adapters/infrastructure/requirements.txt | signxml>=4 | tests/test_saml.py: independent XML-DSig verification of our SAML assertions |
| deploy/requirements-runtime.txt | psycopg[binary]>=3.2 |  |
| deploy/requirements-runtime.txt | redis>=5.0 |  |
| deploy/requirements-runtime.txt | python-pkcs11>=0.7 |  |
| deploy/requirements-runtime.txt | cryptography>=42 |  |

No SBOM or signed build provenance is produced yet (see `07-known-limitations.md`).
