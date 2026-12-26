# Cryptography inventory

| Algorithm | Used for | Implementation |
|---|---|---|
| Ed25519 | Authority grants, evidence seals, consent and succession receipts, UCB artifacts (keys, locks, devices), OIDC/VC tokens, device keys, passkeys (EdDSA) | kernel/ucp_kernel/crypto/ed25519.py (reference) + KeyManager providers |
| ECDSA P-256 / SHA-256 | Passkeys (ES256), attestation certificates, test PKI | kernel/ucp_kernel/crypto/p256.py (verify only) |
| RSA-2048 PKCS#1 v1.5 / SHA-256 | SAML assertions and metadata certificate; RS256 passkeys | kernel/ucp_kernel/crypto/rsa.py; HSM-backed in production |
| ChaCha20-Poly1305 | Tenant data keys (sealed claims, addresses, exports, captures), backup archives | kernel/ucp_kernel/crypto/chacha20poly1305.py; `cryptography` when present (backups) |
| SHA-256 / HMAC-SHA256 | Evidence hash chain, digests, backup manifest MAC, user handles, salted client-secret verifiers | hashlib / hmac |
| scrypt (N=2^14, r=8, p=1) | Human passwords (concurrency-capped) | modules/ucp/authentication/factors.py |
| TOTP (RFC 6238, SHA-1) | Authenticator apps | modules/ucp/authentication/factors.py |
| TLS 1.2/1.3 (ECDHE + AES-GCM / ChaCha20) | Server transport, optional mutual TLS | modules/ucp/api/http.py (Python ssl / OpenSSL) |
| PKCS#11 HSM | Key storage in the production profile (SoftHSM in development) | adapters/infrastructure/pkcs11 |

The kernel's pure-Python primitives are reference implementations (not constant-time); production keys live in the HSM behind the KeyManager contract, and verification of public data is the only kernel use on hot paths.
