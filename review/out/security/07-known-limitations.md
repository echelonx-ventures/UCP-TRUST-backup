# Known limitations and residual risks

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
