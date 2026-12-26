# Automated results

Not run while building this package. Run `python3 review/build.py --run` (or `python3 conformance/run_all.py`) and attach the output.

Suites: CPL policy engine vectors, CT-ENC encodings, infrastructure conformance for memory, SQLite and production
providers (CT-AGG, CT-LED, CT-MSG, CT-GRF, CT-WFL, CT-KMS, CT-RL, …), unit and end-to-end slice tests on the memory and
production profiles, Chrome console tests (including passkeys made by Chrome), and a container smoke test. The slice
tests include load gates, chaos, red team and fuzzing, fairness, and security (TLS, passkeys, rate limits). Mutation
checks were run against the defences while building them (see each README section).
