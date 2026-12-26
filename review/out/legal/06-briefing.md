# Briefing for counsel

Prepared by the engineering team to make the review faster. **This is not legal advice and contains no legal
conclusions.** It says what the code does, where the evidence is, and which alternatives engineering can implement
quickly once you decide. Every determination is yours.

## What changed since the previous package

| Area | Change | Where |
|---|---|---|
| Emergency access (CCS-36) | Digital break-glass now exists: custodians and a quorum of at least two, no self-approval, time-limited grants, segregation of duties waived *and recorded*, custodians notified, mandatory review within 72 hours by someone uninvolved. Status moved from PARTIAL to IMPLEMENTED. | `modules/ucp/privileged/service.py` |
| Privileged access (CCS-07) | Just-in-time elevation with approval and expiry; session recording is required of the application (obligation), not performed by the platform. Still PARTIAL. | same |
| Monitoring (CCS-09) | Continuous audit rules over the evidence ledger raise findings. Still PARTIAL (no SIEM). | `modules/ucp/audit/service.py` |
| Accountability (CCS-08) | Auditor engagements (proposed and approved by two different administrators, time-boxed, every read recorded) export self-verifying evidence packages. | same |
| Compliance posture | Automated control tests (11 controls) mapped to GDPR, CCPA, DPDP, HIPAA, PCI DSS, ISO 27001, SOC 2, NIST 800-53; signed posture reports with a disclaimer. | `modules/ucp/compliance/service.py` |
| Contracts | Customer contracts signed by counterparties with Ed25519 over a SHA-256 digest of the terms, approved and countersigned; they derive product entitlements and quotas. | `modules/ucp/agreements/service.py` |
| Households | Household heads record guardians for minors and dependants. | `modules/ucp/relationships/household.py` |
| Sign-off | Your decisions are now signed with your own key and verified and kept by the platform (see below). | `modules/ucp/assurance/signoff.py`, `review/sign.py` |
| New questions | CR-23 to CR-28 in `04-questions.md`. | |

## A suggested order

Ordered by how much the answer changes the code or the deployment, not by legal importance (you will judge that).

1. **CR-04, CR-18, CR-01** — automated decisions and lawful basis. Every access, proofing and risk outcome flows through
   these; an answer here can change DEFER/CHALLENGE paths and the consent gate.
2. **Placeholders in `03-parameters.md`** — marked rows are guesses that the platform currently enforces (for example
   the California breach notice target and DPDP response times).
3. **CR-23, CR-28** — break-glass and session recording for administrators; both affect how emergencies are run.
4. **The regime tables in `02-regulation-mappings.md`**, starting with the rows whose repository status is
   *not implemented* or *partial* (breach workflow CCS-18 and tokenization CCS-37 are not built).
5. The remaining questions.

## Engineering's current positions on the new questions

These describe behaviour, so you can test it against the law; they are not positions on the law.

| Question | What the code does now | Alternatives we can switch to |
|---|---|---|
| CR-23 Break-glass | Waives segregation of duties for the emergency grant only, for at most the profile's limit (default 60 min, maximum 4 h); notifies every custodian; requires a review within 72 h by someone who neither used nor approved it; an overdue review fails control PA-01. | Shorter limits; notify the data protection officer or a named authority; require review within 24 h; forbid waiving specific rules. |
| CR-24 Auditor access | Auditors see only the evidence classes and period of their engagement; record details include personal data unless already shredded; each read is evidence. | Pseudonymize subject identifiers in packages; exclude record details; require a signed confidentiality acknowledgement before the first read. |
| CR-25 Posture reports | Each report states it is technical evidence and not a certification, attestation or legal opinion. | Your wording; restrict who may export reports; watermark reports shared outside the tenant. |
| CR-26 Contract signatures | Raw Ed25519 signatures by keys registered per signatory; no qualified certificates or trust-service provider. | Accept signatures from a qualified trust-service provider (PAdES/XAdES) instead; record identity verification of each signatory. |
| CR-27 Guardianship | The household head's statement is enough to record a guardian; no document is checked. | Require a verified credential or document before GUARDIAN_OF is recorded (the proofing and credential services exist). |
| CR-28 Session recording | Elevated sessions carry RECORD_SESSION; an application that cannot record is refused. No notice is shown to the administrator by the platform. | Show a notice at elevation; make recording configurable per jurisdiction. |

## How to record decisions

1. We register you as a reviewer (name, firm, bar or certification number) and a second administrator activates you.
   You hold the signing key; we never see it:
   `python3 review/sign.py keygen --out counsel.key` prints the public key to give us.
2. We open a review package for the exact version you reviewed (`tree_sha256` in `../manifest.json`).
3. For each item: `python3 review/sign.py decide --key counsel.key --package <id> --tree <tree_sha256> --reviewer <your id>
   --item "CR-01" --decision APPROVE_WITH_CONDITIONS --conditions "..." --notes "..."`, and submit the output while
   signed in (`POST /v1/reviews/packages/<id>/decisions`).
4. The platform refuses a decision with a bad signature, for another version, or from anyone but you; it keeps every
   decision (a later one supersedes, never erases) and renders the completed sign-off sheet from them.
