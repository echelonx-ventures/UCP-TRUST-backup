# Regulation mappings (architecture §20) with repository status

Source: `architecture/20-compliance-architecture.md`. The last column is computed from the controls each row relies on (`01-control-evidence.md`).


## 20.1 GDPR — Regulation (EU) 2016/679

| Article | Requirement (summary) | Resp. | Controls | Platform Mechanism | Automated Test | Repository status | Counsel |
|---|---|---|---|---|---|---|---|
| 5(1)(a) | Lawfulness, fairness, transparency | S | CCS-13, 29 | Lawful-basis gate in decisions; versioned notices | Personal-data decisions without basis = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 5(1)(b) | Purpose limitation | P | CCS-14 | Purpose registry; purpose-checked queries | Queries lacking declared purpose rejected (count) | PARTIAL | ☐ agree ☐ amend |
| 5(1)(c) | Data minimization | S | CCS-14 | Attribute purposes; predicates over raw values (LAW 15) | Attributes with no purpose = 0 | PARTIAL | ☐ agree ☐ amend |
| 5(1)(d) | Accuracy | S | CCS-15 | Attribute provenance, staleness, rectification | Stale verified identifiers past re-verify window | IMPLEMENTED | ☐ agree ☐ amend |
| 5(1)(e) | Storage limitation | P | CCS-16 | Retention schedules; crypto-shredding | Records past max retention = 0 | PARTIAL | ☐ agree ☐ amend |
| 5(1)(f) | Integrity & confidentiality | P | CCS-08, 10, 11 | §19 | Control suite | PARTIAL (CCS-08 implemented, CCS-10 partial, CCS-11 implemented) | ☐ agree ☐ amend |
| 5(2) | Accountability (demonstrate compliance) | S | CCS-08 | Evidence ledger; auditor packages | Evidence completeness = 100% | IMPLEMENTED | ☐ agree ☐ amend |
| 6(1) | Lawful basis | S | CCS-13 | LawfulBasisRecord per purpose | Processing without basis = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 7(1) | Demonstrate consent | P | CCS-13 | ConsentRecord with template version, UI digest, receipt | Consents missing template ref = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 7(2) | Consent request distinguishable, clear | S | — | Consent templates separate from terms | Template review (O) | — | ☐ agree ☐ amend |
| 7(3) | Withdrawal as easy as giving | P | CCS-13 | Withdrawal flow parity | Withdrawal steps ≤ grant steps | IMPLEMENTED | ☐ agree ☐ amend |
| 7(4) | Freely given (no bundling) | S | CCS-13 | Purpose-granular capture | Bundled purpose templates rejected by linter | IMPLEMENTED | ☐ agree ☐ amend |
| 8(1) | Child's consent for information society services: 16, or member-state age ≥ 13 | S | CCS-35 | JUR `DIGITAL_CONSENT_AGE`; WF-CNS-002 | Minors without guardian consent = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 8(2) | Reasonable efforts to verify parental consent | S | CCS-35, 31 | Guardian proofing; relationship verification | Guardian consents without verified relationship = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 9 | Special categories (incl. biometric data for unique identification) | S | CCS-14, 10 | Data category flags; condition-for-processing record; biometric proofing behind explicit consent or other Art 9(2) condition | Special-category access without recorded condition = 0 | PARTIAL | ☐ agree ☐ amend |
| 10 | Criminal convictions & offences data | S | CCS-14 | Data category `CRIMINAL`; screening results classified; access only under authorizing law (JUR) | Access without legal-basis record = 0 | PARTIAL | ☐ agree ☐ amend |
| 11 | Processing not requiring identification | P | CCS-14 | Pseudonymous principals; pairwise identifiers | — | PARTIAL | ☐ agree ☐ amend |
| 12(3) | Respond to rights requests within one month; extendable by two further months with reasons | P | CCS-15 | DSR deadlines from JUR; extension state with reason | DSR deadline breaches = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 12(6) | Verify identity of requester when in reasonable doubt | S | CCS-31 | DSR identity verification step | — | IMPLEMENTED | ☐ agree ☐ amend |
| 13–14 | Information to data subjects | S | — | Localized, versioned notices; retention and recipient fields generated from registries | Notices lacking retention disclosure = 0 | — | ☐ agree ☐ amend |
| 15 | Right of access (incl. copy) | P | CCS-15 | DSR access export | Fulfilment time | IMPLEMENTED | ☐ agree ☐ amend |
| 16 | Rectification | P | CCS-15 | Attribute rectification with provenance | — | IMPLEMENTED | ☐ agree ☐ amend |
| 17(1) | Erasure | P | CCS-15, 16 | Erasure orchestration; crypto-shredding; tombstones | Erasures verified across systems | PARTIAL (CCS-15 implemented, CCS-16 partial) | ☐ agree ☐ amend |
| 17(2) | Inform other controllers of erasure of published data | S | CCS-40 | Federation & processor notification | Unacknowledged notifications | PARTIAL | ☐ agree ☐ amend |
| 17(3) | Exceptions (legal obligation, legal claims, etc.) | S | CCS-16 | Legal hold; exception reason codes | Rejections without reason code = 0 | PARTIAL | ☐ agree ☐ amend |
| 18 | Restriction of processing | P | CCS-15 | `RESTRICTED` processing flag enforced at decision time | Restricted-subject processing = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 19 | Notify recipients of rectification, erasure, restriction | P | CCS-40 | Propagation with acknowledgments | Unacknowledged propagations past SLA = 0 | PARTIAL | ☐ agree ☐ amend |
| 20 | Portability (structured, commonly used, machine-readable) | P | CCS-15 | Export in registered portable formats | — | IMPLEMENTED | ☐ agree ☐ amend |
| 21(1) | Object (public task / legitimate interest) | S | CCS-15 | Objection disables purpose pending balancing review (human task) | Open objections past SLA | IMPLEMENTED | ☐ agree ☐ amend |
| 21(2)–(3) | Object to direct marketing — absolute | P | CCS-13 | Marketing purpose disabled immediately | Marketing processing after objection = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 22(1) | Not subject to solely automated decisions with legal/similarly significant effect | S | CCS-29 | Tenant flags significant decisions; DEFER to human or contest path | Significant automated adverse decisions without review path = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 22(3) | Right to human intervention, to express view, to contest | P | CCS-29 | Contest workflow; explanations (LAW 12) | Contest SLA | IMPLEMENTED | ☐ agree ☐ amend |
| 24 | Controller responsibility; appropriate measures | O | — | Platform evidence supports demonstration | — | — | ☐ agree ☐ amend |
| 25(1) | Data protection by design | P | CCS-14 | Default-deny purposes; pairwise IDs; minimal disclosure | — | PARTIAL | ☐ agree ☐ amend |
| 25(2) | Data protection by default | P | CCS-14 | Defaults: minimal attributes released; shortest retention | Default-configuration audit | PARTIAL | ☐ agree ☐ amend |
| 26 | Joint controllers — arrangement | O | CCS-21 | Contract registry records arrangement | — | PARTIAL | ☐ agree ☐ amend |
| 27 | EU representative for non-EU controllers/processors | O | — | Tenant attribute; JUR applicability flag | — | — | ☐ agree ☐ amend |
| 28(1),(3) | Processor guarantees and contract terms | S | CCS-21 | Processor registry linked to contracts | Processors without contract = 0 | PARTIAL | ☐ agree ☐ amend |
| 28(2),(4) | Sub-processor authorization and flow-down | S | CCS-21 | Sub-processor registry; authorization records | Unauthorized sub-processors = 0 | PARTIAL | ☐ agree ☐ amend |
| 29 | Processing under authority of controller | P | CCS-03 | Processor access only via decisions scoped to controller instruction | — | IMPLEMENTED | ☐ agree ☐ amend |
| 30 | Records of processing activities | P | CCS-19 | ProcessingActivity registry | Data assets without activity = 0 | PARTIAL | ☐ agree ☐ amend |
| 32 | Security of processing (incl. pseudonymization, encryption, resilience, testing) | P | CCS-02, 03, 10, 11, 12, 26 | §19, §27 | Control suite; DR tests | PARTIAL (CCS-02 implemented, CCS-03 implemented, CCS-10 partial, CCS-11 implemented, CCS-12 implemented, CCS-26 implemented) | ☐ agree ☐ amend |
| 33 | Notify supervisory authority without undue delay, where feasible within 72 h | S | CCS-18 | WF-CMP-BREACH timers from JUR | Time-to-notify | NOT_IMPLEMENTED | ☐ agree ☐ amend |
| 34 | Communicate high-risk breaches to data subjects without undue delay | S | CCS-18 | Localized subject notifications | — | NOT_IMPLEMENTED | ☐ agree ☐ amend |
| 35 | DPIA for high-risk processing | S | CCS-20 | PIA workflow linked to activity; triggers (biometrics, profiling, large-scale special category) | High-risk activities without DPIA = 0 | ORGANIZATIONAL | ☐ agree ☐ amend |
| 36 | Prior consultation when residual risk high | O | CCS-20 | PIA outcome flag routes to legal | — | ORGANIZATIONAL | ☐ agree ☐ amend |
| 37–39 | Data protection officer | O | — | Role in governance bodies; DPO contact in notices | — | — | ☐ agree ☐ amend |
| 44–46, 49 | Transfers: adequacy, appropriate safeguards (e.g., standard contractual clauses), derogations | S | CCS-17 | TransferMechanism records; residency enforcement | Transfers without mechanism = 0 | IMPLEMENTED | ☐ agree ☐ amend |
| 47 | Binding corporate rules | O | CCS-17 | Recorded as transfer mechanism type | — | IMPLEMENTED | ☐ agree ☐ amend |

## 20.2 CCPA as amended by CPRA — Cal. Civ. Code §1798.100 et seq. and CCPA Regulations (11 CCR §7000 et seq.)

| Citation | Requirement (summary) | Resp. | Controls | Platform Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|---|
| §1798.100(a) | Notice at collection: categories, purposes, whether sold/shared, retention period | S | — | Notices generated from Purpose & Retention registries | — | ☐ agree ☐ amend |
| §1798.100(c) | Collection/use reasonably necessary and proportionate | S | CCS-14 | Purpose limitation; minimal attribute release | PARTIAL | ☐ agree ☐ amend |
| §1798.100(d) | Contracts with third parties, service providers, contractors | O | CCS-21 | Processor registry & contracts | PARTIAL | ☐ agree ☐ amend |
| §1798.100(e) | Reasonable security procedures | P | CCS-02, 03, 10, 11 | §19 | PARTIAL (CCS-02 implemented, CCS-03 implemented, CCS-10 partial, CCS-11 implemented) | ☐ agree ☐ amend |
| §1798.105 | Right to delete; notify service providers, contractors, third parties | P | CCS-15, 40 | Erasure orchestration with propagation | PARTIAL (CCS-15 implemented, CCS-40 partial) | ☐ agree ☐ amend |
| §1798.106 | Right to correct inaccurate information | P | CCS-15 | Rectification | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.110, §1798.115 | Right to know: categories, sources, purposes, recipients, specific pieces; sold/shared disclosures | P | CCS-15, 19 | Access export assembled from data inventory & decision evidence | PARTIAL (CCS-15 implemented, CCS-19 partial) | ☐ agree ☐ amend |
| §1798.120(a) | Right to opt out of sale or sharing | P | CCS-13 | `OPT_OUT_SALE` right disables SHARE/sale purposes | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.120(c) | Minors: opt-in required (13–15 own consent; under 13 parent/guardian) | S | CCS-35 | Age determination; guardian consent workflow | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.121 | Right to limit use and disclosure of sensitive personal information | P | CCS-14 | Sensitive-category purpose restriction policies | PARTIAL | ☐ agree ☐ amend |
| §1798.125 | Non-discrimination for exercising rights | S | CCS-29 | Policy linter: rights-exercise attributes unusable in pricing/eligibility rules (financial-incentive programs need notice: O) | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.130(a)(2) | Respond within 45 days; one 45-day extension with notice | P | CCS-15 | DSR deadline parameters from JUR | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.130(a) | Methods for submitting requests; verification | S | CCS-31 | DSR intake channels; verification proportional to request | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.135; 11 CCR §7025 | Opt-out links; honoring opt-out preference signals | P | CCS-13 | Browser/OS privacy-signal adapter (CAP-CNS-01.4) applied as opt-out | IMPLEMENTED | ☐ agree ☐ amend |
| §1798.140 | Definitions (personal information, sensitive personal information, sale, sharing) | S | — | Data Category & Purpose registries carry CCPA classifications | — | ☐ agree ☐ amend |
| §1798.150 | Private right of action for breaches caused by failure of reasonable security | S | CCS-10, 18 | Encryption & breach workflow reduce exposure | NOT_IMPLEMENTED (CCS-10 partial, CCS-18 not_implemented) | ☐ agree ☐ amend |
| §1798.82 (breach notification statute) | Notify California residents of breaches of specified data | S | CCS-18 | WF-CMP-BREACH with California parameters | NOT_IMPLEMENTED | ☐ agree ☐ amend |
| 11 CCR (risk assessment, cybersecurity audit, automated decisionmaking technology rules) | Risk assessments, annual cybersecurity audits, ADMT notices/opt-outs, with phased compliance dates | S | CCS-20, 29, 33 | PIA workflow; explanations & contest path; audit packages. **Re-verify current dates (§20.13).** | ORGANIZATIONAL (CCS-20 organizational, CCS-29 implemented, CCS-33 partial) | ☐ agree ☐ amend |

## 20.3 DPDP — India Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025

| Section | Requirement (summary) | Resp. | Controls | Platform Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|---|
| s.4 | Process only for lawful purpose with consent or for certain legitimate uses | S | CCS-13 | Lawful-basis registry with DPDP basis codes (JUR-scoped) | IMPLEMENTED | ☐ agree ☐ amend |
| s.5(1)–(2) | Notice: personal data, purpose, how to exercise rights and complain to the Board | S | — | Localized notice templates | — | ☐ agree ☐ amend |
| s.5(3) | Notice available in English or any language in the Eighth Schedule to the Constitution | P | — | `LocalizedText` notices; L10N coverage of scheduled languages tracked as a control | — | ☐ agree ☐ amend |
| s.6(1) | Consent: free, specific, informed, unconditional, unambiguous, clear affirmative action; limited to necessary data | P | CCS-13, 14 | Purpose-granular consent; minimal-attribute requests | PARTIAL (CCS-13 implemented, CCS-14 partial) | ☐ agree ☐ amend |
| s.6(4) | Withdrawal at any time; ease comparable to giving | P | CCS-13 | Withdrawal parity | IMPLEMENTED | ☐ agree ☐ amend |
| s.6(6) | Cease processing (and cause processors to cease) on withdrawal | P | CCS-40 | Propagation with acknowledgments | PARTIAL | ☐ agree ☐ amend |
| s.6(7)–(9) | Consent Managers registered with the Board | S | CCS-13 | Consent Manager registered as agent type (`PRN.AGT`) with mandate; consent via mandate with evidence | IMPLEMENTED | ☐ agree ☐ amend |
| s.7 | Certain legitimate uses (e.g., voluntarily provided for specified purpose, employment) | S | CCS-13 | Basis codes per legitimate use; legal determination (§20.12) | IMPLEMENTED | ☐ agree ☐ amend |
| s.8(1) | Fiduciary responsible incl. for processors | O | CCS-21 | Processor registry & contracts | PARTIAL | ☐ agree ☐ amend |
| s.8(3) | Completeness, accuracy, consistency when data used for decisions or disclosed | S | CCS-15 | Attribute provenance; rectification | IMPLEMENTED | ☐ agree ☐ amend |
| s.8(4)–(5) | Technical & organizational measures; reasonable security safeguards | P | CCS-02, 03, 10, 11 | §19 | PARTIAL (CCS-02 implemented, CCS-03 implemented, CCS-10 partial, CCS-11 implemented) | ☐ agree ☐ amend |
| s.8(6) | Breach intimation to the Board and each affected Data Principal (form and timing per Rules) | S | CCS-18 | WF-CMP-BREACH with DPDP timers set from JUR parameters per Rules | NOT_IMPLEMENTED | ☐ agree ☐ amend |
| s.8(7) | Erase on consent withdrawal or when purpose no longer served (unless retention required by law); cause processors to erase | P | CCS-16, 40 | Purpose-completion retention triggers; Rules-prescribed periods held as JUR parameters | PARTIAL | ☐ agree ☐ amend |
| s.8(9)–(10) | Publish contact for queries; effective grievance redressal | S | — | Contact in notices; grievance workflow (DSR right `APPEAL`) | — | ☐ agree ☐ amend |
| s.9(1) | Verifiable consent of parent (children) or lawful guardian (persons with disability) | S | CCS-35 | Guardian consent workflow; relationship & identity verification | IMPLEMENTED | ☐ agree ☐ amend |
| s.9(2) | No processing detrimental to child's well-being | O | CCS-35 | Policy layer for minors (legal determination of scope) | IMPLEMENTED | ☐ agree ☐ amend |
| s.9(3) | No tracking, behavioural monitoring, or targeted advertising directed at children (subject to exemptions) | P | CCS-35 | REGULATORY-layer policy denying `PROFILE`, `MARKETING` purposes for minor principals in JUR=IN | IMPLEMENTED | ☐ agree ☐ amend |
| s.10 | Significant Data Fiduciary: DPO based in India, independent data auditor, DPIA, periodic audit | S | CCS-20 | Tenant flag activates additional controls and audit packages | ORGANIZATIONAL | ☐ agree ☐ amend |
| s.11 | Right to access information (summary, processing activities, recipients) | P | CCS-15 | DSR access | IMPLEMENTED | ☐ agree ☐ amend |
| s.12 | Right to correction, completion, updating, erasure | P | CCS-15 | DSR rectify/erase | IMPLEMENTED | ☐ agree ☐ amend |
| s.13 | Right of grievance redressal (before approaching the Board) | S | CCS-15 | Grievance workflow with deadlines from JUR | IMPLEMENTED | ☐ agree ☐ amend |
| s.14 | Right to nominate (death or incapacity) | P | CCS-15 | `NOMINATE` right linked to Succession nominees (SUC) | IMPLEMENTED | ☐ agree ☐ amend |
| s.16 | Cross-border transfer subject to Central Government restriction by notification | P | CCS-17 | SOV transfer rules read a JUR restricted-destination list | IMPLEMENTED | ☐ agree ☐ amend |
| s.17 | Exemptions | O | — | Legal determination (§20.12) | — | ☐ agree ☐ amend |

## 20.4.1 Security Rule

| CFR | Standard / Implementation Specification | Resp. | Controls | Platform Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|---|
| 164.308(a)(1) | Security management process: risk analysis, risk management, sanction policy, information system activity review | S | CCS-33, 09 | Risk register; evidence review rules; sanctions are O | PARTIAL | ☐ agree ☐ amend |
| 164.308(a)(2) | Assigned security responsibility | O | — | Governance roles recorded | — | ☐ agree ☐ amend |
| 164.308(a)(3) | Workforce security: authorization/supervision, clearance, termination procedures | S | CCS-03, 05 | JML; leaver SLA; clearance attributes | IMPLEMENTED | ☐ agree ☐ amend |
| 164.308(a)(4) | Information access management: access authorization, establishment & modification | P | CCS-03, 04 | IGA access requests & certification | IMPLEMENTED | ☐ agree ☐ amend |
| 164.308(a)(5) | Security awareness & training: reminders, malware protection, log-in monitoring, password management | S | CCS-34, 09, 41 | Training attestations gate PHI access; login monitoring | ORGANIZATIONAL (CCS-34 organizational, CCS-09 partial, CCS-41 implemented) | ☐ agree ☐ amend |
| 164.308(a)(6) | Security incident procedures: response & reporting | S | CCS-25 | §27.8 | PARTIAL | ☐ agree ☐ amend |
| 164.308(a)(7) | Contingency plan: backup, DR, emergency mode operation, testing, criticality analysis | S | CCS-26 | §27; emergency mode policies | IMPLEMENTED | ☐ agree ☐ amend |
| 164.308(a)(8) | Evaluation (periodic technical & nontechnical) | S | — | Continuous control tests + periodic review (O) | — | ☐ agree ☐ amend |
| 164.308(b)(1) | Business associate contracts | O | CCS-21 | Contract registry with BAA type gates processor access | PARTIAL | ☐ agree ☐ amend |
| 164.310(a)(1) | Facility access controls: contingency operations, facility security plan, access control & validation, maintenance records | S | CCS-30 | PAC; maintenance records are O | IMPLEMENTED | ☐ agree ☐ amend |
| 164.310(b)–(c) | Workstation use & security | S | CCS-28 | Device posture for PHI-accessing endpoints | PARTIAL | ☐ agree ☐ amend |
| 164.310(d)(1) | Device & media controls: disposal, media re-use, accountability, backup | S | CCS-16, 27 | Decommission wipe attestation; device registry | PARTIAL (CCS-16 partial, CCS-27 implemented) | ☐ agree ☐ amend |
| 164.312(a)(2)(i) | Unique user identification | P | CCS-01 | Principals | IMPLEMENTED | ☐ agree ☐ amend |
| 164.312(a)(2)(ii) | Emergency access procedure | P | CCS-36 | Clinical break-glass with post-review | IMPLEMENTED | ☐ agree ☐ amend |
| 164.312(a)(2)(iii) | Automatic logoff | P | CCS-32 | Session idle timeout policy | IMPLEMENTED | ☐ agree ☐ amend |
| 164.312(a)(2)(iv) | Encryption & decryption | P | CCS-10 | Storage encryption with tenant keys | PARTIAL | ☐ agree ☐ amend |
| 164.312(b) | Audit controls | P | CCS-08 | Full (unsampled) decision evidence for PHI | IMPLEMENTED | ☐ agree ☐ amend |
| 164.312(c)(1) | Integrity; mechanism to authenticate ePHI | P | CCS-08, 10 | Integrity digests | PARTIAL (CCS-08 implemented, CCS-10 partial) | ☐ agree ☐ amend |
| 164.312(d) | Person or entity authentication | P | CCS-02 | ATN | IMPLEMENTED | ☐ agree ☐ amend |
| 164.312(e)(1) | Transmission security: integrity controls, encryption | P | CCS-11 | Transport policy | IMPLEMENTED | ☐ agree ☐ amend |
| 164.314 | Organizational requirements (BA contracts, group health plans) | O | CCS-21 | — | PARTIAL | ☐ agree ☐ amend |
| 164.316 | Policies & documentation; retain documentation 6 years | S | CCS-08 | Governance evidence retention ≥ 6 years for HIPAA tenants | IMPLEMENTED | ☐ agree ☐ amend |

## 20.4.2 Privacy Rule (identity-relevant provisions)

| CFR | Requirement | Resp. | Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|
| 164.502(b), 164.514(d) | Minimum necessary | S | Field masks & purpose-scoped policies; role design is O | — | ☐ agree ☐ amend |
| 164.508 | Authorizations for uses not otherwise permitted | S | Consent records of type `AUTHORIZATION` | — | ☐ agree ☐ amend |
| 164.510 | Opportunity to agree or object (directories, involvement of others) | S | Consent directives | — | ☐ agree ☐ amend |
| 164.514(h) | Verification of identity & authority of persons requesting PHI | P | Proofing & fiduciary authority (personal representatives) | — | ☐ agree ☐ amend |
| 164.522 | Right to request restrictions; confidential communications | P | Restriction flags; notification channel preferences | — | ☐ agree ☐ amend |
| 164.524 | Right of access | P | DSR access | — | ☐ agree ☐ amend |
| 164.526 | Right to amend | P | Rectification workflow with denial reasons | — | ☐ agree ☐ amend |
| 164.528 | Accounting of disclosures | P | Generated from decision evidence of disclosure actions | — | ☐ agree ☐ amend |

## 20.4.3 Breach Notification Rule

| CFR | Requirement | Resp. | Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|
| 164.402 | Breach definition & risk assessment | S | Incident classification workflow (legal determination O) | — | ☐ agree ☐ amend |
| 164.404 | Notify individuals without unreasonable delay, ≤ 60 calendar days after discovery | S | WF-CMP-BREACH timers | — | ☐ agree ☐ amend |
| 164.406 | Notify prominent media when > 500 residents of a State or jurisdiction | S | Threshold check in workflow | — | ☐ agree ☐ amend |
| 164.408 | Notify the Secretary (≥ 500: contemporaneously; < 500: annual log within 60 days of year end) | S | Threshold routing & annual log | — | ☐ agree ☐ amend |
| 164.410 | Business associate notifies covered entity | S | Processor incident notification path | — | ☐ agree ☐ amend |

## 20.5.1 Requirement Mapping

| Req. | Topic | Resp. | Key Sub-requirements Mapped | Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|---|
| 1 | Network security controls | S | 1.2, 1.3, 1.4 | CDE-scoped components in segmented cells; network controls are O | — | ☐ agree ☐ amend |
| 2 | Secure configurations | S | 2.2 | Hardened baselines; drift detection | — | ☐ agree ☐ amend |
| 3 | Protect stored account data | P | 3.2.1 (retention), 3.3 (no SAD after auth), 3.5.1 (PAN unreadable), 3.6–3.7 (key management) | Tokenization service; core domains never store PAN; CKM | — | ☐ agree ☐ amend |
| 4 | Strong cryptography in transmission | P | 4.2.1 | Transport policy | — | ☐ agree ☐ amend |
| 5 | Malware protection | O/S | 5.2–5.3 | Admin endpoint posture checks | — | ☐ agree ☐ amend |
| 6 | Secure systems & software | S | 6.2 (bespoke software), 6.3 (vulnerabilities), 6.4 (public-facing apps), 6.5 (change management) | §29 SDLC | — | ☐ agree ☐ amend |
| 7 | Restrict access by business need to know | P | 7.2.1–7.2.3 (access model, least privilege, approval), 7.2.4 (review user accounts at least every 6 months), 7.2.5 (system/application account privileges), 7.2.6 (query access to stored cardholder data) | Roles, IGA certification on 6-month cycle for CDE scope | — | ☐ agree ☐ amend |
| 8 | Identify users & authenticate access | P | 8.2.1 (unique IDs), 8.2.2 (shared accounts only by exception), 8.2.6 (inactive accounts disabled within 90 days), 8.2.8 (re-authentication after 15 min idle), 8.3.4 (lockout after ≤ 10 attempts for ≥ 30 min or until identity confirmed), 8.3.6 (passwords ≥ 12 characters, or ≥ 8 if system does not support 12), 8.3.9 (single-factor passwords: change every 90 days or dynamic analysis), 8.4.2 (MFA for all non-console access into the CDE), 8.4.3 (MFA for remote network access), 8.5.1 (MFA replay-resistant, not bypassable), 8.6.1–8.6.3 (system & application accounts) | CREDENTIAL/SESSION policy defaults (§20.5.2); ATN; MID for system accounts | — | ☐ agree ☐ amend |
| 9 | Restrict physical access | S | 9.2–9.4 | PAC for facilities; media handling O | — | ☐ agree ☐ amend |
| 10 | Log & monitor all access | P | 10.2 (audit logs), 10.3 (protect logs), 10.4.1.1 (automated log review), 10.5.1 (retain 12 months, 3 months immediately available), 10.6 (time synchronization), 10.7.2 (detect critical control failures) | EVD; OBS; Trusted Time; failure alerts | — | ☐ agree ☐ amend |
| 11 | Test security regularly | S | 11.3 (vulnerability scans), 11.4 (penetration testing) | §29 testing; assessor scheduling O | — | ☐ agree ☐ amend |
| 12 | Policies & programs | S | 12.8 (third-party service providers), 12.10 (incident response) | Processor registry; §27.8 | — | ☐ agree ☐ amend |

## 20.5.2 Seed Policy Defaults for PCI-Scoped Tenants

| Setting | Value | Sub-req. | Repository status | Counsel |
|---|---|---|---|---|
| Inactive account disablement | ≤ 90 days | 8.2.6 | — | ☐ agree ☐ amend |
| Session idle re-authentication | ≤ 15 minutes | 8.2.8 | — | ☐ agree ☐ amend |
| Failed-attempt lockout | ≤ 10 attempts; ≥ 30 min or identity confirmation | 8.3.4 | — | ☐ agree ☐ amend |
| Password minimum length | 12 (8 only where system cannot support 12) | 8.3.6 | — | ☐ agree ☐ amend |
| MFA for CDE and remote access | Required; phishing-resistant preferred | 8.4.2, 8.4.3 | — | ☐ agree ☐ amend |
| Account review cycle | ≤ 6 months | 7.2.4 | — | ☐ agree ☐ amend |
| Audit log retention | ≥ 12 months, 3 months hot | 10.5.1 | — | ☐ agree ☐ amend |

## 20.6 ISO/IEC 27001:2022 — Annex A (all 93 controls)

| Control | Resp. | Mechanism / Note | Repository status | Counsel |
|---|---|---|---|---|
| 5.1 Policies for information security | O | Governance bodies (§01.8) host policies | — | ☐ agree ☐ amend |
| 5.2 Information security roles and responsibilities | O | Roles recorded in AUT/ENT | — | ☐ agree ☐ amend |
| 5.3 Segregation of duties | P | SoD rules, LAW 10 | — | ☐ agree ☐ amend |
| 5.4 Management responsibilities | O | — | — | ☐ agree ☐ amend |
| 5.5 Contact with authorities | O | Regulatory reporting adapters support | — | ☐ agree ☐ amend |
| 5.6 Contact with special interest groups | O | — | — | ☐ agree ☐ amend |
| 5.7 Threat intelligence | S | Risk feeds (F-NET, F-GRF); security analytics | — | ☐ agree ☐ amend |
| 5.8 Information security in project management | O | — | — | ☐ agree ☐ amend |
| 5.9 Inventory of information and other associated assets | P | Registries; data inventory | — | ☐ agree ☐ amend |
| 5.10 Acceptable use of information and other associated assets | O | Policy acceptance records stored as consent/terms evidence | — | ☐ agree ☐ amend |
| 5.11 Return of assets | S | Leaver workflow revokes keys & devices; physical return O | — | ☐ agree ☐ amend |
| 5.12 Classification of information | P | Data classification on every object (§06.0) | — | ☐ agree ☐ amend |
| 5.13 Labelling of information | P | Classification labels propagate to events, telemetry | — | ☐ agree ☐ amend |
| 5.14 Information transfer | P | Transfer mechanisms; transport policy | — | ☐ agree ☐ amend |
| 5.15 Access control | P | DEC | — | ☐ agree ☐ amend |
| 5.16 Identity management | P | IDN | — | ☐ agree ☐ amend |
| 5.17 Authentication information | P | ATN authenticator lifecycle | — | ☐ agree ☐ amend |
| 5.18 Access rights | P | IGA request, review, removal | — | ☐ agree ☐ amend |
| 5.19 Information security in supplier relationships | S | Processor registry | — | ☐ agree ☐ amend |
| 5.20 Addressing information security within supplier agreements | O | Contract registry | — | ☐ agree ☐ amend |
| 5.21 Managing information security in the ICT supply chain | S | CCS-42 | — | ☐ agree ☐ amend |
| 5.22 Monitoring, review and change management of supplier services | S | Provider admission & conformance (§25.9) | — | ☐ agree ☐ amend |
| 5.23 Information security for use of cloud services | S | Infrastructure contracts; provider qualification | — | ☐ agree ☐ amend |
| 5.24 Information security incident management planning and preparation | S | §27.8 | — | ☐ agree ☐ amend |
| 5.25 Assessment and decision on information security events | S | Severity model; playbooks | — | ☐ agree ☐ amend |
| 5.26 Response to information security incidents | S | Automated containment playbooks | — | ☐ agree ☐ amend |
| 5.27 Learning from information security incidents | O | Postmortems | — | ☐ agree ☐ amend |
| 5.28 Collection of evidence | P | Evidence ledger; forensics chain of custody | — | ☐ agree ☐ amend |
| 5.29 Information security during disruption | P | Degraded modes, fail-safe profiles | — | ☐ agree ☐ amend |
| 5.30 ICT readiness for business continuity | P | §27.1–27.2 | — | ☐ agree ☐ amend |
| 5.31 Legal, statutory, regulatory and contractual requirements | S | Regulation library & applicability | — | ☐ agree ☐ amend |
| 5.32 Intellectual property rights | O | — | — | ☐ agree ☐ amend |
| 5.33 Protection of records | P | WORM ledger; retention | — | ☐ agree ☐ amend |
| 5.34 Privacy and protection of PII | P | CNS, PRV | — | ☐ agree ☐ amend |
| 5.35 Independent review of information security | O | Auditor packages support | — | ☐ agree ☐ amend |
| 5.36 Compliance with policies, rules and standards | P | Continuous control tests | — | ☐ agree ☐ amend |
| 5.37 Documented operating procedures | S | Executable runbooks (§27.6) | — | ☐ agree ☐ amend |
| 6.1 Screening | O | Background-check results storable as attributes | — | ☐ agree ☐ amend |
| 6.2 Terms and conditions of employment | O | — | — | ☐ agree ☐ amend |
| 6.3 Information security awareness, education and training | S | Training attestations gate access | — | ☐ agree ☐ amend |
| 6.4 Disciplinary process | O | — | — | ☐ agree ☐ amend |
| 6.5 Responsibilities after termination or change of employment | S | Mover/leaver workflows | — | ☐ agree ☐ amend |
| 6.6 Confidentiality or non-disclosure agreements | O | Contract registry | — | ☐ agree ☐ amend |
| 6.7 Remote working | S | Device posture; context-aware policies | — | ☐ agree ☐ amend |
| 6.8 Information security event reporting | S | User-report channels feed FRD/security | — | ☐ agree ☐ amend |
| 7.1 Physical security perimeters | S | PAC spatial model; construction is O | — | ☐ agree ☐ amend |
| 7.2 Physical entry | P | PAC | — | ☐ agree ☐ amend |
| 7.3 Securing offices, rooms and facilities | S | Zone security levels | — | ☐ agree ☐ amend |
| 7.4 Physical security monitoring | S | Forced/held-open/tailgate events; video is O | — | ☐ agree ☐ amend |
| 7.5 Protecting against physical and environmental threats | O | Emergency modes support | — | ☐ agree ☐ amend |
| 7.6 Working in secure areas | P | Two-person, escort obligations | — | ☐ agree ☐ amend |
| 7.7 Clear desk and clear screen | S | Session idle lock; desk is O | — | ☐ agree ☐ amend |
| 7.8 Equipment siting and protection | O | — | — | ☐ agree ☐ amend |
| 7.9 Security of assets off-premises | S | Device lost/stolen states; remote wipe | — | ☐ agree ☐ amend |
| 7.10 Storage media | S | Decommission wipe attestation | — | ☐ agree ☐ amend |
| 7.11 Supporting utilities | O | — | — | ☐ agree ☐ amend |
| 7.12 Cabling security | O | — | — | ☐ agree ☐ amend |
| 7.13 Equipment maintenance | S | Service keys; device maintenance states | — | ☐ agree ☐ amend |
| 7.14 Secure disposal or re-use of equipment | P | Device decommission & ownership transfer | — | ☐ agree ☐ amend |
| 8.1 User endpoint devices | P | Device posture & attestation | — | ☐ agree ☐ amend |
| 8.2 Privileged access rights | P | PAM | — | ☐ agree ☐ amend |
| 8.3 Information access restriction | P | DEC; field masks | — | ☐ agree ☐ amend |
| 8.4 Access to source code | S | Repository access via IGA | — | ☐ agree ☐ amend |
| 8.5 Secure authentication | P | ATN | — | ☐ agree ☐ amend |
| 8.6 Capacity management | P | §27.7 | — | ☐ agree ☐ amend |
| 8.7 Protection against malware | O/S | Endpoint posture checks | — | ☐ agree ☐ amend |
| 8.8 Management of technical vulnerabilities | S | Vulnerability SLAs; OTA | — | ☐ agree ☐ amend |
| 8.9 Configuration management | P | Policy-as-code; config drift detection | — | ☐ agree ☐ amend |
| 8.10 Information deletion | P | Crypto-shredding; retention | — | ☐ agree ☐ amend |
| 8.11 Data masking | P | Masking obligations; pseudonymization | — | ☐ agree ☐ amend |
| 8.12 Data leakage prevention | S | Export actions high-impact; obligations (watermark) | — | ☐ agree ☐ amend |
| 8.13 Information backup | P | §27.3 | — | ☐ agree ☐ amend |
| 8.14 Redundancy of information processing facilities | P | Multi-zone/region | — | ☐ agree ☐ amend |
| 8.15 Logging | P | Evidence + telemetry | — | ☐ agree ☐ amend |
| 8.16 Monitoring activities | P | OBS; security analytics | — | ☐ agree ☐ amend |
| 8.17 Clock synchronization | P | Trusted Time contract | — | ☐ agree ☐ amend |
| 8.18 Use of privileged utility programs | S | PAM command policy | — | ☐ agree ☐ amend |
| 8.19 Installation of software on operational systems | P | Signed artifacts only (§25.2) | — | ☐ agree ☐ amend |
| 8.20 Networks security | S | Mutual auth; network controls O | — | ☐ agree ☐ amend |
| 8.21 Security of network services | S | Provider qualification | — | ☐ agree ☐ amend |
| 8.22 Segregation of networks | S | Trust zones (§19.1.3) | — | ☐ agree ☐ amend |
| 8.23 Web filtering | O | — | — | ☐ agree ☐ amend |
| 8.24 Use of cryptography | P | Crypto agility (§19.7) | — | ☐ agree ☐ amend |
| 8.25 Secure development life cycle | P | §29 | — | ☐ agree ☐ amend |
| 8.26 Application security requirements | P | Threat model per feature | — | ☐ agree ☐ amend |
| 8.27 Secure system architecture and engineering principles | P | This corpus | — | ☐ agree ☐ amend |
| 8.28 Secure coding | P | §29 | — | ☐ agree ☐ amend |
| 8.29 Security testing in development and acceptance | P | §29.4 | — | ☐ agree ☐ amend |
| 8.30 Outsourced development | O | — | — | ☐ agree ☐ amend |
| 8.31 Separation of development, test and production environments | P | Cells & environments; no production data in test | — | ☐ agree ☐ amend |
| 8.32 Change management | P | ChangeRequest, policy lifecycle | — | ☐ agree ☐ amend |
| 8.33 Test information | P | Synthetic test data (§29.4.2) | — | ☐ agree ☐ amend |
| 8.34 Protection of information systems during audit testing | S | Read-only auditor scope | — | ☐ agree ☐ amend |

## 20.7 SOC 2 — AICPA Trust Services Criteria (2017, revised points of focus 2022)

| Criterion | Topic | Resp. | Mechanism | Evidence | Repository status | Counsel |
|---|---|---|---|---|---|---|
| CC1.1–CC1.5 | Integrity & ethics, board oversight, structure, competence, accountability | O | Governance bodies | Governance evidence | — | ☐ agree ☐ amend |
| CC2.1 | Quality information for internal control | P | Registries; evidence | Data lineage | — | ☐ agree ☐ amend |
| CC2.2–CC2.3 | Internal & external communication | S | Policy publication; status pages; notices | Publication events | — | ☐ agree ☐ amend |
| CC3.1–CC3.4 | Objectives, risk identification, fraud risk, change impact | S | Risk register; FRD; impact analysis in ChangeRequest | Risk records | — | ☐ agree ☐ amend |
| CC4.1–CC4.2 | Monitoring & deficiency evaluation | P | Continuous control tests; findings | ControlResults | — | ☐ agree ☐ amend |
| CC5.1–CC5.3 | Control activities, technology controls, policies | S | Policy lifecycle | Policy evidence | — | ☐ agree ☐ amend |
| CC6.1 | Logical access security over protected assets | P | DEC, IDN, ATN, CKM | Decision evidence | — | ☐ agree ☐ amend |
| CC6.2 | Register & authorize new users before access; remove when no longer authorized | P | Registration, IGA, JML | Grant evidence | — | ☐ agree ☐ amend |
| CC6.3 | Authorize, modify, remove access by role, least privilege, SoD | P | ENT, AUT, SoD | Governance evidence | — | ☐ agree ☐ amend |
| CC6.4 | Restrict physical access | P | PAC | Physical evidence | — | ☐ agree ☐ amend |
| CC6.5 | Discontinue protections only after data removed from disposed assets | P | Decommission wipe attestation; crypto-shredding | Disposal evidence | — | ☐ agree ☐ amend |
| CC6.6 | Protect against threats from outside system boundaries | S | Gateways, bot defense, risk engine | Security telemetry | — | ☐ agree ☐ amend |
| CC6.7 | Restrict transmission, movement, removal of information | P | Transfer mechanisms; export controls | Decision evidence | — | ☐ agree ☐ amend |
| CC6.8 | Prevent or detect unauthorized/malicious software | S | Signed artifacts; attestation | Attestation results | — | ☐ agree ☐ amend |
| CC7.1 | Detect configuration changes & vulnerabilities | P | Drift detection; vulnerability management | Findings | — | ☐ agree ☐ amend |
| CC7.2 | Monitor for anomalies | P | OBS; risk & fraud engines | Alerts | — | ☐ agree ☐ amend |
| CC7.3 | Evaluate security events | S | Triage workflow | Incident records | — | ☐ agree ☐ amend |
| CC7.4 | Respond to incidents | S | Playbooks | Playbook evidence | — | ☐ agree ☐ amend |
| CC7.5 | Recover from incidents | S | §27.2–27.4 | Restore reports | — | ☐ agree ☐ amend |
| CC8.1 | Authorize, design, test, approve, implement changes | P | Change governance; release gates | Release evidence | — | ☐ agree ☐ amend |
| CC9.1 | Mitigate business disruption risk | S | DR, continuity | DR test results | — | ☐ agree ☐ amend |
| CC9.2 | Vendor & business partner risk | S | Provider admission; processor registry | Vendor records | — | ☐ agree ☐ amend |
| A1.1 | Capacity management | P | §27.7 | Capacity reports | — | ☐ agree ☐ amend |
| A1.2 | Environmental protections, backup, recovery infrastructure | S | §27.3 | Backup evidence | — | ☐ agree ☐ amend |
| A1.3 | Test recovery plan | P | DR drills | DR test results | — | ☐ agree ☐ amend |
| C1.1 | Identify & maintain confidential information | P | Classification | Classification coverage | — | ☐ agree ☐ amend |
| C1.2 | Dispose of confidential information | P | Retention & disposal | Disposal evidence | — | ☐ agree ☐ amend |
| PI1.1–PI1.5 | Processing integrity: definitions, inputs, processing, outputs, storage | P | Determinism (P-17), replay, schema validation | Replay test results | — | ☐ agree ☐ amend |
| P1.1 | Notice | S | Notices | Template versions | — | ☐ agree ☐ amend |
| P2.1 | Choice & consent | P | CNS | Consent evidence | — | ☐ agree ☐ amend |
| P3.1–P3.2 | Collection consistent with objectives; explicit consent where required | P | Purpose limitation | Consent/basis records | — | ☐ agree ☐ amend |
| P4.1–P4.3 | Use, retention, disposal | P | Purpose checks; retention | Disposal evidence | — | ☐ agree ☐ amend |
| P5.1–P5.2 | Access & correction | P | DSR | DSR records | — | ☐ agree ☐ amend |
| P6.1–P6.7 | Disclosure to third parties, authorized disclosures, breach notification, accounting | S | Processor registry; breach workflow; disclosure evidence | Disclosure logs | — | ☐ agree ☐ amend |
| P7.1 | Quality (accurate, complete, relevant) | S | Provenance; rectification | — | — | ☐ agree ☐ amend |
| P8.1 | Monitoring & enforcement, inquiries & complaints | S | Grievance workflow | Complaint records | — | ☐ agree ☐ amend |

## 20.8.1 SP 800-63 Digital Identity Guidelines (Revision 4)

| Volume | Requirement Area | Mechanism | Repository status | Counsel |
|---|---|---|---|---|
| 63A — Identity Proofing & Enrollment | IAL1–IAL3; evidence strength; validation, verification; remote unattended, remote attended, onsite attended; fraud management | REG proofing workflow (§16.2); IAL determination; fraud signals | — | ☐ agree ☐ amend |
| 63B — Authentication & Authenticator Management | AAL1–AAL3; phishing resistance required at AAL3 and offered at AAL2; syncable authenticators; reauthentication intervals; authenticator lifecycle | Authenticator tiers (§03.4); SESSION policy reauthentication; enrollment AAL guard (§07.3) | — | ☐ agree ☐ amend |
| 63C — Federation & Assertions | FAL1–FAL3; assertion protection; holder-of-key / bound authenticators at higher FAL | FED partner FAL ceilings; sender-constrained assertions | — | ☐ agree ☐ amend |

## 20.8.2 SP 800-207 Zero Trust Architecture

| Component | Platform Equivalent | Repository status | Counsel |
|---|---|---|---|
| Policy Engine | DEC rule engine + TRS/RSK | — | ☐ agree ☐ amend |
| Policy Administrator | DEC session/bundle management, ATN session control | — | ☐ agree ☐ amend |
| Policy Enforcement Point | PEP classes (§13.10.1) | — | ☐ agree ☐ amend |
| Data sources (continuous diagnostics, threat intelligence, activity logs, data access policies, PKI, ID management, SIEM) | DEV posture, risk feeds, OBS, POL, CKM, IDN, security analytics | — | ☐ agree ☐ amend |

## 20.8.3 SP 800-53 Rev. 5 (control level, identity-relevant)

| Control | Name | Resp. | Mechanism | Repository status | Counsel |
|---|---|---|---|---|---|
| AC-2 | Account Management | P | IDN lifecycle, IGA, inactivity disablement | — | ☐ agree ☐ amend |
| AC-3 | Access Enforcement | P | PEPs + DEC | — | ☐ agree ☐ amend |
| AC-5 | Separation of Duties | P | SoD | — | ☐ agree ☐ amend |
| AC-6 | Least Privilege | P | ENT, ceilings, JIT | — | ☐ agree ☐ amend |
| AC-7 | Unsuccessful Logon Attempts | P | Lockout policy | — | ☐ agree ☐ amend |
| AC-11 / AC-12 | Device Lock / Session Termination | P | Session idle & absolute timeouts | — | ☐ agree ☐ amend |
| AC-17 | Remote Access | P | Context policies; AAL requirements | — | ☐ agree ☐ amend |
| AC-19 | Access Control for Mobile Devices | P | Device posture | — | ☐ agree ☐ amend |
| AC-24 | Access Control Decisions | P | DEC is the decision function | — | ☐ agree ☐ amend |
| IA-2 | Identification & Authentication (Organizational Users) | P | ATN | — | ☐ agree ☐ amend |
| IA-3 | Device Identification & Authentication | P | DEV, device certificates | — | ☐ agree ☐ amend |
| IA-4 | Identifier Management | P | Identifier namespaces; no reuse (§00.3.1) | — | ☐ agree ☐ amend |
| IA-5 | Authenticator Management | P | Authenticator lifecycle | — | ☐ agree ☐ amend |
| IA-8 | Identification & Authentication (Non-Organizational Users) | P | CIAM, federation | — | ☐ agree ☐ amend |
| IA-9 | Service Identification & Authentication | P | MID | — | ☐ agree ☐ amend |
| IA-12 | Identity Proofing | P | REG | — | ☐ agree ☐ amend |
| AU-2 / AU-3 / AU-12 | Event Logging; Content of Records; Record Generation | P | Evidence schema (§06.9.4) | — | ☐ agree ☐ amend |
| AU-6 | Audit Record Review, Analysis, Reporting | S | Continuous audit rules | — | ☐ agree ☐ amend |
| AU-8 | Time Stamps | P | Trusted Time, HLC | — | ☐ agree ☐ amend |
| AU-9 | Protection of Audit Information | P | Hash chains, seals, WORM | — | ☐ agree ☐ amend |
| AU-10 | Non-repudiation | P | Signed evidence, governance signatures | — | ☐ agree ☐ amend |
| AU-11 | Audit Record Retention | P | Retention schedules | — | ☐ agree ☐ amend |
| CM-2 / CM-6 / CM-8 | Baseline Configuration; Configuration Settings; System Component Inventory | P | Config profiles; registries | — | ☐ agree ☐ amend |
| CP-9 / CP-10 | System Backup; Recovery & Reconstitution | P | §27.3–27.4 | — | ☐ agree ☐ amend |
| IR-4 / IR-6 | Incident Handling; Incident Reporting | S | §27.8; WF-CMP-BREACH | — | ☐ agree ☐ amend |
| PE-2 / PE-3 / PE-6 / PE-8 | Physical Access Authorizations; Enforcement; Monitoring; Visitor Access Records | P | PAC, visitor management | — | ☐ agree ☐ amend |
| PT-2 / PT-3 / PT-4 / PT-5 | Authority to Process PII; PII Processing Purposes; Consent; Privacy Notice | P | CNS, Purpose registry, notices | — | ☐ agree ☐ amend |
| SC-8 | Transmission Confidentiality & Integrity | P | Transport policy | — | ☐ agree ☐ amend |
| SC-12 / SC-13 | Key Establishment & Management; Cryptographic Protection | P | CKM, algorithm registry | — | ☐ agree ☐ amend |
| SC-17 | PKI Certificates | P | Certificate architecture (§19.6) | — | ☐ agree ☐ amend |
| SC-23 | Session Authenticity | P | Session binding | — | ☐ agree ☐ amend |
| SC-28 | Protection of Information at Rest | P | Storage encryption | — | ☐ agree ☐ amend |
| SI-4 | System Monitoring | P | OBS, security analytics | — | ☐ agree ☐ amend |
| SI-7 | Software, Firmware & Information Integrity | P | Attestation, signed firmware | — | ☐ agree ☐ amend |
| SR-3 / SR-4 / SR-11 | Supply Chain Controls; Provenance; Component Authenticity | P | SBOM, provenance, device vouchers | — | ☐ agree ☐ amend |

## 20.8.4 Cybersecurity Framework 2.0

| Function | Categories (selected) | Platform Capabilities | Repository status | Counsel |
|---|---|---|---|---|
| GOVERN (GV) | GV.OC, GV.RM, GV.RR, GV.PO, GV.OV, GV.SC | Constitution, boards, policy governance, risk appetite, supply chain | — | ☐ agree ☐ amend |
| IDENTIFY (ID) | ID.AM, ID.RA, ID.IM | Registries, risk assessment, improvement via postmortems | — | ☐ agree ☐ amend |
| PROTECT (PR) | PR.AA (identity management, authentication, access control), PR.AT, PR.DS, PR.PS, PR.IR | IDN, ATN, DEC, CKM, PAC, resilience | — | ☐ agree ☐ amend |
| DETECT (DE) | DE.CM, DE.AE | Continuous evaluation, risk/fraud engines, monitoring | — | ☐ agree ☐ amend |
| RESPOND (RS) | RS.MA, RS.AN, RS.CO, RS.MI | Playbooks, forensics, notifications, containment | — | ☐ agree ☐ amend |
| RECOVER (RC) | RC.RP, RC.CO | DR, restore, communication | — | ☐ agree ☐ amend |

## 20.8.5 AI Risk Management Framework 1.0 (and Generative AI Profile, NIST AI 600-1)

| Function | Agent Mechanisms (§23) | Repository status | Counsel |
|---|---|---|---|
| GOVERN | Agent Governance Board; class admission; liability profiles; autonomy policy | — | ☐ agree ☐ amend |
| MAP | Declared capabilities, tool side-effect classes, deployment context | — | ☐ agree ☐ amend |
| MEASURE | Evals (D-CPT), behavioral monitoring (D-BEH), drift & injection metrics | — | ☐ agree ☐ amend |
| MANAGE | Autonomy reduction, checkpoints, kill path, incident playbooks | — | ☐ agree ☐ amend |

## 20.8.5 AI Risk Management Framework 1.0 (and Generative AI Profile, NIST AI 600-1)

| Test | Query (abstract) | Frequency | Pass Criterion | Repository status | Counsel |
|---|---|---|---|---|---|
| Leaver timeliness | For deactivations in window: max(deactivation_time − HR_termination_time) | Hourly | ≤ 15 min (involuntary) | — | ☐ agree ☐ amend |
| Privileged MFA | Privileged sessions where AAL < AAL3 | Continuous | 0 | — | ☐ agree ☐ amend |
| Orphaned non-human principals | Count of ACTIVE non-human without accountable party | Continuous | 0 after grace | — | ☐ agree ☐ amend |
| Evidence integrity | Recompute chain & verify seals for sampled segments | Daily (full weekly) | 100% valid | — | ☐ agree ☐ amend |
| Consent propagation | Withdrawals without processor ack within SLA | Hourly | 0 | — | ☐ agree ☐ amend |
| DSR deadlines | Open DSRs past statutory deadline | Daily | 0 | — | ☐ agree ☐ amend |
| Residency | Objects whose storage location ∉ permitted locations | Continuous | 0 | — | ☐ agree ☐ amend |
| Certification completion | Campaign items undecided at close | Per campaign | 0 (defaults applied) | — | ☐ agree ☐ amend |
| SoD | Active toxic combinations without approved mitigation | Daily | 0 | — | ☐ agree ☐ amend |
| Crypto | Keys/certs using PROHIBITED algorithms | Daily | 0 | — | ☐ agree ☐ amend |
| Break-glass review | Break-glass uses without review past SLA | Daily | 0 | — | ☐ agree ☐ amend |
| Agent kill path | Agent instances without verified kill path test in 90 days | Daily | 0 | — | ☐ agree ☐ amend |
| PCI inactivity | CDE-scoped accounts inactive > 90 days and enabled | Daily | 0 | — | ☐ agree ☐ amend |
| Minor profiling (DPDP s.9(3)) | Decisions permitting PROFILE/MARKETING purposes on minor principals in JUR=IN | Continuous | 0 | — | ☐ agree ☐ amend |
| HIPAA audit completeness | PHI access decisions lacking full evidence record | Daily | 0 | — | ☐ agree ☐ amend |

## 20.8.5 AI Risk Management Framework 1.0 (and Generative AI Profile, NIST AI 600-1)

| Area | Platform (P) | Deploying Organization (O) | Repository status | Counsel |
|---|---|---|---|---|
| Identity, authentication, authorization, sessions | Mechanisms, defaults, evidence | Role design, approval of access, choosing assurance targets | — | ☐ agree ☐ amend |
| Privacy rights | Intake, deadlines, discovery across registered systems, fulfilment evidence | Registering every system holding personal data; decisions on exceptions and refusals | — | ☐ agree ☐ amend |
| Consent & lawful basis | Capture, enforcement, propagation | Choosing lawful bases; notice wording; legitimate-interest assessments | — | ☐ agree ☐ amend |
| Breach notification | Detection, timers, templates, evidence | Determining whether an incident is a notifiable breach; regulator communications | — | ☐ agree ☐ amend |
| Security operations | Platform security, monitoring, IR for platform | Endpoint, network, and facility controls outside the platform | — | ☐ agree ☐ amend |
| People controls | Gates access on recorded attestations | Screening, training content, employment terms, discipline | — | ☐ agree ☐ amend |
| Third parties | Processor registry, conformance of infrastructure providers | Contracts, due diligence, BAAs, transfer agreements | — | ☐ agree ☐ amend |
| Audits & certification | Evidence and auditor packages | Engaging assessors; management assertions | — | ☐ agree ☐ amend |

## 20.8.5 AI Risk Management Framework 1.0 (and Generative AI Profile, NIST AI 600-1)

| ID | Question | Affects | Repository status | Counsel |
|---|---|---|---|---|
| CR-01 | Lawful basis per purpose and per jurisdiction (consent vs contract vs legitimate interest vs DPDP legitimate use) | CNS, policies | — | ☐ agree ☐ amend |
| CR-02 | Use of biometrics in proofing: Art 9 GDPR condition, and any state biometric-privacy statutes in deployment jurisdictions | REG proofing | — | ☐ agree ☐ amend |
| CR-03 | Digital consent ages per member state / jurisdiction, and verification method for parental consent | JUR parameters, WF-CNS-002 | — | ☐ agree ☐ amend |
| CR-04 | Which automated decisions are "legal or similarly significant" (GDPR Art 22) or covered ADMT (CCPA regulations) | Risk & trust treatment, DEFER paths | — | ☐ agree ☐ amend |
| CR-05 | Whether trust/fraud data sharing in consortia has a lawful basis and adequate agreements | TRS transfer rules, FRD | — | ☐ agree ☐ amend |
| CR-06 | Transfer mechanisms for each cross-sovereign flow; DPDP restricted-destination list | SOV | — | ☐ agree ☐ amend |
| CR-07 | Retention minima and maxima per data category and jurisdiction (incl. DPDP Rules periods, HIPAA 6-year documentation, financial-records laws) | Retention schedules | — | ☐ agree ☐ amend |
| CR-08 | Breach notifiability criteria and regulator timelines in each jurisdiction | WF-CMP-BREACH | — | ☐ agree ☐ amend |
| CR-09 | Tipping-off restrictions on AML-related explanations | Explanation templates | — | ☐ agree ☐ amend |
| CR-10 | AI disclosure obligations for agent communications | `AI_DISCLOSURE` obligation | — | ☐ agree ☐ amend |
| CR-11 | Workforce monitoring signals (insider risk factors) permitted per jurisdiction | RSK F-INS-01 weight | — | ☐ agree ☐ amend |
| CR-12 | Life-safety code profile for each site | PAC life-safety profiles | — | ☐ agree ☐ amend |

## 20.8.5 AI Risk Management Framework 1.0 (and Generative AI Profile, NIST AI 600-1)

| Regime | Version mapped | Re-verify before relying | Repository status | Counsel |
|---|---|---|---|---|
| GDPR | Regulation (EU) 2016/679 as in force | Member-state derogations (e.g., Art 8 ages); supervisory guidance | — | ☐ agree ☐ amend |
| CCPA/CPRA | Cal. Civ. Code §1798.100 et seq.; CCPA Regulations 11 CCR §7000 et seq. | Effective and compliance dates of the risk-assessment, cybersecurity-audit and ADMT regulations; any later amendments | — | ☐ agree ☐ amend |
| DPDP | Act No. 22 of 2023; DPDP Rules, 2025 | Phase-in dates of the Rules; Board notifications; restricted transfer destinations | — | ☐ agree ☐ amend |
| HIPAA | 45 CFR Parts 160, 164 | Status of any amendments to the Security Rule proposed after this mapping | — | ☐ agree ☐ amend |
| PCI DSS | v4.0.1 (future-dated requirements effective 31 March 2025) | Later versions and SSC FAQs | — | ☐ agree ☐ amend |
| ISO/IEC 27001 | 2022 edition (with Amendment 1:2024) | Successor editions | — | ☐ agree ☐ amend |
| SOC 2 | Trust Services Criteria 2017, points of focus revised 2022 | AICPA updates | — | ☐ agree ☐ amend |
| NIST | SP 800-63-4; SP 800-207; SP 800-53 Rev. 5; CSF 2.0; AI RMF 1.0 and AI 600-1 | Errata and new revisions | — | ☐ agree ☐ amend |
