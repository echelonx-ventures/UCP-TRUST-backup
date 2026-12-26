# SECTION 02 — ONTOLOGY

> The ontology defines what things **are**, independent of how they are stored, transmitted, or implemented. Every object in §06, every event in §18, and every API in §17 MUST be expressible in these terms.

---

## 02.0 Ontological Foundations

### 02.0.1 Upper Ontology

```
Thing (anything that can be referred to)
├── Entity (persists through time, has identity)
│   ├── Principal (can act / be held accountable)
│   └── Resource (can be acted upon)
│       (an Entity can be both: a Device is a Principal when it acts,
│        a Resource when it is configured)
├── Assertion (a claim about something)
│   ├── Claim
│   ├── Credential (signed bundle of claims)
│   ├── Attestation (claim about state/integrity)
│   └── Evidence (record that something happened)
├── Normative Object (defines what ought to happen)
│   ├── Policy, Rule, Contract, Consent, Regulation, Constitution
├── Relation (connects Things)
│   ├── Relationship, Delegation, Membership, Ownership, Custody
├── Occurrence (happens at a time)
│   ├── Event, Session, Request, Decision, Transaction
├── Measure (quantifies something)
│   ├── Trust Score, Risk Score, Assurance Level, Confidence
└── Context (circumstances of an occurrence)
    ├── Jurisdiction, Location, Time, Environment, Device Posture
```

### 02.0.2 Ontological Axioms

| ID | Axiom |
|---|---|
| AX-1 | Every Principal is an Entity; not every Entity is a Principal. |
| AX-2 | An Entity's identity (UID) is distinct from its Identifiers and from its Attributes. |
| AX-3 | Authority is a property of a Relation (grant), not of a Principal in isolation. |
| AX-4 | Permission = Authority instantiated as (action, resource-scope, constraints). |
| AX-5 | Trust is always *of* a subject, *by* an evaluator, *for* a purpose/context, *at* a time. Trust without these four is undefined. |
| AX-6 | Risk is always *of* an occurrence (request/transaction/session), not of an entity in isolation; entity risk is aggregate occurrence risk. |
| AX-7 | Every Assertion has an Issuer (a Principal) and a validity interval. |
| AX-8 | Every Normative Object has an Author, an Approver, a Scope, and a Jurisdiction. |
| AX-9 | A Decision is an Occurrence that binds a Request to an Outcome under a specific version of every Normative Object consulted. |
| AX-10 | Evidence is immutable; Knowledge derived from Evidence is revisable. |

---

## 02.1 Identity

**Definition.** Identity is the set of persistent facts by which a Principal is distinguished from all others within a context, anchored by a UID, and described by Identifiers, Attributes, and Credentials, each with an assurance level.

**Meaning.** Identity answers *"who or what is this?"*. It is **contextual** (a person has one Principal but may present different Personas to different relying parties), **layered** (core identity → personas → profiles → sessions), and **assured** (each fact carries provenance and assurance).

**Concepts.**

| Concept | Definition |
|---|---|
| Principal | The canonical actor entity (UID-anchored). |
| Identifier | A label that resolves to a Principal within a namespace (email, phone, username, national ID, DID, serial, VIN, workload URI, MAC, IMEI). Many-to-one. |
| Attribute | A property of a Principal (name, birth date, role title, firmware version). Has source, assurance, and validity. |
| Persona | A context-specific facet of a Principal (e.g., "Bipin as Seller", "Bipin as Employee"). Has its own attributes, may share authenticators. |
| Profile | A sub-identity within an account context, sharing an account's entitlements (e.g., streaming profile, child profile). Not necessarily a separate Principal. |
| Account | A relationship container between a Principal and a Service Provider, holding entitlements, preferences and billing linkage. |
| Identity Assurance Level (IAL) | Confidence that the claimed identity corresponds to a real entity (proofing strength). |
| Pseudonym | A pairwise or contextual identifier that prevents correlation across relying parties. |

**Relationships.** Principal `has` Identifier (1..*), `has` Attribute (0..*), `presents as` Persona (1..*), `holds` Account (0..*), `owns/controls` Credential (0..*), `participates in` Relationship (0..*).

**Constraints.**
- C-ID-1 An Identifier is unique within its namespace at any instant (temporal uniqueness; recycled phone numbers are modeled as new Identifier instances with non-overlapping validity).
- C-ID-2 Merging Principals is a governed operation producing a Merge Evidence Record; the surviving UID inherits, the merged UID becomes an alias tombstone.
- C-ID-3 Splitting Principals (e.g., discovering a shared account) re-attributes history via evidence links, never by editing evidence.
- C-ID-4 A Persona never has more authority than its Principal.

## 02.2 Trust

**Definition.** Trust is a time-bound, context-specific, multi-dimensional measure of the degree to which an evaluator may rely on a subject's identity, integrity, behaviour, and competence for a stated purpose.

**Meaning.** Trust is a *quantity with provenance*: a vector of dimensional scores, each with confidence and contributing sources, decaying over time absent reinforcement.

**Concepts.** Trust Subject, Trust Evaluator, Trust Purpose, Trust Dimension, Trust Source, Trust Signal, Trust Score, Trust Confidence, Trust Anchor (root trust assumption, e.g., a root CA, a government registry), Trust Framework (governance agreement under which assertions are mutually recognized), Trust Level (discretized band), Trust Transfer (derivation from another subject or evaluator).

**Relationships.** Evaluator `evaluates` Subject `for` Purpose `producing` TrustScore `from` TrustSignals `issued by` TrustSources `anchored in` TrustAnchors `governed by` TrustFramework.

**Constraints.**
- C-TR-1 Trust is non-transitive by default; transfer requires an explicit Transfer Rule with a discount factor < 1.
- C-TR-2 Self-asserted signals contribute with an upper bound (default 0.3 per dimension).
- C-TR-3 Trust MUST decay unless refreshed (§11.6).
- C-TR-4 A Trust Score without confidence is invalid.

## 02.3 Authority

**Definition.** Authority is the recognized right of a Principal to perform, grant, or delegate actions over a scope, derived from a Root of Authority through a chain of grants.

**Meaning.** Authority is the *source* of permissions. Permissions say "may do X"; Authority says "why, and on whose say-so".

**Concepts.**

| Concept | Definition |
|---|---|
| Root of Authority | An entity whose authority is constitutive, not derived: resource owner, sovereign, tenant root, legal guardian by law, platform constitution. |
| Authority Grant | A record conferring authority from grantor to grantee over a scope. |
| Authority Chain | The ordered list of grants from a Root to the current holder. |
| Administrative Authority | Authority to manage (create/modify/grant) rather than to use. |
| Delegated Authority | Authority conferred for acting on behalf of the grantor. |
| Fiduciary Authority | Authority held for the benefit of another (guardian, trustee, executor, power of attorney). |
| Statutory Authority | Authority conferred by law (regulator, law enforcement with warrant). |
| Emergency Authority | Time-boxed authority activated under declared emergency. |
| Authority Ceiling | The maximal authority a scope permits regardless of grants (e.g., service control boundary). |

**Relationships.** Root of Authority `anchors` Authority Chain `composed of` Authority Grants; Grant `conveys` Permission, Role, Mandate or Key `to` Principal `over` Scope; Authority Ceiling `bounds` all grants in its scope; Jurisdiction `confers` Statutory Authority; authority-bearing Relationship `is backed by` Grant; Delegation `is a` Grant between principals.

**Constraints.**
- C-AU-1 (LAW 2) No grant without a chain to a root.
- C-AU-2 (LAW 3) Attenuation at every hop.
- C-AU-3 Revocation of any link invalidates all downstream grants unless re-anchored.
- C-AU-4 Authority Ceilings override any grant.
- C-AU-5 Chain depth is bounded per policy (default max 8).

## 02.4 Permission

**Definition.** A Permission is the atomic statement that a Principal (or class of principals) may perform an Action on a Resource (or resource scope) under Constraints.

**Meaning.** The atomic unit the decision engine evaluates. Roles bundle permissions and grants convey them; on its own a permission grants nothing until a grant attaches it to a subject.

**Formal.** `Permission = ⟨Effect ∈ {allow, deny}, Subject-Selector, Action-Selector, Resource-Selector, Condition, Obligations, Validity⟩`.

**Concepts.** Action (verb from Action Registry, namespaced: `storage:object.read`, `door:unlock`, `vehicle:engine.start`, `agent:tool.invoke`), Action Group, Resource Selector (UID, pattern, attribute predicate, relationship predicate), Condition (expression), Effect.

**Relationships.** Permission `contained in` Role or Permission Set; `conveyed by` Authority Grant; `names` Action (Action Registry) and Resource selector; `conditioned by` Policy expressions; `evaluated into` Decision.

**Constraints.**
- C-PE-1 Explicit deny overrides allow, unless a policy combining algorithm explicitly declares otherwise at the same or higher precedence (§14.6).
- C-PE-2 Wildcards are bounded by the grantor's scope.
- C-PE-3 Actions are registered; unregistered actions are denied.

## 02.5 Role

**Definition.** A Role is a named, governed bundle of Permissions (and optionally Authority) designed to be assigned to Principals as a unit, representing a function or responsibility.

**Meaning.** The unit of administration. Organizations manage access by job function rather than permission by permission, and reviewers certify roles they can understand.

**Concepts.** Business Role, Technical Role, Composite Role, Role Hierarchy (inheritance), Role Assignment (Principal↔Role with scope and validity), Role Constraint (SoD, cardinality, prerequisite), Role Template (parameterized role instantiated per scope), Dynamic Role (membership by attribute predicate).

**Relationships.** Role `bundles` Permissions; `inherits` Roles (DAG); `assigned to` Principal via Role Assignment (a Grant); `constrained by` SoD Rules; `owned by` Principal; `scoped to` Scope Node; `certified in` Certification Campaigns.

**Constraints.**
- C-RO-1 Role inheritance is a DAG; cycles are rejected.
- C-RO-2 SoD constraints are evaluated at assignment time and at decision time.
- C-RO-3 A Role Assignment is a grant and requires an Authority Chain.

## 02.6 Policy

**Definition.** A Policy is a versioned, governed, machine-evaluable normative object that constrains decisions, composed of Rules with a combining algorithm, bound to a scope.

**Meaning.** The rules that decide. Behaviour changes by publishing a new policy version, not by changing code, and every decision can say which versions it used.

**Concepts.** Policy Set, Policy, Rule, Target, Condition, Effect, Obligation, Advice, Combining Algorithm, Policy Scope, Policy Layer (Constitutional, Sovereign, Regulatory, Platform, Tenant, Organizational, Resource, Principal), Policy Version, Policy Binding.

**Relationships.** Policy `contains` Rules; `bound to` Scope Node or Resource; `applies in` Jurisdictions; `implements` Controls; `references` Attributes, Actions, Purposes; `authored and approved by` Principals; `overrides` or `inherits` Policies; `cited by` Decisions.

**Constraints.** Policies are immutable once activated (new versions only); every decision records the policy versions consulted; policy activation requires SoD (LAW 10).

## 02.7 Consent

**Definition.** Consent is a recorded, specific, informed, freely given, unambiguous, and revocable expression by a Data Subject (or their authorized representative) permitting a Processor to process specified data for specified Purposes for a specified duration.

**Meaning.** Permission from the person the data is about. It is one lawful basis among several and the only one the data subject can withdraw at will.

**Concepts.** Data Subject, Controller, Processor, Sub-processor, Purpose (from Purpose Registry), Data Category, Lawful Basis, Consent Receipt, Consent Withdrawal, Granularity, Proxy Consent (guardian/parent), Consent Expiry, Consent Scope (jurisdiction).

**Relationships.** Consent `given by` Data Subject or Fiduciary; `granted to` Controller; `extends to` Processors; `covers` Purposes and Data Categories; `based on` Consent Template version; `governed by` Jurisdictions; `checked by` Decisions; `evidenced by` Evidence and a receipt.

**Constraints.**
- C-CO-1 Consent is purpose-bound; processing for an unconsented purpose is denied unless another Lawful Basis applies.
- C-CO-2 Withdrawal is as easy as grant (same or fewer steps).
- C-CO-3 Consent for minors requires a Fiduciary Authority (guardian) per jurisdiction age thresholds.
- C-CO-4 Consent text version is bound to the Consent record.

## 02.8 Privacy

**Definition.** Privacy is the right of a Data Subject to control the collection, use, disclosure, retention and correlation of information about them, operationalized as constraints on data processing.

**Meaning.** The set of constraints on handling personal data. The platform enforces it through purpose checks, minimization, retention, residency and data subject rights rather than through after-the-fact review.

**Concepts.** Personal Data, Sensitive/Special Category Data, Data Classification, Purpose Limitation, Data Minimization, Retention Policy, Pseudonymization, Anonymization, De-identification, Data Subject Right (access, rectify, erase, restrict, port, object, not be subject to automated decision), Privacy Impact Assessment, Correlation Handle.

**Relationships.** Personal Data `about` Data Subject (Principal); `classified by` Data Classification; `processed for` Purpose `under` Lawful Basis or Consent; `retained per` Retention Schedule; `stored in` Sovereign Domain; Data Subject Rights `act on` Personal Data; Legal Hold `suspends` disposal.

**Constraints.** Every personal data attribute carries classification and purposes; Retention expiry triggers deletion/anonymization workflow; Correlation across relying parties requires consent or pairwise pseudonyms by default.

## 02.9 Compliance

**Definition.** Compliance is the demonstrable state in which the platform's controls satisfy the obligations of applicable Regulations, Standards, and Contracts, evidenced continuously.

**Meaning.** A provable state, not a statement. It is measured continuously by control tests over evidence, so posture can be shown at any moment.

**Concepts.** Regulation, Standard, Framework, Obligation, Control Objective, Control, Control Test, Control Evidence, Finding, Exception (risk acceptance), Attestation of Compliance, Applicability Rule (which regulations apply to which tenant/data/jurisdiction).

**Relationships.** Regulation `issued by` Jurisdiction `imposes` Obligations; Obligation `satisfied by` Controls; Control `implemented by` Policies, Workflows or configuration; `tested by` Control Tests `over` Evidence; Finding `raised against` Control; Exception `accepts risk on` Obligation.

**Constraints.** Every Control maps to ≥1 Obligation; every Obligation in an applicable Regulation maps to ≥1 Control or a signed Exception; Control evidence is generated from Evidence Records, not manual assertions, wherever possible.

## 02.10 Device

**Definition.** A Device is a manufactured, addressable computing entity capable of holding credentials and performing computation or communication, which can act as a Principal and be managed as a Resource.

**Meaning.** Anything with a chip that can hold a key. It acts as a principal when it reports or unlocks, and is managed as a resource when it is configured or updated.

**Concepts.** Device Class, Manufacturer, Model, Hardware Root of Trust, Secure Element, Firmware, Device Identity Certificate (birth certificate), Operational Credential, Device Owner, Device Custodian, Device Posture, Device Attestation, Enrollment, Provisioning, Decommissioning.

**Relationships.** Device `manufactured by` Manufacturer (Organization); `instance of` Device Model; `owned by` and `in custody of` Principals; `accountable to` Accountable Party; `holds` Credentials; `attested by` Attestations; `represents` Thing; `installed at` Portal or `attached to` Vehicle; `twin of` Digital Twin; `child of` Gateway.

**Constraints.** A Device has exactly one Manufacturer Identity (immutable), zero or one current Owner, ≥1 Accountable Party when active; Device birth identity is distinct from operational identity.

## 02.11 Thing

**Definition.** A Thing is any physical or logical object that can be identified and governed but does not necessarily compute (a door, a room, a package, a shipping container, an RFID-tagged asset, a parcel locker slot).

**Meaning.** Things are typically Resources; when instrumented with a Device they gain a *representing device*. A Thing may have a Digital Twin.

**Relationships.** Thing `represented by` Device; `owned by` or `in custody of` Principal; `located in` Site or Zone; `twin of` Digital Twin; `is a` Resource; observed through signed Device telemetry.

**Constraints.** A Thing that cannot hold credentials cannot be a Principal; it acts only via its representing Device.

## 02.12 Agent

**Definition.** An Agent is a Principal that acts *on behalf of* another Principal (the Principal-of-Record) under a Mandate.

**Meaning.** Separates who performs an action from on whose behalf it is performed. Every accountability record keeps both.

**Concepts.** Mandate (scope, purpose, limits), Principal-of-Record, Agency Relationship, Human Agent (assistant, power of attorney), Software Agent, AI Agent, Sub-agent, Agent Chain.

**Relationships.** Agent `acts for` Principal-of-Record `under` Mandate (Delegation); Mandate `conveyed by` Authority Grant; Agent `may spawn` Sub-agents with attenuated Mandates; `accountable to` Deployer; AI Agent `bound to` Model Binding and `holds` Tool Grants.

**Constraints.** An Agent's effective authority = Mandate ∩ Principal-of-Record's authority ∩ policies (LAW 3); every agent action records both the agent and the principal-of-record ("acting-as" and "on-behalf-of").

## 02.13 Machine

**Definition.** A Machine is a non-human Principal executing deterministic or probabilistic logic: workload, service, job, function, pipeline, robot, vehicle, drone, AI model runtime.

**Meaning.** A non-human principal that runs code. Machines authenticate only cryptographically, with short-lived credentials, and always have a human or organization accountable for them.

**Sub-concepts.** Workload (running instance), Service (logical identity of a set of workloads), API Client, Robot, Vehicle, Drone, Autonomous System, Digital Twin.

**Relationships.** Machine `is a` Principal; Workload `instance of` Service; `attested by` Attestation; `holds` workload Credentials; `accountable to` Accountable Party; `member of` Trust Domain; `calls` Services carrying the originating transaction context.

**Constraints.** Machines authenticate with cryptographic credentials only (no shared static passwords); machine credentials are short-lived by default (≤ 24 h, workloads ≤ 1 h recommended).

## 02.14 Relationship

**Definition.** A Relationship is a typed, directed (or bidirectional), time-bounded association between two or more Entities, carrying attributes and possibly authority.

**Meaning.** The graph behind relationship-based access, households, organizational structure and fraud ring detection.

**Concepts.** Relationship Type (registered), Source, Target, Role-in-Relationship, Validity, Strength, Provenance, Verified/Unverified.

**Seed types.** member-of, employee-of, contractor-for, parent-of, guardian-of, spouse-of, household-member, owns, controls, custodian-of, operates, manages, reports-to, delegate-of, agent-for, seller-on, vendor-to, subsidiary-of, located-in, attached-to, paired-with, twin-of, manufactured-by, issued-by, trusts, federates-with.

**Relationships.** Relationship `connects` Entities; `typed by` Relationship Type; `may confer` Authority Grant; `verified by` Evidence; `traversed by` policy path queries; `contributes to` Trust (relationship strength).

**Constraints.** Relationships conferring authority are grants (LAW 2); relationship-based permissions (ReBAC) evaluate only verified relationships unless policy explicitly allows unverified.

## 02.15 Evidence

**Definition.** Evidence is an immutable, attributable, time-stamped record that an Occurrence happened, sufficient to support later verification, audit, dispute, or legal proceeding.

**Meaning.** Proof that survives a dispute. Unlike operational logs it is complete, immutable and attributable.

**Concepts.** Evidence Record, Evidence Chain (hash-linked), Evidence Seal (periodic signed checkpoint/Merkle root), Evidence Class (decision, governance, proofing, physical, telemetry), Chain of Custody, Legal Hold, Evidence Retention.

**Relationships.** Evidence `records` Occurrence (Decision, state change, physical access, agent action); `produced by` actor Principal and producing workload; `about` subjects; `chained in` Segment `sealed by` Seal; `held under` Legal Hold; `cited by` Control Tests, Audits and Investigations.

**Constraints.** LAW 5. Evidence MAY contain references to personal data rather than the data itself to allow erasure without breaking the chain (crypto-shredding of referenced payloads).

## 02.16 Attestation

**Definition.** An Attestation is a signed assertion by an Attester about the state, integrity, configuration, provenance, or properties of a Target, verifiable against reference values.

**Meaning.** How a verifier learns the state of something it cannot inspect directly, such as a device's firmware or an agent's model.

**Concepts.** Attester, Verifier, Relying Party, Endorsement (from manufacturer), Reference Value, Attestation Result, Freshness (nonce/time), Platform Attestation, Software Supply-chain Attestation, Location Attestation, Human Presence Attestation, Model Attestation (AI model provenance).

**Relationships.** Attestation `made by` Attester (Device, Workload, Agent runtime) `about` Target; `endorsed by` Manufacturer or Publisher; `appraised by` Verifier `against` Reference Values `producing` Attestation Result; Result `feeds` Trust and `gates` Device and Agent state transitions.

**Constraints.** Attestations must be fresh per policy; an Attestation Result (verifier's appraisal) is distinct from raw Evidence (attester's claims).

## 02.17 Credential

**Definition.** A Credential is an artifact that binds claims or authentication capability to a subject and can be presented to prove possession, identity, or entitlement.

**Meaning.** What is presented. Credentials carry claims and authentication capability from issuers to the relying parties that check them.

**Classes.** Authenticators (password, passkey, OTP seed, biometric template reference, hardware token), Identity Documents (passport, license), Public-key certificates, Verifiable Credentials, Tokens (access, refresh, ID), API Keys, Digital Keys (physical access), Device Certificates, Workload Credentials, Agent Credentials.

**Relationships.** Credential `issued by` Issuer `to` Subject; `held by` Holder (bound key or device); `contains` Claims about Attributes; `status in` Status Registry; `verified by` Relying Party; `anchored in` Trust Anchor; `conveys` Authority when it is a Mandate or Digital Key.

**Constraints.** Every credential has issuer, subject, validity, status mechanism (revocation), algorithm tags; secrets are never stored in plaintext; credentials are bound to holder (proof-of-possession) wherever the format allows.

## 02.18 Session

**Definition.** A Session is a bounded period of authenticated interaction between a Principal and a Relying Party, carrying an authentication context that may be continuously re-evaluated.

**Meaning.** A continuing authenticated context, so each request does not repeat authentication. It is re-evaluated whenever trust or risk changes.

**Concepts.** Authentication Context (methods, AAL, time), Session Binding (device/key binding), Session Risk, Step-up, Session Federation (SSO), Child Sessions, Session Revocation, Continuous Access Evaluation.

**Relationships.** Session `of` Principal (optionally Persona or Profile, with acting Agent); `established by` Authentication Transaction; `bound to` Device or key; `child of` parent Session; `carries` Risk level and Trust snapshot; `source of` Decision Requests.

**Constraints.** Sessions are bound to a key or device where possible; session lifetime ≤ policy; risk change can revoke or step-up mid-session.

## 02.19 Risk

**Definition.** Risk is the estimated probability and impact of an adverse outcome (fraud, breach, misuse, harm, non-compliance) associated with an Occurrence.

**Meaning.** A per-occurrence estimate that decides whether an action proceeds, needs step-up, goes to review, or is denied.

**Formal.** `Risk = P(adverse | signals) × Impact(action, resource, context)`, discretized into Risk Levels.

**Concepts.** Risk Factor, Risk Signal, Risk Model, Risk Score, Risk Level, Risk Appetite, Risk Threshold, Risk Treatment (accept, mitigate, transfer, avoid), Residual Risk.

**Relationships.** Risk Assessment `of` Occurrence (Request, Authentication, Session, Transaction, Mission, Agent action); `computed from` Risk Factors `using` Risk Model version; `reduced by` Trust; `mapped to` Treatment `per` Risk Appetite; `consumed by` Decision.

**Constraints.**
- C-RI-1 Risk is computed per occurrence; entity risk is only an aggregate of occurrence risk.
- C-RI-2 Hard indicators set likelihood to 1 and cannot be offset by trust.
- C-RI-3 Every assessment records model version and per-factor contributions.
- C-RI-4 Tenant thresholds and weights stay within bounds approved by the Trust & Risk Board.

## 02.20 Fraud

**Definition.** Fraud is intentional deception for unauthorized gain or to cause loss, manifested as patterns such as account takeover, synthetic identity, first-party fraud, promotion abuse, credential stuffing, social engineering, device spoofing, agent impersonation.

**Meaning.** The adversarial subset of risk. Confirmed fraud outcomes are the labels that calibrate risk models and trust source reliability.

**Concepts.** Fraud Typology, Fraud Signal, Fraud Case, Fraud Ring (graph cluster), Fraud Label (confirmed/false positive), Chargeback/Dispute, Fraud Consortium (shared signals under trust framework).

**Relationships.** Fraud Signal `raised about` Principals and Devices; Alerts `grouped into` Case; Case `produces` Fraud Label; Ring `is a cluster in` the Relationship graph; confirmed Fraud `revokes` Trust and `suspends` Principal.

**Constraints.** Fraud labels feed model training only under governed label pipelines; fraud data sharing requires a Lawful Basis and Trust Framework.

## 02.21 Decision

**Definition.** A Decision is the determination, by a Decision Point, of the outcome of a Request, consisting of an Effect, Obligations, Constraints, an Explanation, and Evidence.

**Meaning.** The platform's core output. Every access in every domain, digital or physical, becomes one decision with one evidence record.

**Outcomes.** PERMIT, DENY, CHALLENGE (step-up), PERMIT_WITH_OBLIGATIONS, DEFER (human review / async), NOT_APPLICABLE, INDETERMINATE (error — treated per fail-safe profile).

**Relationships.** Decision `answers` Request `about` Subject chain, Action and Resource `in` Context; `cites` Policy versions; `uses` Trust Score and Risk Assessment; `imposes` Obligations and Constraints; `enforced by` PEP; `recorded as` Evidence.

**Constraints.**
- C-DE-1 Same inputs and same versions produce the same outcome (P-17).
- C-DE-2 With no applicable permit the outcome is DENY, except constitutional mandatory permits.
- C-DE-3 INDETERMINATE resolves through the PEP's declared fail-safe profile.
- C-DE-4 An obligation the PEP cannot fulfil converts the outcome to DENY.
- C-DE-5 Every decision produces an evidence record.

## 02.22 Contract

**Definition.** A Contract is a normative agreement between Principals defining rights, obligations, SLAs, liabilities, and terms, which may be partially machine-enforceable.

**Meaning.** The agreement rights come from. Contracts are a source of entitlements, of delegated authority (for example leases), and of liability allocation.

**Concepts.** Parties, Terms, Clauses (machine-evaluable or natural-language), Obligations, Entitlements derived from contract, Term/Renewal, Termination, Liability, Governing Law (Jurisdiction), Signature, Smart Clause.

**Relationships.** Contract `between` Parties (Principals); `governed by` Jurisdiction; `signed by` Signatories whose authority is verified through Authority Grants; `derives` Entitlements; `allocates` Liability (including for Agents); `delegates` authority over resources (for example a lease over floors).

**Constraints.** Entitlements derived from a contract are revoked/adjusted on contract state change; governing law binds to a Jurisdiction object.

## 02.23 Jurisdiction

**Definition.** A Jurisdiction is a legal or regulatory domain with authority to impose rules on Principals, data, and activities within its scope, determined by geography, citizenship, residency, establishment, or other nexus.

**Meaning.** Which laws apply. The answer is always a set, because a person, their data and the resource may each fall under different jurisdictions.

**Concepts.** Jurisdiction Type (supranational, national, sub-national, municipal, sectoral regulator, contractual, extraterritorial, orbital/planetary future), Nexus Rule, Applicable Law Resolution, Conflict of Laws, Age of Majority, Data Residency Rule.

**Relationships.** Jurisdiction `contains` sub-Jurisdictions; `issues` Regulations; `sets` parameters (ages, deadlines, retention); `confers` Statutory Authority; `applies to` Principals, Data and Resources via Nexus Rules; `grouped into` Sovereign Domains.

**Constraints.** Multiple jurisdictions may apply concurrently; the resolution produces a set, never a single forced choice; conflicts are surfaced to policy as explicit conflict objects.

## 02.24 Sovereignty

**Definition.** Sovereignty is supreme authority over a domain (territory, data, infrastructure, identity namespace), determining who may control, access, and compel disclosure.

**Meaning.** Who has the final say over data, operations and keys. It determines where data may live, who may operate the systems, and who controls decryption.

**Concepts.** Sovereign Domain (a deployment/data boundary aligned to one or more jurisdictions), Data Sovereignty, Operational Sovereignty (who operates), Key Sovereignty (who controls keys), Identity Sovereignty (self-sovereign identity — the subject controls their identifiers), Sovereign Root of Authority.

**Relationships.** Sovereign Domain `aligned to` Jurisdictions; `contains` deployment cells; `controls` Key Domain; `restricts` data placement and transfers via Transfer Mechanisms; `defines` operator eligibility; Sovereign Root of Authority `anchors` authority inside it.

**Constraints.** LAW 8; key sovereignty: keys protecting sovereign data are controlled within the domain; cross-sovereign trust only via Trust Framework agreements.

---

## 02.25 Ontology Relationship Matrix (summary)

| From \ To | Principal | Resource | Credential | Policy | Consent | Evidence | Jurisdiction |
|---|---|---|---|---|---|---|---|
| **Principal** | relationship, delegation | owns, controls, accesses | holds | authors, approves | gives, receives | generates | subject-to |
| **Resource** | — | contains, part-of | protected-by | governed-by | covered-by | referenced-by | located-in |
| **Credential** | issued-to, issued-by | — | derived-from | issued-under | — | proven-by | recognized-in |
| **Policy** | applies-to | applies-to | requires | overrides, inherits | references | cited-by | enforces |
| **Consent** | given-by | covers | — | constrains | supersedes | evidenced-by | governed-by |
| **Decision** | about | about | consumed | cited | checked | produces | evaluated-in |

## 02.26 Extension Rule

New ontology concepts MUST declare: parent concept, definition, meaning, relationships to ≥1 existing concept, constraints, and a mapping test showing at least three real-world use cases. Concepts that duplicate existing ones under a different name are rejected.
