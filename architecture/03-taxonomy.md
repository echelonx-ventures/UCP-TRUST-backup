# SECTION 03 — TAXONOMY

> Taxonomies classify. Every leaf below is a seed value in a governed registry (`Enum<Registry>`). Codes are stable; labels are localized. New leaves are added by registry stewardship (§09), never by code change.

Code format: `<DOMAIN>.<L1>.<L2>.<L3>` — stable, uppercase, dot-separated.

---

## 03.1 Principal Taxonomy (`PRN`)

```
PRN  Principal
├── PRN.HUM  Human
│   ├── PRN.HUM.IND   Individual (natural person)
│   │   ├── .ADULT, .MINOR, .DEPENDENT, .DECEASED (estate-managed)
│   ├── PRN.HUM.WRK   Workforce
│   │   ├── .EMPLOYEE, .CONTRACTOR, .TEMP, .INTERN, .VOLUNTEER, .BOARD
│   ├── PRN.HUM.CUS   Customer
│   │   ├── .CONSUMER, .MEMBER (subscription/prime), .GUEST, .PROSPECT
│   ├── PRN.HUM.PRT   Partner-side Human
│   │   ├── .SELLER_USER, .VENDOR_USER, .RESELLER_USER, .SUPPLIER_USER
│   ├── PRN.HUM.CIT   Citizen / Resident
│   ├── PRN.HUM.PAT   Patient
│   ├── PRN.HUM.STU   Student / Learner
│   ├── PRN.HUM.CLN   Clinician / Licensed Professional
│   ├── PRN.HUM.VIS   Visitor
│   └── PRN.HUM.OFF   Official (law enforcement, regulator, auditor)
├── PRN.ORG  Organization (legal or de-facto)
│   ├── .CORP, .SMB, .SOLE_PROP, .NONPROFIT, .GOV_AGENCY, .MILITARY_UNIT,
│   ├── .EDU_INSTITUTION, .HEALTH_PROVIDER, .FIN_INSTITUTION, .INSURER, .CARRIER,
│   ├── .TRUST_ESTATE, .PARTNERSHIP, .COOPERATIVE, .DAO (decentralized org)
│   └── PRN.ORG.UNIT  Organizational Unit (division, department, team, cost center)
├── PRN.GRP  Group (collective without legal personality)
│   ├── .HOUSEHOLD, .FAMILY, .TEAM, .PROJECT, .COMMUNITY, .STATIC, .DYNAMIC
├── PRN.DEV  Device
│   ├── .ENDPOINT (laptop, desktop, phone, tablet), .WEARABLE, .IOT_SENSOR,
│   ├── .IOT_ACTUATOR, .GATEWAY, .CONTROLLER (PLC/door controller), .LOCK,
│   ├── .READER (card/biometric/NFC), .CAMERA, .KIOSK, .POS, .MEDICAL_DEVICE,
│   ├── .NETWORK_DEVICE, .HSM_SE (secure hardware), .SMART_HOME, .TV_STREAMING
├── PRN.MCH  Machine / Workload
│   ├── .SERVICE, .WORKLOAD, .FUNCTION, .JOB, .PIPELINE, .CONTAINER,
│   ├── .VM, .DATABASE_IDENTITY, .API_CLIENT, .INTEGRATION, .BOT_RPA
├── PRN.AUT  Autonomous Physical System
│   ├── PRN.AUT.VEH   Vehicle (.PASSENGER, .COMMERCIAL, .FLEET, .AUTONOMOUS, .EV_CHARGER_SESSION)
│   ├── PRN.AUT.ROB   Robot (.INDUSTRIAL, .SERVICE, .DELIVERY, .HUMANOID, .SURGICAL, .COBOT)
│   ├── PRN.AUT.DRN   Drone (.RECREATIONAL, .COMMERCIAL, .DELIVERY, .INSPECTION, .PUBLIC_SAFETY, .DEFENSE)
│   └── PRN.AUT.VES   Vessel / Spacecraft (future)
├── PRN.AGT  Agent
│   ├── PRN.AGT.HUM   Human Agent (assistant, PoA holder, broker)
│   ├── PRN.AGT.SFT   Deterministic Software Agent
│   ├── PRN.AGT.AI    AI Agent
│   │   ├── .ASSISTANT (user-delegated), .AUTONOMOUS (goal-directed),
│   │   ├── .ORCHESTRATOR (manages sub-agents), .SUB_AGENT, .TOOL_AGENT,
│   │   ├── .ENTERPRISE_AGENT (org-owned), .MARKETPLACE_AGENT (third-party)
│   └── PRN.AGT.MULTI Multi-agent System (collective identity)
├── PRN.TWN  Digital Twin
│   ├── .ASSET_TWIN, .PERSON_TWIN (consent-gated), .PROCESS_TWIN, .SITE_TWIN
├── PRN.SYS  Platform System Principal (internal, constitutional)
└── PRN.ANO  Anonymous / Pseudonymous Principal
```

## 03.2 Resource Taxonomy (`RES`)

```
RES  Resource
├── RES.DIG  Digital
│   ├── .DATA (record, document, object, dataset, stream, table, field)
│   ├── .COMPUTE (VM, container, function, cluster)
│   ├── .NETWORK (segment, endpoint, port, route)
│   ├── .APPLICATION (app, API, endpoint, feature, UI element)
│   ├── .FINANCIAL (account, card, wallet, payment instrument, ledger)
│   ├── .CONTENT (title, catalog, playlist, profile content)
│   ├── .COMMERCE (listing, order, inventory, storefront, catalog)
│   ├── .HEALTH_RECORD, .EDU_RECORD, .GOV_RECORD
│   ├── .SECRET, .KEY, .CERTIFICATE
│   ├── .MODEL (AI model, prompt, tool, knowledge base)
│   └── .IDENTITY_OBJECT (the platform's own objects — meta-resources)
├── RES.PHY  Physical
│   ├── .SITE (campus, building, floor, zone, room, area, cage, rack)
│   ├── .ENTRY (door, gate, turnstile, elevator, barrier, locker, safe, cabinet)
│   ├── .VEHICLE_FUNCTION (door, trunk, ignition, drive, charge port, settings)
│   ├── .AIRSPACE (cell, corridor, geofence, altitude band)
│   ├── .EQUIPMENT (machine, tool, robot cell, production line)
│   └── .ASSET (inventory item, container, parcel)
└── RES.LOG  Logical / Abstract
    ├── .TENANT, .ORG_SCOPE, .ACCOUNT, .PROJECT, .ENVIRONMENT, .WORKSPACE
    └── .CAPABILITY (feature entitlement, plan tier)
```

## 03.3 Identifier Taxonomy (`IDF`)

```
IDF
├── IDF.CONTACT     .EMAIL, .PHONE, .POSTAL
├── IDF.LOCAL       .USERNAME, .EMPLOYEE_NO, .CUSTOMER_NO, .MEMBER_NO
├── IDF.GOV         .NATIONAL_ID, .PASSPORT, .DRIVER_LICENSE, .TAX_ID, .SOCIAL_SECURITY, .RESIDENCE_PERMIT
├── IDF.ORG         .LEGAL_ENTITY_ID, .REGISTRATION_NO, .VAT_ID, .DUNS_LIKE, .GLOBAL_LEI_LIKE
├── IDF.FED         .FEDERATED_SUBJECT (issuer+subject), .SOCIAL_SUBJECT
├── IDF.DEC         .DID, .WALLET_ADDRESS
├── IDF.DEVICE      .SERIAL, .IMEI, .MAC, .HW_UUID, .EK_PUBLIC_HASH, .VIN, .DRONE_REMOTE_ID
├── IDF.WORKLOAD    .WORKLOAD_URI, .SERVICE_ACCOUNT, .CLIENT_ID
├── IDF.AGENT       .AGENT_URI, .MODEL_FINGERPRINT_BINDING
└── IDF.PAIRWISE    .PAIRWISE_PSEUDONYM, .PPID
```

## 03.4 Credential Taxonomy (`CRD`)

```
CRD
├── CRD.KNW  Knowledge     .PASSWORD, .PIN, .PASSPHRASE, .SECURITY_QA (deprecated-tier)
├── CRD.POS  Possession
│   ├── .PASSKEY_SYNCED, .PASSKEY_DEVICE_BOUND, .HW_SECURITY_KEY, .SMART_CARD,
│   ├── .TOTP_SEED, .HOTP_SEED, .PUSH_AUTHENTICATOR, .SMS_OTP (restricted-tier),
│   ├── .EMAIL_MAGIC_LINK, .MOBILE_SE_KEY
├── CRD.INH  Inherence     .FACE, .FINGERPRINT, .IRIS, .VOICE, .PALM_VEIN, .BEHAVIORAL
├── CRD.CRT  Certificates  .USER_CERT, .DEVICE_BIRTH_CERT, .DEVICE_OPERATIONAL_CERT, .WORKLOAD_CERT, .CODE_SIGNING, .CA
├── CRD.TOK  Tokens        .ACCESS_TOKEN, .REFRESH_TOKEN, .ID_TOKEN, .TRANSACTION_TOKEN, .CAPABILITY_TOKEN, .API_KEY (restricted-tier)
├── CRD.VC   Verifiable    .IDENTITY_VC, .AGE_VC, .EMPLOYMENT_VC, .EDUCATION_VC, .LICENSE_VC, .MEMBERSHIP_VC, .DEVICE_VC, .AGENT_MANDATE_VC
├── CRD.DOC  Documents     .PASSPORT, .ID_CARD, .DRIVER_LICENSE, .UTILITY_BILL, .CORPORATE_REGISTRY_EXTRACT
├── CRD.KEY  Digital Keys  .DOOR_KEY, .VEHICLE_KEY, .LOCKER_KEY, .EQUIPMENT_KEY, .SHAREABLE_GUEST_KEY
└── CRD.AGT  Agent Creds   .AGENT_IDENTITY_CERT, .MANDATE_TOKEN, .TOOL_GRANT
```

Credential assurance tiers: `RESTRICTED` (permitted only with compensating controls), `STANDARD`, `PHISHING_RESISTANT`, `HARDWARE_BOUND`, `HARDWARE_BOUND_ATTESTED`.

## 03.5 Authentication Taxonomy (`ATH`)

```
ATH
├── ATH.FACTOR       KNOWLEDGE | POSSESSION | INHERENCE | LOCATION | BEHAVIOR | CONTEXT
├── ATH.METHOD       PASSWORD | PASSKEY | OTP | PUSH | BIOMETRIC | CERT | FEDERATED | VC_PRESENTATION | MAGIC_LINK | DEVICE_ATTESTATION | MUTUAL_CRYPTO
├── ATH.FLOW         INTERACTIVE | DECOUPLED (out-of-band) | DEVICE_CODE | MACHINE_TO_MACHINE | TOKEN_EXCHANGE | OFFLINE_PROXIMITY
├── ATH.AAL          AAL1 | AAL2 | AAL3 (authenticator assurance; jurisdiction profiles map local schemes)
└── ATH.CONTINUITY   ONE_TIME | SESSION | CONTINUOUS | TRANSACTION_SIGNING
```

## 03.6 Assurance Taxonomy (`ASR`)

```
ASR
├── ASR.IAL  IAL0 (self-asserted) | IAL1 | IAL2 | IAL3 (in-person/supervised)
├── ASR.AAL  AAL1 | AAL2 | AAL3
├── ASR.FAL  FAL1 | FAL2 | FAL3 (federation assurance)
├── ASR.DAL  DAL0..DAL4 (device assurance: unknown → attested hardware root)
├── ASR.WAL  WAL0..WAL3 (workload assurance: static secret → attested runtime)
└── ASR.GAL  GAL0..GAL4 (agent assurance: unregistered → certified + attested model + bounded autonomy)
```

## 03.7 Authorization Model Taxonomy (`AZM`)

```
AZM
├── AZM.ACL     Access Control List
├── AZM.RBAC    Role-based (flat, hierarchical, constrained)
├── AZM.ABAC    Attribute-based
├── AZM.ReBAC   Relationship-based
├── AZM.PBAC    Policy-based (umbrella)
├── AZM.CAP     Capability-based (bearer/holder-bound capabilities)
├── AZM.RISK    Risk-adaptive
├── AZM.PURP    Purpose-based (privacy)
├── AZM.CTX     Context/time/location-based
└── AZM.CONTRACT Contract-derived entitlements
```

The platform evaluates all models through one Decision Model (§13); each is a policy idiom, not a separate engine.

## 03.8 Action Taxonomy (`ACT`)

```
ACT
├── ACT.READ        .VIEW, .LIST, .SEARCH, .EXPORT, .DOWNLOAD, .STREAM
├── ACT.WRITE       .CREATE, .UPDATE, .DELETE, .UPLOAD, .IMPORT
├── ACT.EXECUTE     .INVOKE, .RUN, .DEPLOY, .START, .STOP
├── ACT.ADMIN       .GRANT, .REVOKE, .DELEGATE, .CONFIGURE, .ASSIGN_ROLE, .APPROVE
├── ACT.FINANCIAL   .PAY, .TRANSFER, .REFUND, .WITHDRAW, .TRADE, .SIGN
├── ACT.PHYSICAL    .UNLOCK, .LOCK, .OPEN, .ENTER, .EXIT, .ARM, .DISARM, .HOLD_OPEN
├── ACT.MOBILITY    .START_ENGINE, .DRIVE, .UNLOCK_VEHICLE, .OPEN_TRUNK, .CHARGE, .SHARE_KEY, .LIMIT_SPEED
├── ACT.AUTONOMY    .MISSION_START, .TAKEOFF, .LAND, .ENTER_AIRSPACE, .MANIPULATE, .OPERATE_NEAR_HUMANS, .RETURN_HOME
├── ACT.AGENT       .TOOL_INVOKE, .SPAWN_SUBAGENT, .SPEND, .COMMUNICATE_EXTERNAL, .ACCESS_MEMORY, .SIGN_ON_BEHALF
├── ACT.PRIVACY     .PROCESS, .SHARE, .PROFILE, .CORRELATE, .TRANSFER_CROSS_BORDER
└── ACT.GOVERN      .CERTIFY, .ATTEST, .AUDIT, .INVESTIGATE, .LEGAL_HOLD, .BREAK_GLASS
```

Action naming in policies: `<namespace>:<resource-type>.<verb>` e.g., `bank:account.transfer`, `bldg:door.unlock`, `fleet:vehicle.engine_start`.

## 03.9 Trust Taxonomy (`TRS`)

```
TRS
├── TRS.DIM  Dimensions
│   ├── .IDENTITY_ASSURANCE, .AUTHENTICATION_STRENGTH, .DEVICE_INTEGRITY,
│   ├── .BEHAVIORAL_CONSISTENCY, .REPUTATION, .COMPLIANCE_STANDING,
│   ├── .RELATIONSHIP_STRENGTH, .HISTORICAL_RELIABILITY, .COMPETENCE (agents/robots),
│   ├── .PROVENANCE (supply chain/model), .FINANCIAL_STANDING, .SOCIAL_VOUCHING
├── TRS.SRC  Sources
│   ├── .PROOFING, .AUTHENTICATION, .ATTESTATION, .BEHAVIOR_ANALYTICS, .FRAUD_ENGINE,
│   ├── .EXTERNAL_REGISTRY (government, corporate registry), .CREDENTIAL_ISSUER,
│   ├── .CONSORTIUM, .PEER_REVIEW, .TRANSACTION_HISTORY, .CERTIFICATION_BODY, .SELF_ASSERTION
├── TRS.LVL  Levels  T0 UNTRUSTED | T1 MINIMAL | T2 LOW | T3 MODERATE | T4 HIGH | T5 VERY_HIGH
└── TRS.FWK  Frameworks  .FEDERATION, .ECOSYSTEM, .SECTORAL, .NATIONAL_EID, .CROSS_BORDER, .CONSORTIUM
```

## 03.10 Risk Taxonomy (`RSK`)

```
RSK
├── RSK.CAT
│   ├── .ACCOUNT_TAKEOVER, .SYNTHETIC_IDENTITY, .CREDENTIAL_STUFFING, .SESSION_HIJACK,
│   ├── .INSIDER, .PRIVILEGE_ABUSE, .DATA_EXFILTRATION, .PAYMENT_FRAUD, .PROMO_ABUSE,
│   ├── .ACCOUNT_SHARING, .MONEY_LAUNDERING, .SANCTIONS, .DEVICE_COMPROMISE,
│   ├── .PHYSICAL_INTRUSION, .TAILGATING, .AGENT_GOAL_DRIFT, .PROMPT_INJECTION,
│   ├── .AUTONOMY_SAFETY, .COMPLIANCE_BREACH, .PRIVACY_VIOLATION
├── RSK.LVL   R0 NEGLIGIBLE | R1 LOW | R2 MEDIUM | R3 HIGH | R4 CRITICAL
└── RSK.TRT   ACCEPT | MITIGATE (step-up, obligations) | TRANSFER | AVOID (deny) | ESCALATE
```

## 03.11 Policy Taxonomy (`POL`)

```
POL
├── POL.LAYER   CONSTITUTIONAL > SOVEREIGN > REGULATORY > PLATFORM > FRAMEWORK > TENANT > ORG_UNIT > RESOURCE > PRINCIPAL(preference)
├── POL.KIND    ACCESS | AUTHENTICATION | SESSION | PASSWORD | CONSENT | RETENTION | RESIDENCY |
│               DELEGATION | SOD | PROVISIONING | DEVICE_POSTURE | PHYSICAL | EMERGENCY |
│               AGENT_AUTONOMY | RISK_RESPONSE | TRUST_REQUIREMENT | KEY_MANAGEMENT | LIFECYCLE
├── POL.EFFECT  ALLOW | DENY | CHALLENGE | OBLIGATE | ADVISE | DEFER
└── POL.MODE    ENFORCE | MONITOR (shadow) | SIMULATE | DISABLED
```

## 03.12 Consent & Privacy Taxonomy (`PRV`)

```
PRV
├── PRV.PURPOSE  .SERVICE_DELIVERY, .SECURITY_FRAUD, .LEGAL_COMPLIANCE, .ANALYTICS, .PERSONALIZATION,
│                .MARKETING, .RESEARCH, .AI_TRAINING, .THIRD_PARTY_SHARING, .CROSS_BORDER_TRANSFER, .EMPLOYMENT_ADMIN
├── PRV.BASIS    .CONSENT, .CONTRACT, .LEGAL_OBLIGATION, .VITAL_INTEREST, .PUBLIC_TASK, .LEGITIMATE_INTEREST, .JURISDICTION_SPECIFIC
├── PRV.CLASS    PUBLIC | INTERNAL | CONFIDENTIAL | PERSONAL | SENSITIVE_PERSONAL | SPECIAL_CATEGORY | REGULATED (PHI, PCI, CJI) | SECRET
├── PRV.RIGHT    ACCESS | RECTIFY | ERASE | RESTRICT | PORT | OBJECT | OPT_OUT_SALE | NO_AUTOMATED_DECISION | APPEAL | NOMINATE (post-mortem)
└── PRV.TECH     PSEUDONYMIZE | TOKENIZE | ENCRYPT | AGGREGATE | DIFFERENTIAL_PRIVACY | SELECTIVE_DISCLOSURE | ZERO_KNOWLEDGE_PREDICATE
```

## 03.13 Jurisdiction Taxonomy (`JUR`)

```
JUR
├── JUR.TYPE   SUPRANATIONAL | NATIONAL | SUBNATIONAL | MUNICIPAL | SECTORAL_REGULATOR | CONTRACTUAL | EXTRATERRITORIAL | ORBITAL | PLANETARY | VIRTUAL_ECOSYSTEM
├── JUR.NEXUS  TERRITORY | CITIZENSHIP | RESIDENCY | ESTABLISHMENT | TARGETING (offering services to) | DATA_LOCATION | REGISTRATION (vehicle/drone/vessel) | CONTRACT_CHOICE
└── JUR.CODE   Registry of jurisdiction codes (country/subdivision codes, regulator codes, future planetary codes e.g. "SOL.MARS.<settlement>")
```

## 03.14 Device Taxonomy (`DEV`)

```
DEV
├── DEV.CLASS        (see PRN.DEV)
├── DEV.CAPABILITY   .SECURE_ELEMENT, .HW_ROOT_OF_TRUST, .TEE, .BIOMETRIC_SENSOR, .NFC, .BLE, .UWB, .CELLULAR, .GNSS, .CAMERA, .OFFLINE_DECISION
├── DEV.CONSTRAINT   .CONSTRAINED (≤ 100 KB RAM), .LOW_POWER, .INTERMITTENT, .UNATTENDED, .SAFETY_CRITICAL
├── DEV.OWNERSHIP    CORPORATE_OWNED | PERSONALLY_OWNED (BYOD) | LEASED | SHARED | PUBLIC
└── DEV.POSTURE      COMPLIANT | NON_COMPLIANT | UNKNOWN | QUARANTINED | COMPROMISED
```

## 03.15 Agent Taxonomy (`AGT`)

```
AGT
├── AGT.AUTONOMY  L0 TOOL (no initiative) | L1 SUGGEST (human executes) | L2 ACT_WITH_APPROVAL | L3 ACT_WITHIN_BOUNDS (notify) | L4 ACT_AUTONOMOUS (audit after) | L5 SELF_DIRECTED (prohibited by default)
├── AGT.ORIGIN    FIRST_PARTY | TENANT_BUILT | THIRD_PARTY_MARKETPLACE | PERSONAL (user-brought)
├── AGT.MODALITY  TEXT | VOICE | VISION | COMPUTER_USE | PHYSICAL_EMBODIED | MULTI_AGENT
└── AGT.LIABILITY OPERATOR_LIABLE | DEPLOYER_LIABLE | PRINCIPAL_LIABLE | SHARED | INSURED
```

## 03.16 Evidence Taxonomy (`EVD`)

```
EVD
├── .DECISION, .AUTHENTICATION, .PROOFING, .GOVERNANCE, .ADMIN_CHANGE, .CONSENT, .PHYSICAL_ACCESS,
├── .DEVICE_ATTESTATION, .AGENT_ACTION, .BREAK_GLASS, .FORENSIC_CAPTURE, .COMPLIANCE_TEST, .SEAL
```

## 03.17 Relationship Taxonomy (`REL`)

```
REL
├── REL.ORG       MEMBER_OF, EMPLOYEE_OF, CONTRACTOR_FOR, REPORTS_TO, MANAGES, SUBSIDIARY_OF, PARTNER_OF, SELLER_ON, VENDOR_TO, SUPPLIER_TO
├── REL.FAMILY    PARENT_OF, GUARDIAN_OF, SPOUSE_OF, DEPENDENT_OF, HOUSEHOLD_MEMBER, HOUSEHOLD_HEAD
├── REL.LEGAL     POA_HOLDER_FOR, EXECUTOR_OF, TRUSTEE_OF, BENEFICIARY_OF, NOMINEE_OF, LEGAL_REP_OF
├── REL.ASSET     OWNS, CONTROLS, CUSTODIAN_OF, OPERATES, LEASES, MANUFACTURED_BY, MAINTAINS, LOCATED_IN, ATTACHED_TO, PAIRED_WITH, TWIN_OF
├── REL.AGENCY    AGENT_FOR, DELEGATE_OF, ORCHESTRATES, SUB_AGENT_OF, ACTS_ON_BEHALF_OF
├── REL.TRUST     TRUSTS, VOUCHES_FOR, FEDERATES_WITH, ISSUED_BY, ENDORSED_BY, CERTIFIED_BY
└── REL.SOCIAL    FRIEND_OF, FOLLOWS, BLOCKED (negative relationship)
```

## 03.18 Event Taxonomy (`EVT`)

```
EVT.<domain>.<object>.<past-tense-verb>
domains: identity, registration, authn, authz, authority, entitlement, trust, relationship, policy,
governance, compliance, consent, privacy, jurisdiction, device, iot, physical, key, vehicle, robot,
drone, agent, machine, evidence, attestation, fraud, risk, audit, forensics, contract, continuity, platform
```

## 03.19 Industry Profile Taxonomy (`IND`)

```
IND
├── .CLOUD_PROVIDER (account hierarchies, resource policies, service boundaries)
├── .ECOMMERCE (customer/seller/vendor/membership ecosystems)
├── .MEDIA_STREAMING (household, profiles, device limits, concurrent streams)
├── .BANKING, .INSURANCE, .CAPITAL_MARKETS, .PAYMENTS
├── .TELECOM (subscriber identity, SIM/eSIM binding, number porting)
├── .HEALTHCARE (patient, clinician, consent directives, break-glass clinical)
├── .GOVERNMENT (citizen eID, benefits, multi-agency)
├── .DEFENSE (clearances, need-to-know, compartments, cross-domain)
├── .EDUCATION (student, guardian, faculty, minors)
├── .SAAS_B2B, .B2C_PLATFORM, .B2G
├── .REAL_ESTATE_FACILITIES, .MANUFACTURING, .LOGISTICS, .MOBILITY, .ENERGY_UTILITIES, .AVIATION_UAS
```

Industry Profiles are pre-composed bundles of Principal Types, Relationship Types, Policies, Trust Frameworks, Compliance Applicability Rules and Workflows (§05.40).

## 03.20 Lifecycle State Classes (`LCS`)

Common state vocabulary reused by §07: `DRAFT, PENDING, PROPOSED, ACTIVE, SUSPENDED, LOCKED, EXPIRED, REVOKED, RETIRED, ARCHIVED, DELETED (tombstone), PURGED`.
