# Questions that need a legal determination

CR-01 to CR-12 come from the architecture's counsel review register (§20.12); CR-13 onwards arise from decisions made while implementing.

| ID | Question | Affects | Decision |
|---|---|---|---|
| CR-01 | Lawful basis per purpose and per jurisdiction (consent vs contract vs legitimate interest vs DPDP legitimate use) | CNS, policies |  |
| CR-02 | Use of biometrics in proofing: Art 9 GDPR condition, and any state biometric-privacy statutes in deployment jurisdictions | REG proofing |  |
| CR-03 | Digital consent ages per member state / jurisdiction, and verification method for parental consent | JUR parameters, WF-CNS-002 |  |
| CR-04 | Which automated decisions are "legal or similarly significant" (GDPR Art 22) or covered ADMT (CCPA regulations) | Risk & trust treatment, DEFER paths |  |
| CR-05 | Whether trust/fraud data sharing in consortia has a lawful basis and adequate agreements | TRS transfer rules, FRD |  |
| CR-06 | Transfer mechanisms for each cross-sovereign flow; DPDP restricted-destination list | SOV |  |
| CR-07 | Retention minima and maxima per data category and jurisdiction (incl. DPDP Rules periods, HIPAA 6-year documentation, financial-records laws) | Retention schedules |  |
| CR-08 | Breach notifiability criteria and regulator timelines in each jurisdiction | WF-CMP-BREACH |  |
| CR-09 | Tipping-off restrictions on AML-related explanations | Explanation templates |  |
| CR-10 | AI disclosure obligations for agent communications | `AI_DISCLOSURE` obligation |  |
| CR-11 | Workforce monitoring signals (insider risk factors) permitted per jurisdiction | RSK F-INS-01 weight |  |
| CR-12 | Life-safety code profile for each site | PAC life-safety profiles |  |
| CR-13 | Evidentiary standard for life-event claims: is a verified death or incapacity record, or two attestations from related persons plus a waiting period, sufficient in each jurisdiction? Who may contest? | ucp/succession, succession_waiting_days |  |
| CR-14 | Rights of executors and beneficiaries to a deceased person's data (copies, transfer, memorialization) per jurisdiction; conflicts with the deceased's own instructions | ucp/succession dispositions |  |
| CR-15 | Forensic captures and referral to authorities: legal basis, data minimization, chain-of-custody requirements for admissibility | ucp/forensics |  |
| CR-16 | Use of name-origin and skin-tone proxy segments on synthetic data for fairness evaluation; any use on real data | ucp/assurance/fairness.py |  |
| CR-17 | Screening without a birth date flags exact namesakes more for some naming traditions; is requiring a second identifier acceptable for each sanctions regime used? | ucp_memory ReferenceScreeningList, proofing |  |
| CR-18 | Biometric shortfall routed to human review with alternative paths instead of automatic rejection: consistency with Art 22 GDPR and ADMT rules | ucp/proofing |  |
| CR-19 | Downstream provisioning (SCIM): processor agreements, attribute minimization lists, deletion timelines after leavers (default 30 days) | ucp/provisioning |  |
| CR-20 | Legal texts: which notices need which locales; approval authority for legal text variants and parameter overrides | ucp/localization, ucp/jurisdiction |  |
| CR-21 | Security and legal notice categories cannot be switched off by people; confirm per jurisdiction (marketing law, ePrivacy) | ucp/notifications |  |
| CR-22 | Rate limits and lockouts as automated measures affecting access; disclosure duties | ucp/api rate limits |  |
| CR-23 | Break-glass: is waiving segregation of duties for a time-limited emergency grant, with custodian notification and an independent review within 72 hours, acceptable for the regimes in scope (HIPAA 164.312(a)(2)(ii) emergency access, SOX ITGC, PCI DSS 8.2.2)? Who must be told, and when? | ucp/privileged |  |
| CR-24 | External auditor engagements read evidence that contains personal data: role of the audit firm (processor or independent controller), confidentiality terms, cross-border access, and whether data subjects must be told | ucp/audit |  |
| CR-25 | Signed compliance posture reports: is the stated disclaimer sufficient, and does sharing a report with customers create representations or warranties? | ucp/compliance |  |
| CR-26 | Contracts signed with Ed25519 over a SHA-256 digest of the terms: which e-signature level does this meet (eIDAS simple vs advanced; ESIGN/UETA; Indian IT Act 2000 s.3A), and is that enough for the agreements in scope? | ucp/agreements |  |
| CR-27 | Households: what evidence of parental responsibility or guardianship must exist before a household head records someone as a guardian, per jurisdiction, including adults with dependants? | ucp/relationships/household.py |  |
| CR-28 | Just-in-time elevation carries a session-recording obligation: notice and consultation duties for recording administrators' sessions (workplace monitoring, works councils) | ucp/privileged, RECORD_SESSION |  |
