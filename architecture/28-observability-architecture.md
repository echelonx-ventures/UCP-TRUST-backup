# SECTION 28 — OBSERVABILITY ARCHITECTURE

> Observability answers "is the platform healthy and behaving correctly?" — distinct from Evidence, which answers "what happened, provably?". Telemetry is operational, sampled where appropriate, privacy-scrubbed, and retention-bounded; evidence is complete, immutable, and legal.

---

## 28.0 Telemetry Model

### 28.0.1 Signals

| Signal | Definition | Retention (default) | Personal Data |
|---|---|---|---|
| Metrics | Numeric time series with bounded-cardinality labels | 13 months (rollups) | Never (no principal IDs as labels) |
| Logs | Structured records (schema-registered) | 30 days hot, 1 year cold (security logs) | Pseudonymized references only; schema annotations drive scrubbing |
| Traces | Distributed spans across services | 7–14 days; tail-sampled errors & slow traces kept 30 days | Span attributes scrubbed; subject refs pseudonymized |
| Events | Domain events (§18) consumed for operational analytics | Per stream retention | Per event classification |
| Analytics | Aggregated, privacy-preserving datasets for product/ecosystem insights | Per analytics purpose | Aggregated / differentially private where required |

### 28.0.2 Standard Dimensions (labels)

`sovereign_domain, region, cell, zone, service, du, version, tenant_tier` (tenant id only for per-tenant SLO metrics in a separate, access-controlled metric namespace), `api, method, outcome_class, pep_class, policy_layer, risk_level, trust_level, auth_method, device_profile, agent_autonomy_level`.

### 28.0.3 Pipeline

```
Services/Edge ─► local agent (scrub, sample, batch) ─► in-domain collector ─► stores (metrics/logs/traces)
                                                              │
                                                              ├─► SLO engine ─► alerts ─► on-call
                                                              ├─► security analytics (separate team & access)
                                                              └─► analytics lake (aggregated, purpose-tagged)
Sovereign rule: telemetry stays in-domain; cross-domain only aggregated, non-personal health signals.
```

---

## 28.1 Cross-Cutting Golden Signals (every service)

| Metric | Type | Notes |
|---|---|---|
| `requests_total{api,outcome_class}` | Counter | |
| `request_duration_seconds{api}` | Histogram | p50/p90/p99/p99.9 |
| `errors_total{api,error_code}` | Counter | Canonical error codes (§17.10) |
| `saturation{resource}` | Gauge | CPU, memory, queue depth, connection pools |
| `dependency_duration_seconds{contract,op}` | Histogram | Per infrastructure contract |
| `outbox_lag_seconds` | Gauge | State change → event published |
| `evidence_lag_seconds` | Gauge | State change → evidence appended |
| `idempotent_replays_total` | Counter | |
| `authz_self_denials_total` | Counter | Service's own command authorizations denied |

Mandatory logs: request completion (structured), state transitions (reference evidence id), security-relevant warnings. Mandatory traces: all inbound APIs, decision calls, contract calls, outbox relay.

---

## 28.2 Per-Domain Observability

### 28.2.1 Identity & Registration

| Metrics | Events/Logs | Traces | Analytics |
|---|---|---|---|
| `principals_by_state{type}`; `identifier_verifications_total{namespace,result}`; `merge_operations_total`; `registration_funnel{journey,step,outcome}`; `proofing_duration_seconds{method}`; `proofing_outcomes_total{ial,result}`; `screening_hits_total{list_type,disposition}`; `manual_review_queue_depth` | identity.*, registration.*, proofing.* | Registration journey span tree with step spans | Funnel conversion by channel/locale; proofing pass rates by method & segment (fairness monitoring); time-to-onboard |

### 28.2.2 Authentication & Sessions

| Metrics | Analytics |
|---|---|
| `authn_attempts_total{method,result}`; `authn_duration_seconds{method}`; `step_up_total{reason,result}`; `step_up_abandonment_ratio`; `passkey_adoption_ratio`; `phishable_method_usage_ratio`; `sessions_active{aal}`; `session_revocations_total{reason}`; `refresh_replay_detections_total`; `recovery_cases_total{path,result}`; `lockouts_total` | Method adoption trends; friction vs risk; recovery abuse patterns |

### 28.2.3 Federation & DID

`assertions_total{partner,result}`, `partner_metadata_staleness_seconds`, `claim_mapping_errors_total`, `vc_issued_total{type}`, `vc_verifications_total{format,result}`, `status_list_fetch_latency`.

### 28.2.4 Decision Plane

| Metric | Purpose |
|---|---|
| `decisions_total{outcome,pep_class,deciding_step}` | Outcome mix |
| `decision_latency_seconds{mode=online|edge|batch|partial}` | AC-01 |
| `decision_cache_hit_ratio` | Efficiency |
| `pip_fetch_duration_seconds{pip}` / `pip_timeouts_total` | Attribute health |
| `graph_check_duration_seconds{depth}` / `graph_bound_exceeded_total` | ReBAC health |
| `indeterminate_total{cause}` | Correctness |
| `failsafe_activations_total{profile}` | Degradation |
| `obligation_unsupported_total` / `obligation_failures_total{type}` | PEP integration quality |
| `bundle_age_seconds{target}` / `bundle_publish_duration_seconds` | Freshness |
| `replay_mismatch_total` | **Determinism (must be 0)** |
| `shadow_divergence_ratio{policy}` | Policy rollout safety |

Analytics: deny analytics (top denied actions/resources/policies), unused permissions (input to role mining), "who can access what" snapshots, explanation request rates.

### 28.2.5 Authority, Entitlements, Relationships

`grants_by_state`, `grant_chain_depth_histogram`, `orphaned_grants`, `cascade_revocation_duration_seconds`, `delegations_active{kind}`, `accountable_party_gaps`, `role_assignments{source}`, `quota_exhaustions_total{feature}`, `relationship_verifications_total{type,result}`, `household_size_histogram`.

### 28.2.6 Trust & Risk & Fraud

| Metric | Purpose |
|---|---|
| `trust_level_distribution{purpose,subject_type}` | Population health |
| `trust_level_changes_total{direction,cause}` | Dynamics |
| `trust_compute_latency_seconds` | SLA |
| `risk_level_distribution{action_class}` | Risk posture |
| `risk_treatment_total{treatment}` | Friction |
| `risk_model_latency_seconds{model}` / `risk_model_fallbacks_total` | Model health |
| `feature_drift_psi{factor}` | Drift |
| `fraud_alerts_total{typology}` / `fraud_case_resolution_seconds` / `fraud_precision{typology}` | Effectiveness |
| `false_positive_rate{segment}` | Fairness & UX |

### 28.2.7 Policy & Governance

`policies_by_state{layer}`, `policy_validation_findings{severity}`, `policy_activation_rollbacks_total`, `access_requests_open{age_bucket}`, `approval_latency_seconds`, `certification_completion_ratio`, `sod_violations_open`, `elevations_active`, `break_glass_invocations_total`, `break_glass_review_overdue`.

### 28.2.8 Compliance, Consent, Privacy

`control_test_results{framework,result}`, `compliance_posture_score{framework,scope}`, `findings_open{severity}`, `consent_grants_total{purpose}`, `consent_withdrawals_total{purpose}`, `consent_propagation_latency_seconds`, `dsr_open{right,age_bucket}`, `dsr_deadline_breaches_total`, `retention_disposals_total{category}`, `residency_violations_total` (**must be 0**).

### 28.2.9 Devices & IoT

`devices_by_state{class}`, `devices_by_dal`, `attestation_results_total{result,model}`, `posture_noncompliant{check}`, `enrollment_duration_seconds`, `ota_campaign_progress{campaign,wave}`, `ota_failures_total{reason}`, `command_authorizations_total{result}`, `edge_sync_staleness_seconds` (histogram), `devices_offline_beyond_window`.

### 28.2.10 Physical Access & Digital Keys

`portal_decisions_total{outcome,zone_level,offline}`, `unlock_latency_seconds{lock_class}`, `forced_open_total`, `held_open_total`, `tailgate_suspicions_total`, `threat_level{scope}` (gauge), `emergency_propagation_latency_seconds`, `controllers_out_of_sync`, `visits{state}`, `keys_active{type}`, `key_shares_total`, `key_revocation_propagation_seconds`, `occupancy{zone}` (aggregated).

### 28.2.11 Vehicles, Robots, Drones

`vehicle_access_decisions_total{action,outcome}`, `constraint_violations_total{constraint}`, `missions_by_state{asset_type}`, `mission_authorization_latency_seconds{external_authority}`, `envelope_breaches_total`, `safe_state_entries_total{cause}`, `estop_latency_seconds`, `geofence_breaches_total`.

### 28.2.12 AI Agents

| Metric | Purpose |
|---|---|
| `agent_instances_by_state{class,autonomy}` | Inventory |
| `tool_calls_total{tool,outcome}` | Activity |
| `tool_gateway_latency_seconds` | Overhead |
| `checkpoints_total{outcome}` / `checkpoint_latency_seconds` | Human-in-the-loop load |
| `mandate_exceed_attempts_total` | Containment |
| `agent_spend_total{currency}` vs limits | Financial control |
| `drift_detections_total{metric}` | Behavioral safety |
| `injection_suspicions_total` | Attack pressure |
| `kill_path_test_age_days` | Readiness (control test) |
| `subagent_depth_histogram` | Complexity |

### 28.2.13 Evidence, Audit, Forensics

`evidence_records_total{class}`, `evidence_ingest_lag_seconds`, `seal_interval_seconds`, `chain_verification_failures_total` (**must be 0**), `anchor_lag_seconds`, `auditor_queries_total`, `legal_holds_active`, `investigations_open`.

### 28.2.14 Crypto & Keys

`keys_by_state{algorithm,protection}`, `certs_expiring{window}`, `algorithm_usage{algorithm,status}`, `sign_ops_total{key_class}`, `crypto_op_latency_seconds{op,algorithm}`, `qrl_by_component`.

### 28.2.15 Continuity, Succession, Inheritance

`continuity_coverage_gaps{role_class}`, `life_event_claims{state}`, `succession_executions_total`, `root_successors_ready` (gauge; must equal roots count).

### 28.2.16 Tenancy

| Metrics | Events/Logs | Analytics |
|---|---|---|
| `tenants_by_state{isolation_tier}`; `scope_nodes_total{node_type}`; `scope_moves_total{result}`; `scope_move_reevaluation_seconds`; `tenant_quota_usage_ratio{resource}`; `tenant_quota_rejections_total{resource}`; `tenant_root_admins` (gauge; alert below 2); `cell_tenant_density` | tenant.*, scope.* | Tenant growth by tier; quota pressure by resource; candidates for cell split |

### 28.2.17 Machine & Workload Identity

| Metrics | Events/Logs | Analytics |
|---|---|---|
| `workload_attestations_total{platform,result}`; `workload_credential_issuance_seconds`; `workload_credential_ttl_seconds` (histogram); `services_registered`; `api_clients_by_auth_method{method}`; `static_secret_clients` (gauge; target 0); `trust_domain_federations`; `call_chain_depth_histogram` | machine.* | Static-secret elimination progress; services without attestation policy |

### 28.2.18 Jurisdiction & Sovereignty

| Metrics | Events/Logs | Analytics |
|---|---|---|
| `jurisdiction_resolutions_total{result}`; `jurisdiction_resolution_seconds`; `jurisdiction_conflicts_total{rule}`; `jurisdiction_parameter_changes_total`; `transfers_total{from_domain,to_domain,result}`; `transfers_without_mechanism_total` (**must be 0**); `residency_checks_total{result}`; `sovereign_operator_access_total{eligible}` (non-eligible **must be 0**); `key_domain_ops_total{domain}` | jurisdiction.*, sovereignty.* | Cross-border flow map by data category; conflict hot spots |

### 28.2.19 Localization & Language

| Metrics | Events/Logs | Analytics |
|---|---|---|
| `locale_resolution_total{source=preference|jurisdiction|fallback}`; `missing_translation_total{locale,catalog}`; `legal_text_served_total{jurisdiction,locale,version}`; `legal_text_version_mismatch_total` (**must be 0**); `transliteration_requests_total{scheme}`; `cross_script_match_duration_seconds` | l10n.* | Locale coverage per jurisdiction (e.g., scheduled languages for DPDP notices); fallback rates |

### 28.2.20 Contracts

| Metrics | Events/Logs | Analytics |
|---|---|---|
| `contracts_by_state`; `signatures_total{result}`; `signer_authority_failures_total`; `entitlements_derived_total`; `contract_derivation_lag_seconds` (state change → entitlement change); `contracts_expiring{window}`; `breaches_total{clause_type}` | contract.* | Renewal pipeline; entitlement drift vs contract terms |

---

## 28.3 SLO Catalog (excerpt)

| SLO | SLI | Objective |
|---|---|---|
| Decision availability | Good decisions / total (good = returned non-INDETERMINATE within 50 ms) | 99.999% |
| Decision latency | p99 online in-region | ≤ 10 ms (rules-only), ≤ 50 ms (with model) |
| Revocation propagation | p99 time from revoke to PEP enforcement (online) | ≤ 5 s |
| Edge freshness | Share of online edge devices with status age ≤ 60 s | ≥ 99.9% |
| Evidence completeness | State changes with evidence / state changes | 100% (reconciliation) |
| Evidence lag | p99 evidence_ingest_lag | ≤ 10 s |
| Login success (non-fraud) | Successful authentications / legitimate attempts | ≥ 99.5% |
| Emergency propagation | p99 declaration → all online controllers acknowledged | ≤ 2 s |
| Consent propagation | p99 withdrawal → processors acknowledged | ≤ jurisdiction SLA (default 24 h; decision-time effect ≤ 5 s) |
| Agent checkpoint delivery | p99 DEFER → principal notified | ≤ 5 s |

## 28.4 Privacy of Telemetry

- Schema annotations mark fields as `PII`, `PSEUDONYMOUS_REF`, `SAFE`; collectors drop/pseudonymize per annotation.
- High-cardinality personal identifiers never used as metric labels.
- Access to logs/traces is itself authorized and evidenced; tenant-scoped views for tenant operators.
- Analytics on personal behavior requires purpose registration (`ANALYTICS`) and lawful basis; aggregation thresholds (k-anonymity floors) and differential privacy for published statistics.

## 28.5 Dashboards (standard set)

Platform health · Decision plane · Revocation & P0 lane · Edge fleet · Evidence integrity · Trust & risk population · Fraud operations · Governance (IGA/PAM) · Compliance posture · Privacy operations · Physical security operations center · Autonomy operations (vehicles/robots/drones) · Agent operations · Crypto inventory & QRL · Capacity & cost.
