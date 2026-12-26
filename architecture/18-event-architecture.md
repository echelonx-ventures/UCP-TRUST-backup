# SECTION 18 — EVENT ARCHITECTURE

> Every state change emits exactly one domain event (DM-03) through a transactional outbox. Events are the integration backbone between bounded contexts, the input to trust/risk/fraud engines, the trigger of workflows, and the source of operational telemetry. **Events are not evidence**: evidence is the immutable legal record (§06.9.4); events are the integration notification. Each event references its evidence record.

---

## 18.0 Event Envelope (all events)

| Field | Type | Notes |
|---|---|---|
| `event_id` | UID | Unique; dedup key |
| `event_type` | String | `<domain>.<object>.<verb_past>` — registered in Event Type Registry |
| `schema_ref` | String | `event/<type>/<major>.<minor>` |
| `occurred_at` | Timestamp (HLC) | Event time |
| `published_at` | Timestamp | |
| `tenant` | UID | |
| `sovereign_domain` | Code | Events never leave their domain except via authorized transfer |
| `subject_ref` | UID | Primary aggregate; **partition key** |
| `aggregate_version` | Int64 | Version after change (enables ordering & idempotent projections) |
| `actor_ref` / `on_behalf_of_ref` | UID | |
| `correlation_id` / `causation_id` | UID | Workflow & causal chains |
| `trace_context` | String | Distributed trace propagation |
| `evidence_ref` | UID | Link to legal record |
| `classification` | Code | Drives subscriber eligibility & redaction |
| `payload` | Document | Per event schema; personal data minimized — references preferred over values |
| `signature` | Signature | Producer workload signature (for external delivery) |

## 18.1 Delivery Semantics

| Property | Guarantee |
|---|---|
| Atomicity | State change + outbox write in one transaction (Storage Contract §25.1). |
| Delivery | At-least-once; consumers idempotent by `event_id` and `aggregate_version`. |
| Ordering | Per `subject_ref` partition (total order per aggregate). No global order; cross-aggregate causality via `causation_id` and HLC. |
| Retention | Operational stream: 7–30 days (configurable); compacted "latest state" topics for projections; long-term in evidence/analytics stores. |
| Replay | From offset or time; projections rebuildable. |
| Schema evolution | Backward-compatible within major; consumers tolerate unknown fields. |
| Redaction | External subscribers receive class-filtered payloads; personal fields replaced by references unless subscription purpose authorizes. |
| Priority lanes | `P0` safety & revocation (emergency, kill, revocation, lockdown) — dedicated low-latency lane; `P1` security; `P2` business; `P3` analytics. |

## 18.2 Channel Topology (logical)

```
<sovereign>.<tenant-partition>.<domain>.events      (domain streams, partitioned by subject_ref)
<sovereign>.p0.safety                              (emergency, kill, lockdown, revocation — priority lane)
<sovereign>.signals.trust | signals.risk           (high-volume signal streams)
<sovereign>.edge.<site|fleet>.deltas               (bundle & status deltas to edge)
<sovereign>.external.<subscription>                (filtered, signed external delivery)
```

---

## 18.3 Event Catalog

Payload columns list fields **in addition to the envelope**. `ref` = UID reference.

### 18.3.1 Identity (IDN)

| Event | Trigger | Payload |
|---|---|---|
| identity.principal.created | CreatePrincipal | principal_type, state=PENDING, identifier_refs[], source_channel |
| identity.principal.activated | Activate | assurance{ial,…}, accountable_party_refs[] |
| identity.principal.suspended | Suspend | reason_code, suspended_until?, initiated_by_system:bool |
| identity.principal.reactivated | Reactivate | reason_code, restricted_recovery:bool |
| identity.principal.locked / unlocked | Lockout / unlock | reason_code, lockout_until? / unlock_path |
| identity.principal.deactivated | Deactivate | reason_code (LEAVER, CLOSURE, INACTIVITY, ADMIN), cascade_job_ref |
| identity.principal.archived | ⏱ | archive_tier |
| identity.principal.merged | Merge | survivor_ref, merged_ref, merge_record_ref |
| identity.principal.split | Split | original_ref, new_refs[], reattributed_evidence_count |
| identity.principal.tombstoned | Erasure/merge | cause (ERASURE, MERGE, RETENTION), crypto_shred_job_ref |
| identity.principal.purged | ⏱ | — |
| identity.principal.flag_changed | Flag set/unset | flag, enabled:bool |
| identity.identifier.added | AddIdentifier | identifier_ref, namespace, is_login |
| identity.identifier.verification_sent | Send | identifier_ref, channel, attempt |
| identity.identifier.verified | Verify | identifier_ref, method, assurance |
| identity.identifier.verification_failed | Fail | identifier_ref, reason |
| identity.identifier.stale | Bounce/recycle | identifier_ref, signal_source |
| identity.identifier.removed | Remove | identifier_ref |
| identity.attribute.changed | Set/remove | attribute_code, change_type (SET/REMOVE), source, assurance, value_ref (no raw value for PERSONAL+) |
| identity.persona.created / removed | Persona ops | persona_ref, context, org_ref? |
| identity.account.opened / closed | Account ops | account_ref, account_type, holder_refs[] |
| identity.account.memorialized | Succession | account_ref, memorial_settings |
| identity.profile.added / restricted / removed / transferred | Profile ops | account_ref, profile_ref, restrictions?, to_account_ref? |
| identity.link.created / removed | Link ext identity | link_type (FEDERATED, SOCIAL, DID), external_ref_digest |
| identity.pairwise.issued | Pairwise | rp_ref, pairwise_ref |

### 18.3.2 Registration, Proofing, KYC/KYB, AML (REG)

| Event | Payload |
|---|---|
| registration.started | session_ref, journey, channel, locale |
| registration.step_completed | session_ref, step, outcome |
| registration.completed | session_ref, principal_ref, ial_achieved |
| registration.abandoned / rejected | session_ref, last_step / reason_code |
| proofing.started | case_ref, target_ial, jurisdiction_refs[] |
| proofing.evidence.submitted | case_ref, evidence_type, evidence_digest |
| proofing.evidence.validated / failed | case_ref, evidence_type, checks[]{name, result} |
| proofing.review.required | case_ref, confidence, queue |
| proofing.assurance.determined | case_ref, principal_ref, ial, evidence_types[], valid_until |
| proofing.assurance.expired | principal_ref, ial |
| screening.started | case_ref, subject_ref, lists[] |
| screening.hit.detected | case_ref, list_type (SANCTIONS/PEP/ADVERSE_MEDIA), match_score, hit_ref |
| screening.hit.cleared / confirmed | case_ref, hit_ref, disposition_by, rationale_ref |
| screening.list.updated | list_source, version, delta_count |
| kyc.profile.updated | principal_ref, cdd_level, risk_tier, next_refresh |
| kyc.refresh.due | principal_ref, due_at |
| kyb.entity.verified | org_ref, registry_source, registration_status |
| kyb.ubo.identified | org_ref, ubo_principal_ref, ownership_pct, control_type |
| aml.alert.created | alert_ref, typology, subject_refs[], score |
| aml.report.submitted | report_ref, report_type, jurisdiction_ref (content not in event) |

### 18.3.3 Authentication & Sessions (ATN)

| Event | Payload |
|---|---|
| authn.authenticator.enrollment_started | authenticator_ref, method |
| authn.authenticator.enrolled | authenticator_ref, method, tier, aal_contribution, attestation_result_ref? |
| authn.authenticator.enrollment_failed | method, reason |
| authn.authenticator.suspended / resumed | authenticator_ref, reason |
| authn.authenticator.compromised | authenticator_ref, detection (SIGN_COUNT, BREACH, REPORT) |
| authn.authenticator.revoked | authenticator_ref, reason |
| authn.attempt.challenged | txn_ref, methods_offered[], risk_level |
| authn.attempt.succeeded | txn_ref, principal_ref, methods_used[], aal, risk_level, device_ref? |
| authn.attempt.failed | txn_ref, claimed_principal_ref?, method, failure_reason, source_digest |
| authn.attempt.abandoned | txn_ref |
| authn.session.created | session_ref, principal_ref, aal, binding_type, parent_session_ref?, client_ref |
| authn.session.refreshed | session_ref, rotation_seq |
| authn.session.step_up_required | session_ref, required_aal, reason |
| authn.session.stepped_up | session_ref, new_aal, method |
| authn.session.revoked | session_ref, reason (USER, ADMIN, RISK, PRINCIPAL_SUSPENDED, PARENT_REVOKED, REPLAY), family:bool |
| authn.session.expired | session_ref, kind (IDLE, ABSOLUTE) |
| authn.session.replay_detected | session_family_ref, token_digest |
| authn.recovery.started / completed / denied / cancelled | case_ref, principal_ref, path, reason? |
| ssf.signal.received / transmitted | partner_ref, signal_type, subject_digest |

### 18.3.4 Federation & Decentralized Identity (FED)

| Event | Payload |
|---|---|
| federation.partner.registered / updated / suspended | partner_ref, role (IDP/RP), protocol_adapter, fal_ceiling |
| federation.partner.keys_rotated | partner_ref, key_ids[] |
| federation.assertion.accepted / rejected | partner_ref, subject_link_ref?, reason?, fal |
| federation.framework.joined / left | framework_ref |
| vc.issued | credential_ref, format, schema_ref, subject_identifier_digest, status_index |
| vc.revoked / suspended | credential_ref, status_index, reason |
| vc.presented / verified | verifier_ref, credential_types[], disclosed_claims[], result |

### 18.3.5 Machine & Workload Identity (MID)

| Event | Payload |
|---|---|
| machine.service.registered / retired | service_ref, trust_domain, owner_ref |
| machine.workload.attested | workload_ref, service_ref, attestation_result_ref, platform |
| machine.workload.credential_issued | workload_ref, credential_ref, ttl |
| machine.workload.revoked | workload_ref, reason |
| machine.client.registered / key_rotated / disabled | client_ref, auth_method, key_ids[] |
| machine.trust_domain.federated | trust_domain_a, trust_domain_b |

### 18.3.6 Tenancy (TEN)

| Event | Payload |
|---|---|
| tenant.created / suspended / reactivated / closing / closed / purged | tenant_ref, sovereign_domain, isolation_tier, reason? |
| scope.node.created / moved / deleted | scope_ref, node_type, parent_ref, old_parent_ref? |
| scope.ceiling.changed | scope_ref, ceiling_ref, diff_digest |
| tenant.quota.changed / exceeded | tenant_ref, resource, limit, usage |

### 18.3.7 Authorization / Decision (DEC)

| Event | Payload |
|---|---|
| authz.decision.made | decision_ref, action, resource_ref, outcome, deciding_step, risk_level, trust_level, latency_ms (sampled per policy) |
| authz.decision.denied | decision_ref, action, resource_ref, reason_codes[] (always emitted) |
| authz.decision.deferred | decision_ref, task_ref, queue |
| authz.obligation.fulfilled / failed | decision_ref, obligation_type, pep_ref |
| authz.bundle.compiled | bundle_ref, scope, digest, rule_count |
| authz.bundle.published | bundle_ref, targets (PDP fleets/edge groups), seq |
| authz.edge.decisions_uploaded | pep_ref, count, chain_head_digest, gap_detected:bool |
| authz.pdp.degraded | pdp_ref, mode (FAIL_CACHED, FAIL_EDGE), cause |

### 18.3.8 Authority (AUT)

| Event | Payload |
|---|---|
| authority.root.registered / rotated / succeeded | root_ref, root_type, holder_ref, scope |
| authority.grant.proposed / approved / issued | grant_ref, grantor_ref, grantee_selector, grant_type, scope, valid_until, chain_depth |
| authority.grant.suspended / resumed | grant_ref, cause |
| authority.grant.orphaned | grant_ref, broken_link_ref |
| authority.grant.reanchored | grant_ref, new_chain_digest |
| authority.grant.revoked | grant_ref, revoked_by, reason, cascade_count |
| authority.grant.expired | grant_ref |
| authority.delegation.offered / accepted / activated / paused / exhausted / revoked / expired / terminated_by_event | delegation_ref, delegator_ref, delegate_ref, mandate_kind, cause? |
| authority.fiduciary.appointed / ended | appointment_ref, fiduciary_ref, subject_ref, basis |
| authority.ceiling.set / changed | scope_ref, ceiling_ref |
| authority.accountable_party.bound / transferred / missing | subject_ref, accountable_ref, type, grace_until? |

### 18.3.9 Entitlements (ENT)

| Event | Payload |
|---|---|
| entitlement.role.defined / versioned / deprecated / retired | role_ref, version, risk_rating |
| entitlement.assignment.requested / created / removed / expired / eligible / elevated | assignment_ref, principal_ref, role_ref, scope, source, valid_until |
| entitlement.product.defined / changed | product_ref, features_digest |
| entitlement.product.granted / revoked / changed | grant_ref, holder_ref, product_ref, source_ref |
| entitlement.share.added / removed | grant_ref, member_ref |
| entitlement.quota.consumed | grant_ref, feature, quantity, remaining_quantity (aggregated per window) |
| entitlement.quota.exhausted / reset | grant_ref, feature, period |

### 18.3.10 Trust (TRS)

| Event | Payload |
|---|---|
| trust.signal.ingested | signal_ref, subject_ref, dimension, polarity, magnitude, source (high-volume lane) |
| trust.score.computed | subject_ref, purpose, composite{score,confidence,level}, model_version (sampled) |
| trust.score.changed | subject_ref, purpose, old_level, new_level, top_contributors[] |
| trust.score.revoked | subject_ref, cause |
| trust.anchor.added / removed / scope_changed | anchor_ref, anchor_type, scope |
| trust.framework.joined / left | framework_ref |
| trust.model.activated | model_version, previous_version, approval_ref |

### 18.3.11 Relationships (RLN)

| Event | Payload |
|---|---|
| relationship.proposed / accepted / declined / verified / activated / suspended / ended | relationship_ref, type, source_ref, target_ref, verification_method? |
| household.created / member_added / member_removed / head_transferred / dissolved | household_ref, member_ref?, member_role? |
| group.created / membership.changed / deleted | group_ref, added[], removed[] (refs) |

### 18.3.12 Policies (POL)

| Event | Payload |
|---|---|
| policy.drafted / validated / submitted / approved / rejected | policy_ref, version, layer, findings_digest?, approver_refs? |
| policy.activated | policy_ref, version, mode (MONITOR/ENFORCE), emergency:bool |
| policy.rolled_back | policy_ref, from_version, to_version, reason |
| policy.deprecated / retired | policy_ref, version |
| policy.conflict.detected | policy_refs[], conflict_type, detected_at (STATIC/RUNTIME) |
| policy.shadow.divergence | policy_ref, version, divergence_rate, sample_refs[] |

### 18.3.13 Governance: IGA & PAM (GOV)

| Event | Payload |
|---|---|
| governance.access_request.submitted / approved / rejected / fulfilled / fulfillment_failed / cancelled | request_ref, beneficiary_ref, items[], approver_ref? |
| governance.certification.campaign_opened / closed | campaign_ref, scope, item_count |
| governance.certification.item_decided | item_ref, decision (CERTIFY/REVOKE/DELEGATE), reviewer_ref |
| governance.sod.violation_detected / mitigated / excepted | violation_ref, principal_ref, rule_ref |
| pam.elevation.requested / approved / activated / expired / revoked | elevation_ref, principal_ref, role_ref, duration |
| pam.session.started / terminated / ended | psession_ref, target_ref, recording_ref? |
| pam.secret.checked_out / checked_in | secret_ref, principal_ref |
| pam.break_glass.unseal_requested / unsealed / resealed / reviewed | bg_ref, quorum_refs[], review_outcome? |
| governance.change.submitted / approved / implemented / verified | change_ref, object_refs[] |
| governance.model.registered / approved / retired | model_ref, model_type, version |

### 18.3.14 Compliance (CMP)

| Event | Payload |
|---|---|
| compliance.regulation.added / changed | regulation_ref, version, effective_from |
| compliance.obligation.added / changed | obligation_ref, regulation_ref |
| compliance.applicability.changed | tenant_ref, added_regulations[], removed[] |
| compliance.control.test_passed / test_failed | control_ref, test_ref, scope, result_digest |
| compliance.finding.opened / closed | finding_ref, control_ref, severity |
| compliance.exception.granted / expired | exception_ref, control_ref, approver_ref, expires_at |
| compliance.posture.changed | scope, framework, old_score, new_score |
| compliance.report.submitted | report_ref, regulator_ref, type |
| compliance.freeze.ordered / lifted | subject_ref, authority_ref |

### 18.3.15 Consent (CNS) and Privacy (PRV)

| Event | Payload |
|---|---|
| consent.requested | consent_ref, subject_ref, purposes[], template_ref |
| consent.granted / updated | consent_ref, purposes{granted[], denied[]}, given_by_ref, jurisdiction_refs[] |
| consent.withdrawn | consent_ref, purposes[] (or ALL), propagation_job_ref |
| consent.expired / renewed / superseded | consent_ref |
| consent.propagation.acknowledged / overdue | consent_ref, processor_ref |
| consent.template.published | template_ref, version, locales[], jurisdictions[] |
| lawful_basis.recorded / ended | basis_ref, basis, purposes[] |
| privacy.dsr.received / verified / extended / fulfilled / partially_fulfilled / rejected / deadline_breached | dsr_ref, right, deadline, reason? |
| privacy.erasure.requested / completed | subject_ref, systems[], verification_ref |
| privacy.retention.expired | data_asset_ref, record_count, disposition |
| privacy.legal_hold.placed / released | hold_ref, scope_selector, authority_ref |
| privacy.pia.completed | pia_ref, processing_activity_ref, residual_risk |

### 18.3.16 Localization, Jurisdiction, Sovereignty

| Event | Payload |
|---|---|
| l10n.catalog.published | catalog_ref, locales[], version |
| l10n.legal_text.published | legal_text_ref, jurisdiction_ref, locale, version |
| jurisdiction.added / changed | jurisdiction_ref |
| jurisdiction.parameter_changed | jurisdiction_ref, parameter, old_value, new_value, effective_from |
| jurisdiction.conflict.detected | request_class, jurisdiction_refs[], conflict_rule_ref |
| sovereignty.domain.created | domain_code, jurisdictions[] |
| sovereignty.transfer.authorized / blocked | from_domain, to_domain, mechanism_ref?, data_category |
| sovereignty.violation.detected | domain_code, object_ref, location_observed (P0 lane) |

### 18.3.17 Devices & IoT (DEV, IOT)

| Event | Payload |
|---|---|
| device.manufactured_identity.imported | batch_ref, manufacturer_ref, count, model_ref |
| device.claimed / enrolled | device_ref, owner_ref, method |
| device.provisioned | device_ref, credential_refs[], config_profile_ref |
| device.activated | device_ref, dal, accountable_party_refs[] |
| device.posture.changed | device_ref, old_status, new_status, failing_checks[] |
| device.quarantined / released | device_ref, reason |
| device.suspended / resumed | device_ref, reason |
| device.lost / found | device_ref, reported_by |
| device.compromised | device_ref, indicators[] (P0) |
| device.ownership.transfer_initiated / transferred | device_ref, from_owner_ref, to_owner_ref |
| device.decommissioned / retired | device_ref, wipe_attestation_ref |
| attestation.verified / failed | subject_ref, attestation_type, result_ref, reference_values_version, failure_claims[]? |
| attestation.reference_values_updated | model_ref, version |
| iot.config.applied / drifted | device_ref, profile_ref, drift_digest? |
| iot.command.authorized / executed / rejected | command_ref, device_ref, command_type, decision_ref |
| iot.ota.campaign_created / approved / started / wave_advanced / paused / completed / rolling_back / rolled_back / aborted | campaign_ref, release_ref, wave?, health_metrics? |
| iot.ota.device_updated / device_failed | campaign_ref, device_ref, from_version, to_version, error? |
| iot.firmware.released / deprecated | release_ref, model_refs[], min_rollback_version |

### 18.3.18 Physical Access & Digital Keys (PAC, DKY)

| Event | Payload |
|---|---|
| physical.access.granted | portal_ref, subject_ref, credential_ref, direction, decision_ref, offline:bool |
| physical.access.denied | portal_ref, subject_ref?, credential_ref?, reason_codes[] |
| physical.access.forced | portal_ref (P1) |
| physical.access.held_open | portal_ref, duration |
| physical.access.tailgate_suspected | portal_ref, sensor_ref, confidence |
| physical.antipassback.violated | subject_ref, zone_ref |
| physical.threat_level.changed | scope_ref, old_threat_level, new_threat_level, declared_by (P0) |
| physical.emergency.declared / ended | scope_ref, type (LOCKDOWN/EVACUATION/SHELTER), declared_by (P0) |
| physical.muster.status | scope_ref, accounted, unaccounted (aggregates) |
| physical.controller.synced / out_of_sync | controller_ref, bundle_seq, staleness |
| physical.visit.invited / pre_registered / approved / denied / checked_in / checked_out / overstayed / no_show | visit_ref, visitor_ref, host_ref, site_ref |
| physical.occupancy.threshold_reached | zone_ref, occupancy, max |
| key.digital.issued / delivered / declined / activated | key_ref, target_ref, holder_ref, parent_key_ref? |
| key.digital.shared / share_accepted | key_ref, child_key_ref, recipient_ref |
| key.digital.used | key_ref, target_ref, action, offline:bool (aggregated or full per policy) |
| key.digital.suspended / revoked / expired / exhausted | key_ref, reason, cascade_count |

### 18.3.19 Vehicles, Robots, Drones

| Event | Payload |
|---|---|
| vehicle.registered | vehicle_ref, registration_jurisdiction_ref |
| vehicle.owner_bound / ownership_transferred | vehicle_ref, owner_ref, prev_owner_ref? |
| vehicle.driver_authorized / driver_revoked / driver_suspended | authorization_ref, vehicle_ref, driver_ref, constraints_digest |
| vehicle.access_used | vehicle_ref, key_ref, action (UNLOCK, START, TRUNK) |
| vehicle.constraint_violated | vehicle_ref, driver_ref, constraint (SPEED/GEOFENCE/TIME), magnitude |
| vehicle.fleet.assigned / unassigned | vehicle_ref, fleet_ref, driver_ref? |
| robot.registered / certified | robot_ref, certification_refs[] |
| robot.operator_assigned / unassigned | robot_ref, operator_ref |
| robot.mission_requested / authorized / started / suspended / resumed / completed / aborted | mission_ref, robot_ref, operator_ref, cause? |
| robot.envelope_breached | robot_ref, mission_ref, envelope_param, measured, limit (P0) |
| robot.estopped / recalled | robot_ref, channel, initiated_by (P0) |
| drone.registered | drone_ref, remote_id_ref, jurisdiction_ref |
| drone.mission_requested / airspace_authorized / airspace_denied | mission_ref, airspace_cells_digest, authority_ref |
| drone.takeoff / landed | mission_ref, location_ref |
| drone.geofence_breached | mission_ref, breach_vector (P0) |
| drone.recalled / safe_state_entered | mission_ref, mode (RTH/LAND/HOVER) (P0) |

### 18.3.20 Agents & AI Agents (AGN, AIA)

| Event | Payload |
|---|---|
| agent.mandate.issued / accepted / exercised / exceeded / paused / revoked / expired | mandate_ref, agent_ref, principal_ref, remaining_limits?, attempted_action? |
| ai_agent.class.registered / certified / suspended | class_ref, version, max_autonomy |
| ai_agent.instance.created / configured / activated / paused / resumed / restricted / suspended / terminated | instance_ref, class_ref, deployer_ref, reason? |
| ai_agent.model.bound / changed | instance_ref, model_digest, provider_ref, attestation_ref |
| ai_agent.tool.registered | tool_ref, side_effect_class |
| ai_agent.tool_grant.issued / revoked | grant_ref, instance_ref, tool_ref |
| ai_agent.tool.invoked | run_ref, step, tool_ref, action, decision_ref, args_digest, result_digest |
| ai_agent.tool.denied | run_ref, step, tool_ref, reason_codes[] |
| ai_agent.checkpoint.requested / approved / rejected / timed_out | checkpoint_ref, run_ref, approver_ref? |
| ai_agent.run.started / completed / failed / aborted / budget_exhausted / killed | run_ref, instance_ref, trigger, spend_total, steps |
| ai_agent.subagent.spawned | parent_instance_ref, child_instance_ref, mandate_ref |
| ai_agent.drift.detected | instance_ref, metric, observed, threshold |
| ai_agent.injection.suspected | run_ref, step, source_digest, classifier_score |
| ai_agent.incident.opened / closed | incident_ref, instance_ref, severity |
| ai_agent.kill.issued | instance_ref, issued_by, channel (P0) |

### 18.3.21 Credentials, Keys, Certificates (CKM)

| Event | Payload |
|---|---|
| crypto.key.generated / activated / rotated / suspended / deactivated / revoked / compromised / destroyed | key_ref, algorithm, protection, key_domain, successor_ref? |
| crypto.ceremony.completed | ceremony_ref, key_refs[], participants[] (refs), witnesses[] |
| crypto.algorithm.status_changed | algorithm_id, old_status, new_status, effective_date |
| crypto.inventory.migration_required | algorithm_id, affected_count, campaign_ref |
| cert.issued / renewed / revoked / expired / superseded | cert_ref, profile, subject_ref, serial, not_after, reason? |
| token.revoked | token_family_ref, reason |
| secret.created / rotated / leased / expired / destroyed | secret_ref, lease_ref? |

### 18.3.22 Evidence, Audit, Forensics (EVD, AUD, FOR)

| Event | Payload |
|---|---|
| evidence.segment.sealed | segment_ref, range, merkle_root, record_count, seal_signers[] |
| evidence.segment.anchored | segment_ref, anchor_ref |
| evidence.integrity_violation_detected | segment_ref, first_bad_record, detection_method (P0) |
| evidence.payload.shredded | record_refs_count, cause (ERASURE/RETENTION) |
| audit.engagement.opened / closed | engagement_ref, auditor_org_ref, scope |
| audit.access.performed | engagement_ref, auditor_ref, query_digest |
| audit.package.exported | package_ref, scope, digest |
| audit.rule.triggered | rule_ref, finding_ref |
| forensics.investigation.opened / closed | investigation_ref, type, legal_hold_ref |
| forensics.capture.taken | capture_ref, source, digest |
| forensics.custody.transferred | capture_ref, from_ref, to_ref |

### 18.3.23 Fraud & Risk (FRD, RSK)

| Event | Payload |
|---|---|
| fraud.signal.raised | signal_ref, typology, subject_refs[], score, source_rule_or_model |
| fraud.alert.created / triaged | alert_ref, typology, score, queue |
| fraud.case.opened / confirmed / dismissed / inconclusive / closed | case_ref, typology, subject_refs[], loss_amount? |
| fraud.ring.detected | cluster_ref, member_count, shared_elements_digest |
| fraud.ato.suspected | principal_ref, confidence, indicators[] (P1) |
| fraud.label.recorded | label_ref, subject_ref, label, usable_for_training |
| risk.score.computed | assessment_ref, occurrence_ref, level, score (sampled) |
| risk.level.changed | subject_or_session_ref, old_level, new_level |
| risk.threshold.changed | threshold_set_ref, scope |
| risk.model.activated / rolled_back | model_version, previous_version |

### 18.3.24 Contracts (CTR)

| Event | Payload |
|---|---|
| contract.drafted / negotiation_started | contract_ref, party_refs[] |
| contract.signed | contract_ref, signer_ref, signature_ref, signer_authority_ref |
| contract.activated / amended / suspended / resumed / terminated / expired / renewed | contract_ref, cause?, amendment_ref? |
| contract.breached | contract_ref, clause_ref, party_ref |
| contract.entitlements.derived | contract_ref, entitlement_grant_refs[] |

### 18.3.25 Continuity, Succession, Inheritance

| Event | Payload |
|---|---|
| continuity.coverage.gap_detected / restored | critical_role_ref, scope, gap_type |
| continuity.test.executed | plan_ref, result |
| succession.plan.updated | plan_ref, subject_ref |
| succession.life_event.claimed / verified / rejected / contested / confirmed | claim_ref, subject_ref, event_type |
| succession.authority.transferred | claim_ref, from_ref, to_ref, grant_refs[] |
| inheritance.disposition.executed | claim_ref, asset_selector_digest, disposition, beneficiary_ref? |

### 18.3.26 Platform (RGY, WFL, NTF, OBS)

| Event | Payload |
|---|---|
| registry.<code>.entry_proposed / admitted / registered / updated / deprecated / retired | registry, entry_code_or_ref, version |
| registry.<code>.snapshot_published | registry, snapshot_ref, version, digest |
| schema.version.published / deprecated | schema_ref |
| workflow.started / step_completed / task_assigned / task_completed / waiting / completed / failed / compensating / compensated | instance_ref, definition_ref, step?, task_ref? |
| notification.sent / delivered / failed / bounced | notification_ref, channel, template_ref |
| platform.slo.breached / recovered | slo_ref, service, burn_rate |
| platform.incident.declared / resolved | incident_ref, severity |

---

## 18.4 Payload Field Type Dictionary

Every payload field name in §18.3 has exactly one type, platform-wide: the same name always carries the same type in every event. A field suffixed `?` in the catalog is optional; a field suffixed `[]` is a list of the stated element type. Envelope fields (§18.0) are not repeated here. Event schemas in the Schema Registry are generated from §18.3 plus this dictionary, and the schema linter rejects any new payload field that is not in this dictionary.

### 18.4.1 Naming Rules

| Pattern | Type |
|---|---|
| `*_ref` | `UID` |
| `*_refs` | `List<UID>` |
| `*_digest` | `Digest` |
| `*_at`, `*_until` | `Timestamp` |
| `*_count` | `Int64` |
| `is_*` and boolean flags marked `:bool` | `Boolean` |

### 18.4.2 Fields by Type (498 fields)

| Type | Fields |
|---|---|
| `UID` | `account_ref`, `accountable_ref`, `agent_ref`, `alert_ref`, `amendment_ref`, `anchor_ref`, `appointment_ref`, `approval_ref`, `approver_ref`, `assessment_ref`, `assignment_ref`, `attestation_ref`, `attestation_result_ref`, `auditor_org_ref`, `auditor_ref`, `authenticator_ref`, `authority_ref`, `authorization_ref`, `basis_ref`, `batch_ref`, `beneficiary_ref`, `bg_ref`, `broken_link_ref`, `bundle_ref`, `campaign_ref`, `capture_ref`, `cascade_job_ref`, `case_ref`, `catalog_ref`, `ceiling_ref`, `ceremony_ref`, `cert_ref`, `change_ref`, `checkpoint_ref`, `child_instance_ref`, `child_key_ref`, `claim_ref`, `claimed_principal_ref`, `class_ref`, `clause_ref`, `client_ref`, `cluster_ref`, `command_ref`, `config_profile_ref`, `conflict_rule_ref`, `consent_ref`, `contract_ref`, `control_ref`, `controller_ref`, `credential_ref`, `critical_role_ref`, `crypto_shred_job_ref`, `data_asset_ref`, `decision_ref`, `declared_by`, `definition_ref`, `delegate_ref`, `delegation_ref`, `delegator_ref`, `deployer_ref`, `device_ref`, `disposition_by`, `driver_ref`, `drone_ref`, `dsr_ref`, `elevation_ref`, `engagement_ref`, `exception_ref`, `fiduciary_ref`, `finding_ref`, `fleet_ref`, `framework_ref`, `from_owner_ref`, `from_ref`, `given_by_ref`, `grant_ref`, `grantor_ref`, `group_ref`, `hit_ref`, `hold_ref`, `holder_ref`, `host_ref`, `household_ref`, `identifier_ref`, `incident_ref`, `initiated_by`, `instance_ref`, `investigation_ref`, `issued_by`, `item_ref`, `jurisdiction_ref`, `key_ref`, `label_ref`, `lease_ref`, `legal_hold_ref`, `legal_text_ref`, `location_ref`, `mandate_ref`, `manufacturer_ref`, `mechanism_ref`, `member_ref`, `merge_record_ref`, `merged_ref`, `mission_ref`, `model_ref`, `notification_ref`, `object_ref`, `obligation_ref`, `occurrence_ref`, `old_parent_ref`, `operator_ref`, `org_ref`, `original_ref`, `owner_ref`, `package_ref`, `pairwise_ref`, `parent_instance_ref`, `parent_key_ref`, `parent_ref`, `parent_session_ref`, `partner_ref`, `party_ref`, `pdp_ref`, `pep_ref`, `persona_ref`, `pia_ref`, `plan_ref`, `policy_ref`, `portal_ref`, `prev_owner_ref`, `principal_ref`, `processing_activity_ref`, `processor_ref`, `product_ref`, `profile_ref`, `propagation_job_ref`, `provider_ref`, `psession_ref`, `rationale_ref`, `recipient_ref`, `recording_ref`, `registration_jurisdiction_ref`, `regulation_ref`, `regulator_ref`, `relationship_ref`, `release_ref`, `remote_id_ref`, `report_ref`, `reported_by`, `request_ref`, `resource_ref`, `result_ref`, `reviewer_ref`, `revoked_by`, `robot_ref`, `role_ref`, `root_ref`, `rp_ref`, `rule_ref`, `run_ref`, `schema_ref`, `scope_ref`, `secret_ref`, `segment_ref`, `sensor_ref`, `service_ref`, `session_family_ref`, `session_ref`, `signal_ref`, `signature_ref`, `signer_authority_ref`, `signer_ref`, `site_ref`, `slo_ref`, `snapshot_ref`, `source_ref`, `subject_link_ref`, `subject_or_session_ref`, `subject_ref`, `successor_ref`, `survivor_ref`, `target_ref`, `task_ref`, `template_ref`, `tenant_ref`, `test_ref`, `threshold_set_ref`, `to_account_ref`, `to_owner_ref`, `to_ref`, `token_family_ref`, `tool_ref`, `txn_ref`, `ubo_principal_ref`, `value_ref`, `vehicle_ref`, `verification_ref`, `verifier_ref`, `violation_ref`, `visit_ref`, `visitor_ref`, `wipe_attestation_ref`, `workload_ref`, `zone_ref` |
| `List<UID>` | `accountable_party_refs`, `added`, `added_regulations`, `approver_refs`, `certification_refs`, `credential_refs`, `entitlement_grant_refs`, `grant_refs`, `holder_refs`, `identifier_refs`, `jurisdiction_refs`, `key_refs`, `model_refs`, `new_refs`, `object_refs`, `participants`, `party_refs`, `policy_refs`, `quorum_refs`, `removed`, `sample_refs`, `seal_signers`, `subject_refs`, `systems`, `targets`, `witnesses` |
| `Int64` | `accounted`, `affected_count`, `attempt`, `bundle_seq`, `cascade_count`, `chain_depth`, `count`, `delta_count`, `first_bad_record`, `item_count`, `max`, `member_count`, `occupancy`, `reattributed_evidence_count`, `record_count`, `record_refs_count`, `rotation_seq`, `rule_count`, `seq`, `status_index`, `step`, `steps`, `unaccounted`, `wave` |
| `Digest` | `airspace_cells_digest`, `args_digest`, `asset_selector_digest`, `chain_head_digest`, `constraints_digest`, `diff_digest`, `digest`, `drift_digest`, `evidence_digest`, `external_ref_digest`, `features_digest`, `findings_digest`, `merkle_root`, `model_digest`, `new_chain_digest`, `query_digest`, `result_digest`, `shared_elements_digest`, `source_digest`, `subject_digest`, `subject_identifier_digest`, `token_digest` |
| `Timestamp` | `deadline`, `due_at`, `effective_date`, `effective_from`, `expires_at`, `grace_until`, `lockout_until`, `next_refresh`, `not_after`, `suspended_until`, `valid_until` |
| `Score` | `classifier_score`, `composite.confidence`, `composite.score`, `confidence`, `divergence_rate`, `magnitude`, `match_score`, `new_score`, `old_score`, `score` |
| `Boolean` | `emergency`, `enabled`, `family`, `gap_detected`, `initiated_by_system`, `is_login`, `offline`, `restricted_recovery`, `usable_for_training` |
| `Decimal(18,6)` | `limit`, `measured`, `observed`, `quantity`, `remaining_quantity`, `threshold`, `usage` |
| `String<64>` | `from_version`, `min_rollback_version`, `model_version`, `previous_version`, `reference_values_version`, `to_version`, `version` |
| `Enum<Level>` | `level`, `new_level`, `old_level`, `risk_level`, `risk_rating`, `trust_level` |
| `Enum<AAL>` | `aal`, `aal_contribution`, `new_aal`, `required_aal` |
| `Enum<IAL>` | `assurance.ial`, `ial`, `ial_achieved`, `target_ial` |
| `Enum<SovereignDomainRegistry>` | `domain_code`, `from_domain`, `sovereign_domain`, `to_domain` |
| `Enum<StateMachine(kind)>` | `new_status`, `old_status`, `registration_status`, `state` |
| `Document` | `memorial_settings`, `new_value`, `old_value` |
| `Duration` | `duration`, `staleness`, `ttl` |
| `Enum<ReasonCodeRegistry>` | `failure_reason`, `reason`, `reason_code` |
| `Enum<TrustDomainRegistry>` | `trust_domain`, `trust_domain_a`, `trust_domain_b` |
| `List<Enum<PurposeRegistry>>` | `purposes`, `purposes.denied`, `purposes.granted` |
| `String<128>` | `location_observed`, `serial`, `service` |
| `ActionCode` | `action`, `attempted_action` |
| `Code` | `checks.name`, `metric` |
| `Decimal(10,3)` | `burn_rate`, `latency_ms` |
| `Enum<AlgorithmRegistry>` | `algorithm`, `algorithm_id` |
| `Enum<ChannelRegistry>` | `channel`, `source_channel` |
| `Enum<DetectionMethodRegistry>` | `detection`, `detection_method` |
| `Enum<FAL>` | `fal`, `fal_ceiling` |
| `Enum<RecoveryPathRegistry>` | `path`, `unlock_path` |
| `Enum<ResultRegistry>` | `result`, `review_outcome` |
| `Enum<ScreeningListRegistry>` | `list_source`, `list_type` |
| `Enum<ThreatLevelRegistry>` | `new_threat_level`, `old_threat_level` |
| `List<Code>` | `failing_checks`, `failure_claims` |
| `List<Enum<AuthnMethodRegistry>>` | `methods_offered`, `methods_used` |
| `Map<Code, Decimal(18,6)>` | `health_metrics`, `remaining_limits` |
| `Money` | `loss_amount`, `spend_total` |
| `ScopeSelector` | `scope`, `scope_selector` |
| `AssuranceVector` | `assurance` |
| `Decimal(5,2)` | `ownership_pct` |
| `Enum<AccountTypeRegistry>` | `account_type` |
| `Enum<AttestationPlatformRegistry>` | `platform` |
| `Enum<AttestationTypeRegistry>` | `attestation_type` |
| `Enum<AttributeRegistry>` | `attribute_code` |
| `Enum<AuthnMethodRegistry>` | `auth_method` |
| `Enum<AutonomyLevel>` | `max_autonomy` |
| `Enum<CauseCodeRegistry>` | `cause` |
| `Enum<CddLevelRegistry>` | `cdd_level` |
| `Enum<CertificateProfileRegistry>` | `profile` |
| `Enum<ChangeTypeRegistry>` | `change_type` |
| `Enum<CommandRegistry>` | `command_type` |
| `Enum<ComplianceFrameworkRegistry>` | `framework` |
| `Enum<ConflictTypeRegistry>` | `conflict_type` |
| `Enum<ConstraintTypeRegistry>` | `constraint` |
| `Enum<ControlTypeRegistry>` | `control_type` |
| `Enum<CoverageGapRegistry>` | `gap_type` |
| `Enum<CredentialFormatRegistry>` | `format` |
| `Enum<CredentialTierRegistry>` | `tier` |
| `Enum<DAL>` | `dal` |
| `Enum<DataCategoryRegistry>` | `data_category` |
| `Enum<DataSubjectRightRegistry>` | `right` |
| `Enum<DecisionStepRegistry>` | `deciding_step` |
| `Enum<DispositionRegistry>` | `disposition` |
| `Enum<ErrorCodeRegistry>` | `error` |
| `Enum<EvidenceTypeRegistry>` | `evidence_type` |
| `Enum<ExternalRegistrySourceRegistry>` | `registry_source` |
| `Enum<FeatureRegistry>` | `feature` |
| `Enum<FlagRegistry>` | `flag` |
| `Enum<FraudLabelRegistry>` | `label` |
| `Enum<FraudTypologyRegistry>` | `typology` |
| `Enum<GeofenceBreachRegistry>` | `breach_vector` |
| `Enum<GrantTypeRegistry>` | `grant_type` |
| `Enum<HouseholdRoleRegistry>` | `member_role` |
| `Enum<IdentifierNamespaceRegistry>` | `namespace` |
| `Enum<IdentityLinkTypeRegistry>` | `link_type` |
| `Enum<IsolationTierRegistry>` | `isolation_tier` |
| `Enum<JourneyRegistry>` | `journey` |
| `Enum<JurisdictionParameterRegistry>` | `parameter` |
| `Enum<KeyProtectionRegistry>` | `protection` |
| `Enum<KindRegistry>` | `kind` |
| `Enum<LawfulBasisRegistry>` | `basis` |
| `Enum<LifeEventTypeRegistry>` | `event_type` |
| `Enum<MandateKindRegistry>` | `mandate_kind` |
| `Enum<MethodRegistry>` | `method` |
| `Enum<ModeRegistry>` | `mode` |
| `Enum<ModelTypeRegistry>` | `model_type` |
| `Enum<ObligationRegistry>` | `obligation_type` |
| `Enum<OutcomeRegistry>` | `outcome` |
| `Enum<PersonaContextRegistry>` | `context` |
| `Enum<PolicyLayer>` | `layer` |
| `Enum<PrincipalTypeRegistry>` | `principal_type` |
| `Enum<ProtocolAdapterRegistry>` | `protocol_adapter` |
| `Enum<PurposeRegistry>` | `purpose` |
| `Enum<QueueRegistry>` | `queue` |
| `Enum<QuotaPeriodRegistry>` | `period` |
| `Enum<QuotaResourceRegistry>` | `resource` |
| `Enum<RegistrationStepRegistry>` | `last_step` |
| `Enum<RegistryCodeRegistry>` | `registry` |
| `Enum<RegulatoryReportRegistry>` | `report_type` |
| `Enum<RelationshipTypeRegistry>` | `type` |
| `Enum<RequestClassRegistry>` | `request_class` |
| `Enum<RiskLevel>` | `residual_risk` |
| `Enum<RiskTierRegistry>` | `risk_tier` |
| `Enum<RoleInRelationshipRegistry>` | `role` |
| `Enum<RootTypeRegistry>` | `root_type` |
| `Enum<RuleOrModelRegistry>` | `source_rule_or_model` |
| `Enum<SafetyParameterRegistry>` | `envelope_param` |
| `Enum<ScopeNodeTypeRegistry>` | `node_type` |
| `Enum<SessionBindingRegistry>` | `binding_type` |
| `Enum<SeverityRegistry>` | `severity` |
| `Enum<SharedSignalTypeRegistry>` | `signal_type` |
| `Enum<SideEffectClassRegistry>` | `side_effect_class` |
| `Enum<SignalSourceRegistry>` | `signal_source` |
| `Enum<SourceRegistry>` | `source` |
| `Enum<SovereignKeyDomainRegistry>` | `key_domain` |
| `Enum<StorageTierRegistry>` | `archive_tier` |
| `Enum<TriggerRegistry>` | `trigger` |
| `Enum<TrustAnchorTypeRegistry>` | `anchor_type` |
| `Enum<TrustDimensionRegistry>` | `dimension` |
| `Enum<TrustLevel>` | `composite.level` |
| `Enum<VerificationMethodRegistry>` | `verification_method` |
| `Enum{CERTIFY, REVOKE, DELEGATE}` | `decision` |
| `Enum{IN, OUT, UP, DOWN}` | `direction` |
| `Enum{PASS, FAIL}` | `checks.result` |
| `Enum{POSITIVE, NEGATIVE}` | `polarity` |
| `Enum{STATIC, RUNTIME}` | `detected_at` |
| `List<Enum<CredentialTypeRegistry>>` | `credential_types` |
| `List<Enum<EvidenceTypeRegistry>>` | `evidence_types` |
| `List<Enum<JurisdictionRegistry>>` | `jurisdictions` |
| `List<Enum<ReasonCodeRegistry>>` | `reason_codes` |
| `List<Enum<RiskFactorRegistry>>` | `indicators` |
| `List<Enum<ScreeningListRegistry>>` | `lists` |
| `List<Ref<AttributeDefinition>>` | `disclosed_claims` |
| `List<Ref<EntitlementCatalogItem>>` | `items` |
| `List<SignalContribution>` | `top_contributors` |
| `List<String<128>>` | `key_ids` |
| `List<String<35>>` | `locales` |
| `List<{name: Code, result: Enum{PASS, FAIL}}>` | `checks` |
| `String<256>` | `entry_code_or_ref` |
| `String<35>` | `locale` |
| `SubjectSelector` | `grantee_selector` |
| `{first: Int64, last: Int64}` | `range` |
| `{maturity_rating_max, spend_limit: Money, purchase_requires_approval: Boolean, pin_protected: Boolean}` | `restrictions` |
| `{score: Score, confidence: Score, level: Enum<TrustLevel>}` | `composite` |

### 18.4.3 Field Notes

| Field | Note |
|---|---|
| `action` | Action Registry code |
| `assurance` | {ial, aal_max_enrolled, dal, wal, gal} |
| `burn_rate` | Multiple of error-budget rate |
| `declared_by` | Principal ref |
| `direction` | Portal direction or trust level direction |
| `disclosed_claims` | Attribute codes only; never values |
| `disposition` | Values depend on aggregate: screening, retention, inheritance |
| `disposition_by` | Principal ref |
| `entry_code_or_ref` | Registry code or UID |
| `event_type` | DEATH, INCAPACITY, DISSOLUTION, MERGER |
| `first_bad_record` | Ledger position |
| `initiated_by` | Principal ref |
| `issued_by` | Principal ref |
| `latency_ms` | Milliseconds |
| `level` | Trust T0–T5 or Risk R0–R4 by event domain; risk_level and risk_rating are R-scale, trust_level is T-scale |
| `limit` | Quota or envelope limit in the unit of the measured quantity |
| `locale` | BCP-47 |
| `locales` | BCP-47 |
| `location_observed` | Storage or processing location code reported by provider |
| `max` | Zone occupancy maximum |
| `memorial_settings` | Schema: identity/memorial-settings |
| `metric` | Metric name |
| `mode` | Policy mode, degraded mode, or safe-state mode by event |
| `new_level` | Trust T0–T5 or Risk R0–R4 by event domain; risk_level and risk_rating are R-scale, trust_level is T-scale |
| `observed` | Observed metric value |
| `old_level` | Trust T0–T5 or Risk R0–R4 by event domain; risk_level and risk_rating are R-scale, trust_level is T-scale |
| `old_value` | Parameter value before change (non-personal parameters only) |
| `ownership_pct` | Percent |
| `participants` | Principal refs |
| `path` | ALT_AUTHENTICATOR, REPROOFING, TRUSTEE, ADMIN |
| `quantity` | Quota units consumed |
| `range` | Ledger positions |
| `reported_by` | Principal ref |
| `resource` | Quota-governed resource |
| `revoked_by` | Principal ref |
| `risk_level` | Trust T0–T5 or Risk R0–R4 by event domain; risk_level and risk_rating are R-scale, trust_level is T-scale |
| `risk_rating` | Trust T0–T5 or Risk R0–R4 by event domain; risk_level and risk_rating are R-scale, trust_level is T-scale |
| `role` | Partner role IDP or RP |
| `scope` | Canonical scope selector (§06.3) |
| `seal_signers` | Key refs |
| `serial` | Certificate serial |
| `service` | Deployment-unit or service name |
| `source` | Trust source, assignment source, or capture source by event |
| `systems` | Data asset system refs |
| `targets` | PDP fleet or edge-group refs |
| `top_contributors` | Max 10 |
| `trust_level` | Trust T0–T5 or Risk R0–R4 by event domain; risk_level and risk_rating are R-scale, trust_level is T-scale |
| `value_ref` | Reference to protected value; raw value never in event for PERSONAL+ |
| `version` | Opaque version label; integer versions rendered as decimal strings |
| `witnesses` | Principal refs |
