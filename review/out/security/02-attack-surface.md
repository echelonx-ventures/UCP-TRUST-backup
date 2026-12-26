# Attack surface: 323 HTTP routes

Generated from the live route table. `Admin action` is what the handler authorizes against the caller's authority chain; services enforce further rules (SoD, ownership, state).

| Method | Route | Authentication | Admin action | Rate limit | Handler |
|---|---|---|---|---|---|
| GET | `/v1/health` | none | — | exempt | health |
| GET | `/v1/ready` | none | — | exempt | ready |
| GET | `/metrics` | none | — | exempt | metrics |
| POST | `/v1/platform/tenants` | platform | — | ip_anon (unauthenticated) / principal | create_tenant |
| POST | `/v1/auth/enroll/password` | optional | — | ip_auth | enroll_password |
| POST | `/v1/auth/enroll/totp` | optional | — | ip_auth | enroll_totp |
| POST | `/v1/auth/enroll/device-key` | optional | — | ip_auth | enroll_device |
| POST | `/v1/auth/login` | tenant | — | ip_auth + user_auth | login |
| POST | `/v1/auth/device/challenge` | tenant | — | ip_auth | device_challenge |
| POST | `/v1/auth/device/login` | tenant | — | ip_auth | device_login |
| POST | `/v1/auth/step-up/totp` | session | — | tenant + principal/client | step_up_totp |
| POST | `/v1/auth/step-up/device` | session | — | tenant + principal/client | step_up_device |
| POST | `/v1/auth/logout` | session | — | tenant + principal/client | logout |
| POST | `/v1/auth/webauthn/register/options` | optional | — | ip_auth | wa_reg_options |
| POST | `/v1/auth/webauthn/register` | optional | — | ip_auth | wa_register |
| POST | `/v1/auth/webauthn/login/options` | tenant | — | ip_auth | wa_login_options |
| POST | `/v1/auth/webauthn/login` | tenant | — | ip_auth | wa_login |
| POST | `/v1/auth/step-up/webauthn/options` | session | — | tenant + principal/client | wa_stepup_options |
| POST | `/v1/auth/step-up/webauthn` | session | — | tenant + principal/client | wa_stepup |
| PUT | `/v1/webauthn/policy` | session | `ucp:authenticator.policy` | tenant + principal/client | wa_policy |
| POST | `/v1/webauthn/trust-anchors` | session | `ucp:authenticator.policy` | tenant + principal/client | wa_anchor |
| GET | `/v1/me` | session | `ucp:self.read` | tenant + principal/client | me |
| POST | `/v1/scopes` | session | `ucp:scope.create` | tenant + principal/client | create_scope |
| PUT | `/v1/scopes/{uid}/ceiling` | session | `ucp:ceiling.set` | tenant + principal/client | set_ceiling |
| POST | `/v1/actions` | session | `ucp:action.register` | tenant + principal/client | register_action |
| POST | `/v1/roles` | session | `ucp:role.define` | tenant + principal/client | define_role |
| POST | `/v1/sod-rules` | session | `ucp:sod.define` | tenant + principal/client | define_sod |
| PUT | `/v1/birthright/{department}` | session | `ucp:birthright.set` | tenant + principal/client | set_birthright |
| POST | `/v1/role-assignments` | session | `ucp:role_assignment.create` | tenant + principal/client | assign_role |
| POST | `/v1/grants` | session | `ucp:grant.issue` | tenant + principal/client | issue_admin_grant |
| POST | `/v1/grants/{uid}/revoke` | session | `ucp:grant.revoke` | tenant + principal/client | revoke_grant |
| GET | `/v1/grants/{uid}/chain` | session | `ucp:grant.read` | tenant + principal/client | grant_chain |
| GET | `/v1/principals/{uid}/roles` | session | `ucp:principal.read` | tenant + principal/client | principal_roles |
| PUT | `/v1/policies/{name}` | session | `ucp:policy.author` | tenant + principal/client | policy_draft |
| POST | `/v1/policies/{name}/{step}` | session | — | tenant + principal/client | policy_step |
| GET | `/v1/policies` | session | `ucp:policy.author` | tenant + principal/client | policy_list |
| POST | `/v1/hr/events` | client | `ucp:hr.event` | tenant + principal/client | hr_event |
| POST | `/v1/access-requests` | session | `ucp:access_request.submit` | tenant + principal/client | submit_request |
| POST | `/v1/access-requests/{uid}/decision` | session | `ucp:access_request.decide` | tenant + principal/client | decide_request |
| GET | `/v1/access-requests/{uid}` | session | `ucp:principal.read`, `ucp:self.read` | tenant + principal/client | get_request |
| GET | `/v1/approvals` | session | `ucp:self.read` | tenant + principal/client | my_approvals |
| GET | `/v1/certifications` | session | `ucp:self.read` | tenant + principal/client | my_items |
| POST | `/v1/certifications/{uid}/decision` | session | `ucp:certification.decide` | tenant + principal/client | decide_item |
| POST | `/v1/decisions` | client | `ucp:decision.evaluate` | tenant + principal/client | decide |
| GET | `/v1/evidence/verify` | session | `ucp:evidence.read` | tenant + principal/client | evidence_verify |
| POST | `/v1/evidence/seal` | session | `ucp:evidence.seal` | tenant + principal/client | evidence_seal |
| GET | `/v1/evidence` | session | `ucp:evidence.read` | tenant + principal/client | evidence_query |
| GET | `/v1/events/{domain}` | session | `ucp:events.read` | tenant + principal/client | events |
| GET | `/v1/directory` | session | `ucp:principal.read` | tenant + principal/client | directory |
| GET | `/v1/roles` | session | `ucp:catalog.read` | tenant + principal/client | list_roles |
| GET | `/v1/actions` | session | `ucp:catalog.read` | tenant + principal/client | list_actions |
| GET | `/v1/scopes` | session | `ucp:catalog.read` | tenant + principal/client | list_scopes |
| GET | `/v1/sod-rules` | session | `ucp:catalog.read` | tenant + principal/client | list_sod |
| GET | `/v1/birthright` | session | `ucp:catalog.read` | tenant + principal/client | list_birthright |
| GET | `/v1/catalog/requestable-roles` | session | `ucp:self.read` | tenant + principal/client | requestable_roles |
| POST | `/v1/auth/sso-cookie` | session | `ucp:self.read` | tenant + principal/client | sso_cookie |
| GET | `/ui{file}?` | none | — | ip_anon (unauthenticated) / principal | ui |
| POST | `/v1/registrations` | tenant | — | ip_auth | reg_start |
| POST | `/v1/registrations/{uid}/verify` | tenant | — | ip_auth | reg_verify |
| POST | `/v1/registrations/{uid}/guardian` | tenant | — | ip_auth | reg_guardian |
| GET | `/v1/registration/notice` | tenant | — | ip_anon (unauthenticated) / principal | reg_notice |
| GET | `/v1/registration/settings` | session | `ucp:registration.configure` | tenant + principal/client | reg_settings_get |
| PUT | `/v1/registration/settings` | session | `ucp:registration.configure` | tenant + principal/client | reg_settings_put |
| GET | `/v1/registrations/review` | session | `ucp:registration.review` | tenant + principal/client | reg_review_list |
| POST | `/v1/registrations/{uid}/review` | session | `ucp:registration.review` | tenant + principal/client | reg_review |
| POST | `/v1/consent/templates` | session | `ucp:consent.manage` | tenant + principal/client | consent_template |
| POST | `/v1/consent/receipts/verify` | tenant | — | ip_anon (unauthenticated) / principal | consent_verify_receipt |
| POST | `/v1/lawful-bases` | session | `ucp:consent.manage` | tenant + principal/client | lawful_basis |
| GET | `/v1/me/consents` | session | `ucp:self.read` | tenant + principal/client | my_consents |
| POST | `/v1/me/consents` | session | `ucp:self.manage` | tenant + principal/client | my_consent_grant |
| POST | `/v1/me/consents/{uid}/withdraw` | session | `ucp:self.manage` | tenant + principal/client | my_consent_withdraw |
| GET | `/v1/me/privacy-requests` | session | `ucp:self.read` | tenant + principal/client | my_dsrs |
| POST | `/v1/me/privacy-requests` | session | `ucp:self.manage` | tenant + principal/client | my_dsr_submit |
| POST | `/v1/me/privacy-requests/{uid}/verify` | session | `ucp:self.manage` | tenant + principal/client | my_dsr_verify |
| GET | `/v1/me/privacy-requests/{uid}/export` | session | `ucp:self.read` | tenant + principal/client | my_dsr_export |
| GET | `/v1/privacy/requests` | session | `ucp:privacy.manage` | tenant + principal/client | dsr_list |
| GET | `/v1/privacy/overdue` | session | `ucp:privacy.manage` | tenant + principal/client | dsr_overdue |
| POST | `/v1/privacy/requests/{uid}/{op}` | session | `ucp:privacy.manage` | tenant + principal/client | dsr_op |
| POST | `/v1/privacy/requests/{uid}/assets/{asset}/complete` | session | `ucp:privacy.manage` | tenant + principal/client | dsr_asset_done |
| POST | `/v1/privacy/assets` | session | `ucp:privacy.manage` | tenant + principal/client | privacy_asset |
| POST | `/v1/legal-holds` | session | `ucp:legal_hold.manage` | tenant + principal/client | hold_place |
| POST | `/v1/legal-holds/{uid}/release` | session | `ucp:legal_hold.manage` | tenant + principal/client | hold_release |
| POST | `/v1/me/proofing` | session | `ucp:self.manage` | tenant + principal/client | my_proofing_start |
| POST | `/v1/me/proofing/{uid}/evidence` | session | `ucp:self.manage` | tenant + principal/client | my_proofing_evidence |
| GET | `/v1/me/proofing/{uid}` | session | `ucp:self.read` | tenant + principal/client | my_proofing_get |
| GET | `/v1/proofing/reviews` | session | `ucp:proofing.review` | tenant + principal/client | proofing_reviews |
| POST | `/v1/proofing/{uid}/review` | session | `ucp:proofing.review` | tenant + principal/client | proofing_review |
| POST | `/v1/screening` | session | `ucp:screening.manage` | tenant + principal/client | screening_start |
| POST | `/v1/screening/{uid}/dispose` | session | `ucp:screening.manage` | tenant + principal/client | screening_dispose |
| GET | `/v1/fraud/alerts` | session | `ucp:fraud.manage` | tenant + principal/client | fraud_alerts |
| POST | `/v1/fraud/alerts/{uid}/{op}` | session | `ucp:fraud.manage` | tenant + principal/client | fraud_alert_op |
| POST | `/v1/fraud/cases` | session | `ucp:fraud.manage` | tenant + principal/client | fraud_case_open |
| POST | `/v1/fraud/cases/{uid}/decide` | session | `ucp:fraud.manage` | tenant + principal/client | fraud_case_decide |
| POST | `/v1/fraud/cases/{uid}/close` | session | `ucp:fraud.manage` | tenant + principal/client | fraud_case_close |
| POST | `/v1/machine-clients` | session | `ucp:grant.issue` | tenant + principal/client | machine_client |
| POST | `/v1/credential-types` | session | `ucp:credential.issue` | tenant + principal/client | vc_type |
| POST | `/v1/credential-offers` | session | `ucp:credential.issue` | tenant + principal/client | vc_offer |
| POST | `/v1/credentials/{uid}/revoke` | session | `ucp:credential.issue` | tenant + principal/client | vc_revoke |
| POST | `/v1/trust-frameworks` | session | `ucp:trust_framework.manage` | tenant + principal/client | vc_framework |
| POST | `/v1/trust-frameworks/{fid}/approve` | session | `ucp:trust_framework.manage` | tenant + principal/client | vc_framework_approve |
| POST | `/v1/trust-frameworks/{fid}/trust-list` | session | `ucp:trust_framework.manage` | tenant + principal/client | vc_trust_list |
| POST | `/v1/trusted-issuers` | session | `ucp:trust_framework.manage` | tenant + principal/client | vc_issuer |
| POST | `/v1/presentation-requests` | session | `ucp:self.manage` | tenant + principal/client | vp_request |
| GET | `/v1/presentation-requests/{uid}/result` | session | `ucp:self.read` | tenant + principal/client | vp_result |
| GET | `/credentials/{tenant}/.well-known/openid-credential-issuer` | none | — | ip_anon (unauthenticated) / principal | ci_metadata |
| GET | `/credentials/{tenant}/jwks` | none | — | ip_anon (unauthenticated) / principal | ci_jwks |
| POST | `/credentials/{tenant}/token` | none | — | ip_auth | ci_token |
| POST | `/credentials/{tenant}/credential` | none | — | ip_anon (unauthenticated) / principal | ci_credential |
| GET | `/credentials/{tenant}/status/{n}` | none | — | ip_anon (unauthenticated) / principal | ci_status |
| GET | `/verify/{tenant}/requests/{uid}` | none | — | ip_anon (unauthenticated) / principal | vp_get |
| POST | `/verify/{tenant}/presentations/{uid}` | none | — | ip_anon (unauthenticated) / principal | vp_submit |
| POST | `/v1/compute-platforms` | session | `ucp:workload.manage` | tenant + principal/client | mid_platform |
| POST | `/v1/services` | session | `ucp:workload.manage` | tenant + principal/client | mid_service |
| POST | `/v1/services/{uid}/retire` | session | `ucp:workload.manage` | tenant + principal/client | mid_retire |
| POST | `/v1/workloads/{uid}/revoke` | session | `ucp:workload.manage` | tenant + principal/client | mid_revoke |
| POST | `/v1/secrets` | session | `ucp:workload.manage` | tenant + principal/client | mid_secret_put |
| POST | `/v1/trust-federations` | session | `ucp:workload.manage` | tenant + principal/client | mid_federate |
| POST | `/v1/trust-federations/{domain}/approve` | session | `ucp:workload.manage` | tenant + principal/client | mid_federate_approve |
| GET | `/v1/workload/issuer-key` | tenant | — | ip_anon (unauthenticated) / principal | mid_issuer_key |
| POST | `/v1/workload/challenge` | tenant | — | ip_auth | mid_challenge |
| POST | `/v1/workload/credential` | tenant | — | ip_anon (unauthenticated) / principal | mid_credential |
| POST | `/v1/workload/federated-exchange` | tenant | — | ip_anon (unauthenticated) / principal | mid_fed_exchange |
| POST | `/v1/workload/transaction-tokens` | workload | — | tenant + principal/client | mid_txn |
| GET | `/v1/workload/subject-profile/{uid}` | workload | — | tenant + principal/client | mid_subject_profile |
| GET | `/v1/workload/secrets/{path}` | workload | — | tenant + principal/client | mid_secret_get |
| POST | `/v1/model-providers` | session | `ucp:agent.govern` | tenant + principal/client | ag_provider |
| POST | `/v1/agent-classes` | session | `ucp:agent.govern` | tenant + principal/client | ag_class |
| POST | `/v1/agent-classes/{uid}/certify` | session | `ucp:agent.govern` | tenant + principal/client | ag_certify |
| POST | `/v1/agents` | session | `ucp:agent.manage` | tenant + principal/client | ag_create |
| GET | `/v1/agents/{uid}` | session | `ucp:catalog.read` | tenant + principal/client | ag_get |
| POST | `/v1/agents/{uid}/model` | session | `ucp:agent.manage` | tenant + principal/client | ag_model |
| POST | `/v1/agents/{uid}/approve` | session | `ucp:agent.manage` | tenant + principal/client | ag_approve |
| POST | `/v1/agents/{uid}/{op}` | session | `ucp:agent.manage` | tenant + principal/client | ag_op |
| POST | `/v1/agents/{uid}/kill` | session | `ucp:agent.manage` | tenant + principal/client | ag_kill |
| POST | `/v1/agent-tools` | session | `ucp:tool.manage` | tenant + principal/client | ag_tool |
| POST | `/v1/agents/{uid}/tool-grants` | session | `ucp:agent.manage` | tenant + principal/client | ag_grant |
| GET | `/v1/agent-runs/{uid}/export` | session | `ucp:agent.manage` | tenant + principal/client | ag_export |
| POST | `/v1/me/mandates` | session | `ucp:self.manage` | tenant + principal/client | my_mandate |
| POST | `/v1/me/mandates/{uid}/{op}` | session | `ucp:self.manage` | tenant + principal/client | my_mandate_op |
| GET | `/v1/me/checkpoints` | session | `ucp:self.read` | tenant + principal/client | my_checkpoints |
| POST | `/v1/me/checkpoints/{uid}` | session | `ucp:self.manage` | tenant + principal/client | my_checkpoint_decide |
| POST | `/v1/agent/runs` | agent | — | tenant + principal/client | agent_run_start |
| POST | `/v1/agent/runs/{uid}/complete` | agent | — | tenant + principal/client | agent_run_complete |
| POST | `/v1/agent/invoke` | agent | — | tenant + principal/client | agent_invoke |
| POST | `/v1/agent/mandates/{uid}/delegate` | agent | — | tenant + principal/client | agent_delegate |
| GET | `/v1/jurisdictions/{code}/parameters/{name}` | session | `ucp:catalog.read` | tenant + principal/client | jur_param |
| POST | `/v1/jurisdiction-overrides` | session | `ucp:jurisdiction.manage` | tenant + principal/client | jur_override |
| POST | `/v1/jurisdiction-overrides/{uid}/approve` | session | `ucp:jurisdiction.manage` | tenant + principal/client | jur_override_approve |
| GET | `/v1/jurisdictions/{code}/holidays/{year}` | tenant | — | ip_anon (unauthenticated) / principal | jur_holidays |
| POST | `/v1/jurisdictions/{code}/holidays` | session | `ucp:jurisdiction.manage` | tenant + principal/client | jur_holidays_add |
| POST | `/v1/legal-texts` | session | `ucp:legal_text.manage` | tenant + principal/client | lt_draft |
| POST | `/v1/legal-texts/{uid}/approve` | session | `ucp:legal_text.manage` | tenant + principal/client | lt_approve |
| GET | `/v1/legal-texts/{kind}/{jur}` | tenant | — | ip_anon (unauthenticated) / principal | lt_resolve |
| GET | `/v1/me/contact-endpoints` | session | `ucp:self.read` | tenant + principal/client | ep_list |
| POST | `/v1/me/contact-endpoints` | session | `ucp:self.manage` | tenant + principal/client | ep_add |
| POST | `/v1/me/contact-endpoints/{uid}/{op}` | session | `ucp:self.manage` | tenant + principal/client | ep_op |
| GET | `/v1/me/notification-preferences` | session | `ucp:self.read` | tenant + principal/client | pref_get |
| PUT | `/v1/me/notification-preferences` | session | `ucp:self.manage` | tenant + principal/client | pref_put |
| POST | `/v1/notification-templates` | session | `ucp:notification.manage` | tenant + principal/client | ntf_template |
| POST | `/v1/notifications/dispatch` | session | `ucp:notification.manage` | tenant + principal/client | ntf_dispatch |
| POST | `/v1/notifications/provider-status` | client | `ucp:notification.callback` | tenant + principal/client | ntf_status |
| POST | `/v1/continuity-plans` | session | `ucp:continuity.manage` | tenant + principal/client | cp_create |
| GET | `/v1/continuity-plans/overdue-tests` | session | `ucp:continuity.manage` | tenant + principal/client | cp_overdue |
| GET | `/v1/continuity-plans/{uid}` | session | `ucp:continuity.manage` | tenant + principal/client | cp_get |
| POST | `/v1/continuity-plans/{uid}/{op}` | session | `ucp:continuity.manage` | tenant + principal/client | cp_op |
| GET | `/v1/me/succession-plan` | session | `ucp:self.read` | tenant + principal/client | sp_get |
| POST | `/v1/me/succession-plan` | session | `ucp:self.manage` | tenant + principal/client | sp_create |
| POST | `/v1/me/succession-plan/{uid}/revoke` | session | `ucp:self.manage` | tenant + principal/client | sp_revoke |
| POST | `/v1/life-event-claims` | session | `ucp:self.manage` | tenant + principal/client | lec_submit |
| GET | `/v1/life-event-claims/{uid}` | session | `ucp:succession.adjudicate` | tenant + principal/client | lec_get |
| POST | `/v1/life-event-claims/{uid}/{op}` | session | `ucp:self.manage` | tenant + principal/client | lec_op |
| POST | `/v1/life-event-claims/{uid}/{op}` | session | `ucp:succession.adjudicate` | tenant + principal/client | lec_review |
| GET | `/v1/life-event-claims/{uid}/copy` | session | `ucp:self.read` | tenant + principal/client | lec_copy |
| POST | `/v1/succession/confirm-due` | session | `ucp:succession.adjudicate` | tenant + principal/client | lec_confirm_due |
| POST | `/v1/investigations` | session | `ucp:investigation.open` | tenant + principal/client | inv_open |
| GET | `/v1/investigations/{uid}` | session | `ucp:investigation.conduct` | tenant + principal/client | inv_get |
| GET | `/v1/investigations/{uid}/captures/{cap}` | session | `ucp:investigation.conduct` | tenant + principal/client | inv_view |
| GET | `/v1/investigations/{uid}/custody` | session | `ucp:investigation.conduct` | tenant + principal/client | inv_custody |
| POST | `/v1/investigations/{uid}/{op}` | session | `ucp:investigation.conduct` | tenant + principal/client | inv_op |
| POST | `/v1/fairness/evaluations` | session | `ucp:fairness.evaluate` | tenant + principal/client | fair_eval |
| GET | `/v1/fairness/evaluations` | session | `ucp:fairness.evaluate` | tenant + principal/client | fair_history |
| POST | `/v1/provisioning-targets` | session | `ucp:provisioning.manage` | tenant + principal/client | pv_register |
| GET | `/v1/provisioning-targets/{uid}` | session | `ucp:provisioning.manage` | tenant + principal/client | pv_get |
| GET | `/v1/provisioning-targets/{uid}/accounts` | session | `ucp:provisioning.manage` | tenant + principal/client | pv_accounts |
| GET | `/v1/provisioning-targets/{uid}/operations` | session | `ucp:provisioning.manage` | tenant + principal/client | pv_ops |
| POST | `/v1/provisioning-targets/{uid}/{op}` | session | `ucp:provisioning.manage` | tenant + principal/client | pv_op |
| POST | `/v1/manufacturers` | session | `ucp:device.manage` | tenant + principal/client | mfr_register |
| POST | `/v1/manufacturers/{name}/reference-values` | session | `ucp:device.manage` | tenant + principal/client | mfr_refvals |
| POST | `/v1/device-models` | session | `ucp:device.manage` | tenant + principal/client | model_register |
| POST | `/v1/devices/import` | session | `ucp:device.manage` | tenant + principal/client | device_import |
| POST | `/v1/devices/claim` | session | `ucp:device.manage` | tenant + principal/client | device_claim |
| GET | `/v1/devices/{uid}` | session | `ucp:catalog.read` | tenant + principal/client | device_get |
| POST | `/v1/devices/{uid}/{op}` | session | `ucp:device.manage`, `ucp:self.manage` | tenant + principal/client | device_op |
| POST | `/v1/devices/{uid}/commands` | session | `ucp:self.read` | tenant + principal/client | device_command |
| POST | `/v1/device-commands/{uid}/approve` | session | `ucp:self.read` | tenant + principal/client | device_command_approve |
| POST | `/v1/device/bootstrap/challenge` | tenant | — | ip_anon (unauthenticated) / principal | boot_challenge |
| POST | `/v1/device/bootstrap/attest` | tenant | — | ip_anon (unauthenticated) / principal | boot_attest |
| POST | `/v1/device/bootstrap/credential` | tenant | — | ip_anon (unauthenticated) / principal | boot_credential |
| POST | `/v1/device/challenge` | device | — | tenant + principal/client | dev_challenge |
| POST | `/v1/device/attest` | device | — | tenant + principal/client | dev_attest |
| POST | `/v1/device/telemetry` | device | — | tenant + principal/client | dev_telemetry |
| GET | `/v1/device/commands` | device | — | tenant + principal/client | dev_commands |
| POST | `/v1/device/commands/ack` | device | — | tenant + principal/client | dev_ack |
| GET | `/v1/device/updates` | device | — | tenant + principal/client | dev_updates |
| POST | `/v1/device/updates/report` | device | — | tenant + principal/client | dev_update_report |
| POST | `/v1/device/wipe` | device | — | tenant + principal/client | dev_wipe |
| GET | `/v1/device/vehicle-keys` | device | — | tenant + principal/client | dev_vehicle_keys |
| POST | `/v1/firmware-releases` | session | `ucp:firmware.release` | tenant + principal/client | fw_release |
| POST | `/v1/firmware-releases/{uid}/approve` | session | `ucp:firmware.approve` | tenant + principal/client | fw_approve |
| POST | `/v1/ota-campaigns` | session | `ucp:ota.manage` | tenant + principal/client | ota_create |
| GET | `/v1/ota-campaigns/{uid}` | session | `ucp:catalog.read` | tenant + principal/client | ota_get |
| POST | `/v1/ota-campaigns/{uid}/{op}` | session | `ucp:ota.approve` | tenant + principal/client | ota_op |
| POST | `/v1/assets` | session | `ucp:fleet.manage` | tenant + principal/client | asset_register |
| POST | `/v1/assets/{uid}/operators` | session | `ucp:fleet.manage` | tenant + principal/client | asset_operator |
| POST | `/v1/assets/{uid}/recall` | any | `ucp:fleet.manage` | tenant + principal/client | asset_recall |
| POST | `/v1/vehicles/{uid}/driver-authorizations` | session | `ucp:fleet.manage` | tenant + principal/client | driver_authorize |
| POST | `/v1/driver-authorizations/{uid}/revoke` | session | `ucp:fleet.manage` | tenant + principal/client | driver_revoke |
| POST | `/v1/me/driver-authorizations/{uid}/bind` | session | `ucp:self.manage` | tenant + principal/client | driver_bind |
| POST | `/v1/missions` | session | `ucp:self.manage` | tenant + principal/client | mission_request |
| GET | `/v1/missions/{uid}` | session | `ucp:self.read` | tenant + principal/client | mission_get |
| POST | `/v1/missions/{uid}/{op}` | session | `ucp:self.manage` | tenant + principal/client | mission_op |
| POST | `/v1/missions/{uid}/airspace` | client | `ucp:airspace.decide` | tenant + principal/client | mission_airspace |
| POST | `/v1/sites` | session | `ucp:site.manage` | tenant + principal/client | site_create |
| POST | `/v1/sites/{uid}/spaces` | session | `ucp:site.manage` | tenant + principal/client | space_create |
| POST | `/v1/sites/{uid}/portals` | session | `ucp:site.manage` | tenant + principal/client | portal_create |
| POST | `/v1/sites/{uid}/commission` | session | `ucp:site.manage` | tenant + principal/client | site_commission |
| GET | `/v1/zones/{uid}/egress-paths` | session | `ucp:catalog.read` | tenant + principal/client | zone_egress |
| GET | `/v1/occupancy/{uid}` | session | `ucp:catalog.read` | tenant + principal/client | zone_occupancy |
| POST | `/v1/access-schedules` | session | `ucp:site.manage` | tenant + principal/client | schedule_create |
| PUT | `/v1/threat-levels/{site}` | any | `ucp:emergency.declare` | tenant + principal/client | threat_declare |
| GET | `/v1/threat-levels/{site}` | any | `ucp:physical.controller` | tenant + principal/client | threat_get |
| POST | `/v1/threat-levels/{site}/ack` | client | `ucp:physical.controller` | tenant + principal/client | threat_ack |
| GET | `/v1/muster/{site}` | session | `ucp:muster.read` | tenant + principal/client | muster |
| POST | `/v1/digital-keys` | session | `ucp:digital_key.issue` | tenant + principal/client | key_issue |
| POST | `/v1/digital-keys/{uid}/{op}` | session | `ucp:digital_key.issue` | tenant + principal/client | key_op |
| GET | `/v1/me/keys` | session | `ucp:self.read` | tenant + principal/client | my_keys |
| POST | `/v1/me/keys/{uid}/bind` | session | `ucp:self.manage` | tenant + principal/client | my_key_bind |
| POST | `/v1/me/keys/{uid}/share` | session | `ucp:self.manage` | tenant + principal/client | my_key_share |
| POST | `/v1/visits` | session | `ucp:visit.create` | tenant + principal/client | visit_create |
| POST | `/v1/visits/{uid}/{op}` | session | `ucp:visit.manage` | tenant + principal/client | visit_op |
| GET | `/v1/physical/key-list/{site}` | client | `ucp:physical.controller` | tenant + principal/client | ctl_key_list |
| POST | `/v1/physical/access` | client | `ucp:physical.controller` | tenant + principal/client | ctl_access |
| POST | `/v1/physical/evidence` | client | `ucp:physical.controller` | tenant + principal/client | ctl_evidence |
| POST | `/v1/federation/partners` | session | `ucp:federation.manage` | tenant + principal/client | register_partner |
| POST | `/v1/federation/saml-sps` | session | `ucp:federation.manage` | tenant + principal/client | saml_register |
| GET | `/saml/{tenant}/metadata` | none | — | ip_anon (unauthenticated) / principal | saml_metadata |
| GET | `/saml/{tenant}/sso` | none | — | ip_anon (unauthenticated) / principal | saml_sso |
| GET | `/v1/federation/partners` | session | `ucp:federation.manage` | tenant + principal/client | list_partners |
| POST | `/v1/federation/partners/{cid}/{op}` | session | `ucp:federation.manage` | tenant + principal/client | partner_op |
| PUT | `/v1/pam/policies/{role}` | session | `ucp:pam.manage` | tenant + principal/client | pam_policy |
| POST | `/v1/me/elevations` | session | `ucp:self.elevate` | tenant + principal/client | pam_request |
| GET | `/v1/pam/elevations` | session | `ucp:pam.approve` | tenant + principal/client | pam_list |
| GET | `/v1/pam/elevations/{uid}` | session | `ucp:self.elevate` | tenant + principal/client | pam_get |
| POST | `/v1/pam/elevations/{uid}/{op}` | session | `ucp:pam.approve`, `ucp:self.elevate` | tenant + principal/client | pam_op |
| POST | `/v1/break-glass/profiles` | session | `ucp:break_glass.manage` | tenant + principal/client | bg_profile |
| POST | `/v1/break-glass` | session | `ucp:self.break_glass` | tenant + principal/client | bg_request |
| GET | `/v1/break-glass/overdue-reviews` | session | `ucp:break_glass.review` | tenant + principal/client | bg_overdue |
| GET | `/v1/break-glass/{uid}` | session | `ucp:self.break_glass` | tenant + principal/client | bg_get |
| POST | `/v1/break-glass/{uid}/{op}` | session | `ucp:self.break_glass` | tenant + principal/client | bg_op |
| POST | `/v1/break-glass/{uid}/review` | session | `ucp:break_glass.review` | tenant + principal/client | bg_review |
| PUT | `/v1/compliance/profile` | session | `ucp:compliance.manage` | tenant + principal/client | cmp_profile |
| GET | `/v1/compliance/library` | session | `ucp:compliance.read` | tenant + principal/client | cmp_library |
| POST | `/v1/compliance/runs` | session | `ucp:compliance.manage` | tenant + principal/client | cmp_run |
| GET | `/v1/compliance/posture` | session | `ucp:compliance.read` | tenant + principal/client | cmp_posture |
| POST | `/v1/compliance/reports` | session | `ucp:compliance.manage` | tenant + principal/client | cmp_report |
| POST | `/v1/compliance/reports/verify` | session | `ucp:compliance.read` | tenant + principal/client | cmp_verify |
| POST | `/v1/audit/engagements` | session | `ucp:audit.manage` | tenant + principal/client | aud_propose |
| POST | `/v1/audit/engagements/{uid}/{op}` | session | `ucp:audit.manage` | tenant + principal/client | aud_op |
| GET | `/v1/audit/engagements/{uid}/records` | session | `ucp:self.audit` | tenant + principal/client | aud_records |
| POST | `/v1/audit/engagements/{uid}/package` | session | `ucp:self.audit` | tenant + principal/client | aud_package |
| POST | `/v1/audit/packages/verify` | session | `ucp:self.audit` | tenant + principal/client | aud_verify |
| POST | `/v1/audit/rules` | session | `ucp:audit.manage` | tenant + principal/client | aud_rule |
| POST | `/v1/audit/rules/evaluate` | session | `ucp:audit.manage` | tenant + principal/client | aud_evaluate |
| GET | `/v1/audit/findings` | session | `ucp:audit.manage` | tenant + principal/client | aud_findings |
| POST | `/v1/audit/findings/{uid}/close` | session | `ucp:audit.manage` | tenant + principal/client | aud_close |
| POST | `/v1/organizations` | session | `ucp:contract.manage` | tenant + principal/client | ct_org |
| POST | `/v1/plans` | session | `ucp:contract.manage` | tenant + principal/client | ct_plan |
| POST | `/v1/contracts` | session | `ucp:contract.manage` | tenant + principal/client | ct_register |
| GET | `/v1/contracts/{uid}` | session | `ucp:contract.manage` | tenant + principal/client | ct_get |
| GET | `/v1/contracts/{uid}/verify` | session | `ucp:contract.manage` | tenant + principal/client | ct_verify |
| POST | `/v1/contracts/{uid}/signatures` | session | `ucp:contract.manage` | tenant + principal/client | ct_sign |
| POST | `/v1/contracts/{uid}/{op}` | session | `ucp:contract.approve`, `ucp:contract.manage` | tenant + principal/client | ct_op |
| GET | `/v1/organizations/{uid}/entitlements` | any | `ucp:quota.consume` | tenant + principal/client | ct_entitlements |
| POST | `/v1/organizations/{uid}/quotas/{meter}/consume` | any | `ucp:quota.consume` | tenant + principal/client | ct_consume |
| PUT | `/v1/schemas/{subject}` | session | `ucp:registry.manage` | tenant + principal/client | rg_register |
| GET | `/v1/schemas/{subject}` | any | `ucp:registry.read` | tenant + principal/client | rg_get |
| POST | `/v1/schemas/{subject}/validate` | any | `ucp:registry.read` | tenant + principal/client | rg_validate |
| POST | `/v1/registry/snapshots` | session | `ucp:registry.manage` | tenant + principal/client | rg_snapshot |
| GET | `/v1/registry/snapshots/{a}/diff/{b}` | session | `ucp:registry.read` | tenant + principal/client | rg_diff |
| POST | `/v1/config/changes` | session | `ucp:config.propose` | tenant + principal/client | cfg_propose |
| GET | `/v1/config/changes` | session | `ucp:config.read` | tenant + principal/client | cfg_pending |
| POST | `/v1/config/changes/{uid}/{op}` | session | `ucp:config.approve`, `ucp:config.propose` | tenant + principal/client | cfg_op |
| GET | `/v1/config/entries/{key}` | session | `ucp:config.read` | tenant + principal/client | cfg_get |
| POST | `/v1/config/entries/{key}/rollback` | session | `ucp:config.propose` | tenant + principal/client | cfg_rollback |
| POST | `/v1/flags/{key}/kill` | session | `ucp:config.kill` | tenant + principal/client | flag_kill |
| GET | `/v1/flags/{key}` | any | `ucp:config.read` | tenant + principal/client | flag_eval |
| GET | `/v1/me/flags/{key}` | session | `ucp:self.read` | tenant + principal/client | flag_mine |
| POST | `/v1/households` | session | `ucp:self.household` | tenant + principal/client | hh_create |
| GET | `/v1/households/{uid}` | session | `ucp:self.household` | tenant + principal/client | hh_get |
| POST | `/v1/households/{uid}/members` | session | `ucp:self.household` | tenant + principal/client | hh_add |
| POST | `/v1/households/{uid}/members/{principal}/remove` | session | `ucp:self.household` | tenant + principal/client | hh_remove |
| POST | `/v1/households/{uid}/transfer-head` | session | `ucp:self.household` | tenant + principal/client | hh_transfer |
| GET | `/v1/me/may-act-for/{subject}` | session | `ucp:self.household` | tenant + principal/client | hh_may_act |
| POST | `/v1/reviews/reviewers` | session | `ucp:review.manage` | tenant + principal/client | rv_register |
| POST | `/v1/reviews/reviewers/{uid}/approve` | session | `ucp:review.manage` | tenant + principal/client | rv_approve |
| POST | `/v1/reviews/packages` | session | `ucp:review.manage` | tenant + principal/client | rv_open |
| GET | `/v1/reviews/packages/{uid}` | session | `ucp:review.manage` | tenant + principal/client | rv_status |
| GET | `/v1/reviews/packages/{uid}/sheet` | session | `ucp:review.manage` | tenant + principal/client | rv_sheet |
| GET | `/v1/reviews/packages/{uid}/verify` | session | `ucp:review.manage` | tenant + principal/client | rv_verify |
| POST | `/v1/reviews/packages/{uid}/decisions` | session | `ucp:self.review` | tenant + principal/client | rv_decide |
| POST | `/v1/policies/{name}/simulate` | session | `ucp:policy.simulate` | tenant + principal/client | pdp_simulate |
| POST | `/v1/decisions/who-can` | session | `ucp:decision.query` | tenant + principal/client | pdp_who_can |
| POST | `/v1/decisions/actions-for` | session | `ucp:decision.query` | tenant + principal/client | pdp_actions_for |
| GET | `/oidc/{tenant}/.well-known/openid-configuration` | none | — | ip_anon (unauthenticated) / principal | discovery |
| GET | `/oidc/{tenant}/jwks` | none | — | ip_anon (unauthenticated) / principal | jwks |
| GET | `/oidc/{tenant}/authorize` | none | — | ip_anon (unauthenticated) / principal | authorize |
| POST | `/oidc/{tenant}/token` | none | — | ip_auth | token |
| GET | `/oidc/{tenant}/userinfo` | none | — | ip_anon (unauthenticated) / principal | userinfo |
| POST | `/oidc/{tenant}/userinfo` | none | — | ip_anon (unauthenticated) / principal | userinfo |
| POST | `/oidc/{tenant}/introspect` | none | — | ip_anon (unauthenticated) / principal | introspect |
| POST | `/oidc/{tenant}/revoke` | none | — | ip_anon (unauthenticated) / principal | revoke |
| GET | `/oidc/{tenant}/logout` | none | — | ip_anon (unauthenticated) / principal | logout |
| POST | `/oidc/{tenant}/logout` | none | — | ip_anon (unauthenticated) / principal | logout |

## Rate-limit buckets (defaults, tokens per second / burst)

| Bucket | Rate | Burst |
|---|---|---|
| ip_auth | 5.0 | 100 |
| user_auth | 0.2 | 10 |
| ip_anon | 10.0 | 200 |
| principal | 20.0 | 200 |
| client | 500.0 | 2000 |
| tenant | 2000.0 | 10000 |

## Administrative actions and their criticality

| Action | Criticality |
|---|---|
| `ucp:action.register` | HIGH |
| `ucp:role.define` | HIGH |
| `ucp:role_assignment.create` | HIGH |
| `ucp:grant.issue` | CRITICAL |
| `ucp:grant.revoke` | HIGH |
| `ucp:grant.read` | MEDIUM |
| `ucp:policy.author` | HIGH |
| `ucp:policy.approve` | HIGH |
| `ucp:policy.activate` | CRITICAL |
| `ucp:scope.create` | HIGH |
| `ucp:ceiling.set` | CRITICAL |
| `ucp:sod.define` | HIGH |
| `ucp:birthright.set` | HIGH |
| `ucp:hr.event` | HIGH |
| `ucp:evidence.read` | MEDIUM |
| `ucp:evidence.seal` | MEDIUM |
| `ucp:principal.read` | MEDIUM |
| `ucp:decision.evaluate` | MEDIUM |
| `ucp:events.read` | MEDIUM |
| `ucp:federation.manage` | HIGH |
| `ucp:catalog.read` | MEDIUM |
| `ucp:registration.configure` | HIGH |
| `ucp:registration.review` | HIGH |
| `ucp:consent.manage` | HIGH |
| `ucp:privacy.manage` | HIGH |
| `ucp:legal_hold.manage` | CRITICAL |
| `ucp:fraud.manage` | HIGH |
| `ucp:proofing.review` | HIGH |
| `ucp:screening.manage` | HIGH |
| `ucp:site.manage` | HIGH |
| `ucp:digital_key.issue` | HIGH |
| `ucp:emergency.declare` | CRITICAL |
| `ucp:visit.manage` | HIGH |
| `ucp:muster.read` | HIGH |
| `ucp:physical.controller` | MEDIUM |
| `ucp:device.manage` | HIGH |
| `ucp:firmware.release` | HIGH |
| `ucp:firmware.approve` | HIGH |
| `ucp:ota.manage` | HIGH |
| `ucp:ota.approve` | HIGH |
| `ucp:fleet.manage` | HIGH |
| `ucp:airspace.decide` | HIGH |
| `ucp:agent.govern` | HIGH |
| `ucp:agent.manage` | HIGH |
| `ucp:tool.manage` | HIGH |
| `ucp:workload.manage` | HIGH |
| `ucp:credential.issue` | HIGH |
| `ucp:trust_framework.manage` | HIGH |
| `ucp:credential.verify` | MEDIUM |
| `ucp:jurisdiction.manage` | HIGH |
| `ucp:legal_text.manage` | HIGH |
| `ucp:notification.manage` | MEDIUM |
| `ucp:notification.callback` | MEDIUM |
| `ucp:continuity.manage` | HIGH |
| `ucp:succession.adjudicate` | HIGH |
| `ucp:investigation.open` | CRITICAL |
| `ucp:investigation.conduct` | HIGH |
| `ucp:provisioning.manage` | HIGH |
| `ucp:fairness.evaluate` | MEDIUM |
| `ucp:authenticator.policy` | HIGH |
| `ucp:pam.manage` | HIGH |
| `ucp:pam.approve` | HIGH |
| `ucp:break_glass.manage` | CRITICAL |
| `ucp:break_glass.review` | HIGH |
| `ucp:compliance.manage` | HIGH |
| `ucp:compliance.read` | MEDIUM |
| `ucp:audit.manage` | HIGH |
| `ucp:contract.manage` | HIGH |
| `ucp:contract.approve` | HIGH |
| `ucp:quota.consume` | MEDIUM |
| `ucp:registry.manage` | HIGH |
| `ucp:registry.read` | MEDIUM |
| `ucp:config.propose` | HIGH |
| `ucp:config.approve` | HIGH |
| `ucp:config.kill` | HIGH |
| `ucp:config.read` | MEDIUM |
| `ucp:household.manage` | HIGH |
| `ucp:policy.simulate` | MEDIUM |
| `ucp:decision.query` | MEDIUM |
| `ucp:review.manage` | HIGH |
