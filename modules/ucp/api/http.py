"""HTTP/JSON binding of the workforce-access API (architecture §17). One adapter among many possible
bindings: the route handlers call domain services and authorize every operation through the decision
service (API-4). `Api.handle` is transport-independent; `serve()` exposes it over HTTP.
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import ssl
import threading
import time
import traceback
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ucp_contracts import ContractError, Ctx, Unavailable

from ..authentication.service import STRANGERS
from ..billing.service import PaymentRequired
from ..governance import people_file
from ..core.errors import DomainError, Forbidden, InvalidRequest, NotFound, RateLimited, Unauthenticated
from ..core.store import Call
from ..core.util import DAY
from ..federation.service import FederationError
from ..federation.oidc import OidcAdapter
from ..federation.saml import SamlAdapter
from ..tenancy.signup import clean_email, clean_name
from .governance_routes import GovernanceRoutes
from .operator_routes import OperatorRoutes
from .production_routes import ProductionRoutes

log = logging.getLogger("ucp.api")
access_log = logging.getLogger("ucp.access")
UI_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ui"))
UI_HEADERS = {"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
              "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"}
MAX_BODY = 256 * 1024
LIMIT_EXEMPT = ("/v1/health", "/v1/ready", "/metrics")
AUTH_ROUTES = ("/v1/registrations", "/oidc/{tenant}/token", "/credentials/{tenant}/token", "/v1/workload/challenge")
CORS_OIDC = re.compile(r"^/oidc/(?P<tenant>[^/]+)/(?P<what>token|userinfo|revoke|jwks|\.well-known/openid-configuration)$")
CORS_NEVER = ("/v1/platform/", "/v1/auth/operator/", "/v1/auth/external/", "/v1/auth/sso-cookie")
TENANT_PATHS = ("/oidc/", "/saml/", "/credentials/", "/verify/")       # these name their tenant in the path
AUTH_PREFIXES = ("/v1/auth/", "/v1/registrations/")


class Request:
    def __init__(self, method, path, headers, body, client_ip):
        self.method, self.path, self.headers, self.client_ip = method, path, {k.lower(): v for k, v in headers.items()}, client_ip
        self.target = path                     # path with query: what signed requests (devices) cover
        self.query = {}
        if "?" in path:
            self.path, qs = path.split("?", 1)
            self.query = dict(parse_qsl(qs, keep_blank_values=True))
        self.raw = body.encode() if isinstance(body, str) else body
        self.form, self.json = {}, {}
        # OAuth/OIDC endpoints take form bodies; everything else is JSON (tools like curl label JSON as a form by default)
        if self.headers.get("content-type", "").startswith("application/x-www-form-urlencoded") and not body.lstrip().startswith("{"):
            self.form = dict(parse_qsl(body, keep_blank_values=True))
        else:
            try:
                self.json = json.loads(body) if body else {}
            except (ValueError, RecursionError):              # thousands of nested brackets exhaust the parser
                raise InvalidRequest("body must be JSON") from None
            if not isinstance(self.json, dict):
                raise InvalidRequest("body must be a JSON object")
        self.params = {}
        self.ctx: Ctx | None = None
        self.call: Call | None = None
        self.token: str | None = None
        self.operator: dict | None = None      # the signed-in platform operator, on /v1/platform routes

    def need(self, *fields):
        missing = [f for f in fields if self.json.get(f) in (None, "")]
        if missing:
            raise InvalidRequest(f"missing field(s): {', '.join(missing)}")
        return [self.json[f] for f in fields]

    def text(self, *fields):
        """Like need, for fields that must be strings (credentials, codes, identifiers)."""
        values = self.need(*fields)
        bad = [f for f, v in zip(fields, values) if not isinstance(v, str) or len(v) > 4096]
        if bad:
            raise InvalidRequest(f"field(s) must be text: {', '.join(bad)}")
        return values

    def opt_text(self, field, default=None):
        v = self.json.get(field, default)
        if v is not None and (not isinstance(v, str) or len(v) > 4096):
            raise InvalidRequest(f"{field} must be text")
        return v


class Api(GovernanceRoutes, ProductionRoutes, OperatorRoutes):
    def __init__(self, container):
        self.c = container
        self.oidc = OidcAdapter(container)
        self.saml = SamlAdapter(container)
        if container.login_url is None:      # this binding serves the console, so SSO sign-ins can land on it
            container.login_url = self._login_url
        self.routes = []
        self._sites: dict = {}               # tenant -> (origins of its applications, read at)
        self.m_requests = container.metrics.counter("ucp_http_requests_total", "HTTP requests by route template and status",
                                                    ("method", "route", "status"))
        self.m_latency = container.metrics.histogram("ucp_http_request_duration_seconds", "HTTP request latency", ("route",))
        self.m_limited = container.metrics.counter("ucp_rate_limited_total", "Requests refused (or let through) by rate limits",
                                                   ("bucket", "result"))
        self.m_malformed = container.metrics.counter("ucp_http_malformed_total", "Requests rejected as malformed input after reaching a handler",
                                                     ("route",))
        r = self._route
        self._operator_routes(r)
        r("GET", r"/v1/health", self.health, auth=None)
        r("GET", r"/v1/ready", self.ready, auth=None)
        r("GET", r"/metrics", self.metrics, auth=None)
        r("POST", r"/v1/platform/tenants", self.create_tenant, auth="platform")
        r("POST", r"/v1/auth/enroll/password", self.enroll_password, auth="optional")
        r("POST", r"/v1/auth/enroll/totp", self.enroll_totp, auth="optional")
        r("POST", r"/v1/auth/enroll/device-key", self.enroll_device, auth="optional")
        r("POST", r"/v1/auth/second-factor/code", self.factor_code_send, auth="session")
        r("POST", r"/v1/auth/second-factor/confirm", self.factor_code_confirm, auth="session")
        r("GET", r"/", self.root, auth=None)
        r("GET", r"/v1/signups/settings", self.signup_settings, auth=None)
        r("POST", r"/v1/signups", self.signup_start, auth=None)
        r("POST", r"/v1/signups/confirm", self.signup_confirm, auth=None)
        r("GET", r"/v1/sign-in/organizations/(?P<address>[a-zA-Z0-9-]{1,40})", self.org_find, auth=None)
        r("POST", r"/v1/auth/find-organization", self.org_mail, auth=None)
        r("GET", r"/v1/organization", self.org_get, auth="session")
        r("PUT", r"/v1/organization/address", self.org_address, auth="session")
        r("GET", r"/v1/administrators", self.adm_list, auth="session")
        r("POST", r"/v1/administrators/changes", self.adm_propose, auth="session")
        r("POST", r"/v1/administrators/changes/(?P<uid>[^/]+)/(?P<op>approve|reject)", self.adm_decide, auth="session")
        r("POST", r"/v1/me/email", self.my_email, auth="session")
        r("POST", r"/v1/me/email/confirm", self.my_email_confirm, auth="session")
        r("POST", r"/v1/people", self.person_invite, auth="session")
        r("POST", r"/v1/people/import/check", self.people_check, auth="session")
        r("POST", r"/v1/people/import", self.people_import, auth="session")
        r("POST", r"/v1/people/(?P<uid>[^/]+)/remove", self.person_remove, auth="session")
        r("POST", r"/v1/auth/password-reset", self.reset_start, auth="tenant")
        r("POST", r"/v1/auth/password-reset/confirm", self.reset_confirm, auth="tenant")
        r("POST", r"/v1/principals/(?P<uid>[^/]+)/sign-in-reset", self.sign_in_reset, auth="session")
        r("GET", r"/v1/sign-in-resets", self.sign_in_resets, auth="session")
        r("POST", r"/v1/sign-in-resets/(?P<uid>[^/]+)/(?P<op>approve|reject)", self.sign_in_reset_op, auth="session")
        r("POST", r"/v1/platform/tenants/(?P<tenant>[^/]+)/sign-in-reset", self.op_sign_in_reset, auth="platform")
        r("POST", r"/v1/auth/login", self.login, auth="tenant")
        r("POST", r"/v1/auth/device/challenge", self.device_challenge, auth="tenant")
        r("POST", r"/v1/auth/device/login", self.device_login, auth="tenant")
        r("POST", r"/v1/auth/step-up/totp", self.step_up_totp, auth="session")
        r("POST", r"/v1/auth/step-up/device", self.step_up_device, auth="session")
        r("POST", r"/v1/auth/logout", self.logout, auth="session")
        r("POST", r"/v1/auth/webauthn/register/options", self.wa_reg_options, auth="optional")
        r("POST", r"/v1/auth/webauthn/register", self.wa_register, auth="optional")
        r("POST", r"/v1/auth/webauthn/login/options", self.wa_login_options, auth="tenant")
        r("POST", r"/v1/auth/webauthn/login", self.wa_login, auth="tenant")
        r("POST", r"/v1/auth/step-up/webauthn/options", self.wa_stepup_options, auth="session")
        r("POST", r"/v1/auth/step-up/webauthn", self.wa_stepup, auth="session")
        r("PUT", r"/v1/webauthn/policy", self.wa_policy, auth="session")
        r("POST", r"/v1/webauthn/trust-anchors", self.wa_anchor, auth="session")
        r("GET", r"/v1/me", self.me, auth="session")
        r("POST", r"/v1/scopes", self.create_scope, auth="session")
        r("PUT", r"/v1/scopes/(?P<uid>[^/]+)/ceiling", self.set_ceiling, auth="session")
        r("POST", r"/v1/actions", self.register_action, auth="session")
        r("POST", r"/v1/roles", self.define_role, auth="session")
        r("POST", r"/v1/sod-rules", self.define_sod, auth="session")
        r("PUT", r"/v1/birthright/(?P<department>[^/]+)", self.set_birthright, auth="session")
        r("POST", r"/v1/role-assignments", self.assign_role, auth="session")
        r("POST", r"/v1/grants", self.issue_admin_grant, auth="session")
        r("POST", r"/v1/grants/(?P<uid>[^/]+)/revoke", self.revoke_grant, auth="session")
        r("GET", r"/v1/grants/(?P<uid>[^/]+)/chain", self.grant_chain, auth="session")
        r("GET", r"/v1/principals/(?P<uid>[^/]+)/roles", self.principal_roles, auth="session")
        r("PUT", r"/v1/policies/(?P<name>[^/]+)", self.policy_draft, auth="session")
        r("POST", r"/v1/policies/(?P<name>[^/]+)/(?P<step>validate|submit|approve|activate|rollback)", self.policy_step, auth="session")
        r("GET", r"/v1/policies", self.policy_list, auth="session")
        r("POST", r"/v1/hr/events", self.hr_event, auth="client")
        r("POST", r"/v1/access-requests", self.submit_request, auth="session")
        r("POST", r"/v1/access-requests/(?P<uid>[^/]+)/decision", self.decide_request, auth="session")
        r("GET", r"/v1/access-requests/(?P<uid>[^/]+)", self.get_request, auth="session")
        r("GET", r"/v1/approvals", self.my_approvals, auth="session")
        r("GET", r"/v1/certifications", self.my_items, auth="session")
        r("POST", r"/v1/certifications/(?P<uid>[^/]+)/decision", self.decide_item, auth="session")
        r("POST", r"/v1/decisions", self.decide, auth="client")
        r("GET", r"/v1/evidence/verify", self.evidence_verify, auth="session")
        r("POST", r"/v1/evidence/seal", self.evidence_seal, auth="session")
        r("GET", r"/v1/evidence", self.evidence_query, auth="session")
        r("GET", r"/v1/events/(?P<domain>[a-z_]+)", self.events, auth="session")
        r("GET", r"/v1/directory", self.directory, auth="session")
        r("GET", r"/v1/roles", self.list_roles, auth="session")
        r("GET", r"/v1/actions", self.list_actions, auth="session")
        r("GET", r"/v1/scopes", self.list_scopes, auth="session")
        r("GET", r"/v1/sod-rules", self.list_sod, auth="session")
        r("GET", r"/v1/birthright", self.list_birthright, auth="session")
        r("GET", r"/v1/catalog/requestable-roles", self.requestable_roles, auth="session")
        r("POST", r"/v1/auth/sso-cookie", self.sso_cookie, auth="session")
        r("GET", r"/ui(?P<file>/[a-z0-9._-]*)?", self.ui, auth=None)
        # customer identity: registration, consent, privacy, proofing, screening, fraud
        r("POST", r"/v1/registrations", self.reg_start, auth="tenant")
        r("POST", r"/v1/registrations/(?P<uid>[^/]+)/verify", self.reg_verify, auth="tenant")
        r("POST", r"/v1/registrations/(?P<uid>[^/]+)/guardian", self.reg_guardian, auth="tenant")
        r("GET", r"/v1/registration/notice", self.reg_notice, auth="tenant")
        r("GET", r"/v1/registration/settings", self.reg_settings_get, auth="session")
        r("PUT", r"/v1/registration/settings", self.reg_settings_put, auth="session")
        r("GET", r"/v1/registrations/review", self.reg_review_list, auth="session")
        r("POST", r"/v1/registrations/(?P<uid>[^/]+)/review", self.reg_review, auth="session")
        r("POST", r"/v1/consent/templates", self.consent_template, auth="session")
        r("POST", r"/v1/consent/receipts/verify", self.consent_verify_receipt, auth="tenant")
        r("POST", r"/v1/lawful-bases", self.lawful_basis, auth="session")
        r("GET", r"/v1/me/consents", self.my_consents, auth="session")
        r("POST", r"/v1/me/consents", self.my_consent_grant, auth="session")
        r("POST", r"/v1/me/consents/(?P<uid>[^/]+)/withdraw", self.my_consent_withdraw, auth="session")
        r("GET", r"/v1/me/privacy-requests", self.my_dsrs, auth="session")
        r("POST", r"/v1/me/privacy-requests", self.my_dsr_submit, auth="session")
        r("POST", r"/v1/me/privacy-requests/(?P<uid>[^/]+)/verify", self.my_dsr_verify, auth="session")
        r("GET", r"/v1/me/privacy-requests/(?P<uid>[^/]+)/export", self.my_dsr_export, auth="session")
        r("GET", r"/v1/privacy/requests", self.dsr_list, auth="session")
        r("GET", r"/v1/privacy/overdue", self.dsr_overdue, auth="session")
        r("POST", r"/v1/privacy/requests/(?P<uid>[^/]+)/(?P<op>extend|reject)", self.dsr_op, auth="session")
        r("POST", r"/v1/privacy/requests/(?P<uid>[^/]+)/assets/(?P<asset>[^/]+)/complete", self.dsr_asset_done, auth="session")
        r("POST", r"/v1/privacy/assets", self.privacy_asset, auth="session")
        r("POST", r"/v1/legal-holds", self.hold_place, auth="session")
        r("POST", r"/v1/legal-holds/(?P<uid>[^/]+)/release", self.hold_release, auth="session")
        r("POST", r"/v1/me/proofing", self.my_proofing_start, auth="session")
        r("POST", r"/v1/me/proofing/(?P<uid>[^/]+)/evidence", self.my_proofing_evidence, auth="session")
        r("GET", r"/v1/me/proofing/(?P<uid>[^/]+)", self.my_proofing_get, auth="session")
        r("GET", r"/v1/proofing/reviews", self.proofing_reviews, auth="session")
        r("POST", r"/v1/proofing/(?P<uid>[^/]+)/review", self.proofing_review, auth="session")
        r("POST", r"/v1/screening", self.screening_start, auth="session")
        r("POST", r"/v1/screening/(?P<uid>[^/]+)/dispose", self.screening_dispose, auth="session")
        r("GET", r"/v1/fraud/alerts", self.fraud_alerts, auth="session")
        r("POST", r"/v1/fraud/alerts/(?P<uid>[^/]+)/(?P<op>triage|dismiss|escalate)", self.fraud_alert_op, auth="session")
        r("POST", r"/v1/fraud/cases", self.fraud_case_open, auth="session")
        r("POST", r"/v1/fraud/cases/(?P<uid>[^/]+)/decide", self.fraud_case_decide, auth="session")
        r("POST", r"/v1/fraud/cases/(?P<uid>[^/]+)/close", self.fraud_case_close, auth="session")
        # physical access and digital keys
        r("POST", r"/v1/machine-clients", self.machine_client, auth="session")
        # verifiable credentials, wallets, trust frameworks
        r("POST", r"/v1/credential-types", self.vc_type, auth="session")
        r("POST", r"/v1/credential-offers", self.vc_offer, auth="session")
        r("POST", r"/v1/credentials/(?P<uid>[^/]+)/revoke", self.vc_revoke, auth="session")
        r("POST", r"/v1/trust-frameworks", self.vc_framework, auth="session")
        r("POST", r"/v1/trust-frameworks/(?P<fid>[^/]+)/approve", self.vc_framework_approve, auth="session")
        r("POST", r"/v1/trust-frameworks/(?P<fid>[^/]+)/trust-list", self.vc_trust_list, auth="session")
        r("POST", r"/v1/trusted-issuers", self.vc_issuer, auth="session")
        r("POST", r"/v1/presentation-requests", self.vp_request, auth="session")
        r("GET", r"/v1/presentation-requests/(?P<uid>[^/]+)/result", self.vp_result, auth="session")
        ci, vp = r"/credentials/(?P<tenant>[^/]+)", r"/verify/(?P<tenant>[^/]+)"
        r("GET", ci + r"/\.well-known/openid-credential-issuer", self.ci_metadata, auth=None)
        r("GET", ci + r"/jwks", self.ci_jwks, auth=None)
        r("POST", ci + r"/token", self.ci_token, auth=None)
        r("POST", ci + r"/credential", self.ci_credential, auth=None)
        r("GET", ci + r"/status/(?P<n>[0-9]+)", self.ci_status, auth=None)
        r("GET", vp + r"/requests/(?P<uid>[^/]+)", self.vp_get, auth=None)
        r("POST", vp + r"/presentations/(?P<uid>[^/]+)", self.vp_submit, auth=None)
        # machine and workload identity
        r("POST", r"/v1/compute-platforms", self.mid_platform, auth="session")
        r("POST", r"/v1/services", self.mid_service, auth="session")
        r("POST", r"/v1/services/(?P<uid>[^/]+)/retire", self.mid_retire, auth="session")
        r("POST", r"/v1/workloads/(?P<uid>[^/]+)/revoke", self.mid_revoke, auth="session")
        r("POST", r"/v1/secrets", self.mid_secret_put, auth="session")
        r("POST", r"/v1/trust-federations", self.mid_federate, auth="session")
        r("POST", r"/v1/trust-federations/(?P<domain>[^/]+)/approve", self.mid_federate_approve, auth="session")
        r("GET", r"/v1/workload/issuer-key", self.mid_issuer_key, auth="tenant")
        r("POST", r"/v1/workload/challenge", self.mid_challenge, auth="tenant")
        r("POST", r"/v1/workload/credential", self.mid_credential, auth="tenant")
        r("POST", r"/v1/workload/federated-exchange", self.mid_fed_exchange, auth="tenant")
        r("POST", r"/v1/workload/transaction-tokens", self.mid_txn, auth="workload")
        r("GET", r"/v1/workload/subject-profile/(?P<uid>[^/]+)", self.mid_subject_profile, auth="workload")
        r("GET", r"/v1/workload/secrets/(?P<path>.+)", self.mid_secret_get, auth="workload")
        # AI and software agents
        r("POST", r"/v1/model-providers", self.ag_provider, auth="session")
        r("POST", r"/v1/agent-classes", self.ag_class, auth="session")
        r("POST", r"/v1/agent-classes/(?P<uid>[^/]+)/certify", self.ag_certify, auth="session")
        r("POST", r"/v1/agents", self.ag_create, auth="session")
        r("GET", r"/v1/agents/(?P<uid>[^/]+)", self.ag_get, auth="session")
        r("POST", r"/v1/agents/(?P<uid>[^/]+)/model", self.ag_model, auth="session")
        r("POST", r"/v1/agents/(?P<uid>[^/]+)/approve", self.ag_approve, auth="session")
        r("POST", r"/v1/agents/(?P<uid>[^/]+)/(?P<op>pause|resume|review)", self.ag_op, auth="session")
        r("POST", r"/v1/agents/(?P<uid>[^/]+)/kill", self.ag_kill, auth="session")
        r("POST", r"/v1/agent-tools", self.ag_tool, auth="session")
        r("POST", r"/v1/agents/(?P<uid>[^/]+)/tool-grants", self.ag_grant, auth="session")
        r("GET", r"/v1/agent-runs/(?P<uid>[^/]+)/export", self.ag_export, auth="session")
        r("POST", r"/v1/me/mandates", self.my_mandate, auth="session")
        r("POST", r"/v1/me/mandates/(?P<uid>[^/]+)/(?P<op>revoke|reconfirm)", self.my_mandate_op, auth="session")
        r("GET", r"/v1/me/checkpoints", self.my_checkpoints, auth="session")
        r("POST", r"/v1/me/checkpoints/(?P<uid>[^/]+)", self.my_checkpoint_decide, auth="session")
        r("POST", r"/v1/agent/runs", self.agent_run_start, auth="agent")
        r("POST", r"/v1/agent/runs/(?P<uid>[^/]+)/complete", self.agent_run_complete, auth="agent")
        r("POST", r"/v1/agent/invoke", self.agent_invoke, auth="agent")
        r("POST", r"/v1/agent/mandates/(?P<uid>[^/]+)/delegate", self.agent_delegate, auth="agent")
        # continuity, succession, forensics, notifications, localization and jurisdiction rules
        r("GET", r"/v1/jurisdictions/(?P<code>[^/]+)/parameters/(?P<name>[a-z_]+)", self.jur_param, auth="session")
        r("POST", r"/v1/jurisdiction-overrides", self.jur_override, auth="session")
        r("POST", r"/v1/jurisdiction-overrides/(?P<uid>[^/]+)/approve", self.jur_override_approve, auth="session")
        r("GET", r"/v1/jurisdictions/(?P<code>[^/]+)/holidays/(?P<year>\d{4})", self.jur_holidays, auth="tenant")
        r("POST", r"/v1/jurisdictions/(?P<code>[^/]+)/holidays", self.jur_holidays_add, auth="session")
        r("POST", r"/v1/legal-texts", self.lt_draft, auth="session")
        r("POST", r"/v1/legal-texts/(?P<uid>[^/]+)/approve", self.lt_approve, auth="session")
        r("GET", r"/v1/legal-texts/(?P<kind>[A-Z_]+)/(?P<jur>[^/]+)", self.lt_resolve, auth="tenant")
        r("GET", r"/v1/me/contact-endpoints", self.ep_list, auth="session")
        r("POST", r"/v1/me/contact-endpoints", self.ep_add, auth="session")
        r("POST", r"/v1/me/contact-endpoints/(?P<uid>[^/]+)/(?P<op>verify|remove)", self.ep_op, auth="session")
        r("GET", r"/v1/me/notification-preferences", self.pref_get, auth="session")
        r("PUT", r"/v1/me/notification-preferences", self.pref_put, auth="session")
        r("POST", r"/v1/notification-templates", self.ntf_template, auth="session")
        r("POST", r"/v1/notifications/dispatch", self.ntf_dispatch, auth="session")
        r("POST", r"/v1/notifications/provider-status", self.ntf_status, auth="client")
        r("POST", r"/v1/continuity-plans", self.cp_create, auth="session")
        r("GET", r"/v1/continuity-plans/overdue-tests", self.cp_overdue, auth="session")
        r("GET", r"/v1/continuity-plans/(?P<uid>[^/]+)", self.cp_get, auth="session")
        r("POST", r"/v1/continuity-plans/(?P<uid>[^/]+)/(?P<op>approve|assess|activate|tests)", self.cp_op, auth="session")
        r("GET", r"/v1/me/succession-plan", self.sp_get, auth="session")
        r("POST", r"/v1/me/succession-plan", self.sp_create, auth="session")
        r("POST", r"/v1/me/succession-plan/(?P<uid>[^/]+)/revoke", self.sp_revoke, auth="session")
        r("POST", r"/v1/life-event-claims", self.lec_submit, auth="session")
        r("GET", r"/v1/life-event-claims/(?P<uid>[^/]+)", self.lec_get, auth="session")
        r("POST", r"/v1/life-event-claims/(?P<uid>[^/]+)/(?P<op>attest|record|contest)", self.lec_op, auth="session")
        r("POST", r"/v1/life-event-claims/(?P<uid>[^/]+)/(?P<op>adjudicate|reverse)", self.lec_review, auth="session")
        r("GET", r"/v1/life-event-claims/(?P<uid>[^/]+)/copy", self.lec_copy, auth="session")
        r("POST", r"/v1/succession/confirm-due", self.lec_confirm_due, auth="session")
        r("POST", r"/v1/investigations", self.inv_open, auth="session")
        r("GET", r"/v1/investigations/(?P<uid>[^/]+)", self.inv_get, auth="session")
        r("GET", r"/v1/investigations/(?P<uid>[^/]+)/captures/(?P<cap>[^/]+)", self.inv_view, auth="session")
        r("GET", r"/v1/investigations/(?P<uid>[^/]+)/custody", self.inv_custody, auth="session")
        r("POST", r"/v1/investigations/(?P<uid>[^/]+)/(?P<op>members|captures|transfer|analyze|referral|approve-referral|export|close)",
          self.inv_op, auth="session")
        r("POST", r"/v1/fairness/evaluations", self.fair_eval, auth="session")
        r("GET", r"/v1/fairness/evaluations", self.fair_history, auth="session")
        # provisioning to downstream applications (SCIM)
        r("POST", r"/v1/provisioning-targets", self.pv_register, auth="session")
        r("GET", r"/v1/provisioning-targets/(?P<uid>[^/]+)", self.pv_get, auth="session")
        r("GET", r"/v1/provisioning-targets/(?P<uid>[^/]+)/accounts", self.pv_accounts, auth="session")
        r("GET", r"/v1/provisioning-targets/(?P<uid>[^/]+)/operations", self.pv_ops, auth="session")
        r("POST", r"/v1/provisioning-targets/(?P<uid>[^/]+)/(?P<op>approve|pause|resume|retire|sync|reconcile)", self.pv_op, auth="session")
        # devices, firmware, vehicles, robots, drones
        r("POST", r"/v1/manufacturers", self.mfr_register, auth="session")
        r("POST", r"/v1/manufacturers/(?P<name>[^/]+)/reference-values", self.mfr_refvals, auth="session")
        r("POST", r"/v1/device-models", self.model_register, auth="session")
        r("POST", r"/v1/devices/import", self.device_import, auth="session")
        r("POST", r"/v1/devices/claim", self.device_claim, auth="session")
        r("GET", r"/v1/devices/(?P<uid>[^/]+)", self.device_get, auth="session")
        r("POST", r"/v1/devices/(?P<uid>[^/]+)/(?P<op>report-lost|found|compromise|transfer|accept-transfer|decommission)", self.device_op, auth="session")
        r("POST", r"/v1/devices/(?P<uid>[^/]+)/commands", self.device_command, auth="session")
        r("POST", r"/v1/device-commands/(?P<uid>[^/]+)/approve", self.device_command_approve, auth="session")
        r("POST", r"/v1/device/bootstrap/challenge", self.boot_challenge, auth="tenant")
        r("POST", r"/v1/device/bootstrap/attest", self.boot_attest, auth="tenant")
        r("POST", r"/v1/device/bootstrap/credential", self.boot_credential, auth="tenant")
        r("POST", r"/v1/device/challenge", self.dev_challenge, auth="device")
        r("POST", r"/v1/device/attest", self.dev_attest, auth="device")
        r("POST", r"/v1/device/telemetry", self.dev_telemetry, auth="device")
        r("GET", r"/v1/device/commands", self.dev_commands, auth="device")
        r("POST", r"/v1/device/commands/ack", self.dev_ack, auth="device")
        r("GET", r"/v1/device/updates", self.dev_updates, auth="device")
        r("POST", r"/v1/device/updates/report", self.dev_update_report, auth="device")
        r("POST", r"/v1/device/wipe", self.dev_wipe, auth="device")
        r("GET", r"/v1/device/vehicle-keys", self.dev_vehicle_keys, auth="device")
        r("POST", r"/v1/firmware-releases", self.fw_release, auth="session")
        r("POST", r"/v1/firmware-releases/(?P<uid>[^/]+)/approve", self.fw_approve, auth="session")
        r("POST", r"/v1/ota-campaigns", self.ota_create, auth="session")
        r("GET", r"/v1/ota-campaigns/(?P<uid>[^/]+)", self.ota_get, auth="session")
        r("POST", r"/v1/ota-campaigns/(?P<uid>[^/]+)/(?P<op>approve|start|advance|pause)", self.ota_op, auth="session")
        r("POST", r"/v1/assets", self.asset_register, auth="session")
        r("POST", r"/v1/assets/(?P<uid>[^/]+)/operators", self.asset_operator, auth="session")
        r("POST", r"/v1/assets/(?P<uid>[^/]+)/recall", self.asset_recall, auth="any")
        r("POST", r"/v1/vehicles/(?P<uid>[^/]+)/driver-authorizations", self.driver_authorize, auth="session")
        r("POST", r"/v1/driver-authorizations/(?P<uid>[^/]+)/revoke", self.driver_revoke, auth="session")
        r("POST", r"/v1/me/driver-authorizations/(?P<uid>[^/]+)/bind", self.driver_bind, auth="session")
        r("POST", r"/v1/missions", self.mission_request, auth="session")
        r("GET", r"/v1/missions/(?P<uid>[^/]+)", self.mission_get, auth="session")
        r("POST", r"/v1/missions/(?P<uid>[^/]+)/(?P<op>start|resume|complete)", self.mission_op, auth="session")
        r("POST", r"/v1/missions/(?P<uid>[^/]+)/airspace", self.mission_airspace, auth="client")
        r("POST", r"/v1/sites", self.site_create, auth="session")
        r("POST", r"/v1/sites/(?P<uid>[^/]+)/spaces", self.space_create, auth="session")
        r("POST", r"/v1/sites/(?P<uid>[^/]+)/portals", self.portal_create, auth="session")
        r("POST", r"/v1/sites/(?P<uid>[^/]+)/commission", self.site_commission, auth="session")
        r("GET", r"/v1/zones/(?P<uid>[^/]+)/egress-paths", self.zone_egress, auth="session")
        r("GET", r"/v1/occupancy/(?P<uid>[^/]+)", self.zone_occupancy, auth="session")
        r("POST", r"/v1/access-schedules", self.schedule_create, auth="session")
        r("PUT", r"/v1/threat-levels/(?P<site>[^/]+)", self.threat_declare, auth="any")
        r("GET", r"/v1/threat-levels/(?P<site>[^/]+)", self.threat_get, auth="any")
        r("POST", r"/v1/threat-levels/(?P<site>[^/]+)/ack", self.threat_ack, auth="client")
        r("GET", r"/v1/muster/(?P<site>[^/]+)", self.muster, auth="session")
        r("POST", r"/v1/digital-keys", self.key_issue, auth="session")
        r("POST", r"/v1/digital-keys/(?P<uid>[^/]+)/(?P<op>suspend|resume|revoke)", self.key_op, auth="session")
        r("GET", r"/v1/me/keys", self.my_keys, auth="session")
        r("POST", r"/v1/me/keys/(?P<uid>[^/]+)/bind", self.my_key_bind, auth="session")
        r("POST", r"/v1/me/keys/(?P<uid>[^/]+)/share", self.my_key_share, auth="session")
        r("POST", r"/v1/visits", self.visit_create, auth="session")
        r("POST", r"/v1/visits/(?P<uid>[^/]+)/(?P<op>approve|check-in|check-out)", self.visit_op, auth="session")
        r("GET", r"/v1/physical/key-list/(?P<site>[^/]+)", self.ctl_key_list, auth="client")
        r("POST", r"/v1/physical/access", self.ctl_access, auth="client")
        r("POST", r"/v1/physical/evidence", self.ctl_evidence, auth="client")
        r("POST", r"/v1/federation/partners", self.register_partner, auth="session")
        r("POST", r"/v1/federation/saml-sps", self.saml_register, auth="session")
        r("GET", r"/saml/(?P<tenant>[^/]+)/metadata", self.saml_metadata, auth=None)
        r("GET", r"/saml/(?P<tenant>[^/]+)/sso", self.saml_sso, auth=None)
        r("GET", r"/v1/federation/partners", self.list_partners, auth="session")
        r("POST", r"/v1/federation/partners/(?P<cid>[^/]+)/(?P<op>suspend|activate|rotate-secret)", self.partner_op, auth="session")
        self._governance_routes(r)
        self._production_routes(r)
        o, t = self.oidc, r"/oidc/(?P<tenant>[^/]+)"
        r("GET", t + r"/\.well-known/openid-configuration", o.discovery, auth=None)
        r("GET", t + r"/jwks", o.jwks, auth=None)
        r("GET", t + r"/authorize", o.authorize, auth=None)
        r("POST", t + r"/token", o.token, auth=None)
        r("GET", t + r"/userinfo", o.userinfo, auth=None)
        r("POST", t + r"/userinfo", o.userinfo, auth=None)
        r("POST", t + r"/introspect", o.introspect, auth=None)
        r("POST", t + r"/revoke", o.revoke, auth=None)
        r("GET", t + r"/logout", o.logout, auth=None)
        r("POST", t + r"/logout", o.logout, auth=None)

    def _route(self, method, pattern, fn, auth):
        template = re.sub(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)", r"{\1}", pattern).replace("\\", "")
        self.routes.append((method, re.compile("^" + pattern + "$"), fn, auth, template))

    # ---- dispatch ---------------------------------------------------------------------
    def handle(self, method: str, path: str, headers: dict, body: bytes = b"", client_ip: str = "127.0.0.1") -> tuple[int, dict]:
        status, out, _ = self.handle_ex(method, path, headers, body, client_ip)
        return status, out

    def handle_ex(self, method: str, path: str, headers: dict, body: bytes = b"",
                  client_ip: str = "127.0.0.1") -> tuple[int, dict, dict]:
        """Like handle, plus response headers (Location for redirects, WWW-Authenticate, caching). Each request is a
        server span (continuing an incoming W3C traceparent) and is counted per route template and status."""
        client_ip = self._client_ip(client_ip, headers)
        info = {"route": "unmatched"}
        cors = self._cors(path, headers)
        tp = next((v for k, v in headers.items() if k.lower() == "traceparent"), None)
        t0 = time.perf_counter()
        with self.c.tracer.span(f"HTTP {method}", kind="SERVER", traceparent=tp) as sp:
            status, out, extra = self._preflight(headers, client_ip, cors) if method == "OPTIONS" else self._dispatch(method, path, headers, body, client_ip, info)
            sp.name = f"{method} {info['route']}"
            sp.set("http.request.method", method)
            sp.set("http.route", info["route"])
            sp.set("http.response.status_code", status)
            if status >= 500:
                sp.status = "ERROR"
            extra = {**extra, **cors, "traceparent": sp.traceparent}
        elapsed = time.perf_counter() - t0
        self.m_requests.inc(method=method, route=info["route"], status=str(status))
        self.m_latency.observe(elapsed, route=info["route"])
        access_log.info(json.dumps({"method": method, "route": info["route"], "status": status, "duration_ms": round(elapsed * 1000, 2),
                                    "trace_id": sp.trace_id}))
        return status, out, extra

    # ---- browser applications on other sites (CORS) -------------------------------------------------------------------
    def _cors(self, path: str, headers: dict) -> dict:
        """What a page of another origin may read. Credentials (cookies) are never allowed, so nothing here acts for a person
        who merely has the console open. Sign-in endpoints answer the sites of the tenant's own registered applications; the
        API answers the sites the operator named."""
        origin = next((v for k, v in headers.items() if k.lower() == "origin"), None)
        if not origin or len(origin) > 300:
            return {}
        p = path.split("?", 1)[0]
        m = CORS_OIDC.match(p)
        if m and m["what"] in ("jwks", ".well-known/openid-configuration"):
            return {"Access-Control-Allow-Origin": "*"}
        if m:
            sites = self._app_sites(m["tenant"])
        elif p.startswith("/v1/") and not p.startswith(CORS_NEVER):
            sites = (self.c.setting("web-origins") or {}).get("origins", [])
        else:
            return {}
        return {"Access-Control-Allow-Origin": origin, "Access-Control-Expose-Headers": "WWW-Authenticate, Retry-After, traceparent",
                "Vary": "Origin"} if origin in sites else {"Vary": "Origin"}

    def _app_sites(self, tenant: str) -> set:
        hit = self._sites.get(tenant)
        if hit is None or time.monotonic() - hit[1] > 15:
            try:
                call = Call(ctx=self.c.ctx_for(unquote(tenant)), actor="anonymous")
                uris = [u for p in self.c.federation.list_partners(call) if p["state"] == "ACTIVE" for u in p["redirect_uris"]]
            except DomainError:
                uris = []
            if len(self._sites) > 10_000:
                self._sites.clear()
            hit = self._sites[tenant] = ({"{0.scheme}://{0.netloc}".format(urlsplit(u)) for u in uris}, time.monotonic())
        return hit[0]

    def _preflight(self, headers: dict, client_ip: str, cors: dict) -> tuple[int, dict, dict]:
        try:
            self._take("ip_anon", client_ip)
        except RateLimited as e:
            return e.status, {"error": e.to_dict()}, dict(e.headers)
        if "Access-Control-Allow-Origin" not in cors:
            return 403, {"error": {"code": "FORBIDDEN", "http_status": 403, "message": "this site may not call the API from a browser"}}, {}
        return 204, {}, {"Access-Control-Allow-Methods": "GET, POST, PUT, DELETE", "Access-Control-Max-Age": "600",
                         "Access-Control-Allow-Headers": "authorization, content-type, x-tenant, x-device-id, traceparent"}

    def _dispatch(self, method, path, headers, body, client_ip, info) -> tuple[int, dict, dict]:
        try:
            if len(body) > MAX_BODY:
                raise InvalidRequest("body too large")
            try:
                text = body.decode("utf-8") if body else ""
            except UnicodeDecodeError:
                raise InvalidRequest("body must be UTF-8") from None
            if "\x00" in text or "\\u0000" in text or "\x00" in unquote(path) or any("\x00" in str(v) for v in headers.values()):
                raise InvalidRequest("NUL characters are not accepted")   # no store can hold them (PostgreSQL text cannot)
            req = Request(method, path, headers, text, client_ip)
            for m, rx, fn, auth, template in self.routes:
                match = rx.match(req.path)
                if match and m == method:
                    info["route"] = template
                    self._limit_before(req, template, auth)
                    req.params = {k: unquote(v) if v else v for k, v in match.groupdict().items()}   # clients percent-encode UIDs
                    if any("\x00" in (v or "") for v in req.params.values()):
                        raise InvalidRequest("NUL characters are not accepted")
                    self._authenticate(req, auth)
                    self._limit_after(req, template, auth)
                    paying = req.ctx.tenant if req.ctx else req.params.get("tenant") if req.path.startswith(TENANT_PATHS) else None
                    if paying:
                        self.c.billing.gate(paying, method, req.path)
                    res = fn(req)
                    if req.ctx is not None and (method != "GET" or req.path.startswith(("/oidc/", "/saml/"))):
                        self.c.flush(req.ctx)
                    return res if len(res) == 3 else (*res, {})
            return 404, {"error": {"code": "NOT_FOUND", "message": "no such route"}}, {}
        except DomainError as e:
            return e.status, {"error": e.to_dict()}, dict(getattr(e, "headers", {}))
        except Unavailable as e:
            log.error("%s", e)
            return 503, {"error": {"code": "UNAVAILABLE", "http_status": 503, "message": "the service is busy; try again shortly"}}, {"Retry-After": "2"}
        except (TypeError, AttributeError, ValueError, KeyError, UnicodeError):
            # Wrongly typed input (a number where text was expected, a list for a key, ...) is the client's error. The
            # traceback is still logged, so a genuine bug reached by valid input shows up in the logs and in the fuzz suite.
            log.warning("malformed input on %s %s\n%s", method, info.get("route"), traceback.format_exc())
            self.m_malformed.inc(route=info.get("route", "unmatched"))
            return 400, {"error": {"code": "INVALID_REQUEST", "http_status": 400, "message": "malformed request"}}, {}
        except Exception:  # noqa: BLE001 — never leak internals
            log.error("unhandled error\n%s", traceback.format_exc())
            return 500, {"error": {"code": "INTERNAL", "message": "internal error"}}, {}

    # ---- rate limits (§19.6) ---------------------------------------------------------------
    def _client_ip(self, peer: str, headers: dict) -> str:
        """The client's address. X-Forwarded-For is believed only from configured trusted proxies, read right to left."""
        proxies = self.c.trusted_proxies
        try:
            if not proxies or not any(ipaddress.ip_address(peer) in n for n in proxies):
                return peer
            xff = next((v for k, v in headers.items() if k.lower() == "x-forwarded-for"), "")
            for hop in reversed([h.strip() for h in xff.split(",") if h.strip()]):
                a = ipaddress.ip_address(hop)
                if not any(a in n for n in proxies):
                    return str(a)
        except ValueError:
            return peer
        return peer

    def _take(self, bucket: str, key: str, cost: float = 1.0, scale: float = 1.0, ctx=None) -> None:
        rate, burst = self.c.limit(bucket)
        rate, burst = rate * scale, burst * scale
        try:
            ok, retry = self.c.rate_limiter.take(f"{bucket}:{key}", rate, burst, self.c.rate_clock.now(), cost)
        except ContractError:                 # limiter unreachable: serve (decisions still enforce access) and count it
            self.m_limited.inc(bucket=bucket, result="limiter_unavailable")
            return
        if not ok:
            self.m_limited.inc(bucket=bucket, result="limited")
            self._abuse_event(ctx, bucket)
            raise RateLimited(retry_after=retry, policy=f"{burst};w={int(burst / rate)};name={bucket}")

    def _require(self, bucket: str, key: str, scale: float = 1.0, ctx=None) -> None:
        """Refuse when a whole token is not there, without taking one (the caller charges failures afterwards)."""
        rate, burst = self.c.limit(bucket)
        rate, burst = rate * scale, burst * scale
        try:
            have = self.c.rate_limiter.available(f"{bucket}:{key}", rate, burst, self.c.rate_clock.now())
        except ContractError:
            self.m_limited.inc(bucket=bucket, result="limiter_unavailable")
            return
        if have < 1:
            self.m_limited.inc(bucket=bucket, result="limited")
            self._abuse_event(ctx, bucket)
            raise RateLimited(retry_after=(1 - have) / rate, policy=f"{burst};w={int(burst / rate)};name={bucket}")

    def _abuse_event(self, ctx, bucket: str) -> None:
        """A refused request is a security signal for the SIEM (§19.6, §28.0.3)."""
        if ctx is None:
            return
        try:
            self.c.siem.record_rate_limit(ctx, bucket, True)
        except Exception:  # noqa: BLE001 — the exporter must never break the limit it is reporting
            pass

    def _limit_before(self, req: Request, template: str, auth) -> None:
        if template in LIMIT_EXEMPT:
            return
        if (template in AUTH_ROUTES or template.startswith(AUTH_PREFIXES)) and auth != "session":     # signed-in calls: per principal
            self._take("ip_auth", req.client_ip, ctx=req.ctx)
            if template == "/v1/auth/login" and isinstance(req.json.get("username"), str):
                self._require("user_auth", self._user_key(req), ctx=req.ctx)             # refuse once failures have used the bucket up
        elif not req.headers.get("authorization"):
            self._take("ip_anon", req.client_ip, ctx=req.ctx)

    def _user_key(self, req: Request) -> str:
        """A browser this person signed in with before has its own bucket, so strangers guessing cannot use it up."""
        name = req.json["username"].strip()
        try:                                         # asked before and after the tenant is resolved: always from the header
            ctx = self.c.ctx_for(req.headers.get("x-tenant", ""))
            lane = self.c.authn.lane_of(Call(ctx=ctx, actor="anonymous"), name, req.headers.get("x-device-id"))
        except DomainError:
            lane = STRANGERS
        return hashlib.sha256(f"{req.headers.get('x-tenant', '')}|{name.casefold()}|{lane}".encode()).hexdigest()

    def _limit_after(self, req: Request, template: str, auth) -> None:
        if template in LIMIT_EXEMPT or req.ctx is None:
            return
        # The tenant's isolation tier sets its share of every shared bucket (§04 TEN.3.1, CCS-38).
        scale = 1.0
        try:
            scale = float(self.c.tenancy.tier(req.call or Call(ctx=req.ctx, actor="anonymous"))["rate_multiplier"])
        except Exception:  # noqa: BLE001 — an unknown tier never refuses traffic
            pass
        self._take("tenant", f"{req.ctx.sovereign}:{req.ctx.tenant}", scale=scale, ctx=req.ctx)
        if req.call is not None and req.call.actor != "anonymous":
            machine = not (req.headers.get("authorization", "").startswith("Bearer "))
            self._take("client" if machine else "principal", req.call.actor)

    def _authenticate(self, req: Request, mode):
        if mode is None:
            return
        if mode == "platform":
            auth = req.headers.get("authorization", "")
            if auth.startswith("Operator "):
                req.operator = self.c.operators.authenticate(auth[9:].strip())
                self.c.operators.check_role(req.operator, req.method)
                req.headers["x-operator"] = req.operator["email"]              # what they typed does not matter
                if req.path.startswith("/v1/platform/tenants/"):
                    req.json["operator"] = req.operator["email"]
                return
            key = req.headers.get("x-platform-key", "")
            if not self.c.platform_key or not hmac.compare_digest(key.encode(), self.c.platform_key.encode()):
                raise Unauthenticated("platform key required")
            if not self.c.operators.key_allowed():
                raise Unauthenticated("the platform key is switched off; sign in with your operator account")
            for name in {req.headers.get("x-operator"), req.json.get("operator")}:
                if isinstance(name, str) and self.c.operators.known(name):
                    raise Forbidden("this is the name of an operator account; sign in with it")
            return
        tenant = req.headers.get("x-tenant")
        if not tenant:
            raise InvalidRequest("X-Tenant header is required")
        req.ctx = self.c.ctx_for(tenant)
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            req.token = auth[7:].strip()
            s = self.c.authn.validate(Call(ctx=req.ctx, actor="anonymous"), req.token)
            req.call = Call(ctx=req.ctx, actor=s["principal"], session=s["uid"])
        elif auth.startswith("Device "):
            uid = self.c.devices.authenticate(req.ctx, auth, req.method, req.target, req.raw)
            req.call = Call(ctx=req.ctx, actor=uid)
            req.device = uid
        elif auth.startswith("Workload "):
            service, w = self.c.machine.authenticate_workload(req.ctx, auth, req.method, req.target, req.raw)
            req.call = Call(ctx=req.ctx, actor=service)
            req.workload = w
        elif auth.startswith("KeyClient "):
            req.call = Call(ctx=req.ctx, actor=self.c.machine.authenticate_key_client(req.ctx, auth, req.method, req.target, req.raw))
        elif auth.startswith("Agent "):
            uid = self.c.agents.authenticate(req.ctx, auth, req.method, req.target, req.raw)
            req.call = Call(ctx=req.ctx, actor=uid)
        elif auth.startswith("Client "):
            cid, _, secret = auth[7:].strip().partition(":")
            principal = self.c.authn.authenticate_client(Call(ctx=req.ctx, actor="anonymous"), cid, secret)
            req.call = Call(ctx=req.ctx, actor=principal)
        else:
            req.call = Call(ctx=req.ctx, actor="anonymous")
        if mode == "session" and req.token is None:
            raise Unauthenticated("a session is required")
        if mode == "any" and req.call.actor == "anonymous":
            raise Unauthenticated("a session or client credentials are required")
        if mode == "client" and not auth.startswith(("Client ", "KeyClient ")):
            raise Unauthenticated("client credentials are required")
        if mode == "workload" and not auth.startswith("Workload "):
            raise Unauthenticated("a workload-signed request is required")
        if mode == "agent" and not auth.startswith("Agent "):
            raise Unauthenticated("an agent-signed request is required")
        if mode == "device" and not auth.startswith("Device "):
            raise Unauthenticated("a device-signed request is required")

    def _authz(self, req: Request, action: str, scope: str | None = None):
        ctx = {"ip": req.client_ip, "device_id": req.headers.get("x-device-id"), "channel": "API"}
        return self.c.authorize(req.call, action, scope, session_token=req.token, context=ctx)

    # ---- platform / health -------------------------------------------------------------
    def ready(self, req):
        r = self.c.readiness()
        return (200 if r["ready"] else 503), r

    def metrics(self, req):
        """Prometheus scrape. With UCP_METRICS_TOKEN set a bearer token is required; otherwise loopback only."""
        token = self.c.metrics_token
        auth = req.headers.get("authorization", "")
        if token:
            if not hmac.compare_digest(auth.encode(), f"Bearer {token}".encode()):
                raise Unauthenticated("metrics token required")
        elif not ipaddress.ip_address(req.client_ip).is_loopback:
            raise Forbidden("metrics are served to loopback only unless UCP_METRICS_TOKEN is set")
        return 200, self.c.metrics.render().encode(), {"Content-Type": "text/plain; version=0.0.4; charset=utf-8"}

    def health(self, req):
        return 200, {"status": "ok", "profile": self.c.profile}

    def create_tenant(self, req):
        name, sov, admins = req.need("name", "sovereign", "admins")
        return 201, self.c.bootstrap_tenant(name, sov, admins)

    # ---- authentication ----------------------------------------------------------------
    def _need_tenant(self, req):
        if req.ctx is None:
            raise InvalidRequest("X-Tenant header is required")
        return req.call or Call(ctx=req.ctx, actor="anonymous")

    def enroll_password(self, req):
        call = self._need_tenant(req)
        (pw,) = req.text("password")
        uid = self.c.authn.enroll_password(call, pw, req.opt_text("enrollment_code"), req.token)
        return 201, {"authenticator": uid}

    def enroll_totp(self, req):
        call = self._need_tenant(req)
        uid, secret = self.c.authn.enroll_totp(call, req.opt_text("enrollment_code"), req.token)
        return 201, {"authenticator": uid, "secret_base32": secret, "period": 30, "digits": 6, "algorithm": "SHA1"}

    def enroll_device(self, req):
        call = self._need_tenant(req)
        (pk,) = req.text("public_key")
        uid = self.c.authn.enroll_device_key(call, pk, req.opt_text("label", "device"), req.opt_text("enrollment_code"), req.token)
        return 201, {"authenticator": uid}

    def factor_code_send(self, req):
        return 202, self.c.authn.send_factor_code(req.call, req.token)

    def factor_code_confirm(self, req):
        (code,) = req.text("code")
        return 200, self.c.authn.confirm_factor_code(req.call, req.token, code)

    # ---- company self sign-up and people ---------------------------------------------------
    def root(self, req):
        return 302, {"redirect": "/ui/"}, {"Location": "/ui/"}

    def signup_settings(self, req):
        return 200, self.c.signups.settings()

    def signup_start(self, req):
        company, name, email, region, cname, cemail = req.text("company", "name", "email", "region", "colleague_name", "colleague_email")
        self.c.signups._need_enabled()
        self._take("signup", req.client_ip)
        self.c.bot_check.need("signup", req.json.get("bot_token"))
        self._take("signup_mail", hashlib.sha256(email.strip().casefold().encode()).hexdigest())
        return 202, self.c.signups.start(company, name, email, region, cname, cemail, req.json.get("accept_terms"))

    def signup_confirm(self, req):
        (code,) = req.text("code")
        self._take("ip_auth", req.client_ip)
        self._require("signup_create", "all")
        out = self.c.signups.confirm(code)
        self._take("signup_create", "all")
        req.ctx = out.pop("ctx")
        return 201, out

    def person_invite(self, req):
        name, email, department = req.text("name", "email", "department")
        self._authz(req, "ucp:person.manage")
        uid, emailed = self._invite(req, clean_name(name, "the name"), clean_email(email, "the email"), department, req.opt_text("manager"))
        return 201, {"principal": uid, "emailed": emailed}

    def people_check(self, req):
        """Reads a CSV file and says what an import would do. Adds nobody."""
        (text,) = req.text("csv")
        self._authz(req, "ucp:person.manage")
        find = people_file.resolver(self.c.identity, req.call)
        return 200, people_file.read(text, lambda email: find(email) is not None)

    def people_import(self, req):
        """Adds a batch of the rows people_check returned. Whoever is there already is skipped, so it can be repeated."""
        (rows,) = req.need("people")
        if not isinstance(rows, list) or not 1 <= len(rows) <= people_file.BATCH or not all(isinstance(r, dict) for r in rows):
            raise InvalidRequest(f"people must be a list of 1 to {people_file.BATCH}")
        self._authz(req, "ucp:person.manage")
        find, results = people_file.resolver(self.c.identity, req.call), []
        for raw in rows:
            out = {"email": str(raw.get("email", ""))[:254]}
            results.append(out)
            try:
                r = people_file.clean_row(raw)
                manager = find(r["manager"]) if r["manager"] else None
                if find(r["email"]):
                    out["result"] = "ALREADY_HERE"
                elif r["manager"] and not manager:
                    raise InvalidRequest("their manager is not here")
                else:
                    more = {k: r[k] for k in ("title", "employee_no", "employment_type") if r[k]}
                    _, emailed = self._invite(req, r["name"], r["email"], r["department"], manager, **more)
                    out["result"] = "INVITED" if emailed else "ADDED"            # the mail is retried
            except PaymentRequired:                                      # nobody after this one can be added either
                if len(results) == 1:
                    raise
                results.pop()
                break
            except DomainError as e:
                out.update(result="REFUSED", problem=e.message)
        return 200, {"results": results}

    def _invite(self, req, name, email, department, manager, **more) -> tuple[str, bool]:
        uid, code = self.c.governance.invite(req.call, name, email, department, manager, **more)
        origin, tenant, n = self.c.recovery.origin, req.ctx.tenant, self.c.notifications
        sent = n.send(req.call, "person_invite", email.strip(), {
            "company": self.c.tenancy.tenant(req.ctx.sovereign, tenant)["name"], "inviter": self._name(req, req.call.actor), "tenant": tenant,
            "link": f"{origin}/ui/#enroll?" + urlencode({"tenant": tenant, "email": email.strip(), "code": code}),
            "sign_in": f"{origin}/ui/#login?" + urlencode({"tenant": tenant})}, recipient=uid)
        return uid, all(n.delivery(req.call, d)["state"] == "SENT" for d in n.request(req.call, sent)["deliveries"])

    def person_remove(self, req):
        (reason,) = req.text("reason")
        self._authz(req, "ucp:person.manage")
        return 200, self.c.governance.remove(req.call, req.params["uid"], reason)

    # ---- finding the organization; who administers it ------------------------------------
    def org_find(self, req):
        return 200, self.c.directory.resolve(req.params["address"])

    def org_mail(self, req):
        """The answer, and how long it takes, is the same whether or not the address has an account anywhere."""
        address = clean_email(req.text("email")[0], "the email")
        self.c.bot_check.need("find_organization", req.json.get("bot_token"))
        self._take("signup_mail", "find|" + hashlib.sha256(address.encode()).hexdigest())

        def job():
            try:
                self.c.directory.mail_list(address)
            except Exception:  # noqa: BLE001 — the requester cannot be told; the operator is
                log.exception("finding an organization failed")
        self.c.defer(job)
        return 202, {"next": "CHECK_EMAIL"}

    def org_get(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.directory.profile(req.ctx)

    def org_address(self, req):
        (address,) = req.text("address")
        self._authz(req, "ucp:organization.manage")
        return 200, self.c.directory.change(req.call, address)

    def adm_list(self, req):
        self._authz(req, "ucp:grant.read")
        a = self.c.administrators
        return 200, {"administrators": a.list(req.call), "pending": [{**d, "requested_by_name": self._name(req, d["requested_by"])} for d in a.pending(req.call)]}

    def adm_propose(self, req):
        principal, change, reason = req.text("principal", "change", "reason")
        if change not in ("ADD", "REMOVE"):
            raise InvalidRequest("change must be ADD or REMOVE")
        self._authz(req, "ucp:administrator.manage")
        return 201, self.c.administrators.propose(req.call, principal, change == "ADD", reason)

    def adm_decide(self, req):
        self._authz(req, "ucp:administrator.manage")
        return 200, getattr(self.c.administrators, req.params["op"])(req.call, req.params["uid"])

    def my_email(self, req):
        (address,) = req.text("email")
        return 202, self.c.email_change.start(req.call, req.token, clean_email(address, "the new email"), req.opt_text("password"))

    def my_email_confirm(self, req):
        (code,) = req.text("code")
        return 200, self.c.email_change.confirm(req.call, req.token, code)

    # ---- account recovery ---------------------------------------------------------------
    def reset_start(self, req):
        """Looking the address up and mailing the link happen after the answer, so neither the answer nor its timing tells
        whether the address has an account."""
        (address,) = req.text("email")
        self.c.bot_check.need("password_reset", req.json.get("bot_token"))
        ctx = req.ctx

        def job():
            try:
                self.c.recovery.start(Call(ctx=ctx, actor="anonymous"), address)
                self.c.flush(ctx)
            except Exception:  # noqa: BLE001 — the requester cannot be told; the operator is
                log.exception("password reset request failed")
        self.c.defer(job)
        return 202, {"next": "CHECK_EMAIL"}

    def reset_confirm(self, req):
        code, password = req.text("code", "password")
        return 200, self.c.recovery.confirm(req.call, code, password, req.opt_text("totp"))

    def sign_in_reset(self, req):
        (reason,) = req.text("reason")
        self._authz(req, "ucp:sign_in.reset")
        new = req.opt_text("new_email")
        return 201, self.c.recovery.request(req.call, req.params["uid"], reason, clean_email(new, "the new email") if new else None)

    def sign_in_resets(self, req):
        self._authz(req, "ucp:sign_in.reset")
        return 200, {"pending": self.c.recovery.pending(req.call)}

    def sign_in_reset_op(self, req):
        self._authz(req, "ucp:sign_in.reset")
        return 200, getattr(self.c.recovery, req.params["op"])(req.call, req.params["uid"])

    def op_sign_in_reset(self, req):
        operator, address, reason = req.text("operator", "email", "reason")
        new = req.opt_text("new_email")
        return 201, self.c.recovery.operator_reset(self._operator(req, operator), address, reason, clean_email(new, "the new email") if new else None)

    def login(self, req):
        user, pw = req.text("username", "password")
        try:
            s = self.c.authn.login_password(req.call, user, pw, req.opt_text("totp"), req.headers.get("x-device-id"), req.client_ip)
        except Unauthenticated:
            try:
                self._take("user_auth", self._user_key(req), ctx=req.ctx)          # only failed guesses count against the username
            except RateLimited:
                pass
            raise
        return 200, s

    def device_challenge(self, req):
        (user,) = req.text("username")
        return 200, self.c.authn.begin_device_challenge(req.call, user)

    def device_login(self, req):
        txn, sig, origin = req.text("txn_id", "signature", "origin")
        return 200, self.c.authn.login_device_key(req.call, txn, sig, origin, req.headers.get("x-device-id"), req.client_ip)

    def step_up_totp(self, req):
        (code,) = req.text("code")
        return 200, self.c.authn.step_up_totp(req.call, req.token, code)

    def step_up_device(self, req):
        txn, sig, origin = req.text("txn_id", "signature", "origin")
        return 200, self.c.authn.step_up_device_key(req.call, req.token, txn, sig, origin)

    # ---- passkeys (WebAuthn) ------------------------------------------------------------------
    def wa_reg_options(self, req):
        call = self._need_tenant(req)
        principal = self.c.authn._authorize_enrollment(call, "PASSKEY", req.opt_text("enrollment_code"), req.token)
        return 200, self.c.webauthn.registration_options(call, principal)

    def wa_register(self, req):
        call = self._need_tenant(req)
        ceremony, binding = req.text("ceremony", "binding")
        (cred,) = req.need("credential")
        if not isinstance(cred, dict):
            raise InvalidRequest("credential must be the PublicKeyCredential JSON")
        return 201, self.c.webauthn.register(call, ceremony, binding, cred, req.opt_text("label", "passkey"))

    def wa_login_options(self, req):
        call = self._need_tenant(req)
        return 200, self.c.webauthn.authentication_options(call, req.opt_text("username"))

    def wa_login(self, req):
        call = self._need_tenant(req)
        (ceremony,) = req.text("ceremony")
        (cred,) = req.need("credential")
        if not isinstance(cred, dict):
            raise InvalidRequest("credential must be the PublicKeyCredential JSON")
        return 200, self.c.webauthn.login(call, ceremony, cred, req.headers.get("x-device-id"), req.client_ip)

    def wa_stepup_options(self, req):
        s = self.c.authn.validate(Call(ctx=req.ctx, actor="anonymous"), req.token)
        return 200, self.c.webauthn.authentication_options(req.call, session=s)

    def wa_stepup(self, req):
        (ceremony,) = req.text("ceremony")
        (cred,) = req.need("credential")
        if not isinstance(cred, dict):
            raise InvalidRequest("credential must be the PublicKeyCredential JSON")
        return 200, self.c.webauthn.step_up(req.call, req.token, ceremony, cred)

    def wa_policy(self, req):
        (att,) = req.text("attestation")
        self._authz(req, "ucp:authenticator.policy")
        return 200, self.c.webauthn.set_policy(req.call, att)

    def wa_anchor(self, req):
        aaguid, desc, level = req.text("aaguid", "description", "level")
        (roots,) = req.need("roots")
        if not isinstance(roots, list) or not all(isinstance(r, str) for r in roots):
            raise InvalidRequest("roots is a list of PEM certificates")
        self._authz(req, "ucp:authenticator.policy")
        return 201, self.c.webauthn.add_anchor(req.call, aaguid, desc, roots, level)

    def logout(self, req):
        self.c.authn.revoke_session(req.call, req.call.session, "USER_LOGOUT")
        return 200, {"revoked": req.call.session}

    def me(self, req):
        self._authz(req, "ucp:self.read")
        p = self.c.identity.get(req.call, req.call.actor)
        return 200, {"principal": p["uid"], "display_name": p["display_name"], "state": p["state"], "type": p["principal_type"],
                     "attributes": {k: v["value"] for k, v in p["attributes"].items()},
                     "roles": self.c.entitlements.effective_roles(req.call, p["uid"]),
                     "administrator": bool(self.c.authority.grants_of(req.call, p["uid"], "ADMIN_AUTHORITY")),
                     "authenticators": self.c.authn.list_authenticators(req.call, p["uid"])}

    # ---- administration ------------------------------------------------------------------
    def create_scope(self, req):
        parent, node_type, name = req.need("parent", "node_type", "name")
        self._authz(req, "ucp:scope.create", parent)
        return 201, {"scope": self.c.tenancy.create_scope(req.call, parent, node_type, name)}

    def set_ceiling(self, req):
        (allowed,) = req.need("allowed_actions")
        self._authz(req, "ucp:ceiling.set", req.params["uid"])
        return 200, self.c.tenancy.set_ceiling(req.call, req.params["uid"], allowed)

    def register_action(self, req):
        code, rtypes, crit, side = req.need("code", "resource_types", "criticality", "side_effect_class")
        self._authz(req, "ucp:action.register")
        return 201, self.c.entitlements.register_action(req.call, code, rtypes, crit, side, admin=False, impact=req.json.get("impact"))

    def define_role(self, req):
        name, perms, risk, owner = req.need("name", "permissions", "risk_rating", "owner")
        self._authz(req, "ucp:role.define")
        return 201, self.c.entitlements.define_role(req.call, name, perms, risk, owner, req.json.get("requestable", True),
                                                    req.json.get("max_assignment_days"), req.json.get("obligations"))

    def define_sod(self, req):
        name, roles = req.need("name", "roles")
        self._authz(req, "ucp:sod.define")
        return 201, self.c.entitlements.define_sod(req.call, name, roles, req.json.get("severity", "HIGH"))

    def set_birthright(self, req):
        (roles,) = req.need("roles")
        self._authz(req, "ucp:birthright.set")
        return 200, self.c.entitlements.set_birthright(req.call, req.params["department"], roles)

    def assign_role(self, req):
        principal, role, scope, why = req.need("principal", "role", "scope", "justification")
        self._authz(req, "ucp:role_assignment.create", scope)
        issuer = self.c.authority.admin_permitted(req.call, req.call.actor, "ucp:role_assignment.create", scope)
        days = req.json.get("valid_days")
        until = self.c.clock.now() + int(days) * DAY if days else None
        grant = self.c.entitlements.assign(req.call, issuer, principal, role, scope, valid_until=until, justification=why,
                                           sod_exception=req.json.get("sod_exception"))
        return 201, {"grant": grant}

    def issue_admin_grant(self, req):
        principal, actions, scope, why = req.need("principal", "actions", "scope", "justification")
        self._authz(req, "ucp:grant.issue", scope)
        parent = self.c.authority.admin_permitted(req.call, req.call.actor, "ucp:grant.issue", scope)
        days = req.json.get("valid_days")
        until = self.c.clock.now() + int(days) * DAY if days else None
        grant = self.c.authority.issue(req.call, parent, principal, "ADMIN_AUTHORITY", {"actions": actions}, scope, valid_until=until,
                                       redelegable=bool(req.json.get("redelegable")), max_depth=int(req.json.get("max_depth", 0)),
                                       justification=why)
        return 201, {"grant": grant}

    def revoke_grant(self, req):
        g = self.c.authority.grants.get(req.call, req.params["uid"])[0]
        self._authz(req, "ucp:grant.revoke", g["scope"])
        n = self.c.authority.revoke(req.call, req.params["uid"], req.json.get("reason", "ADMIN_REVOKED"))
        return 200, {"revoked": n}

    def grant_chain(self, req):
        g = self.c.authority.grants.get(req.call, req.params["uid"])[0]
        self._authz(req, "ucp:grant.read", g["scope"])
        return 200, self.c.authority.chain(req.call, req.params["uid"])

    def principal_roles(self, req):
        self._authz(req, "ucp:principal.read")
        self.c.identity.get(req.call, req.params["uid"])            # 404 for anyone outside this tenant
        return 200, {"roles": self.c.entitlements.effective_roles(req.call, req.params["uid"])}

    def policy_draft(self, req):
        layer, source = req.need("layer", "source")
        self._authz(req, "ucp:policy.author")
        return 200, self.c.policy.save_draft(req.call, req.params["name"], layer, source)

    def policy_step(self, req):
        step, name = req.params["step"], req.params["name"]
        action = {"validate": "ucp:policy.author", "submit": "ucp:policy.author", "approve": "ucp:policy.approve",
                  "activate": "ucp:policy.activate", "rollback": "ucp:policy.activate"}[step]
        self._authz(req, action)
        fn = {"validate": self.c.policy.validate, "submit": self.c.policy.submit, "approve": self.c.policy.approve,
              "activate": self.c.policy.activate, "rollback": self.c.policy.rollback}[step]
        return 200, fn(req.call, name)

    def policy_list(self, req):
        self._authz(req, "ucp:policy.author")
        return 200, {"policies": self.c.policy.list(req.call)}

    # ---- HR, governance --------------------------------------------------------------------
    def hr_event(self, req):
        self._authz(req, "ucp:hr.event")
        return 200, self.c.governance.hr_event(req.call, req.json)

    def submit_request(self, req):
        role, scope, why = req.need("role", "scope", "justification")
        self._authz(req, "ucp:access_request.submit")
        return 201, self.c.governance.submit(req.call, role, scope, why, req.json.get("duration_days"), req.json.get("beneficiary"))

    def decide_request(self, req):
        (decision,) = req.need("decision")
        self._authz(req, "ucp:access_request.decide")
        return 200, self.c.governance.decide(req.call, req.params["uid"], decision, req.json.get("comment", ""))

    def get_request(self, req):
        self._authz(req, "ucp:self.read")
        d = self.c.governance.get_request(req.call, req.params["uid"])
        involved = {d["requester"], d["beneficiary"]} | {s["approver"] for s in d["steps"]}
        if req.call.actor not in involved:
            self._authz(req, "ucp:principal.read")
        return 200, d

    def _name(self, req, uid):
        try:
            return self.c.identity.get(req.call, uid)["display_name"]
        except NotFound:
            return None

    def my_approvals(self, req):
        """Approvers see who is asking for what, so names of the requester and beneficiary are included."""
        self._authz(req, "ucp:self.read")
        pending = self.c.governance.pending_for(req.call, req.call.actor)
        for d in pending:
            d["requester_name"], d["beneficiary_name"] = self._name(req, d["requester"]), self._name(req, d["beneficiary"])
        return 200, {"pending": pending}

    def my_items(self, req):
        self._authz(req, "ucp:self.read")
        items = self.c.governance.items_for(req.call, req.call.actor)
        for d in items:
            d["principal_name"] = self._name(req, d["principal"])
        return 200, {"items": items}

    def decide_item(self, req):
        (decision,) = req.need("decision")
        self._authz(req, "ucp:certification.decide")
        return 200, self.c.governance.decide_item(req.call, req.params["uid"], decision)

    # ---- decisions (PEP API) ------------------------------------------------------------------
    def decide(self, req):
        self._authz(req, "ucp:decision.evaluate")
        pep_call = Call(ctx=req.ctx, actor=req.call.actor)
        req.json.pop("session_ref", None)            # session references are for internal callers only
        return 200, self.c.decisions.decide(pep_call, req.json)

    # ---- evidence & events -------------------------------------------------------------------
    def evidence_verify(self, req):
        self._authz(req, "ucp:evidence.read")
        self.c.flush(req.ctx)
        return 200, self.c.evidence.verify(req.ctx)

    def evidence_seal(self, req):
        self._authz(req, "ucp:evidence.seal")
        self.c.flush(req.ctx)
        return 200, self.c.evidence.seal(req.ctx, self.c.tenant_keys(req.ctx)["evidence"])

    def evidence_query(self, req):
        self._authz(req, "ucp:evidence.read")
        self.c.flush(req.ctx)
        try:
            limit = min(max(int(req.query.get("limit", "200")), 1), 5000)
        except ValueError:
            raise InvalidRequest("limit must be a number") from None
        return 200, {"records": self.c.evidence.query(req.ctx, req.query.get("subject"), req.query.get("action"), req.query.get("actor"), limit)}

    def events(self, req):
        self._authz(req, "ucp:events.read")
        self.c.flush(req.ctx)
        return 200, {"events": self.c.relay.read_events(req.ctx, req.params["domain"], group=req.query.get("group", "api"))}


    # ---- catalog and directory (read-only views for consoles) --------------------------------------
    def directory(self, req):
        self._authz(req, "ucp:principal.read")
        return 200, {"principals": self.c.identity.search(req.call, req.query.get("q", ""), min(int(req.query.get("limit", "50")), 200))}

    def list_roles(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"roles": self.c.entitlements.all_roles(req.call)}

    def list_actions(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"actions": self.c.entitlements.all_actions(req.call)}

    def list_scopes(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"scopes": self.c.tenancy.list_scopes(req.call)}

    def list_sod(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"rules": self.c.entitlements.all_sod(req.call)}

    def list_birthright(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"birthright": self.c.entitlements.all_birthright(req.call)}

    def requestable_roles(self, req):
        """What a person may ask for: requestable roles plus the scopes they can be requested at."""
        self._authz(req, "ucp:self.read")
        roles = [{"name": r["name"], "risk_rating": r["risk_rating"], "max_assignment_days": r["max_assignment_days"]}
                 for r in self.c.entitlements.all_roles(req.call) if r["requestable"]]
        scopes = [{"uid": s["uid"], "name": s["name"], "node_type": s["node_type"]} for s in self.c.tenancy.list_scopes(req.call)]
        return 200, {"roles": roles, "scopes": scopes}

    def sso_cookie(self, req):
        """Hands the current session to the SSO endpoints as an HttpOnly cookie scoped to this tenant's
        /oidc path, so applications' sign-in redirects find it and page scripts cannot read it."""
        self._authz(req, "ucp:self.read")
        secure = "; Secure" if self.c.federation.issuer_base.startswith("https://") else ""
        cookie = f"ucp_session={req.token}; Path=/; HttpOnly; SameSite=Lax{secure}"     # read only by the /oidc and /saml endpoints
        return 200, {"ok": True}, {"Set-Cookie": cookie}

    @staticmethod
    def _login_url(req) -> str:
        """Console sign-in page that returns to the interrupted authorization request afterwards."""
        back = req.path + "?" + urlencode(req.query)
        return "/ui/#login?" + urlencode({"tenant": req.params["tenant"], "next": back})

    def ui(self, req):
        name = (req.params.get("file") or "/").lstrip("/") or "index.html"
        path = os.path.join(UI_DIR, name)
        if not os.path.isfile(path) or os.path.dirname(os.path.abspath(path)) != UI_DIR:
            return 404, {"error": {"code": "NOT_FOUND", "message": "no such file"}}
        with open(path, "rb") as f:
            data = f.read()
        ctype = {"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8",
                 "svg": "image/svg+xml"}.get(name.rsplit(".", 1)[-1], "application/octet-stream")
        return 200, data, {"Content-Type": ctype, "Cache-Control": "no-cache", **(self._page_headers() if name == "index.html" else UI_HEADERS)}

    def _page_headers(self) -> dict:
        """The page may load the bot check the operator turned on, from the addresses in its description, and nothing else."""
        w = self.c.bot_check.widget()
        if not w:
            return UI_HEADERS
        more = " ".join(w["sources"])
        csp = UI_HEADERS["Content-Security-Policy"]
        for part in ("script-src", "style-src", "connect-src"):
            csp = csp.replace(f"{part} 'self'", f"{part} 'self' {more}")
        return {**UI_HEADERS, "Content-Security-Policy": f"{csp}; frame-src {more}"}

    # ---- customer identity ---------------------------------------------------------------------------
    def _session(self, req):
        return self.c.authn.validate(Call(ctx=req.ctx, actor="anonymous"), req.token)

    def reg_start(self, req):
        email, password, name = req.need("email", "password", "display_name")
        j = req.json
        self.c.bot_check.need("registration", j.get("bot_token"))
        return 202, self.c.registration.start(req.call, email, password, name, j.get("locale", "en"), j.get("date_of_birth"),
                                              j.get("consents"), j.get("guardian_email"), req.client_ip, req.headers.get("x-device-id"))

    def reg_verify(self, req):
        (code,) = req.need("code")
        return 200, self.c.registration.verify_email(req.call, req.params["uid"], code)

    def reg_guardian(self, req):
        (code,) = req.need("code")
        return 200, self.c.registration.guardian_consent(req.call, req.params["uid"], code, req.json.get("guardian_name", ""))

    def reg_notice(self, req):
        st = self.c.registration.settings(req.call)
        out = {"enabled": st["enabled"], "jurisdiction": st["jurisdiction"], "notice": None}
        if st["enabled"] and st["consent_template"]:
            t = self.c.consent.template(req.call, st["consent_template"])
            out["notice"] = {k: t[k] for k in ("key", "version", "purposes", "texts", "data_categories")}
        if st["enabled"]:
            p = self.c.jurisdiction.profile(st["jurisdiction"])
            out["guardian_below_age"] = p["guardian_below_age"]
        return 200, out

    def reg_settings_get(self, req):
        self._authz(req, "ucp:registration.configure")
        return 200, self.c.registration.settings(req.call)

    def reg_settings_put(self, req):
        self._authz(req, "ucp:registration.configure")
        return 200, self.c.registration.configure(req.call, **req.json)

    def reg_review_list(self, req):
        self._authz(req, "ucp:registration.review")
        return 200, {"registrations": self.c.registration.pending_review(req.call)}

    def reg_review(self, req):
        (decision,) = req.need("decision")
        self._authz(req, "ucp:registration.review")
        return 200, self.c.registration.review(req.call, req.params["uid"], decision)

    def consent_template(self, req):
        key, version, purposes, cats, texts, jur = req.need("key", "version", "purposes", "data_categories", "texts", "jurisdictions")
        self._authz(req, "ucp:consent.manage")
        controller = req.json.get("controller") or self.c.system(req.ctx)["org"]
        return 201, self.c.consent.publish_template(req.call, key, version, purposes, cats, texts, jur, controller,
                                                    req.json.get("processors"), req.json.get("expires_days"))

    def consent_verify_receipt(self, req):
        (receipt,) = req.need("receipt")
        if not isinstance(receipt, dict):
            raise InvalidRequest("receipt must be the receipt object")
        return 200, {"valid": self.c.consent.verify_receipt(req.call, receipt)}

    def lawful_basis(self, req):
        purpose, basis, jur = req.need("purpose", "basis", "jurisdictions")
        self._authz(req, "ucp:consent.manage")
        return 201, self.c.consent.record_lawful_basis(req.call, purpose, basis, jur, req.call.actor, req.json.get("assessment_ref"),
                                                       req.json.get("valid_days"))

    def my_consents(self, req):
        self._authz(req, "ucp:self.read")
        return 200, {"consents": self.c.consent.for_subject(req.call, req.call.actor)}

    def my_consent_grant(self, req):
        template, choices = req.need("template", "choices")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.consent.grant(req.call, req.call.actor, template, choices, req.json.get("locale", "en"))

    def my_consent_withdraw(self, req):
        self._authz(req, "ucp:self.manage")
        return 200, self.c.consent.withdraw(req.call, req.params["uid"], req.json.get("purposes"))

    def my_dsrs(self, req):
        self._authz(req, "ucp:self.read")
        return 200, {"requests": self.c.privacy.list(req.call, req.call.actor)}

    def my_dsr_submit(self, req):
        (right,) = req.need("right")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.privacy.submit(req.call, req.call.actor, right, self._session(req), req.json.get("scope"), req.json.get("corrections"))

    def my_dsr_verify(self, req):
        self._authz(req, "ucp:self.manage")
        return 200, self.c.privacy.verify_identity(req.call, req.params["uid"], self._session(req), req.json.get("code"))

    def my_dsr_export(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.privacy.export_package(req.call, req.params["uid"])

    def dsr_list(self, req):
        self._authz(req, "ucp:privacy.manage")
        return 200, {"requests": self.c.privacy.list(req.call)}

    def dsr_overdue(self, req):
        self._authz(req, "ucp:privacy.manage")
        return 200, {"overdue": self.c.privacy.overdue(req.call)}

    def dsr_op(self, req):
        self._authz(req, "ucp:privacy.manage")
        if req.params["op"] == "extend":
            reason, days = req.need("reason", "days")
            return 200, self.c.privacy.extend(req.call, req.params["uid"], reason, int(days))
        (code,) = req.need("reason_code")
        return 200, self.c.privacy.reject(req.call, req.params["uid"], code)

    def dsr_asset_done(self, req):
        self._authz(req, "ucp:privacy.manage")
        return 200, self.c.privacy.complete_external(req.call, req.params["uid"], req.params["asset"], req.json.get("status", "DONE"),
                                                     req.json.get("reason"))

    def privacy_asset(self, req):
        name, processor, cats = req.need("name", "processor", "categories")
        self._authz(req, "ucp:privacy.manage")
        return 201, self.c.privacy.register_asset(req.call, name, processor, cats, req.json.get("contact"))

    def hold_place(self, req):
        subjects, basis = req.need("subjects", "basis")
        self._authz(req, "ucp:legal_hold.manage")
        return 201, self.c.privacy.place_hold(req.call, subjects, basis, int(req.json.get("review_days", 90)))

    def hold_release(self, req):
        self._authz(req, "ucp:legal_hold.manage")
        return 200, self.c.privacy.release_hold(req.call, req.params["uid"])

    def my_proofing_start(self, req):
        self._authz(req, "ucp:self.manage")
        return 201, self.c.proofing.start(req.call, req.call.actor, req.json.get("target_ial", "IAL2"))

    def my_proofing_evidence(self, req):
        etype, payload = req.need("type", "payload")
        self._authz(req, "ucp:self.manage")
        return 200, self._proofing_view(self.c.proofing.submit(req.call, req.params["uid"], etype, payload))

    def my_proofing_get(self, req):
        self._authz(req, "ucp:self.read")
        d = self.c.proofing.get(req.call, req.params["uid"])
        if d["principal"] != req.call.actor:
            raise NotFound("no such proofing case")
        return 200, self._proofing_view(d)

    @staticmethod
    def _proofing_view(d):
        return {k: d[k] for k in ("uid", "state", "target_ial", "ial_achieved", "confidence", "valid_until")} | {
            "evidence": [{"type": e["type"], "checks": e["checks"]} for e in d["evidence"]], "failure": d.get("failure")}

    def proofing_reviews(self, req):
        self._authz(req, "ucp:proofing.review")
        return 200, {"cases": [self._proofing_view(d) | {"principal": d["principal"]} for d in self.c.proofing.pending_reviews(req.call)]}

    def proofing_review(self, req):
        (decision,) = req.need("decision")
        self._authz(req, "ucp:proofing.review")
        return 200, self._proofing_view(self.c.proofing.review(req.call, req.params["uid"], decision))

    def screening_start(self, req):
        (subject,) = req.need("subject")
        self._authz(req, "ucp:screening.manage")
        return 201, self.c.proofing.screen(req.call, subject)

    def screening_dispose(self, req):
        hit, disposition, rationale = req.need("hit_ref", "disposition", "rationale")
        self._authz(req, "ucp:screening.manage")
        return 200, self.c.proofing.dispose(req.call, req.params["uid"], hit, disposition, rationale)

    def fraud_alerts(self, req):
        self._authz(req, "ucp:fraud.manage")
        return 200, {"alerts": self.c.fraud.list_alerts(req.call, req.query.get("state"))}

    def fraud_alert_op(self, req):
        self._authz(req, "ucp:fraud.manage")
        return 200, self.c.fraud.alert_op(req.call, req.params["uid"], req.params["op"], req.json.get("reason"))

    def fraud_case_open(self, req):
        alerts, assignee = req.need("alerts", "assignee")
        self._authz(req, "ucp:fraud.manage")
        return 201, self.c.fraud.open_case(req.call, alerts, assignee, req.json.get("linked_principals"))

    def fraud_case_decide(self, req):
        (outcome,) = req.need("outcome")
        self._authz(req, "ucp:fraud.manage")
        return 200, self.c.fraud.decide_case(req.call, req.params["uid"], outcome, req.json.get("loss_amount"))

    def fraud_case_close(self, req):
        label, confidence = req.need("label", "confidence")
        self._authz(req, "ucp:fraud.manage")
        return 200, self.c.fraud.close_case(req.call, req.params["uid"], label, float(confidence), bool(req.json.get("usable_for_training")),
                                            req.json.get("training_basis"))

    # ---- physical access ---------------------------------------------------------------------------
    @staticmethod
    def _b64(b: bytes | None):
        return base64.b64encode(b).decode() if b is not None else None

    @staticmethod
    def _unb64(s: str) -> bytes:
        try:
            return base64.b64decode(s, validate=True)
        except (ValueError, TypeError):
            raise InvalidRequest("expected base64") from None

    def machine_client(self, req):
        """Registers a machine principal (controller, alarm panel, integration) with an attenuated administrative grant
        for the listed actions. New integrations are key-bound (public_key: WAL2, signed requests); a static secret is
        issued only with legacy=true and is flagged restricted tier (WAL0) per §05.5."""
        name, actions = req.need("name", "actions")
        if not req.json.get("public_key") and not req.json.get("legacy"):
            raise InvalidRequest("give public_key for a key-bound client; static secrets need legacy=true (restricted tier)")
        scope = req.json.get("scope") or self.c.system(req.ctx)["root_scope"]
        self._authz(req, "ucp:grant.issue", scope)
        parent = self.c.authority.admin_permitted(req.call, req.call.actor, "ucp:grant.issue", scope)
        uid = self.c.identity.create_principal(req.call, req.json.get("principal_type", "PRN.MCH.INTEGRATION"), name,
                                               [{"namespace": "USERNAME", "value": f"{name}-{req.ctx.tenant}"}], verified_by="ADMIN_REGISTRATION",
                                               accountable=[req.call.actor])
        self.c.identity.activate(req.call, uid)
        grant = self.c.authority.issue(req.call, parent, uid, "ADMIN_AUTHORITY", {"actions": actions}, scope,
                                       justification=req.json.get("justification", f"machine client {name}"))
        if req.json.get("public_key"):
            kc = self.c.machine.register_key_client(req.call, uid, req.json["public_key"])
            return 201, {"principal": uid, "grant": grant, "client_id": kc["uid"], "auth": "KeyClient", "wal": "WAL2"}
        cid, secret = self.c.authn.create_client(req.call, uid)
        self.c.identity.add_flag(req.call, uid, "RESTRICTED_TIER_STATIC_SECRET")
        return 201, {"principal": uid, "grant": grant, "client_id": cid, "client_secret": secret, "wal": "WAL0", "restricted_tier": True}

    # ---- devices --------------------------------------------------------------------------------------------
    def mfr_register(self, req):
        name, anchor = req.need("name", "anchor")
        self._authz(req, "ucp:device.manage")
        return 201, self.c.devices.register_manufacturer(req.call, name, anchor)

    def mfr_refvals(self, req):
        (signed,) = req.need("reference_values")
        self._authz(req, "ucp:device.manage")
        return 200, self.c.devices.add_reference_values(req.call, req.params["name"], signed)

    def model_register(self, req):
        mfr, code, cls, profile, eos = req.need("manufacturer", "model_code", "device_class", "profile", "end_of_support")
        self._authz(req, "ucp:device.manage")
        return 201, self.c.devices.register_model(req.call, mfr, code, cls, profile, int(eos), req.json.get("security_certifications"),
                                                  bool(req.json.get("safety_critical")))

    def device_import(self, req):
        (endorsement,) = req.need("endorsement")
        self._authz(req, "ucp:device.manage")
        return 201, self.c.devices.import_birth(req.call, endorsement)

    def device_claim(self, req):
        serial, vouchers = req.need("serial", "vouchers")
        self._authz(req, "ucp:device.manage")
        return 200, self.c.devices.claim(req.call, serial, vouchers, req.json.get("owner"), req.json.get("gateway"))

    def device_get(self, req):
        self._authz(req, "ucp:catalog.read")
        d = self.c.devices.get(req.call, req.params["uid"])
        return 200, {k: v for k, v in d.items() if k not in ("wipe_nonce",)}

    def device_op(self, req):
        uid, op = req.params["uid"], req.params["op"]
        dev = self.c.devices
        if op == "accept-transfer":
            self._authz(req, "ucp:self.manage")
            return 200, dev.accept_transfer(req.call, uid)
        self._authz(req, "ucp:device.manage")
        if op == "report-lost":
            return 200, dev.report_lost(req.call, uid, admin=True)
        if op == "found":
            return 200, dev.mark_found(req.call, uid, admin=True)
        if op == "compromise":
            return 200, dev.compromise(req.call, uid, req.json.get("reason", "REPORTED"))
        if op == "transfer":
            (new_owner,) = req.need("new_owner")
            return 200, dev.transfer(req.call, uid, new_owner, admin=True)
        return 200, dev.decommission(req.call, uid, admin=True)

    def device_command(self, req):
        (command,) = req.need("command")
        self._authz(req, "ucp:self.read")              # the command itself is decided inside (iot:device.command)
        return 201, self.c.devices.command(req.call, req.params["uid"], command, req.json.get("parameters"))

    def device_command_approve(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.devices.approve_command(req.call, req.params["uid"])

    def _serial_device(self, req):
        (serial,) = req.need("serial")
        try:
            return self.c.devices.by_serial(Call(ctx=req.ctx, actor="urn:ucp:system:device-bootstrap"), serial)
        except NotFound:
            raise Unauthenticated("unknown device") from None

    def boot_challenge(self, req):
        d = self._serial_device(req)
        return 200, {"device": d["uid"], "nonce": self.c.devices.challenge(req.call, d["uid"])}

    def boot_attest(self, req):
        d = self._serial_device(req)
        (ev,) = req.need("evidence")
        return 200, self.c.devices.attest(req.call, d["uid"], self._unb64(ev))

    def boot_credential(self, req):
        d = self._serial_device(req)
        (kr,) = req.need("key_request")
        return 200, self.c.devices.issue_credential(req.call, d["uid"], self._unb64(kr))

    def dev_challenge(self, req):
        return 200, {"nonce": self.c.devices.challenge(req.call, req.device)}

    def dev_attest(self, req):
        (ev,) = req.need("evidence")
        return 200, self.c.devices.attest(req.call, req.device, self._unb64(ev))

    def dev_telemetry(self, req):
        (batch,) = req.need("batch")
        return 200, self.c.devices.telemetry(req.call, req.device, self._unb64(batch))

    def dev_commands(self, req):
        return 200, {"commands": self.c.devices.pending_commands(req.call, req.device)}

    def dev_ack(self, req):
        (ack,) = req.need("ack")
        return 200, self.c.devices.ack_command(req.call, req.device, ack)

    def dev_updates(self, req):
        return 200, {"manifests": [self._b64(m) for m in self.c.firmware.manifest_for(req.call, req.device)]}

    def dev_update_report(self, req):
        campaign, result = req.need("campaign", "result")
        return 200, self.c.firmware.report(req.call, req.device, campaign, result)

    def dev_wipe(self, req):
        (ev,) = req.need("evidence")
        return 200, self.c.devices.wiped(req.call, req.device, ev)

    def dev_vehicle_keys(self, req):
        vehicle = next((u for u in self.c.mobility.assets.find(req.call, "device", req.device)), None)
        if vehicle is None:
            raise NotFound("this device is not a vehicle key unit")
        return 200, {"delta": self._b64(self.c.mobility.key_list_delta(req.call, vehicle, int(req.query.get("from_seq", "0"))))}

    def fw_release(self, req):
        f = req.need("manufacturer", "models", "version", "artifact_digest", "size", "vendor_signature", "vulnerability_scan", "min_rollback_version")
        self._authz(req, "ucp:firmware.release")
        mfr, models, ver, dig, size, sig, scan, floor = f
        return 201, self.c.firmware.register_release(req.call, mfr, models, ver, dig, int(size), sig, req.json.get("sbom_ref"),
                                                     req.json.get("provenance_ref"), scan, floor)

    def fw_approve(self, req):
        self._authz(req, "ucp:firmware.approve")
        return 200, self.c.firmware.approve_release(req.call, req.params["uid"])

    def ota_create(self, req):
        release, model, waves = req.need("release", "model", "waves")
        self._authz(req, "ucp:ota.manage")
        return 201, self.c.firmware.create_campaign(req.call, release, model, waves, req.json.get("health"), req.json.get("safety_window"),
                                                    req.json.get("automatic_rollback", True))

    def ota_get(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, self.c.firmware.get(req.call, req.params["uid"])

    def ota_op(self, req):
        op = req.params["op"]
        self._authz(req, "ucp:ota.approve" if op == "approve" else "ucp:ota.manage")
        fw = self.c.firmware
        return 200, {"approve": fw.approve_campaign, "start": fw.start, "advance": fw.advance, "pause": fw.pause}[op](req.call, req.params["uid"])

    def asset_register(self, req):
        kind, name, device, ident, owner = req.need("kind", "name", "device", "identifier", "owner")
        self._authz(req, "ucp:fleet.manage")
        j = req.json
        return 201, self.c.mobility.register(req.call, kind, name, device, ident, owner, j.get("envelope"), j.get("safe_state", "STOP"),
                                             j.get("certifications"), j.get("asset_class", "COMMERCIAL"), j.get("jurisdiction"),
                                             j.get("registration_expires"))

    def asset_operator(self, req):
        operator, until = req.need("operator", "valid_until")
        self._authz(req, "ucp:fleet.manage")
        return 200, self.c.mobility.assign_operator(req.call, req.params["uid"], operator, int(until))

    def asset_recall(self, req):
        self._authz(req, "ucp:fleet.manage")
        return 200, self.c.mobility.recall(req.call, req.params["uid"], req.json.get("reason", "RECALL"))

    def driver_authorize(self, req):
        driver, until = req.need("driver", "valid_until")
        self._authz(req, "ucp:fleet.manage")
        if req.json.get("licence_presentation"):                       # a verified licence credential, presented by the driver
            r = self.c.credentials.verified_for(req.call, req.json["licence_presentation"], driver, self.c.mobility.LICENCE_VCT)
            licence = self.c.mobility.licence_from_credential(r)
        else:
            (licence,) = req.need("licence")
        return 201, self.c.mobility.authorize_driver(req.call, req.params["uid"], driver, licence, int(until), req.json.get("constraints"))

    def driver_revoke(self, req):
        self._authz(req, "ucp:fleet.manage")
        return 200, self.c.mobility.revoke_driver(req.call, req.params["uid"], req.json.get("reason", "REVOKED"))

    def driver_bind(self, req):
        (pk,) = req.need("public_key")
        self._authz(req, "ucp:self.manage")
        return 200, self.c.mobility.bind_driver_key(req.call, req.params["uid"], pk)

    def mission_request(self, req):
        asset, objective, zones, start, end, aborts = req.need("asset", "objective", "zones", "start", "end", "abort_conditions")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.mobility.request_mission(req.call, asset, objective, zones, int(start), int(end), aborts,
                                                    bool(req.json.get("controlled_airspace")))

    def mission_get(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.mobility.get_mission(req.call, req.params["uid"])

    def mission_op(self, req):
        self._authz(req, "ucp:self.manage")
        mo = self.c.mobility
        return 200, {"start": mo.start_mission, "resume": mo.resume_mission, "complete": mo.complete_mission}[req.params["op"]](
            req.call, req.params["uid"])

    def mission_airspace(self, req):
        decision, ref = req.need("decision", "reference")
        self._authz(req, "ucp:airspace.decide")
        return 200, self.c.mobility.airspace_decision(req.call, req.params["uid"], decision, ref)

    # ---- agents --------------------------------------------------------------------------------------------
    def ag_provider(self, req):
        name, anchor = req.need("name", "anchor")
        self._authz(req, "ucp:agent.govern")
        return 201, self.c.agents.register_provider(req.call, name, anchor)

    def ag_class(self, req):
        f = req.need("name", "origin", "developer", "model_families", "capabilities", "max_autonomy", "evaluation_reports", "liability_profile")
        self._authz(req, "ucp:agent.govern")
        return 201, self.c.agents.register_class(req.call, *f, req.json.get("risk_rating", "MEDIUM"), req.json.get("version", "1"))

    def ag_certify(self, req):
        (cert,) = req.need("certification")
        self._authz(req, "ucp:agent.govern")
        return 200, self.c.agents.certify_class(req.call, req.params["uid"], cert, bool(req.json.get("admit")))

    def ag_create(self, req):
        cls, name, autonomy = req.need("class", "name", "autonomy")
        self._authz(req, "ucp:agent.manage")
        j = req.json
        return 201, self.c.agents.create_instance(req.call, cls, name, autonomy, j.get("principal_of_record"), j.get("parent"), j.get("kill_owners"))

    def ag_get(self, req):
        self._authz(req, "ucp:catalog.read")
        d = self.c.agents.instance(req.call, req.params["uid"])
        return 200, {**d, "trust": self.c.agents.agent_trust(req.call, d["uid"]), "gal": self.c.agents.gal(req.call, d)}

    def ag_model(self, req):
        binding, att = req.need("binding", "provider_attestation")
        self._authz(req, "ucp:agent.manage")
        return 200, self.c.agents.bind_model(req.call, req.params["uid"], binding, att)

    def ag_approve(self, req):
        (pk,) = req.need("runtime_public_key")
        self._authz(req, "ucp:agent.manage")
        return 200, self.c.agents.approve_instance(req.call, req.params["uid"], pk)

    def ag_op(self, req):
        self._authz(req, "ucp:agent.manage")
        return 200, getattr(self.c.agents, req.params["op"])(req.call, req.params["uid"])

    def ag_kill(self, req):
        """LAW 14: kill-path owners are always permitted, whatever any policy says; others need agent management authority."""
        if not self.c.agents.can_kill(req.call, req.params["uid"]):
            self._authz(req, "ucp:agent.manage")
        return 200, self.c.agents.kill(req.call, req.params["uid"], req.json.get("reason", "KILLED"))

    def ag_tool(self, req):
        f = req.need("tool_id", "provider", "actions", "side_effect", "schema")
        self._authz(req, "ucp:tool.manage")
        return 201, self.c.agents.register_tool(req.call, *f, req.json.get("policy_visible_args"), req.json.get("data_classes"))

    def ag_grant(self, req):
        tool, actions = req.need("tool", "actions")
        self._authz(req, "ucp:agent.manage")
        return 201, self.c.agents.grant_tool(req.call, req.params["uid"], tool, actions, req.json.get("constraints"),
                                             req.json.get("requires_checkpoint"), req.json.get("valid_days"))

    def ag_export(self, req):
        self._authz(req, "ucp:agent.manage")
        return 200, self.c.agents.run_export(req.call, req.params["uid"])

    def my_mandate(self, req):
        agent, purpose, actions, limits, days = req.need("agent", "purpose", "actions", "limits", "valid_days")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.agents.issue_mandate(req.call, agent, purpose, actions, limits, int(days), self._session(req))

    def my_mandate_op(self, req):
        self._authz(req, "ucp:self.manage")
        if req.params["op"] == "revoke":
            return 200, {"revoked": self.c.agents.revoke_mandate(req.call, req.params["uid"])}
        return 200, self.c.agents.reconfirm_mandate(req.call, req.params["uid"])

    def my_checkpoints(self, req):
        self._authz(req, "ucp:self.read")
        return 200, {"checkpoints": self.c.agents.pending_checkpoints(req.call)}

    def my_checkpoint_decide(self, req):
        (decision,) = req.need("decision")
        self._authz(req, "ucp:self.manage")
        return 200, self.c.agents.decide_checkpoint(req.call, req.params["uid"], decision)

    def agent_run_start(self, req):
        (goal,) = req.need("goal")
        return 201, self.c.agents.start_run(req.call, goal, req.json.get("mandate"), req.json.get("trigger", "USER"), req.json.get("parent_run"))

    def agent_run_complete(self, req):
        return 200, self.c.agents.complete_run(req.call, req.params["uid"])

    def agent_invoke(self, req):
        token, tool, action = req.need("run_token", "tool", "action")
        return 200, self.c.agents.invoke(req.call, token, tool, action, req.json.get("args", {}), req.json.get("checkpoint"))

    def agent_delegate(self, req):
        sub, actions, limits, days = req.need("sub_agent", "actions", "limits", "valid_days")
        return 201, self.c.agents.delegate(req.call, req.params["uid"], sub, actions, limits, int(days))

    # ---- machine and workload identity ----------------------------------------------------------------------
    # ---- credentials ------------------------------------------------------------------------------------------
    def vc_type(self, req):
        vct, name, claims, days = req.need("vct", "name", "claims", "validity_days")
        self._authz(req, "ucp:credential.issue")
        return 201, self.c.credentials.define_type(req.call, vct, name, claims, int(days), req.json.get("assurance", "SUBSTANTIAL"))

    def vc_offer(self, req):
        subject, vct, claims = req.need("subject", "vct", "claims")
        self._authz(req, "ucp:credential.issue")
        return 201, self.c.credentials.offer(req.call, subject, vct, claims)

    def vc_revoke(self, req):
        self._authz(req, "ucp:credential.issue")
        return 200, self.c.credentials.revoke(req.call, req.params["uid"], req.json.get("reason", "REVOKED"))

    def vc_framework(self, req):
        fid, key, vcts, amap = req.need("id", "operator_public_key", "accepted_vcts", "assurance_map")
        self._authz(req, "ucp:trust_framework.manage")
        return 201, self.c.credentials.register_framework(req.call, fid, key, vcts, amap)

    def vc_framework_approve(self, req):
        self._authz(req, "ucp:trust_framework.manage")
        return 200, self.c.credentials.approve_framework(req.call, req.params["fid"])

    def vc_trust_list(self, req):
        (jwt,) = req.need("trust_list")
        self._authz(req, "ucp:trust_framework.manage")
        return 200, self.c.credentials.import_trust_list(req.call, req.params["fid"], jwt)

    def vc_issuer(self, req):
        iss, jwks, vcts, assurance = req.need("iss", "jwks", "vcts", "assurance")
        self._authz(req, "ucp:trust_framework.manage")
        return 201, self.c.credentials.accredit_issuer(req.call, iss, jwks, vcts, assurance)

    def vp_request(self, req):
        vct, claims, purpose = req.need("vct", "claims", "purpose")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.credentials.presentation_request(req.call, vct, claims, purpose)

    def vp_result(self, req):
        self._authz(req, "ucp:self.read")
        d = self.c.credentials.requests.get(req.call, req.params["uid"])[0]
        if req.call.actor not in (d["requested_by"], (d.get("result") or {}).get("presenter")):
            raise NotFound("no such presentation request")
        return 200, self.c.credentials.result(req.call, req.params["uid"])

    def _public_ctx(self, req):
        req.ctx = self.c.ctx_for(req.params["tenant"])
        req.call = Call(ctx=req.ctx, actor="anonymous")

    def ci_metadata(self, req):
        self._public_ctx(req)
        return 200, self.c.credentials.metadata(req.call)

    def ci_jwks(self, req):
        self._public_ctx(req)
        from ..federation import jose
        return 200, {"keys": [jose.jwk(self.c.credentials.public_key(req.call))]}

    def ci_token(self, req):
        self._public_ctx(req)
        body = req.form or req.json
        return 200, self.c.credentials.token(req.call, body.get("pre-authorized_code", ""))

    def ci_credential(self, req):
        self._public_ctx(req)
        auth = req.headers.get("authorization", "")
        proof = (req.json.get("proof") or {}).get("jwt", "")
        return 200, self.c.credentials.credential(req.call, auth[7:].strip() if auth.startswith("Bearer ") else "", proof)

    def ci_status(self, req):
        self._public_ctx(req)
        return 200, {"status_list": self.c.credentials.status_list_jwt(req.call, int(req.params["n"]))}

    def vp_get(self, req):
        self._public_ctx(req)
        d = self.c.credentials.requests.get(req.call, req.params["uid"])[0]
        return 200, {k: d[k] for k in ("uid", "requested", "purpose", "nonce", "aud", "expires_at")}

    def vp_submit(self, req):
        self._public_ctx(req)
        (token,) = req.need("vp_token")
        presenter = None
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):                                   # a signed-in holder presents for themselves
            presenter = self.c.authn.validate(req.call, auth[7:].strip())["principal"]
        return 200, self.c.credentials.verify_presentation(req.call, req.params["uid"], token, presenter)

    def mid_platform(self, req):
        name, key, placements = req.need("name", "attestation_public_key", "placements")
        self._authz(req, "ucp:workload.manage")
        return 201, self.c.machine.register_platform(req.call, name, key, placements)

    def mid_service(self, req):
        name, owner, policy = req.need("name", "owner", "attestation_policy")
        self._authz(req, "ucp:workload.manage")
        return 201, self.c.machine.register_service(req.call, name, owner, policy, int(req.json.get("credential_ttl_s", 3600)))

    def mid_retire(self, req):
        self._authz(req, "ucp:workload.manage")
        return 200, self.c.machine.retire_service(req.call, req.params["uid"])

    def mid_revoke(self, req):
        self._authz(req, "ucp:workload.manage")
        return 200, self.c.machine.revoke_workload(req.call, req.params["uid"], req.json.get("reason", "REVOKED"))

    def mid_secret_put(self, req):
        path, value, allowed = req.need("path", "value", "allowed_services")
        self._authz(req, "ucp:workload.manage")
        return 201, self.c.machine.put_secret(req.call, path, value, allowed, int(req.json.get("rotation_days", 90)), req.json.get("min_wal", "WAL3"))

    def mid_federate(self, req):
        domain, key, mapping = req.need("domain", "issuer_public_key", "mapping")
        self._authz(req, "ucp:workload.manage")
        return 201, self.c.machine.federate(req.call, domain, key, mapping, req.json.get("max_wal", "WAL2"))

    def mid_federate_approve(self, req):
        self._authz(req, "ucp:workload.manage")
        return 200, self.c.machine.approve_federation(req.call, req.params["domain"])

    def mid_issuer_key(self, req):
        return 200, {"trust_domain": self.c.machine.trust_domain(req.call), "public_key": self.c.machine.issuer_public_key(req.call).hex()}

    def mid_challenge(self, req):
        (service,) = req.text("service")
        return 200, {"nonce": self.c.machine.challenge(req.call, service)}

    def mid_credential(self, req):
        service, platform, pk, proof = req.text("service", "platform", "public_key", "proof")
        (evidence,) = req.need("evidence")
        if not isinstance(evidence, dict):
            raise InvalidRequest("evidence must be an object")
        return 200, self.c.machine.issue_credential(req.call, service, platform, evidence, pk, proof)

    def mid_fed_exchange(self, req):
        (cred,) = req.need("credential")
        (proof,) = req.text("proof")
        if not isinstance(cred, dict):
            raise InvalidRequest("credential must be an object")
        return 200, self.c.machine.federated_exchange(req.call, cred, proof)

    def mid_txn(self, req):
        audience, purpose = req.need("audience", "purpose")
        session = None
        if req.json.get("subject_session_token"):
            session = self.c.authn.validate(Call(ctx=req.ctx, actor="anonymous"), req.json["subject_session_token"])
        return 201, self.c.machine.transaction_token(req.call, req.call.actor, audience, purpose, session, req.json.get("upstream"))

    def mid_subject_profile(self, req):
        """An example sensitive internal operation: reading a person's profile needs that person's transaction."""
        raw = req.headers.get("x-transaction-token")
        try:
            token = json.loads(base64.b64decode(raw)) if raw else None
        except (ValueError, TypeError):
            token = None
        self.c.machine.require_transaction(req.call, req.call.actor, token, req.params["uid"], req.query.get("purpose", ""))
        p = self.c.identity.get(req.call, req.params["uid"])
        return 200, {"principal": p["uid"], "display_name": p["display_name"], "state": p["state"]}

    def mid_secret_get(self, req):
        return 200, self.c.machine.read_secret(req.call, req.call.actor, req.workload, req.params["path"])

    def site_create(self, req):
        name, tz, jur = req.need("name", "timezone", "jurisdiction")
        self._authz(req, "ucp:site.manage")
        site = self.c.spatial.create_site(req.call, name, tz, jur, req.json.get("networks"), req.json.get("parent_scope"))
        return 201, {**{k: v for k, v in site.items() if k != "key_list_log"},
                     "site_public_key": self.c.spatial.site_public_key(req.call, site["uid"]).hex()}

    def space_create(self, req):
        parent, node_type, name = req.need("parent", "node_type", "name")
        self._authz(req, "ucp:site.manage", req.params["uid"])
        j = req.json
        return 201, self.c.spatial.create_space(req.call, parent, node_type, name, j.get("security_level"), j.get("anti_passback", "NONE"),
                                                j.get("occupancy_max"), j.get("schedule"), bool(j.get("assembly_point")))

    def portal_create(self, req):
        f = req.need("name", "from_zone", "to_zone", "portal_type", "egress_mode", "fail_mode", "lock_class", "lock_public_key")
        self._authz(req, "ucp:site.manage", req.params["uid"])
        j = req.json
        return 201, self.c.spatial.create_portal(req.call, *f, on_egress_route=bool(j.get("on_egress_route")),
                                                 user_verification=j.get("user_verification", "NONE"), max_offline_window_s=j.get("max_offline_window_s"))

    def site_commission(self, req):
        self._authz(req, "ucp:site.manage", req.params["uid"])
        return 200, self.c.spatial.commission(req.call, req.params["uid"])

    def zone_egress(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"paths": self.c.spatial.egress_paths(req.call, req.params["uid"])}

    def zone_occupancy(self, req):
        self._authz(req, "ucp:catalog.read")
        z = self.c.spatial.space(req.call, req.params["uid"])
        return 200, {"occupancy": self.c.physical.occupancy(req.call, z["uid"]), "max": z["occupancy_max"]}

    def schedule_create(self, req):
        name, tz, rules = req.need("name", "timezone", "weekly_rules")
        self._authz(req, "ucp:site.manage")
        return 201, self.c.spatial.create_schedule(req.call, name, tz, rules, req.json.get("exceptions"))

    def threat_declare(self, req):
        (level,) = req.need("level")
        self._authz(req, "ucp:emergency.declare", req.params["site"])
        return 200, self.c.physical.declare(req.call, req.params["site"], level, req.json.get("reason", ""))

    def threat_get(self, req):
        self._authz(req, "ucp:physical.controller" if req.token is None else "ucp:catalog.read")
        d = self.c.physical.threat(req.call, req.params["site"])
        return 200, {**{k: d.get(k) for k in ("site", "level", "seq", "declared_at", "status_artifact")},
                     "missing_acks": self.c.physical.missing_acks(req.call, req.params["site"])}

    def threat_ack(self, req):
        portal, seq = req.need("portal", "seq")
        self._authz(req, "ucp:physical.controller")
        return 200, {"acks": len(self.c.physical.acknowledge(req.call, req.params["site"], portal, int(seq))["acks"])}

    def muster(self, req):
        self._authz(req, "ucp:muster.read", req.params["site"])
        return 200, self.c.physical.muster(req.call, req.params["site"])

    def key_issue(self, req):
        holder, targets, nb, na = req.need("holder", "targets", "not_before", "not_after")
        self._authz(req, "ucp:digital_key.issue")
        j = req.json
        return 201, self._key_view(self.c.digital_keys.issue(req.call, holder, targets, int(nb), int(na), j.get("key_type", "WORKFORCE"),
                                                             j.get("constraints"), j.get("max_uses"), j.get("sharing")))

    def key_op(self, req):
        self._authz(req, "ucp:digital_key.issue")
        uid, op = req.params["uid"], req.params["op"]
        if op == "revoke":
            return 200, {"cascade_count": self.c.digital_keys.revoke(req.call, uid, req.json.get("reason", "ADMIN_REVOKED"))}
        return 200, self._key_view(getattr(self.c.digital_keys, op)(req.call, uid))

    @staticmethod
    def _key_view(k):
        return {kk: k[kk] for kk in ("uid", "site", "key_type", "holder", "targets", "permissions", "constraints", "not_before", "not_after",
                                     "max_uses", "uses", "sharing", "parent", "children", "state", "artifact", "security_level")}

    def my_keys(self, req):
        self._authz(req, "ucp:self.read")
        return 200, {"keys": [self._key_view(k) for k in self.c.digital_keys.for_holder(req.call, req.call.actor)]}

    def my_key_bind(self, req):
        (pk,) = req.need("public_key")
        self._authz(req, "ucp:self.manage")
        return 200, self._key_view(self.c.digital_keys.bind(req.call, req.params["uid"], pk, req.json.get("device_id"), req.json.get("attestation")))

    def my_key_share(self, req):
        (email,) = req.need("recipient_email")
        self._authz(req, "ucp:self.manage")
        recipient = self.c.identity.resolve(req.call, "EMAIL", email)
        j = req.json
        return 201, self._key_view(self.c.digital_keys.share(req.call, req.params["uid"], recipient, j.get("targets"), j.get("not_after"),
                                                             j.get("max_uses"), j.get("constraints")))

    def visit_create(self, req):
        name, email, site, start, end, zones = req.need("visitor_name", "visitor_email", "site", "start", "end", "zones")
        self._authz(req, "ucp:visit.create")
        return 201, self.c.physical.create_visit(req.call, name, email, site, int(start), int(end), zones)

    def visit_op(self, req):
        self._authz(req, "ucp:visit.manage")
        uid, op = req.params["uid"], req.params["op"]
        if op == "approve":
            return 200, self.c.physical.approve_visit(req.call, uid)
        if op == "check-out":
            return 200, self.c.physical.check_out(req.call, uid)
        (pk,) = req.need("visitor_public_key")
        out = self.c.physical.check_in(req.call, uid, pk, bool(req.json.get("id_verified")), req.json.get("attestation"),
                                       req.json.get("device_id", "reception-kiosk"))
        return 200, {"visit": out["visit"], "key": self._key_view(out["key"])}

    def ctl_key_list(self, req):
        self._authz(req, "ucp:physical.controller")
        return 200, {"delta": self._b64(self.c.digital_keys.key_list_delta(req.call, req.params["site"], int(req.query.get("from_seq", "0"))))}

    def ctl_access(self, req):
        portal, ch, resp = req.need("portal", "challenge", "response")
        self._authz(req, "ucp:physical.controller")
        return 200, self.c.physical.decide_online(req.call, portal, self._unb64(ch), self._unb64(resp), req.json.get("direction", "IN"))

    def ctl_evidence(self, req):
        portal, seg = req.need("portal", "segment")
        self._authz(req, "ucp:physical.controller")
        return 200, self.c.physical.upload_segment(req.call, portal, self._unb64(seg))

    # ---- SAML 2.0 identity provider -------------------------------------------------------------------
    def saml_register(self, req):
        name, slug, entity_id, acs = req.need("name", "slug", "entity_id", "acs_urls")
        self._authz(req, "ucp:federation.manage")
        j = req.json
        sp = self.c.federation.register_saml_sp(req.call, name, slug, entity_id, acs, j.get("nameid_format"), j.get("released_roles"),
                                                j.get("min_acr"), j.get("criticality", "LOW"))
        return 201, {"service_provider": sp, "idp_metadata": f"{self.saml.entity_id(req.ctx.tenant)}/metadata"}

    def saml_metadata(self, req):
        self._public_ctx(req)
        return 200, self.saml.metadata_xml(req.call).encode(), {"Content-Type": "application/samlmetadata+xml"}

    def saml_sso(self, req):
        self._public_ctx(req)
        q = req.query
        try:
            out = self.saml.sso(req.call, q.get("SAMLRequest", ""), q.get("RelayState"), self.oidc._session_token(req),
                                req.headers.get("x-device-id"), req.client_ip)
        except FederationError as ex:
            if ex.error == "login_required" and self.c.login_url:
                loc = self.c.login_url(req)
                return 302, {"redirect": loc}, {"Location": loc}
            return ex.status, {"error": ex.error, "error_description": ex.message}, {}
        nonce = os.urandom(16).hex()
        page = self.saml.post_form(out["acs"], out["response"], out["relay_state"], nonce)
        return 200, page.encode(), {"Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": self.saml.post_form_csp(out["acs"], nonce),
                                    "Cache-Control": "no-store"}

    # ---- federation partners (applications) ------------------------------------------------------
    def register_partner(self, req):
        name, slug, uris = req.need("name", "slug", "redirect_uris")
        self._authz(req, "ucp:federation.manage")
        j = req.json
        doc, secret = self.c.federation.register_partner(
            req.call, name, slug, uris, j.get("client_type", "CONFIDENTIAL"), j.get("scope"), j.get("allowed_scopes"),
            j.get("subject_type", "PAIRWISE"), j.get("released_roles"), j.get("post_logout_redirect_uris"), j.get("criticality", "LOW"),
            j.get("classification", "INTERNAL"), j.get("min_acr"), j.get("supported_obligations"), j.get("protocol", "OIDC"), j.get("token_alg", "RS256"))
        iss = self.c.federation.issuer(req.ctx.tenant)
        return 201, {"application": doc, "client_secret": secret, "issuer": iss,
                     "discovery": f"{iss}/.well-known/openid-configuration"}

    def list_partners(self, req):
        self._authz(req, "ucp:federation.manage")
        return 200, {"applications": self.c.federation.list_partners(req.call)}

    def partner_op(self, req):
        self._authz(req, "ucp:federation.manage")
        cid, op = req.params["cid"], req.params["op"]
        if op == "rotate-secret":
            return 200, {"client_id": cid, "client_secret": self.c.federation.rotate_secret(req.call, cid)}
        return 200, {"application": self.c.federation.set_partner_state(req.call, cid, op)}

    # ---- jurisdiction, legal texts, notifications ---------------------------------------------------------------------
    def jur_param(self, req):
        self._authz(req, "ucp:catalog.read")
        at = int(req.query["at"]) if req.query.get("at") else None
        return 200, {"jurisdiction": req.params["code"], "parameter": req.params["name"],
                     "value": self.c.jurisdiction.parameter(req.params["code"], req.params["name"], at, req.call)}

    def jur_override(self, req):
        code, name, value, vf, basis = req.need("jurisdiction", "parameter", "value", "valid_from", "basis")
        self._authz(req, "ucp:jurisdiction.manage")
        return 201, self.c.jurisdiction.propose_override(req.call, code, name, value, int(vf), req.json.get("valid_until"), basis)

    def jur_override_approve(self, req):
        self._authz(req, "ucp:jurisdiction.manage")
        return 200, self.c.jurisdiction.approve_override(req.call, req.params["uid"])

    def jur_holidays(self, req):
        call = self._need_tenant(req)
        return 200, {"jurisdiction": req.params["code"], "holidays": self.c.jurisdiction.holidays(req.params["code"], int(req.params["year"]), call)}

    def jur_holidays_add(self, req):
        (dates,) = req.need("dates")
        self._authz(req, "ucp:jurisdiction.manage")
        return 200, self.c.jurisdiction.add_holidays(req.call, req.params["code"], dates)

    def lt_draft(self, req):
        kind, jur, loc, ver, text = req.need("document_kind", "jurisdiction", "locale", "version", "text")
        self._authz(req, "ucp:legal_text.manage")
        return 201, self.c.localization.draft(req.call, kind, jur, loc, ver, text)

    def lt_approve(self, req):
        self._authz(req, "ucp:legal_text.manage")
        return 200, self.c.localization.approve(req.call, req.params["uid"])

    def lt_resolve(self, req):
        call = self._need_tenant(req)
        want = req.query.get("locale") or req.headers.get("accept-language", "")
        return 200, self.c.localization.resolve(call, req.params["kind"], req.params["jur"], want)

    def ep_list(self, req):
        self._authz(req, "ucp:self.read")
        return 200, {"endpoints": self.c.notifications.endpoints_of(req.call, req.call.actor)}

    def ep_add(self, req):
        channel, address = req.need("channel", "address")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.notifications.add_endpoint(req.call, req.call.actor, channel, address, req.json.get("locale"))

    def ep_op(self, req):
        self._authz(req, "ucp:self.manage")
        if req.params["op"] == "verify":
            (code,) = req.need("code")
            return 200, self.c.notifications.verify_endpoint(req.call, req.params["uid"], code)
        return 200, self.c.notifications.remove_endpoint(req.call, req.params["uid"])

    def pref_get(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.notifications.preferences(req.call, req.call.actor)

    def pref_put(self, req):
        self._authz(req, "ucp:self.manage")
        j = req.json
        return 200, self.c.notifications.set_preferences(req.call, req.call.actor, j.get("opt_out"), j.get("quiet_hours"), j.get("locale"),
                                                         int(j.get("timezone_offset_min", 0)))

    def ntf_template(self, req):
        key, cat, variants = req.need("key", "category", "variants")
        self._authz(req, "ucp:notification.manage")
        return 201, self.c.notifications.define_template(req.call, key, cat, variants, req.json.get("secret_params"))

    def ntf_dispatch(self, req):
        self._authz(req, "ucp:notification.manage")
        return 200, {"dispatched": self.c.notifications.dispatch_due(req.call)}

    def ntf_status(self, req):
        pid, status = req.need("provider_id", "status")
        self._authz(req, "ucp:notification.callback")
        d = self.c.notifications.provider_status(req.call, pid, status)
        return 200, {"delivery": d["uid"], "state": d["state"]}

    # ---- continuity, succession, forensics -------------------------------------------------------------------------------
    def cp_create(self, req):
        name, owner, roles = req.need("name", "owner", "critical_roles")
        self._authz(req, "ucp:continuity.manage")
        return 201, self.c.continuity.create(req.call, name, owner, roles, int(req.json.get("test_interval_days", 365)))

    def cp_get(self, req):
        self._authz(req, "ucp:continuity.manage")
        return 200, self.c.continuity.get(req.call, req.params["uid"])

    def cp_overdue(self, req):
        self._authz(req, "ucp:continuity.manage")
        return 200, {"overdue": self.c.continuity.overdue_tests(req.call)}

    def cp_op(self, req):
        self._authz(req, "ucp:continuity.manage")
        uid, op = req.params["uid"], req.params["op"]
        if op == "approve":
            return 200, self.c.continuity.approve(req.call, uid)
        if op == "assess":
            return 200, self.c.continuity.assess(req.call, uid)
        if op == "activate":
            role, absent, reason = req.need("role", "absent", "reason")
            return 200, self.c.continuity.activate(req.call, uid, role, absent, reason, int(req.json.get("days", 7)))
        (outcome,) = req.need("outcome")
        return 200, self.c.continuity.record_test(req.call, uid, outcome, req.json.get("findings", ""))

    def sp_get(self, req):
        self._authz(req, "ucp:self.read")
        return 200, {"plan": self.c.succession.plan_for_holder(req.call, req.call.actor)}

    def sp_create(self, req):
        nominees, dispositions = req.need("nominees", "dispositions")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.succession.create_plan(req.call, req.call.actor, nominees, dispositions, req.json.get("activation"),
                                                  req.json.get("waiting_days"), self._session(req))

    def sp_revoke(self, req):
        self._authz(req, "ucp:self.manage")
        return 200, self.c.succession.revoke_plan(req.call, req.params["uid"], self._session(req))

    def lec_submit(self, req):
        subject, kind = req.need("subject", "kind")
        self._authz(req, "ucp:self.manage")
        return 201, self.c.succession.submit_claim(req.call, subject, kind, req.json.get("statement", ""))

    def lec_get(self, req):
        c = self.c.succession.get_claim(req.call, req.params["uid"])
        if req.call.actor != c["claimant"]:
            self._authz(req, "ucp:succession.adjudicate")
        return 200, c

    def lec_op(self, req):
        self._authz(req, "ucp:self.manage")
        uid, op = req.params["uid"], req.params["op"]
        if op == "attest":
            return 200, self.c.succession.attest(req.call, uid, req.json.get("statement", ""))
        if op == "record":
            (rid,) = req.need("presentation_request")
            return 200, self.c.succession.present_record(req.call, uid, rid)
        (grounds,) = req.need("grounds")
        return 200, self.c.succession.contest(req.call, uid, grounds)

    def lec_review(self, req):
        self._authz(req, "ucp:succession.adjudicate")
        uid = req.params["uid"]
        if req.params["op"] == "adjudicate":
            decision, reason = req.need("decision", "reason")
            return 200, self.c.succession.adjudicate(req.call, uid, decision, reason)
        (reason,) = req.need("reason")
        return 200, self.c.succession.reverse(req.call, uid, reason)

    def lec_copy(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.succession.copy_for(req.call, req.params["uid"])

    def lec_confirm_due(self, req):
        self._authz(req, "ucp:succession.adjudicate")
        return 200, {"confirmed": self.c.succession.confirm_due(req.call)}

    def inv_open(self, req):
        title, subjects, lead, basis = req.need("title", "subjects", "lead", "basis")
        self._authz(req, "ucp:investigation.open")
        return 201, self.c.forensics.open(req.call, title, subjects, lead, basis, req.json.get("classification", "RESTRICTED"))

    def inv_get(self, req):
        self._authz(req, "ucp:investigation.conduct")
        return 200, self.c.forensics.get(req.call, req.params["uid"])

    def inv_view(self, req):
        self._authz(req, "ucp:investigation.conduct")
        return 200, self.c.forensics.view(req.call, req.params["uid"], req.params["cap"])

    def inv_custody(self, req):
        self._authz(req, "ucp:investigation.conduct")
        return 200, self.c.forensics.verify_custody(req.call, req.params["uid"])

    def inv_op(self, req):
        self._authz(req, "ucp:investigation.conduct")
        f, uid, op, j = self.c.forensics, req.params["uid"], req.params["op"], req.json
        if op == "members":
            (m,) = req.need("member")
            return 200, f.add_member(req.call, uid, m)
        if op == "captures":
            source, selector = req.need("source", "selector")
            return 201, f.capture(req.call, uid, source, selector, j.get("note", ""))
        if op == "transfer":
            to, note = req.need("to", "note")
            return 200, f.transfer_custody(req.call, uid, to, note)
        if op == "analyze":
            (findings,) = req.need("findings")
            return 200, f.analyze(req.call, uid, findings)
        if op == "referral":
            to, basis = req.need("to", "legal_basis")
            return 200, f.request_referral(req.call, uid, to, basis)
        if op == "approve-referral":
            return 200, f.approve_referral(req.call, uid)
        if op == "export":
            return 200, f.export(req.call, uid)
        (outcome,) = req.need("outcome")
        return 200, f.close(req.call, uid, outcome)

    # ---- fairness ----------------------------------------------------------------------------------------------------
    def fair_eval(self, req):
        subject, decision, records, dataset = req.need("subject", "decision", "records", "dataset")
        self._authz(req, "ucp:fairness.evaluate")
        if not isinstance(records, list) or not all(isinstance(r, dict) and "segment" in r and "favorable" in r for r in records):
            raise InvalidRequest("records are [{segment, favorable, label?}]")
        j = req.json
        return 201, self.c.fairness.evaluate(req.call, subject, decision, records, dataset, j.get("model_version", ""),
                                             int(j.get("min_n", 50)), float(j.get("threshold", 0.8)))

    def fair_history(self, req):
        self._authz(req, "ucp:fairness.evaluate")
        return 200, {"evaluations": self.c.fairness.history(req.call, req.query.get("subject", ""))}

    # ---- provisioning ------------------------------------------------------------------------------------------------
    def pv_register(self, req):
        name, url, token, role, attrs = req.need("name", "base_url", "token", "role", "attributes")
        self._authz(req, "ucp:provisioning.manage")
        j = req.json
        return 201, self.c.provisioning.register(req.call, name, url, token, role, attrs, j.get("scope"), j.get("groups"),
                                                 j.get("deprovision", "DISABLE"), int(j.get("delete_after_days", 30)))

    def pv_get(self, req):
        self._authz(req, "ucp:provisioning.manage")
        return 200, self.c.provisioning.get(req.call, req.params["uid"])

    def pv_accounts(self, req):
        self._authz(req, "ucp:provisioning.manage")
        return 200, {"accounts": self.c.provisioning.accounts_of(req.call, req.params["uid"])}

    def pv_ops(self, req):
        self._authz(req, "ucp:provisioning.manage")
        return 200, {"operations": self.c.provisioning.operations(req.call, req.params["uid"], req.query.get("state"))}

    def pv_op(self, req):
        self._authz(req, "ucp:provisioning.manage")
        uid, op, p = req.params["uid"], req.params["op"], self.c.provisioning
        if op == "approve":
            return 200, p.approve(req.call, uid)
        if op == "sync":
            return 200, p.sync(req.call, uid)
        if op == "reconcile":
            return 200, p.reconcile(req.call, uid, bool(req.json.get("fix")))
        return 200, p.set_state(req.call, uid, op)


class ReloadingTLS:
    """Server TLS configuration (§19.5): TLS 1.2 minimum (1.3 preferred), forward-secret AEAD suites only, no compression
    or renegotiation, optional client certificates. Certificate and key files are re-read when they change, so a
    rotated certificate (cert-manager, ACME renewal) is used by new connections without a restart."""

    CHECK_EVERY_S = 2.0

    def __init__(self, cert: str, key: str, client_ca: str | None = None, require_client_cert: bool = False):
        self.cert, self.key, self.client_ca, self.require = cert, key, client_ca, require_client_cert
        self._lock = threading.Lock()
        self._stamp, self._checked = None, 0.0
        self.current = self._build()
        self._stamp = self._mtimes()

    def _mtimes(self):
        return tuple(os.stat(p).st_mtime_ns for p in (self.cert, self.key, self.client_ca) if p)

    def _build(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | getattr(ssl, "OP_NO_RENEGOTIATION", 0)
        ctx.load_cert_chain(self.cert, self.key)
        if self.client_ca:
            ctx.load_verify_locations(self.client_ca)
            ctx.verify_mode = ssl.CERT_REQUIRED if self.require else ssl.CERT_OPTIONAL
        return ctx

    def context(self) -> ssl.SSLContext:
        now = time.monotonic()
        if now - self._checked >= self.CHECK_EVERY_S:
            with self._lock:
                self._checked = now
                try:
                    stamp = self._mtimes()
                    if stamp != self._stamp:
                        self.current, self._stamp = self._build(), stamp
                        log.info("TLS certificate reloaded")
                except (OSError, ssl.SSLError) as e:          # a half-written rotation keeps the previous certificate
                    log.warning("TLS reload failed, keeping the current certificate: %s", e)
        return self.current


class Work:
    """The threads that work on requests. Each connection has a thread of its own that only reads and writes, so slow clients
    cost little; the work itself is done by a fixed number of threads that live as long as the server. They keep their
    database connection, so a server process opens at most UCP_WORKER_THREADS connections for requests and a handful for its
    background work. Keep the sum over all processes below what the database allows (PostgreSQL: 100 unless changed)."""

    def __init__(self, threads: int, waiting: int = 20):
        self.pool = concurrent.futures.ThreadPoolExecutor(max(1, threads), thread_name_prefix="ucp-worker")
        self.places = threading.BoundedSemaphore(max(1, threads) * (1 + waiting))
        self.busy, self._changed = 0, threading.Condition()

    def run(self, api, method, path, headers, body, ip) -> tuple:
        if path == "/v1/health":                              # touches no store: a busy server is still alive
            return api.handle_ex(method, path, headers, body, ip)
        if not self.places.acquire(blocking=False):
            return 503, {"error": {"code": "OVERLOADED", "http_status": 503, "message": "the server is busy; try again shortly"}}, {"Retry-After": "2"}
        try:
            return self.pool.submit(api.handle_ex, method, path, headers, body, ip).result()
        except RuntimeError:                                  # stopped while this request was arriving
            return 503, {"error": {"code": "STOPPING", "http_status": 503, "message": "the server is restarting; try again"}}, {"Retry-After": "2"}
        finally:
            self.places.release()

    def enter(self) -> None:
        with self._changed:
            self.busy += 1

    def leave(self) -> None:
        with self._changed:
            self.busy -= 1
            self._changed.notify_all()

    def close(self, patience_s: float = 15.0) -> None:
        """Lets requests that already arrived finish, answers included."""
        with self._changed:
            self._changed.wait_for(lambda: self.busy == 0, patience_s)
        self.pool.shutdown(wait=False, cancel_futures=True)


def serve(container, host: str = "127.0.0.1", port: int = 8080, tls: ReloadingTLS | None = None, io_timeout_s: float = 30.0,
          sock=None):
    """sock: an already-listening socket shared by several worker processes (serve.py --workers)."""

    api, work = Api(container), Work(int(os.environ.get("UCP_WORKER_THREADS", "16")))
    connections = threading.BoundedSemaphore(int(os.environ.get("UCP_MAX_CONNECTIONS", "1000")))

    class Handler(BaseHTTPRequestHandler):
        server_version = "ucp-trust"
        timeout = io_timeout_s                   # a client that stops sending is dropped (slow-request protection)

        def _go(self):
            length = self.headers.get("Content-Length") or "0"
            if not length.isdecimal() or self.headers.get("Transfer-Encoding"):
                return self.send_error(411 if self.headers.get("Transfer-Encoding") else 400)
            body = self.rfile.read(min(int(length), MAX_BODY + 1)) if int(length) else b""
            work.enter()
            try:
                self._answer(*work.run(api, "GET" if self.command == "HEAD" else self.command, self.path, dict(self.headers), body, self.client_address[0]))
            finally:
                work.leave()

        def _answer(self, status, out, extra):
            data = b"" if status == 204 else out if isinstance(out, bytes) else json.dumps(out, default=str).encode()
            headers = {"Content-Type": "application/json", "Cache-Control": "no-store", **extra}
            headers["X-UCP-Instance"] = container.relay.instance
            if tls is not None:
                headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            if status != 200 and "Cache-Control" in extra:
                headers["Cache-Control"] = "no-store"
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = _go

        def log_message(self, fmt, *args):      # requests are logged once, structured, by the ucp.access logger
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def process_request(self, request, client_address):
            if not connections.acquire(blocking=False):      # more open connections than this process can look after
                return self.shutdown_request(request)
            super().process_request(request, client_address)

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                connections.release()

        def server_close(self):
            super().server_close()
            work.close()

        def finish_request(self, request, client_address):
            request.settimeout(io_timeout_s)     # accepted sockets may inherit non-blocking mode from a shared listener
            if tls is not None:                  # the handshake runs in the request's thread, never in the accept loop
                request.settimeout(10)
                try:
                    request = tls.context().wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    request.close()
                    return
                request.settimeout(io_timeout_s)
            super().finish_request(request, client_address)

    if sock is None:
        return Server((host, port), Handler)
    sock.setblocking(False)              # several workers wake for one connection; the losers must not block in accept()
    server = Server(sock.getsockname()[:2], Handler, bind_and_activate=False)
    server.socket.close()
    server.socket, server.server_address = sock, sock.getsockname()[:2]
    return server
