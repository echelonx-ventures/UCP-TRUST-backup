"""Composition root (architecture §24.5, §25): the only place that chooses infrastructure providers.

Domain services receive abstract contracts. Swapping a provider (another database, message bus,
key manager, workflow engine) means adding an adapter that passes conformance/infrastructure and
selecting it here. No domain module changes.
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import time

from . import paths  # noqa: F401  (side effect: import paths)

from ucp_contracts import Conflict, Ctx
from ucp_memory.messaging import MemoryEventStream
from ucp_memory.search_graph import MemoryGraphStore
from ucp_memory.security_compute import MemoryKeyManager
from ucp_memory.storage import MemoryAggregateStore, MemoryLedgerStore
from ucp_memory.workflow import MemoryWorkflowEngine
from ucp_memory.integrations import MemoryMessageChannel, ReferenceIdentityVerifier, ReferenceScreeningList

from ..authentication.service import AuthenticationService
from ..authority.service import AuthorityService
from ..core.errors import AlreadyExists, AuthzDeferred, AuthzDenied, GuardFailed, InvalidRequest, NotFound, StepUpRequired
from ..core.store import Call, system_call
from ..core.util import SystemClock
from ..decision.service import DecisionService
from ..entitlements.service import EntitlementService
from ..evidence.service import EvidenceService
from ..federation.service import FederationService
from ..consent.service import ConsentService
from ..fraud.service import FraudService
from ..core.telemetry import Metrics, Tracer
from ..jurisdiction.service import JurisdictionService
from ..assurance.fairness import FairnessService
from ..authentication.webauthn import WebAuthnService
from ..continuity.service import ContinuityService
from ..forensics.service import ForensicsService
from ..localization.service import LocalizationService
from ..provisioning.service import ProvisioningService
from ..succession.service import SuccessionService
from ..notifications.service import NotificationService
from ..privacy.service import PrivacyService
from ..proofing.service import ProofingService
from ..registration.service import RegistrationService
from ..physical.access import PhysicalAccessService
from ..devices.mobility import MobilityService
from ..agents.service import AgentService
from ..machine.service import MachineIdentityService
from ..credentials.service import CredentialService
from ..devices.ota import FirmwareService
from ..devices.service import DeviceService
from ..physical.keys import DigitalKeyService
from ..physical.spatial import SpatialService
from ..governance.service import GovernanceService
from ..identity.service import IdentityService
from ..policy.service import PolicyService
from ..relationships.service import RelationshipService
from ..risk.service import RiskService
from ..tenancy.service import TenancyService
from ..trust.service import TrustService
from ..privileged.service import PrivilegedAccessService
from ..compliance.service import ComplianceService
from ..audit.service import AuditService
from ..agreements.service import AgreementService
from ..registry.service import RegistryService
from ..config.service import ConfigService
from ..relationships.household import HouseholdService
from ..assurance.signoff import ReviewSignoffService
from ..breach.service import BreachService
from ..decision.cache import DecisionCache
from ..models.service import ModelService
from ..ops.siem import SecurityEventExporter
from ..privacy.tokenization import TokenizationService
from .relay import OutboxRelay

VERSION = "0.9.0"
# Token buckets: name -> (tokens per second, burst). Override with UCP_RATE_LIMITS='{"ip_auth": [1, 20]}'.
RATE_LIMITS = {
    "ip_auth": (5.0, 100),       # sign-in, enrollment, registration and token endpoints, per client address (offices share NATs)
    "user_auth": (0.2, 10),      # password sign-in per username: lockout acts first; this bounds attempts across lockouts
    "ip_anon": (10.0, 200),      # other unauthenticated requests, per client address
    "principal": (20.0, 200),    # signed-in people and agents
    "client": (500.0, 2000),     # machine clients: decision points, controllers, integrations
    "tenant": (2000.0, 10000),   # everything a tenant sends
}

ADMIN_ACTIONS = [
    ("ucp:action.register", "HIGH"), ("ucp:role.define", "HIGH"), ("ucp:role_assignment.create", "HIGH"),
    ("ucp:grant.issue", "CRITICAL"), ("ucp:grant.revoke", "HIGH"), ("ucp:grant.read", "MEDIUM"),
    ("ucp:policy.author", "HIGH"), ("ucp:policy.approve", "HIGH"), ("ucp:policy.activate", "CRITICAL"),
    ("ucp:scope.create", "HIGH"), ("ucp:ceiling.set", "CRITICAL"), ("ucp:sod.define", "HIGH"), ("ucp:birthright.set", "HIGH"),
    ("ucp:hr.event", "HIGH"), ("ucp:evidence.read", "MEDIUM"), ("ucp:evidence.seal", "MEDIUM"), ("ucp:principal.read", "MEDIUM"),
    ("ucp:decision.evaluate", "MEDIUM"), ("ucp:events.read", "MEDIUM"), ("ucp:federation.manage", "HIGH"),
    ("ucp:catalog.read", "MEDIUM"), ("ucp:registration.configure", "HIGH"), ("ucp:registration.review", "HIGH"),
    ("ucp:consent.manage", "HIGH"), ("ucp:privacy.manage", "HIGH"), ("ucp:legal_hold.manage", "CRITICAL"),
    ("ucp:fraud.manage", "HIGH"), ("ucp:proofing.review", "HIGH"), ("ucp:screening.manage", "HIGH"),
    ("ucp:site.manage", "HIGH"), ("ucp:digital_key.issue", "HIGH"), ("ucp:emergency.declare", "CRITICAL"),
    ("ucp:visit.manage", "HIGH"), ("ucp:muster.read", "HIGH"), ("ucp:physical.controller", "MEDIUM"),
    ("ucp:device.manage", "HIGH"), ("ucp:firmware.release", "HIGH"), ("ucp:firmware.approve", "HIGH"), ("ucp:ota.manage", "HIGH"),
    ("ucp:ota.approve", "HIGH"), ("ucp:fleet.manage", "HIGH"), ("ucp:airspace.decide", "HIGH"),
    ("ucp:agent.govern", "HIGH"), ("ucp:agent.manage", "HIGH"), ("ucp:tool.manage", "HIGH"), ("ucp:workload.manage", "HIGH"),
    ("ucp:credential.issue", "HIGH"), ("ucp:trust_framework.manage", "HIGH"), ("ucp:credential.verify", "MEDIUM"),
    ("ucp:jurisdiction.manage", "HIGH"), ("ucp:legal_text.manage", "HIGH"), ("ucp:notification.manage", "MEDIUM"),
    ("ucp:notification.callback", "MEDIUM"), ("ucp:continuity.manage", "HIGH"), ("ucp:succession.adjudicate", "HIGH"),
    ("ucp:investigation.open", "CRITICAL"), ("ucp:investigation.conduct", "HIGH"), ("ucp:provisioning.manage", "HIGH"),
    ("ucp:fairness.evaluate", "MEDIUM"), ("ucp:authenticator.policy", "HIGH"),
    ("ucp:pam.manage", "HIGH"), ("ucp:pam.approve", "HIGH"), ("ucp:break_glass.manage", "CRITICAL"), ("ucp:break_glass.review", "HIGH"),
    ("ucp:compliance.manage", "HIGH"), ("ucp:compliance.read", "MEDIUM"), ("ucp:audit.manage", "HIGH"), ("ucp:contract.manage", "HIGH"),
    ("ucp:contract.approve", "HIGH"), ("ucp:quota.consume", "MEDIUM"), ("ucp:registry.manage", "HIGH"), ("ucp:registry.read", "MEDIUM"),
    ("ucp:config.propose", "HIGH"), ("ucp:config.approve", "HIGH"), ("ucp:config.kill", "HIGH"), ("ucp:config.read", "MEDIUM"),
    ("ucp:household.manage", "HIGH"), ("ucp:policy.simulate", "MEDIUM"), ("ucp:decision.query", "MEDIUM"), ("ucp:review.manage", "HIGH"),
    ("ucp:model.manage", "HIGH"), ("ucp:model.invoke", "MEDIUM"), ("ucp:breach.manage", "CRITICAL"), ("ucp:breach.read", "MEDIUM"),
    ("ucp:breach.report", "HIGH"), ("ucp:token.tokenize", "MEDIUM"), ("ucp:token.detokenize", "HIGH"), ("ucp:token.manage", "HIGH"),
    ("ucp:tenant.isolation", "CRITICAL"), ("ucp:siem.read", "MEDIUM"),
]
def _require_env(name: str) -> str:
    v = os.environ.get(name)
    if not v:
        raise ValueError(f"the production profile needs {name} (see scripts/devinfra.py for a local setup)")
    return v


def _master_key_from_env() -> bytes:
    raw = os.environ.get("UCP_MASTER_KEY", "")
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise ValueError("set UCP_MASTER_KEY to 64 hex characters (32 random bytes); it seals keys at rest")
    return key


SELF_ACTIONS = ["ucp:self.read", "ucp:self.manage", "ucp:visit.create", "ucp:access_request.submit", "ucp:access_request.decide", "ucp:certification.decide",
                "ucp:self.elevate", "ucp:self.break_glass", "ucp:self.audit", "ucp:self.household", "ucp:self.review"]


class Container:
    def __init__(self, profile: str = "memory", data_dir: str | None = None, clock=None,
                 rp_origin: str = "https://id.example.test", platform_key: str | None = None, master_key: bytes | None = None,
                 channel=None, identity_verifier=None, screening_lists=None, span_exporter=None):
        self.clock = clock or SystemClock()
        # telemetry: Prometheus metrics, W3C trace context, OTLP export when UCP_OTLP_ENDPOINT is set
        self.metrics = Metrics()
        self.metrics_token = os.environ.get("UCP_METRICS_TOKEN", "")
        self.rate_limits = dict(RATE_LIMITS, **json.loads(os.environ.get("UCP_RATE_LIMITS", "{}")))
        self.rate_clock = SystemClock()      # buckets measure real request rates, whatever clock the business logic runs on
        self.trusted_proxies = [ipaddress.ip_network(n.strip()) for n in os.environ.get("UCP_TRUSTED_PROXIES", "").split(",") if n.strip()]
        if span_exporter is None and os.environ.get("UCP_OTLP_ENDPOINT"):
            from ucp_otlp import OtlpHttpExporter
            span_exporter = OtlpHttpExporter(os.environ["UCP_OTLP_ENDPOINT"], os.environ.get("UCP_SERVICE_NAME", "ucp-trust"),
                                             resource={"deployment.environment": os.environ.get("UCP_ENVIRONMENT", "development"),
                                                       "ucp.profile": profile})
        self.tracer = Tracer(span_exporter, metrics=self.metrics)
        started = time.time()
        self.metrics.gauge("ucp_build_info", "Build and profile", ("version", "profile")).set(1, version=VERSION, profile=profile)
        self.metrics.gauge("ucp_process_start_time_seconds", "Process start time", fn=lambda: started)
        self.profile = profile
        self.platform_key = platform_key or os.environ.get("UCP_PLATFORM_KEY", "")
        if profile == "memory":
            self.aggregates, self.ledger, self.stream = MemoryAggregateStore(clock=self.clock.now), MemoryLedgerStore(), MemoryEventStream()
            self.graph, self.kms = MemoryGraphStore(lag=0), MemoryKeyManager()
            wf_store: dict = {}
            workflow_factory = lambda acts: MemoryWorkflowEngine(wf_store, acts)  # noqa: E731
            from ucp_memory.ratelimit import MemoryRateLimiter
            self.rate_limiter = MemoryRateLimiter()
            from ucp_memory.search_graph import MemorySearchIndex
            self.search_index = MemorySearchIndex()
        elif profile == "sqlite":
            # Every provider persists to disk, so a restarted process resumes where the last one stopped.
            from ucp_sqlite.durable import SqliteGraphStore, SqliteKeyManager, SqliteWorkflowEngine
            from ucp_sqlite.providers import SqliteAggregateStore, SqliteEventStream, SqliteLedgerStore
            d = data_dir or "."
            os.makedirs(d, exist_ok=True)
            self.aggregates = SqliteAggregateStore(os.path.join(d, "aggregates.db"), clock=self.clock.now)
            self.ledger = SqliteLedgerStore(os.path.join(d, "ledger.db"))
            self.stream = SqliteEventStream(os.path.join(d, "stream-a.db"), os.path.join(d, "stream-b.db"))
            self.graph = SqliteGraphStore(os.path.join(d, "graph.db"))
            self.kms = SqliteKeyManager(os.path.join(d, "keys.db"), master_key or _master_key_from_env())
            workflow_factory = lambda acts: SqliteWorkflowEngine(os.path.join(d, "workflow.db"), acts)  # noqa: E731
            from ucp_sqlite.providers import SqliteRateLimiter
            self.rate_limiter = SqliteRateLimiter(os.path.join(d, "ratelimit.db"))
            from ucp_sqlite.providers import SqliteSearchIndex
            self.search_index = SqliteSearchIndex(os.path.join(d, "search.db"))
        elif profile == "production":
            # PostgreSQL (aggregates, ledger, graph, workflows), Redis Streams (events), PKCS#11 HSM (keys).
            # Each needs its driver installed (pip install -r adapters/infrastructure/requirements.txt).
            from ucp_pkcs11.keys import Pkcs11KeyManager
            from ucp_postgres.providers import PostgresAggregateStore, PostgresGraphStore, PostgresLedgerStore, PostgresWorkflowEngine
            from ucp_redis.stream import RedisEventStream
            cfg = {k: _require_env(k) for k in ("UCP_PG_DSN", "UCP_REDIS_URL", "UCP_PKCS11_MODULE", "UCP_PKCS11_TOKEN", "UCP_PKCS11_PIN")}
            dsn, schema = cfg["UCP_PG_DSN"], os.environ.get("UCP_PG_SCHEMA", "ucp")
            self.aggregates = PostgresAggregateStore(dsn, schema, clock=self.clock.now)
            self.ledger = PostgresLedgerStore(dsn, schema)
            self.graph = PostgresGraphStore(dsn, schema)
            self.stream = RedisEventStream(cfg["UCP_REDIS_URL"], prefix=schema, replicas=int(os.environ.get("UCP_REDIS_REPLICAS", "0")))
            self.kms = Pkcs11KeyManager(cfg["UCP_PKCS11_MODULE"], cfg["UCP_PKCS11_TOKEN"], cfg["UCP_PKCS11_PIN"], catalog=dsn,
                                        catalog_schema=schema + "_kms")
            workflow_factory = lambda acts: PostgresWorkflowEngine(dsn, acts, schema)  # noqa: E731
            from ucp_redis.ratelimit import RedisRateLimiter
            self.rate_limiter = RedisRateLimiter(cfg["UCP_REDIS_URL"], prefix=schema)
            from ucp_postgres.providers import PostgresSearchIndex
            self.search_index = PostgresSearchIndex(dsn, schema)
        elif profile == "alt":
            # Second-vendor providers for every contract (R-1): MySQL (aggregates, ledger, graph, workflows, search, rate
            # limits), NATS JetStream (events) and OpenBao Transit (keys). Same domain code, different products.
            from ucp_mysql.providers import (MySqlAggregateStore, MySqlGraphStore, MySqlLedgerStore, MySqlRateLimiter,
                                             MySqlSearchIndex, MySqlWorkflowEngine)
            from ucp_nats import NatsEventStream
            from ucp_openbao import OpenBaoKeyManager
            cfg = {k: _require_env(k) for k in ("UCP_MYSQL_DSN", "UCP_NATS_URL", "UCP_BAO_ADDR", "UCP_BAO_TOKEN")}
            dsn, schema = cfg["UCP_MYSQL_DSN"], os.environ.get("UCP_MYSQL_SCHEMA", "ucp")
            self.aggregates = MySqlAggregateStore(dsn, schema, clock=self.clock.now)
            self.ledger = MySqlLedgerStore(dsn, schema)
            self.graph = MySqlGraphStore(dsn, schema)
            self.stream = NatsEventStream(cfg["UCP_NATS_URL"], prefix=schema, replicas=int(os.environ.get("UCP_NATS_REPLICAS", "1")))
            self.kms = OpenBaoKeyManager(cfg["UCP_BAO_ADDR"], cfg["UCP_BAO_TOKEN"], prefix=schema)
            workflow_factory = lambda acts: MySqlWorkflowEngine(dsn, acts, schema)  # noqa: E731
            self.rate_limiter = MySqlRateLimiter(dsn, schema, prefix=schema)
            self.search_index = MySqlSearchIndex(dsn, schema)
        else:
            raise ValueError("profile must be 'memory', 'sqlite', 'production' or 'alt'")
        # Model serving (§24.4.1): the reference deterministic models in process, or an external model server.
        model_endpoint = os.environ.get("UCP_MODEL_ENDPOINT")
        if model_endpoint:
            from ucp_modelhttp import HttpModelServer
            self.model_port = HttpModelServer(model_endpoint, timeout=float(os.environ.get("UCP_MODEL_TIMEOUT", "5")))
        else:
            from ucp_memory.models import InMemoryModelServer
            self.model_port = InMemoryModelServer()
        # SIEM export (§19.7, §28.0.3): events leave through the SecurityEventSink contract only.
        siem_endpoint = os.environ.get("UCP_SIEM_ENDPOINT")
        if siem_endpoint:
            from ucp_siem import HttpSecurityEventSink
            self.siem_sink = HttpSecurityEventSink(siem_endpoint, timeout=float(os.environ.get("UCP_SIEM_TIMEOUT", "5")),
                                                   headers={"Authorization": os.environ.get("UCP_SIEM_TOKEN", "")} or None)
        else:
            from ucp_memory.siem import InMemorySecurityEventSink
            self.siem_sink = InMemorySecurityEventSink()
        self.login_url = None          # set by a user-facing front end: req -> URL of its sign-in page
        self._keys: dict = {}
        self._system: dict = {}
        self._actions_ok: set = set()

        c = self.clock
        self.evidence = EvidenceService(self.ledger, self.kms, self.aggregates, c)
        self.relay = OutboxRelay(self.aggregates, self.evidence, self.stream)
        relayed = self.metrics.counter("ucp_outbox_relayed_total", "Outbox entries relayed, by kind and domain or evidence class", ("kind", "domain"))
        self.relay.on_relayed = lambda kind, domain: relayed.inc(kind=kind, domain=domain)
        deferred = self.metrics.counter("ucp_outbox_deferred_total", "Outbox entries left for a later flush, by kind and reason", ("kind", "reason"))
        self.relay.on_deferred = lambda kind, reason: deferred.inc(kind=kind, reason=reason)
        self.metrics.gauge("ucp_outbox_pending", "Entries waiting in the platform outbox",
                           fn=lambda: self.relay.pending(Ctx("platform", "eu")))
        self.tenancy = TenancyService(self.aggregates, c)
        self.identity = IdentityService(self.aggregates, c)
        self.identity.search_index = self.search_index
        self.authn = AuthenticationService(self.aggregates, self.kms, self.identity, c, self.tenant_keys, rp_origin)
        self.webauthn = WebAuthnService(self.aggregates, self.authn, self.identity, c, rp_origin)
        self.authority = AuthorityService(self.aggregates, self.kms, self.tenancy, self.identity, c, self.tenant_keys)
        self.entitlements = EntitlementService(self.aggregates, self.authority, self.identity, c)
        self.relationships = RelationshipService(self.aggregates, self.graph, c)
        self.policy = PolicyService(self.aggregates, self.entitlements, c)
        self.policy.catalog_hooks.append(self.ensure_platform_actions)
        self.trust = TrustService(c)
        self.risk = RiskService(c)
        self.decisions = DecisionService(self.identity, self.authn, self.authority, self.entitlements, self.relationships,
                                         self.tenancy, self.policy, self.trust, self.risk, self.evidence, c)
        self.decisions.tracer = self.tracer
        decided = self.metrics.counter("ucp_decisions_total", "Access decisions by outcome", ("outcome",))
        self.decisions.decision_observers.append(lambda request, out: decided.inc(outcome=out["outcome"]))
        self.governance = GovernanceService(self.aggregates, self.identity, self.authn, self.authority, self.entitlements,
                                            self.relationships, workflow_factory, c, self.system)
        # customer identity: jurisdiction, notifications, consent, fraud, registration, proofing, privacy
        self.channel = channel or MemoryMessageChannel()
        self.jurisdiction = JurisdictionService(self.aggregates, c)
        self.notifications = NotificationService(self.aggregates, self.channel, c, self.kms, self.tenant_keys, self.identity)
        self.localization = LocalizationService(self.aggregates, self.jurisdiction, c)
        self.consent = ConsentService(self.aggregates, self.kms, self.identity, self.jurisdiction, c, self.tenant_keys)
        self.fraud = FraudService(self.aggregates, self.identity, c, self.system)
        self.fraud.authn = self.authn
        self.authn.failure_observers.append(self.fraud.observe_login_failure)
        self.decisions.consent = self.consent
        self.decisions.risk_providers.append(self.fraud.risk_factors)
        self.registration = RegistrationService(self.aggregates, self.identity, self.authn, self.consent, self.fraud, self.notifications,
                                                self.jurisdiction, self.relationships, c, self.governance.apply_birthright)
        self.proofing = ProofingService(self.aggregates, self.identity, self.consent, self.jurisdiction,
                                        identity_verifier or ReferenceIdentityVerifier(), screening_lists or ReferenceScreeningList(), c)
        self.privacy = PrivacyService(self.aggregates, self.identity, self.authn, self.authority, self.consent, self.evidence, self.ledger,
                                      self.kms, self.jurisdiction, self.notifications, c, self.tenant_keys, self.system)
        # physical access and digital keys
        self.spatial = SpatialService(self.aggregates, self.tenancy, self.entitlements, self.kms, c, self.system)
        self.digital_keys = DigitalKeyService(self.aggregates, self.spatial, self.identity, self.decisions, self.kms, c, self.system)
        self.physical = PhysicalAccessService(self.aggregates, self.spatial, self.digital_keys, self.identity, self.evidence, self.decisions,
                                              self.kms, c, self.system)
        self.decisions.risk_providers.append(self.physical.risk_factors)
        self.identity.state_observers.append(
            lambda call, uid, state, reason: state in ("SUSPENDED", "DEACTIVATED") and self.digital_keys.revoke_all_for(call, uid, f"PRINCIPAL_{state}"))
        # devices, attestation, firmware, vehicles, robots and drones
        self.devices = DeviceService(self.aggregates, self.identity, self.kms, self.decisions, self.entitlements, c, self.tenant_keys, self.system)
        self.firmware = FirmwareService(self.aggregates, self.devices, self.kms, c, self.tenant_keys)
        self.devices.attestation_observers.append(self.firmware.note_attestation)
        self.mobility = MobilityService(self.aggregates, self.identity, self.devices, self.spatial, self.kms, c, self.tenant_keys)
        self.digital_keys.attestation_check = self.devices.attestation_for_key
        self.agents = AgentService(self.aggregates, self.identity, self.entitlements, self.decisions, self.trust, self.evidence, self.kms, c,
                                   self.tenant_keys, self.system)
        self.machine = MachineIdentityService(self.aggregates, self.identity, self.kms, self.decisions, self.evidence, c, self.tenant_keys, self.system)
        self.credentials = CredentialService(self.aggregates, self.identity, self.kms, c, self.tenant_keys, base_url=rp_origin)
        self.proofing.credentials = self.credentials
        self.federation = FederationService(self.aggregates, self.kms, self.identity, self.authn, self.entitlements, self.decisions, c,
                                            self.tenant_keys, self.system, issuer_base=rp_origin)
        # continuity, succession and inheritance, forensics
        self.continuity = ContinuityService(self.aggregates, self.identity, self.entitlements, self.authority, self.notifications, c, self.system)
        self.succession = SuccessionService(self.aggregates, self.identity, self.authn, self.authority, self.relationships, self.privacy,
                                            self.credentials, self.jurisdiction, self.notifications, self.kms, self.ledger, c, self.tenant_keys,
                                            self.system)
        self.authn.session_observers.append(self.succession.observe_sign_in)
        self.forensics = ForensicsService(self.aggregates, self.identity, self.privacy, self.evidence, self.ledger, self.kms, c, self.tenant_keys)
        self.fairness = FairnessService(self.aggregates, c)
        # provisioning to downstream applications (SCIM)
        self.dev_loopback_targets = os.environ.get("UCP_DEV_LOOPBACK_TARGETS") == "1"
        self.provisioning = ProvisioningService(self.aggregates, self.identity, self.authority, self.entitlements, self.privacy, self.kms, c,
                                                self.tenant_keys, self._provisioning_connector)
        self.authority.grant_observers.append(self.provisioning.observe_grant)
        self.identity.state_observers.append(self.provisioning.observe_state)
        self.identity.attribute_observers.append(lambda call, uid: self.provisioning.observe_state(call, uid, None, "ATTRIBUTES"))
        self.privacy.external_erasers.append(self.provisioning.erase)
        # privileged access, compliance, audit, contracts and quotas, registry, configuration, households
        self.privileged = PrivilegedAccessService(self.aggregates, self.identity, self.entitlements, self.authority, self.notifications, c,
                                                  self.system)
        self.compliance = ComplianceService(self.aggregates, self.kms, c, self.tenant_keys, identity=self.identity, authn=self.authn,
                                            authority=self.authority, entitlements=self.entitlements, governance=self.governance,
                                            evidence=self.evidence, policy=self.policy, privileged=self.privileged,
                                            continuity=self.continuity, privacy=self.privacy)
        self.audit = AuditService(self.aggregates, self.evidence, self.ledger, self.identity, self.kms, c, self.tenant_keys)
        self.agreements = AgreementService(self.aggregates, self.identity, self.kms, c, self.tenant_keys)
        self.registry = RegistryService(self.aggregates, self.entitlements, self.policy, self.kms, c, self.tenant_keys)
        self.config = ConfigService(self.aggregates, c, profile)
        self.households = HouseholdService(self.aggregates, self.identity, self.relationships, c)
        self.reviews = ReviewSignoffService(self.aggregates, self.identity, c)
        # ---- the last of §24.4: the decision cache, model serving, breach notification, tokenization and SIEM ----
        self.decision_cache = DecisionCache(self.rate_clock, ttl_ns=int(float(os.environ.get("UCP_DECISION_CACHE_TTL_S", "10"))) * 1_000_000_000,
                                            max_entries=int(os.environ.get("UCP_DECISION_CACHE_ENTRIES", "100000")))
        self.decisions.cache = self.decision_cache
        self.models = ModelService(self.aggregates, self.model_port, c)
        self.decisions.model_service = self.models
        self.decisions.model_scorer = lambda call, feats: self.models.scorer(call, "RISK", feats)
        self.models.on_changed.append(lambda call: self.decision_cache.invalidate_all())
        hit = self.metrics.counter("ucp_decision_cache_total", "Decision cache lookups by result", ("result",))
        self.decisions.cache_observers.append(lambda result: hit.inc(result=result))
        self.metrics.gauge("ucp_decision_cache_entries", "Decision cache entries", fn=lambda: self.decision_cache.stats()["entries"])
        self.metrics.gauge("ucp_decision_cache_hit_ratio", "Decision cache hit ratio", fn=lambda: self.decision_cache.stats()["hit_ratio"])
        self.breaches = BreachService(self.aggregates, self.kms, c, self.tenant_keys, self.jurisdiction, self.notifications,
                                      self.compliance, self.identity, self.privacy)
        self.breaches.on_open.append(lambda call, uid, subjects: self.decision_cache.invalidate_all())
        self.tokens = TokenizationService(self.aggregates, self.kms, c, self.tenant_keys)
        self.privacy.token_purger.append(lambda call, subject: self.tokens.purge_subject(call, subject)["tokens_purged"])
        self.siem = SecurityEventExporter(self.siem_sink, c, batch_size=int(os.environ.get("UCP_SIEM_BATCH", "500")),
                                          min_severity=os.environ.get("UCP_SIEM_MIN_SEVERITY", "INFO"))
        self.siem.subscribe(self)
        self.compliance.integrity_hook.append(lambda ctx, ok, detail: self.siem.record_integrity(ctx, ok, detail))
        self.consent.withdrawal_observers.append(lambda call, subject, purposes: self.decision_cache.invalidate_all())
        self.metrics.gauge("ucp_siem_pending", "Security events buffered for the SIEM", fn=lambda: self.siem.pending())
        exported = self.metrics.counter("ucp_siem_exported_total", "Security events accepted by the SIEM", ("category",))
        self.siem.observers.append(lambda e: exported.inc(category=e["category"]))

    def _provisioning_connector(self, base_url: str, token: str):
        from ucp_scim import ScimConnector
        return ScimConnector(base_url, token, allow_insecure_loopback=self.dev_loopback_targets)

    # ---- tenant metadata ----------------------------------------------------------------
    def _tenant_doc(self, ctx: Ctx) -> dict:
        return self.tenancy.tenant(ctx.sovereign, ctx.tenant)

    def tenant_keys(self, ctx: Ctx) -> dict:
        k = (ctx.tenant, ctx.sovereign)
        if k not in self._keys:
            self._keys[k] = self._tenant_doc(ctx)["keys"]
        return self._keys[k]

    def system(self, ctx: Ctx) -> dict:
        k = (ctx.tenant, ctx.sovereign)
        if k not in self._system:
            self._system[k] = self._tenant_doc(ctx)["system"]
        return self._system[k]

    def ensure_platform_actions(self, call: Call) -> int:
        """Registers platform actions that a tenant created by an earlier version lacks. Platform policies name them, so a
        tenant without them could not compile its bundle after an upgrade. Runs once per tenant per process; skipped until
        bootstrap has finished (bootstrap registers them itself)."""
        k = (call.ctx.tenant, call.ctx.sovereign)
        if k in self._actions_ok:
            return 0
        try:
            if self._tenant_doc(call.ctx).get("state") != "ACTIVE":
                return 0
        except NotFound:
            return 0
        sys_call = system_call(call.ctx, "upgrade")
        have = {a["code"] for a in self.entitlements.all_actions(sys_call)}
        added = 0
        for code, crit in ADMIN_ACTIONS:
            if code not in have:
                try:
                    self.entitlements.register_action(sys_call, code, ["tenant_admin"], crit, "IRREVERSIBLE", admin=True)
                    added += 1
                except AlreadyExists:
                    pass
        for code in SELF_ACTIONS:
            if code not in have:
                try:
                    self.entitlements.register_action(sys_call, code, ["self"], "LOW", "REVERSIBLE")
                    added += 1
                except AlreadyExists:
                    pass
        self._actions_ok.add(k)
        return added

    def ctx_for(self, tenant: str) -> Ctx:
        for sov in ("eu", "us", "in"):
            try:
                self.tenancy.tenant(sov, tenant)
                return Ctx(tenant, sov)
            except NotFound:
                continue
        raise NotFound("unknown tenant")

    def readiness(self) -> dict:
        """Can this instance serve? Each provider is touched with a cheap call that reads no tenant data."""
        ctx, checks = Ctx("platform", "eu"), {}

        def events():
            try:
                self.stream.create_stream(ctx, "readiness", 1)
            except Conflict:
                pass
            self.stream.poll(ctx, "readiness", "probe", 1)
        probes = {"aggregates": lambda: self.aggregates.query(ctx, "readiness_probe", "state", "x"),
                  "ledger": lambda: self.ledger.read(ctx, "readiness", 0, 1),
                  "keys": lambda: self.kms.algorithms(),
                  "graph": lambda: self.graph.check(ctx, "readiness:a", {"READINESS"}, "readiness:b", 1),
                  "events": events}
        for name, fn in probes.items():
            try:
                fn()
                checks[name] = "ok"
            except Exception as e:  # noqa: BLE001 — report, never raise
                checks[name] = f"error: {type(e).__name__}"
        return {"ready": all(v == "ok" for v in checks.values()), "checks": checks, "profile": self.profile}

    def flush(self, ctx: Ctx) -> int:
        """Relays committed outbox entries (evidence + events) for the tenant and the platform."""
        return self.relay.process(ctx) + self.relay.process(Ctx("platform", ctx.sovereign))

    # ---- tenant bootstrap -------------------------------------------------------------------
    def bootstrap_tenant(self, name: str, sovereign: str, admins: list[dict], isolation_tier: str = "I1") -> dict:
        if len(admins) < 2:
            raise InvalidRequest("a tenant needs at least two root administrators (continuity, §05.6)")
        tid, ctx = self.tenancy.create_tenant_record(name, sovereign, isolation_tier)
        kd = self.tenancy.key_domain(sovereign, tid, isolation_tier)
        self._keys[(tid, sovereign)] = {
            "authority": self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", kd),
            "evidence": self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", kd),
            "data": self.kms.generate(ctx, self.kms.preferred_aead(), {"ENCRYPT", "DECRYPT"}, "SOFTWARE", kd),
            "federation": self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", kd),
            "consent": self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", kd),
            **{name: self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", kd)
               for name in ("attestation", "devices", "release", "ota", "mobility", "agents", "machine", "credentials")},
            "tokenization": self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", kd),
        }
        sys_call = system_call(ctx, "bootstrap")
        root_scope = self.tenancy.create_scope(sys_call, None, "TENANT", name)
        org = self.identity.create_principal(sys_call, "PRN.ORG.CORP", name, [{"namespace": "USERNAME", "value": f"org-{tid}"}],
                                             verified_by="PLATFORM_BOOTSTRAP")
        self.identity.activate(sys_call, org)
        root = self.authority.register_root(sys_call, org, root_scope, "BOOTSTRAP")
        for code, crit in ADMIN_ACTIONS:
            self.entitlements.register_action(sys_call, code, ["tenant_admin"], crit, "IRREVERSIBLE", admin=True)
        for code in SELF_ACTIONS:
            self.entitlements.register_action(sys_call, code, ["self"], "LOW", "REVERSIBLE")

        def machine(label, ptype):
            uid = self.identity.create_principal(sys_call, ptype, label, [{"namespace": "USERNAME", "value": f"{label}-{tid}"}],
                                                 verified_by="PLATFORM_BOOTSTRAP", accountable=[org])
            self.identity.activate(sys_call, uid)
            return uid
        iga = machine("iga-engine", "PRN.SYS.IGA")
        hr = machine("hr-connector", "PRN.MCH.INTEGRATION")
        pep = machine("pep-gateway", "PRN.MCH.SERVICE")
        iga_grant = self.authority.issue(sys_call, root, iga, "ADMIN_AUTHORITY", {"actions": ["ucp:role_assignment.create"]}, root_scope,
                                         justification="IGA engine fulfils approved requests and birthright")
        self.authority.issue(sys_call, root, hr, "ADMIN_AUTHORITY", {"actions": ["ucp:hr.event"]}, root_scope, justification="HR source of truth")
        self.authority.issue(sys_call, root, pep, "ADMIN_AUTHORITY", {"actions": ["ucp:decision.evaluate"]}, root_scope,
                             justification="policy enforcement point")
        self._system[(tid, sovereign)] = {"iga_principal": iga, "iga_grant": iga_grant, "root_scope": root_scope, "org": org,
                                          "root": root, "hr_principal": hr, "pep_principal": pep,
                                          "pairwise_salt": secrets.token_hex(32)}
        out_admins = []
        for a in admins:
            uid = self.identity.create_principal(sys_call, "PRN.HUM.WRK.EMPLOYEE", a["display_name"],
                                                 [{"namespace": "EMAIL", "value": a["email"]}],
                                                 {"department": a.get("department", "Administration")}, verified_by="PLATFORM_BOOTSTRAP")
            self.identity.activate(sys_call, uid)
            grant = self.authority.issue(sys_call, root, uid, "ADMIN_AUTHORITY", {"actions": ["ucp:*"]}, root_scope,
                                         redelegable=True, max_depth=2, justification="root administrator")
            out_admins.append({"principal": uid, "email": a["email"], "admin_grant": grant,
                               "enrollment_code": self.authn.issue_enrollment(sys_call, uid)})
        hr_client = self.authn.create_client(sys_call, hr)
        pep_client = self.authn.create_client(sys_call, pep)
        self.tenancy.finish_tenant(sovereign, tid, {"keys": self._keys[(tid, sovereign)], "system": self._system[(tid, sovereign)],
                                                    "root_admins": [a["principal"] for a in out_admins]})
        self.flush(ctx)
        self.evidence.seal(ctx, self._keys[(tid, sovereign)]["evidence"])
        return {"tenant": tid, "sovereign": sovereign, "root_scope": root_scope, "root_of_authority": root, "admins": out_admins,
                "clients": {"hr": {"client_id": hr_client[0], "client_secret": hr_client[1]},
                            "pep": {"client_id": pep_client[0], "client_secret": pep_client[1]}}}

    # ---- authorization of platform API actions -------------------------------------------------
    def authorize(self, call: Call, action: str, scope: str | None = None, session_token: str | None = None,
                  context: dict | None = None, supported_obligations=("LOG_ENHANCED",)) -> dict:
        req = {"action": action, "resource": {"type": "tenant_admin" if not action.startswith(("ucp:self", "ucp:access_request", "ucp:visit.create",
                                                                                              "ucp:certification")) else "self",
                                              "scope": scope or self.system(call.ctx)["root_scope"], "classification": "CONFIDENTIAL"},
               "context": context or {}, "supported_obligations": list(supported_obligations)}
        if session_token:
            req["session_token"] = session_token
        else:
            req["subject"] = call.actor
        d = self.decisions.decide(call, req)
        if d["outcome"] in ("PERMIT", "PERMIT_WITH_OBLIGATIONS"):
            return d
        if d["outcome"] == "CHALLENGE":
            raise StepUpRequired("step-up required", challenge=d["challenge"], reasons=d["explanation"]["reasons"])
        if d["outcome"] == "DEFER":
            raise AuthzDeferred("request deferred for review", defer=d["defer"])
        raise AuthzDenied("; ".join(d["explanation"]["reasons"]) or "not allowed", decision_id=d["decision_id"])
