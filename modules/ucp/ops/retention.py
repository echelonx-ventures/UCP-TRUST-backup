"""Data clean-up (architecture §25.1, §05.16 storage limitation): removes what nobody can use any more, so the stores do not grow
without end. The periods are set in the operator console and apply to every tenant; the job runs once a day per tenant.

- History: superseded versions of records. The current version always stays. "As of" views reach back as far as this period.
- Sign-in records: sessions, one-time codes, links and messages. Each is useless within days; none is touched for MIN_SIGN_IN_DAYS.
- Events: the newest N per lane. Consumers further behind than that miss events; the evidence keeps them.
- Key-use log of the key manager.
- Details of evidence, only if a period is set: the record itself, its place in the chain and its digest stay for ever, so the
  ledger still verifies; who did what to which record stays readable, the details do not.
While a legal hold is active in a tenant, its history and evidence details are left alone.
"""
from __future__ import annotations

import json
import logging
import time

from ucp_contracts import NotFound as StoreNotFound

from ..core.errors import ConflictVersion, InvalidRequest, NotFound
from ..core.store import Repository, system_call
from ..core.util import DAY, HOUR
from ..evidence.service import SEGMENT

log = logging.getLogger("ucp.retention")

DEFAULTS = {"history_days": 90, "sign_in_days": 30, "events_kept": 100_000, "key_log_days": 365, "evidence_detail_days": None}
MIN_SIGN_IN_DAYS = 8                    # longer than anything below stays usable: invitations work for 7 days
LIMITS = {"history_days": (1, 36_500), "sign_in_days": (MIN_SIGN_IN_DAYS, 36_500), "events_kept": (1000, 100_000_000), "key_log_days": (30, 36_500),
          "evidence_detail_days": (365, 36_500)}
# Kinds whose documents end by themselves (session, code or nonce lifetimes, each far below MIN_SIGN_IN_DAYS).
SHORT_LIVED = ("session", "session_token", "authn_txn", "enrollment", "factor_code", "password_reset", "webauthn_ceremony", "external_attempt",
               "email_change", "registration_session", "federation_code", "federation_access", "federation_refresh", "federation_grant",
               "presentation_request", "access_nonce", "attestation_nonce", "workload_nonce", "fraud_counter", "notification", "delivery", "delivery_payload")
LANES = ("p0", "access_request", "action", "agent", "ai_agent", "attestation", "audit", "authn", "authority", "billing", "breach", "break_glass", "ckm",
         "compliance", "config", "consent", "continuity", "contract", "device", "drone", "entitlement", "evidence", "fairness", "federation", "forensics", "fraud",
         "governance", "household", "identity", "iot", "jurisdiction", "key", "l10n", "lawful_basis", "machine", "mission", "model", "notification", "pam", "physical",
         "platform", "policy", "privacy", "proofing", "provisioning", "registration", "registry", "relationship", "review", "scope", "screening",
         "succession", "tenancy", "tenant", "token", "tokenization", "trust", "vc", "vehicle", "webauthn")
BATCH, BUDGET_S, EVERY = 5000, 120.0, 20 * HOUR


def check_retention(value: dict) -> dict:
    if set(value) - set(DEFAULTS):
        raise InvalidRequest(f"unknown setting(s): {', '.join(sorted(set(value) - set(DEFAULTS)))}")
    out = {**DEFAULTS, **value}
    for k, v in out.items():
        lo, hi = LIMITS[k]
        if v is None and k == "evidence_detail_days":
            continue
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise InvalidRequest(f"{k} must be a whole number from {lo} to {hi}")
    return out


class RetentionService:
    def __init__(self, store, ledger, stream, kms, clock, configured, on_hold):
        self.store, self.ledger, self.stream, self.kms, self.clock = store, ledger, stream, kms, clock
        self.configured = configured                # fn() -> settings or None
        self.on_hold = on_hold                      # fn(call) -> bool
        self.runs = Repository(store, "retention_run", clock)

    def settings(self) -> dict:
        return {**DEFAULTS, **(self.configured() or {})}

    def run_if_due(self, ctx, force: bool = False) -> dict | None:
        call, now = system_call(ctx, "retention"), self.clock.now()
        try:
            doc, v = self.runs.get(call, "last")
        except NotFound:
            doc, v = {"at": 0, "evidence_from": 0, "state": "ACTIVE"}, 0
        if not force and now - doc["at"] < EVERY:
            return None
        s, held, until = self.settings(), self.on_hold(call), time.monotonic() + BUDGET_S
        ago = lambda days: now - days * DAY         # noqa: E731

        def drain(fn) -> int:
            total = 0
            while time.monotonic() < until:
                n = fn()
                total += n
                if n < BATCH:
                    break
            return total
        done = {"sign_in_records": sum(drain(lambda k=k: self.store.purge(ctx, k, ago(s["sign_in_days"]), BATCH)) for k in SHORT_LIVED),
                "deleted_records": drain(lambda: self.store.purge(ctx, None, ago(s["sign_in_days"]), BATCH)), "events": 0}
        for lane in LANES:
            try:
                done["events"] += self.stream.trim(ctx, "events." + lane, s["events_kept"])
            except StoreNotFound:
                pass                                # nothing was ever published there
        if not held:
            done["old_versions"] = drain(lambda: self.store.prune_versions(ctx, ago(s["history_days"]), BATCH))
            if s["evidence_detail_days"]:
                doc["evidence_from"], done["evidence_details"] = self._details(ctx, doc["evidence_from"], ago(s["evidence_detail_days"]), until)
        if ctx.tenant == "platform":                # the log is one table for all tenants
            done["key_log"] = self.kms.prune_audit(ago(s["key_log_days"]))
        finished = time.monotonic() < until         # otherwise the next run of the job goes on
        doc = {**doc, "at": now if finished else 0}
        try:
            payload = {k: n for k, n in done.items() if n}
            (self.runs.update(call, "last", v, doc, "platform.cleanup.done", payload) if v
             else self.runs.create(call, "last", doc, "platform.cleanup.done", payload))
        except ConflictVersion:
            pass
        return done

    def _details(self, ctx, position: int, before: int, until: float) -> tuple[int, int]:
        n = 0
        while time.monotonic() < until:
            batch = self.ledger.read(ctx, SEGMENT, position, 1000)
            for r in batch:
                rec = json.loads(r.data)
                if rec.get("recorded_at", 0) >= before:
                    return position, n
                self.ledger.shred_payload(ctx, rec["payload_ref"])
                position, n = r.position + 1, n + 1
            if not batch:
                break
        return position, n
