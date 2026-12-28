"""Scheduled jobs (architecture §26.5): the time-driven work of every tenant, run by one scheduler.

Run them from exactly one place: `serve.py --jobs-interval N` on a single replica, or a Kubernetes CronJob calling
`serve.py --run-jobs-once` (the Helm chart does this). Each job is idempotent, so a repeated run is harmless.
Each run is a trace span, and outcomes are counted in `ucp_job_runs_total`.
"""
from __future__ import annotations

import logging

from ucp_contracts import Conflict, Ctx
from ucp_contracts import NotFound as StoreNotFound

from ..core.store import Generation, system_call
from ..ops.platform_settings import PLATFORM

log = logging.getLogger("ucp.jobs")

JOBS = {
    "identity.reindex_if_needed": lambda c, call: _reindex_if_needed(c, call),
    "notifications.dispatch_due": lambda c, call: c.notifications.dispatch_due(call),
    "succession.confirm_due": lambda c, call: len(c.succession.confirm_due(call)),
    "credentials.purge_expired_offers": lambda c, call: c.credentials.purge_expired_offers(call),
    "privacy.overdue": lambda c, call: len(c.privacy.overdue(call)),
    "provisioning.sync_all": lambda c, call: len(c.provisioning.sync_all(call)),
    "continuity.overdue_tests": lambda c, call: len(c.continuity.overdue_tests(call)),
    "privileged.expire_due": lambda c, call: c.privileged.expire_due(call),
    "audit.evaluate_rules": lambda c, call: len(c.audit.evaluate(call)),
    "compliance.run_if_due": lambda c, call: c.compliance.run_if_due(call),
    "breach.overdue_notifications": lambda c, call: len(c.breaches.overdue(call)),
    "siem.export": lambda c, call: c.siem.flush(call.ctx),
    "evidence.seal": lambda c, call: c.evidence.seal(call.ctx, c.tenant_keys(call.ctx)["evidence"])["up_to"],
    "evidence.index": lambda c, call: c.evidence.catch_up(call.ctx, 20.0),
    "directory.emails": lambda c, call: c.directory.build(call),
    "retention.clean_up": lambda c, call: c.retention.run_if_due(call.ctx),
}


PLATFORM_JOBS = {"directory.addresses": lambda c: c.directory.assign_missing(), "signups.purge": lambda c: c.signups.purge(), "billing.daily": lambda c: c.billing.daily(),
                 "retention.platform": lambda c: [c.retention.run_if_due(Ctx("platform", s)) for s in ("eu", "us", "in")]}


def _reindex_if_needed(c, call) -> int:
    """Builds the directory index for a tenant that has none yet (deployments that predate it), and rebuilds it after an
    index write failed. Writes keep it current otherwise."""
    built = Generation(c.aggregates, "directory-index-built", c.clock)
    failures = c.identity.index_state.current(call)
    if built.current(call) == failures + 1:
        return 0
    n = c.identity.reindex(call)
    while built.current(call) < failures + 1:      # record which failure count this rebuild covers
        built.bump(call)
    return n


def run_once(c, only: list[str] | None = None) -> dict:
    runs = c.metrics.counter("ucp_job_runs_total", "Scheduled job runs by job and result", ("job", "result"))
    report = {}
    for name, fn in PLATFORM_JOBS.items():
        if only and name not in only:
            continue
        try:
            fn(c)
            runs.inc(job=name, result="ok")
        except Exception as e:  # noqa: BLE001
            runs.inc(job=name, result="error")
            log.warning("job %s failed: %s", name, e)
            report.setdefault("platform", {})[name] = f"error: {type(e).__name__}"
    for sov in ("eu", "us", "in"):
        for t in c.tenancy.list_tenants(sov):
            ctx = c.ctx_for(t["tenant"])
            call = system_call(ctx, "scheduler")
            out = {}
            for name, fn in JOBS.items():
                if only and name not in only:
                    continue
                with c.tracer.span(f"job {name}", attributes={"ucp.tenant": t["tenant"]}) as sp:
                    try:
                        out[name] = fn(c, call)
                        runs.inc(job=name, result="ok")
                    except Exception as e:  # noqa: BLE001 — one failing job must not stop the others
                        sp.error(type(e).__name__)
                        out[name] = f"error: {type(e).__name__}"
                        runs.inc(job=name, result="error")
                        log.warning("job %s failed for tenant %s: %s", name, t["tenant"], e)
            c.flush(ctx)
            report[t["tenant"]] = out
    if not only:
        _note_run(c, sum(str(x).startswith("error: ") for out in report.values() for x in out.values()))
    return report


def _note_run(c, failures: int) -> None:
    """When the jobs last ran, for the metrics of the servers: the jobs' own process ends before anyone could ask it."""
    try:
        _, v = c.aggregates.load(PLATFORM, "platform_run", "jobs")
    except StoreNotFound:
        v = 0
    try:
        c.aggregates.save(PLATFORM, "platform_run", "jobs", v, {"at": c.clock.now(), "failures": failures}, [])
    except Conflict:
        pass                                          # another run finished at this moment


def last_run(c) -> dict:
    try:
        return c.aggregates.load(PLATFORM, "platform_run", "jobs")[0]
    except StoreNotFound:
        return {"at": 0, "failures": 0}
