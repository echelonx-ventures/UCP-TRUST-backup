"""Versioned database upgrades, shared by the SQL providers.

A component (aggregates, ledger, ...) lists its steps in order; step n brings the database to version n. Applied steps are
recorded with a digest in the database's `schema_migrations` table. The rules that make an upgrade of live data safe:
- Steps are only ever appended. A step that was applied somewhere and is edited afterwards is refused (its digest differs).
- A step is additive unless marked `breaking`. The previous release goes on working on a database with newer additive steps,
  so a rolling deployment, and rolling back to the previous release, are possible. It refuses one with a breaking step.
- UCP_AUTO_MIGRATE=off makes servers refuse to start on an older database instead of upgrading it themselves; then
  `serve.py --migrate` is run once, by whoever deploys, before the new servers start.
"""
from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass

from ucp_contracts import Invalid

log = logging.getLogger("ucp.migrations")


@dataclass(frozen=True)
class Step:
    sql: tuple                    # statements
    breaking: bool = False        # the previous release cannot work with the result
    online: bool = False          # must run outside a transaction (PostgreSQL's CREATE INDEX CONCURRENTLY); one statement, repeatable

    @property
    def digest(self) -> str:
        return hashlib.sha256("\x00".join(self.sql).encode()).hexdigest()[:32]


def allowed() -> bool:
    return os.environ.get("UCP_AUTO_MIGRATE", "on") != "off"


def pending(component: str, applied: dict[int, tuple[str, bool]], steps: list[Step], may_upgrade: bool | None = None) -> list[tuple[int, Step]]:
    """applied: version -> (digest, breaking) as recorded in the database. Returns what is left to do, or refuses."""
    for version, (digest, breaking) in sorted(applied.items()):
        if version > len(steps):
            if breaking:
                raise Invalid(f"the database was upgraded by a newer release ({component} version {version}); start that release instead")
            log.warning("%s is at version %d, newer than this release knows (%d); the change is compatible", component, version, len(steps))
        elif steps[version - 1].digest != digest:
            raise Invalid(f"{component} version {version} was applied with a different definition; released steps must not be edited")
    todo = [(n, s) for n, s in enumerate(steps, 1) if n not in applied]
    if todo and not (allowed() if may_upgrade is None else may_upgrade):
        raise Invalid(f"the database needs an upgrade ({component} to version {len(steps)}): run serve.py --migrate first")
    return todo
