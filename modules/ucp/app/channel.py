"""The mail and monitoring services the platform operator configured on screen, or those from the environment while there is none."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ucp_contracts import ContractError, MessageChannel, SecurityEventSink, Unavailable
from ucp_memory.integrations import NoMessageChannel

from ..core.errors import InvalidRequest


def smtp(values: dict):
    from ucp_smtp import SmtpMessageChannel
    names = {"host": "HOST", "port": "PORT", "security": "SECURITY", "from": "FROM", "username": "USERNAME", "password": "PASSWORD"}
    return SmtpMessageChannel.from_env({f"UCP_SMTP_{v}": values.get(k, "") for k, v in names.items()})


def check_email(_definition, values: dict) -> None:
    try:
        smtp(values)
    except ContractError as e:
        raise InvalidRequest(str(e)) from None


class ConfiguredChannel(MessageChannel):
    def __init__(self, settings, fallback):
        self.settings, self.fallback = settings, fallback
        self._built = (None, None)                    # (values, channel)
        settings.checks["EMAIL"], settings.hosts["EMAIL"] = check_email, lambda _d, v: [v.get("host", "").lower(), v.get("port", "")]

    def current(self):
        on = self.settings.active("EMAIL")
        if on is None:
            return self.fallback
        if self._built[0] != on[1]:
            self._built = (on[1], smtp(on[1]))
        return self._built[1]

    @property
    def ready(self) -> bool:
        return not isinstance(self.current(), NoMessageChannel)

    def send(self, ctx, channel, address, subject, body):
        try:
            to = self.current()
        except InvalidRequest as e:
            raise Unavailable(str(e)) from None
        return to.send(ctx, channel, address, subject, body)


SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def sink(values: dict):
    from ucp_siem import HttpSecurityEventSink
    return HttpSecurityEventSink(values["endpoint"], headers={"Authorization": values["token"]} if values.get("token") else None)


def check_monitoring(_definition, values: dict) -> None:
    if not re.match(r"^https://[^\s/?#]+[^\s?#]*$", values.get("endpoint", "")) and not values.get("endpoint", "").startswith("http://127.0.0.1:"):
        raise InvalidRequest("the monitoring address must start with https://")
    if values.get("min_severity") not in SEVERITIES:
        raise InvalidRequest(f"severity must be one of {SEVERITIES}")


class ConfiguredSink(SecurityEventSink):
    def __init__(self, settings, fallback):
        self.settings, self.fallback = settings, fallback
        settings.checks["MONITORING"], settings.hosts["MONITORING"] = check_monitoring, lambda _d, v: [urlsplit(v.get("endpoint", "")).netloc.lower()]

    def export(self, ctx, events: list[dict]) -> int:
        on = self.settings.active("MONITORING")
        if on is None:
            return self.fallback.export(ctx, events)
        low = SEVERITIES.index(on[1]["min_severity"])
        wanted = [e for e in events if SEVERITIES.index(e["severity"]) >= low]
        if wanted and sink(on[1]).export(ctx, wanted) < len(wanted):
            raise Unavailable("the monitoring service accepted only part of the events")
        return len(events)


def storage(values: dict, allow_loopback: bool = False):
    from ucp_s3 import S3BackupStorage
    return S3BackupStorage(*(values.get(k, "") for k in ("endpoint", "region", "bucket", "access_key", "secret_key", "folder")), allow_loopback=allow_loopback)


def storage_from_env(env) -> dict | None:
    """For a server without a database to read the settings from: restoring after a disaster."""
    names = ("endpoint", "region", "bucket", "folder", "access_key", "secret_key")
    return {k: env.get(f"UCP_OFFSITE_{k.upper()}", "") for k in names} if env.get("UCP_OFFSITE_ENDPOINT") else None


def test_storage(values: dict, allow_loopback: bool) -> dict:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        there, back = os.path.join(d, "a"), os.path.join(d, "b")
        with open(there, "wb") as f:
            f.write(b"This file shows that off-site backups can be stored and read. It can be deleted.")
        try:
            s = storage(values, allow_loopback)
            s.put("connection-test.txt", there)
            s.get("connection-test.txt", back)
            s.names()
            with open(back, "rb") as f, open(there, "rb") as g:
                same = f.read() == g.read()
            return {"ok": same, "message": "A file was stored, read back and listed." if same else "The storage returned something else than was stored."}
        except ContractError as e:
            return {"ok": False, "message": str(e)}
