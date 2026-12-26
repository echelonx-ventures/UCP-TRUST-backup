"""SIEM export adapter (SecurityEventSink): posts security events to a SIEM or security analytics backend over HTTP.

Sends a JSON array of events to `<endpoint>/v1/security-events`. The endpoint is an anti-corruption layer (§05.2):
a collector, a SIEM's HTTP intake, or a vendor agent. Any transport failure becomes `Unavailable`, so the exporter
keeps the batch and retries it on the next flush instead of dropping it or failing a request. Standard library only.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from ucp_contracts import Invalid, SecurityEventSink, Unavailable


class HttpSecurityEventSink(SecurityEventSink):
    def __init__(self, endpoint: str, timeout: float = 5.0, headers: dict | None = None, batch_key: str | None = None):
        if not endpoint.startswith(("http://", "https://")):
            raise Invalid("the SIEM endpoint must be http(s)://…")
        self.endpoint = endpoint.rstrip("/")
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.batch_key = batch_key      # when set, events are grouped under this key in the payload

    def export(self, ctx, events: list[dict]) -> int:
        if not events:
            return 0
        url = f"{self.endpoint}/v1/security-events"
        body = {self.batch_key or "events": events, "tenant": ctx.tenant, "sovereign": ctx.sovereign}
        req = urllib.request.Request(url, data=json.dumps(body, default=str).encode(), method="POST", headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                payload = r.read()
        except urllib.error.HTTPError as e:
            if e.code in (400, 422):
                raise Invalid(f"the SIEM rejected the batch ({e.code})") from None
            raise Unavailable(f"the SIEM returned {e.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Unavailable(f"the SIEM is unreachable: {e}") from None
        try:
            return int(json.loads(payload).get("accepted", len(events)))
        except (ValueError, AttributeError):
            return len(events)
