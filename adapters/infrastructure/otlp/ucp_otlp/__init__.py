"""OTLP/HTTP trace exporter (OpenTelemetry protocol, JSON encoding) implementing the SpanExporter contract.

POSTs `ExportTraceServiceRequest` JSON to `<endpoint>/v1/traces` (an OpenTelemetry Collector, or any backend that
speaks OTLP/HTTP). Trace and span ids are hex strings and times are decimal strings of nanoseconds, as the OTLP JSON
mapping requires. Standard library only.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from ucp_contracts import SpanExporter, Unavailable

KIND = {"INTERNAL": 1, "SERVER": 2, "CLIENT": 3, "PRODUCER": 4, "CONSUMER": 5}
STATUS = {"UNSET": 0, "OK": 1, "ERROR": 2}


def _value(v):
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int):
        return {"intValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    return {"stringValue": str(v)}


def _attrs(d: dict) -> list:
    return [{"key": k, "value": _value(v)} for k, v in sorted(d.items()) if v is not None]


def to_otlp(spans: list[dict], resource: dict) -> dict:
    out = []
    for s in spans:
        o = {"traceId": s["trace_id"], "spanId": s["span_id"], "name": s["name"], "kind": KIND.get(s["kind"], 1),
             "startTimeUnixNano": str(s["start_ns"]), "endTimeUnixNano": str(s["end_ns"]), "attributes": _attrs(s["attributes"]),
             "status": {"code": STATUS.get(s["status"], 0)},
             "events": [{"name": e["name"], "timeUnixNano": str(e["time_ns"]), "attributes": _attrs(e.get("attributes", {}))}
                        for e in s.get("events", [])]}
        if s.get("parent_span_id"):
            o["parentSpanId"] = s["parent_span_id"]
        out.append(o)
    return {"resourceSpans": [{"resource": {"attributes": _attrs(resource)},
                               "scopeSpans": [{"scope": {"name": "ucp-trust"}, "spans": out}]}]}


class OtlpHttpExporter(SpanExporter):
    def __init__(self, endpoint: str, service_name: str = "ucp-trust", headers: dict | None = None, timeout: float = 5.0,
                 resource: dict | None = None):
        self.url = endpoint.rstrip("/") + "/v1/traces"
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.timeout = timeout
        self.resource = {"service.name": service_name, **(resource or {})}

    def export(self, spans):
        body = json.dumps(to_otlp(spans, self.resource)).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                r.read()
        except (urllib.error.URLError, OSError) as e:
            raise Unavailable(f"OTLP export to {self.url}: {e}") from None
