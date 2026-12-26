"""Telemetry (architecture §26.4, §27): metrics in Prometheus text format, W3C Trace Context, spans.

- Metrics: counters, gauges (set or computed on scrape) and histograms with fixed buckets, rendered in the
  Prometheus exposition format 0.0.4. Label values are bounded by the caller (route templates, outcomes), never
  identifiers or tokens.
- Tracing: `traceparent` (W3C Trace Context) is parsed from the request, or a trace is started; spans nest through a
  context variable, so a Call created during a request takes the trace id as its correlation id, which links events
  and evidence to the trace. Sampling is parent-based with a ratio for new traces. Finished sampled spans go to a
  batch processor that hands them to a SpanExporter (OTLP/HTTP adapter, or memory in tests). Export failures are
  counted and dropped; they never fail a request.
"""
from __future__ import annotations

import contextlib
import contextvars
import os
import random
import re
import threading
import time

TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_current: contextvars.ContextVar = contextvars.ContextVar("ucp_span", default=None)
DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(names, values) -> str:
    if not names:
        return ""
    return "{" + ",".join(f'{n}="{_esc(v)}"' for n, v in zip(names, values)) + "}"


class _Metric:
    def __init__(self, kind, name, help_, labels):
        if not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", name):
            raise ValueError(f"bad metric name {name}")
        self.kind, self.name, self.help, self.labelnames = kind, name, help_, tuple(labels)
        self._lock = threading.Lock()
        self._values: dict = {}

    def _key(self, labels: dict) -> tuple:
        if set(labels) != set(self.labelnames):
            raise ValueError(f"{self.name} needs labels {self.labelnames}")
        return tuple(str(labels[n]) for n in self.labelnames)


class Counter(_Metric):
    def inc(self, amount: float = 1.0, **labels) -> None:
        if amount < 0:
            raise ValueError("counters only go up")
        k = self._key(labels)
        with self._lock:
            self._values[k] = self._values.get(k, 0.0) + amount

    def value(self, **labels) -> float:
        return self._values.get(self._key(labels), 0.0)

    def render(self) -> list[str]:
        with self._lock:
            return [f"{self.name}{_labels(self.labelnames, k)} {_num(v)}" for k, v in sorted(self._values.items())]


class Gauge(_Metric):
    def __init__(self, *a, fn=None):
        super().__init__(*a)
        self.fn = fn

    def set(self, value: float, **labels) -> None:
        with self._lock:
            self._values[self._key(labels)] = float(value)

    def render(self) -> list[str]:
        if self.fn is not None:
            try:
                return [f"{self.name} {_num(float(self.fn()))}"]
            except Exception:  # noqa: BLE001 — a failing probe must not break the scrape
                return []
        with self._lock:
            return [f"{self.name}{_labels(self.labelnames, k)} {_num(v)}" for k, v in sorted(self._values.items())]


class Histogram(_Metric):
    def __init__(self, *a, buckets=DEFAULT_BUCKETS):
        super().__init__(*a)
        self.buckets = tuple(sorted(buckets))

    def observe(self, value: float, **labels) -> None:
        k = self._key(labels)
        with self._lock:
            counts, total, n = self._values.get(k, ([0] * len(self.buckets), 0.0, 0))
            counts = [c + (1 if value <= b else 0) for c, b in zip(counts, self.buckets)]
            self._values[k] = (counts, total + value, n + 1)

    def count(self, **labels) -> int:
        return self._values.get(self._key(labels), ([], 0.0, 0))[2]

    def render(self) -> list[str]:
        out = []
        with self._lock:
            for k, (counts, total, n) in sorted(self._values.items()):
                for b, c in zip(self.buckets, counts):
                    out.append(f"{self.name}_bucket{_labels((*self.labelnames, 'le'), (*k, _num(b)))} {c}")
                out.append(f"{self.name}_bucket{_labels((*self.labelnames, 'le'), (*k, '+Inf'))} {n}")
                out.append(f"{self.name}_sum{_labels(self.labelnames, k)} {_num(total)}")
                out.append(f"{self.name}_count{_labels(self.labelnames, k)} {n}")
        return out


def _num(v: float) -> str:
    return str(int(v)) if float(v).is_integer() else repr(float(v))


class Metrics:
    def __init__(self):
        self._metrics: dict[str, _Metric] = {}
        self._lock = threading.Lock()

    def _get(self, cls, name, help_, labels, **kw):
        with self._lock:
            m = self._metrics.get(name)
            if m is None:
                m = self._metrics[name] = cls(cls.__name__.lower(), name, help_, labels, **kw)
            elif not isinstance(m, cls):
                raise ValueError(f"{name} is already a {m.kind}")
            return m

    def counter(self, name, help_, labels=()) -> Counter:
        return self._get(Counter, name, help_, labels)

    def gauge(self, name, help_, labels=(), fn=None) -> Gauge:
        return self._get(Gauge, name, help_, labels, fn=fn)

    def histogram(self, name, help_, labels=(), buckets=DEFAULT_BUCKETS) -> Histogram:
        return self._get(Histogram, name, help_, labels, buckets=buckets)

    def render(self) -> str:
        lines = []
        for name in sorted(self._metrics):
            m = self._metrics[name]
            lines += [f"# HELP {name} {m.help}", f"# TYPE {name} {m.kind}", *m.render()]
        return "\n".join(lines) + "\n"


# ---- tracing ----------------------------------------------------------------------------------------------------------
class Span:
    __slots__ = ("trace_id", "span_id", "parent_id", "name", "kind", "start_ns", "end_ns", "attributes", "status", "sampled", "events")

    def __init__(self, trace_id, span_id, parent_id, name, kind, sampled, attributes):
        self.trace_id, self.span_id, self.parent_id, self.name, self.kind = trace_id, span_id, parent_id, name, kind
        self.sampled, self.attributes = sampled, dict(attributes or {})
        self.start_ns, self.end_ns, self.status, self.events = time.time_ns(), None, "UNSET", []

    def set(self, key: str, value) -> None:
        self.attributes[key] = value

    def error(self, message: str) -> None:
        self.status = "ERROR"
        self.events.append({"name": "exception", "time_ns": time.time_ns(), "attributes": {"exception.message": message[:200]}})

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{'01' if self.sampled else '00'}"

    def to_dict(self) -> dict:
        return {"trace_id": self.trace_id, "span_id": self.span_id, "parent_span_id": self.parent_id, "name": self.name, "kind": self.kind,
                "start_ns": self.start_ns, "end_ns": self.end_ns, "attributes": self.attributes, "status": self.status, "events": self.events}


def parse_traceparent(value: str | None) -> tuple[str, str, bool] | None:
    m = TRACEPARENT.match((value or "").strip().lower())
    if not m or m.group(1) == "0" * 32 or m.group(2) == "0" * 16:
        return None
    return m.group(1), m.group(2), bool(int(m.group(3), 16) & 1)


def current_span() -> Span | None:
    return _current.get()


def current_trace_id() -> str | None:
    s = _current.get()
    return s.trace_id if s else None


class Tracer:
    def __init__(self, exporter=None, sample_ratio: float | None = None, batch_size: int = 256, max_queue: int = 4096,
                 metrics: Metrics | None = None, interval_s: float = 5.0):
        self.exporter = exporter
        self.ratio = float(os.environ.get("UCP_TRACE_SAMPLE_RATIO", "1.0")) if sample_ratio is None else sample_ratio
        self.batch_size, self.max_queue, self.interval = batch_size, max_queue, interval_s
        self._queue: list[dict] = []
        self._lock = threading.Lock()
        self._thread = None
        m = metrics or Metrics()
        self.m_exported = m.counter("ucp_trace_spans_exported_total", "Spans handed to the exporter")
        self.m_dropped = m.counter("ucp_trace_spans_dropped_total", "Spans dropped (queue full or export failure)", ("reason",))

    @contextlib.contextmanager
    def span(self, name: str, kind: str = "INTERNAL", attributes: dict | None = None, traceparent: str | None = None):
        parent = _current.get()
        remote = parse_traceparent(traceparent) if traceparent else None
        if parent is not None:
            trace_id, parent_id, sampled = parent.trace_id, parent.span_id, parent.sampled
        elif remote is not None:
            trace_id, parent_id, sampled = remote
        else:
            trace_id, parent_id, sampled = os.urandom(16).hex(), None, random.random() < self.ratio
        s = Span(trace_id, os.urandom(8).hex(), parent_id, name, kind, sampled, attributes)
        token = _current.set(s)
        try:
            yield s
        except BaseException as e:
            s.error(f"{type(e).__name__}")
            raise
        finally:
            _current.reset(token)
            s.end_ns = time.time_ns()
            if s.status == "UNSET":
                s.status = "OK"
            if s.sampled and self.exporter is not None:
                self._enqueue(s.to_dict())

    def _enqueue(self, d: dict) -> None:
        with self._lock:
            if len(self._queue) >= self.max_queue:
                self.m_dropped.inc(reason="queue_full")
                return
            self._queue.append(d)
            full = len(self._queue) >= self.batch_size
        if full:
            self.flush()
        elif self._thread is None and self.interval > 0:
            self._thread = threading.Thread(target=self._loop, daemon=True, name="ucp-span-export")
            self._thread.start()

    def _loop(self) -> None:
        while True:
            time.sleep(self.interval)
            self.flush()

    def flush(self) -> int:
        with self._lock:
            batch, self._queue = self._queue, []
        if not batch:
            return 0
        try:
            self.exporter.export(batch)
            self.m_exported.inc(len(batch))
        except Exception:  # noqa: BLE001 — telemetry never fails the work it observes
            self.m_dropped.inc(len(batch), reason="export_failed")
        return len(batch)
