"""Abstract infrastructure contracts (architecture §25) as executable interfaces.

Providers implement these classes; conformance suites in conformance/infrastructure test any
implementation through these interfaces only. No product is assumed.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field


# ---- shared ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Ctx:
    tenant: str
    sovereign: str = "eu"


class ContractError(Exception):
    code = "ERROR"


class NotFound(ContractError):
    code = "NOT_FOUND"


class Conflict(ContractError):
    code = "CONFLICT"


class Permission(ContractError):
    code = "PERMISSION"


class Invalid(ContractError):
    code = "INVALID"


class QuotaExceeded(ContractError):
    code = "QUOTA"


class Unavailable(ContractError):
    """A downstream system (relay, gateway, vendor) could not be reached; the caller may retry."""
    code = "UNAVAILABLE"


class SimulatedCrash(Exception):
    """Raised by a provider's fault-injection hook to simulate a process crash."""


def has_nul(*values) -> bool:
    """NUL is never valid in keys or document strings (PostgreSQL text cannot hold it; providers agree, CT-AGG-07)."""
    import json as _json
    return any("\x00" in v if isinstance(v, str) else "\\u0000" in _json.dumps(v) for v in values)


# ---- §25.1.1 Aggregate Store -----------------------------------------------------------
class AggregateStore(abc.ABC):
    @abc.abstractmethod
    def load(self, ctx: Ctx, kind: str, uid: str) -> tuple[dict, int]: ...

    @abc.abstractmethod
    def load_as_of(self, ctx: Ctx, kind: str, uid: str, tx_time_ns: int) -> dict: ...

    @abc.abstractmethod
    def save(self, ctx: Ctx, kind: str, uid: str, expected_version: int, document: dict, outbox: list[dict]) -> int:
        """expected_version 0 creates. Document and outbox entries are written atomically."""

    @abc.abstractmethod
    def delete(self, ctx: Ctx, kind: str, uid: str, expected_version: int, mode: str = "TOMBSTONE") -> None: ...

    @abc.abstractmethod
    def query(self, ctx: Ctx, kind: str, field_name: str, value) -> list[str]:
        """UIDs of live documents whose top-level field equals value (JSON equality: true ≠ 1, 1 = 1.0), sorted. Providers
        index scalar fields; this is on the hot path of every decision (CT-AGG-06)."""

    @abc.abstractmethod
    def read_outbox(self, ctx: Ctx) -> list[dict]: ...

    @abc.abstractmethod
    def ack_outbox(self, ctx: Ctx, entry_ids: list[str]) -> None: ...

    def prune_versions(self, ctx: Ctx, before_ns: int, limit: int = 5000) -> int:
        """Removes up to `limit` superseded versions that no load_as_of at or after `before_ns` could return. Optional."""
        return 0

    def purge(self, ctx: Ctx, kind: str | None, before_ns: int, limit: int = 5000) -> int:
        """Removes up to `limit` documents of a kind last written before `before_ns`, with their history and without a
        tombstone; with kind None, documents of any kind that were deleted before then. Optional."""
        return 0

    @abc.abstractmethod
    def placement(self, ctx: Ctx) -> str:
        """Reports the storage location used for this tenant and sovereign domain."""

    # test hook: raise SimulatedCrash at a named point during the next save
    def inject_fault(self, point: str | None) -> None:
        raise NotImplementedError


# ---- §25.1.2 Ledger Store --------------------------------------------------------------
GENESIS = b"\x00" * 32


@dataclass
class LedgerRecord:
    position: int
    data: bytes
    prev_hash: bytes
    record_hash: bytes


class LedgerStore(abc.ABC):
    @abc.abstractmethod
    def append(self, ctx: Ctx, segment: str, data: bytes, expected_prev_hash: bytes | None) -> tuple[int, bytes]:
        """Compare-and-append: Conflict unless the head is `expected_prev_hash`. With None the record goes after whatever the
        head is at that moment, atomically, so concurrent writers queue instead of failing."""

    @abc.abstractmethod
    def read(self, ctx: Ctx, segment: str, from_position: int = 0, limit: int = 1000) -> list[LedgerRecord]: ...

    # A search index over a segment: opaque terms of up to 64 characters -> positions. It covers every position below
    # `indexed_to` and is filled afterwards, so appending stays as fast as it is and a release that knows nothing of the index
    # can write to the same ledger. It is derived data: never proof of anything, and rebuilt from the records at any time.
    @abc.abstractmethod
    def indexed_to(self, ctx: Ctx, segment: str) -> int:
        """The first position the index does not cover (0 for none)."""

    @abc.abstractmethod
    def index(self, ctx: Ctx, segment: str, from_position: int, to_position: int, entries: list[tuple[str, int]]) -> bool:
        """Adds the terms of the positions from_position <= p < to_position and moves `indexed_to` there, atomically. False, and
        nothing is changed, unless the index ends at from_position: of several indexers one wins."""

    @abc.abstractmethod
    def find(self, ctx: Ctx, segment: str, term: str, before: int | None = None, limit: int = 1000) -> list[int]:
        """Positions with the term, highest first, below `before`."""

    @abc.abstractmethod
    def read_at(self, ctx: Ctx, segment: str, positions: list[int]) -> list[LedgerRecord]:
        """The records at these positions, in ascending order."""

    @abc.abstractmethod
    def head(self, ctx: Ctx, segment: str) -> tuple[int, bytes]:
        """(last position or -1, head hash or GENESIS)."""

    @abc.abstractmethod
    def seal(self, ctx: Ctx, segment: str, up_to_position: int, seal_bytes: bytes) -> str: ...

    @abc.abstractmethod
    def retention_lock(self, ctx: Ctx, segment: str, until_ns: int) -> None: ...

    @abc.abstractmethod
    def delete_segment(self, ctx: Ctx, segment: str, now_ns: int) -> None:
        """Must raise Permission while a retention lock is in force."""

    @abc.abstractmethod
    def put_payload(self, ctx: Ctx, data: bytes) -> str: ...

    @abc.abstractmethod
    def get_payload(self, ctx: Ctx, ref: str) -> bytes | None: ...

    @abc.abstractmethod
    def shred_payload(self, ctx: Ctx, ref: str) -> None: ...

    def inject_fault(self, point: str | None) -> None:
        raise NotImplementedError

    def _tamper(self, ctx: Ctx, segment: str, position: int, data: bytes) -> None:
        """Test hook simulating an attacker with storage access (bypasses the contract)."""
        raise NotImplementedError


class BackupStorage(abc.ABC):
    """Where off-site copies of backups go. No delete on purpose: the credentials should not have that right."""
    @abc.abstractmethod
    def put(self, name: str, path: str) -> None:
        """Stores a local file; returns only when the whole of it is stored."""

    @abc.abstractmethod
    def get(self, name: str, path: str) -> None: ...

    @abc.abstractmethod
    def size(self, name: str) -> int | None:
        """None when there is no such file."""

    @abc.abstractmethod
    def names(self, prefix: str = "") -> list[str]: ...


# ---- §25.3.1 Event Stream --------------------------------------------------------------
@dataclass
class StreamRecord:
    partition: int
    offset: int
    key: str
    event_id: str
    payload: bytes


class EventStream(abc.ABC):
    @abc.abstractmethod
    def create_stream(self, ctx: Ctx, stream: str, partitions: int, priority_lane: bool = False, capacity: int | None = None) -> None: ...

    @abc.abstractmethod
    def publish(self, ctx: Ctx, stream: str, key: str, event_id: str, payload: bytes) -> tuple[int, int]:
        """Returns (partition, offset). Idempotent by event_id. Raises QuotaExceeded when the lane is full."""

    @abc.abstractmethod
    def poll(self, ctx: Ctx, stream: str, group: str, max_records: int = 100) -> list[StreamRecord]: ...

    @abc.abstractmethod
    def ack(self, ctx: Ctx, stream: str, group: str, partition: int, offset: int) -> None: ...

    @abc.abstractmethod
    def restart_consumer(self, ctx: Ctx, stream: str, group: str) -> None:
        """Simulates a consumer crash: un-acknowledged records must be redelivered."""

    @abc.abstractmethod
    def failover(self, ctx: Ctx, stream: str) -> None:
        """Simulates loss of the primary replica; acknowledged publishes must survive."""

    def trim(self, ctx: Ctx, stream: str, keep: int) -> int:
        """Removes the oldest records of each partition beyond the newest `keep` (at least 1), whether or not every group has
        read them. Offsets do not change. Republishing a trimmed event_id may append it again. Optional."""
        return 0


# ---- §25.4 Search Index ----------------------------------------------------------------
class SearchIndex(abc.ABC):
    @abc.abstractmethod
    def index(self, ctx: Ctx, collection: str, doc_id: str, fields: dict, classification: str, purposes: set[str]) -> None: ...

    @abc.abstractmethod
    def delete(self, ctx: Ctx, collection: str, doc_id: str) -> None: ...

    @abc.abstractmethod
    def search(self, ctx: Ctx, collection: str, text: str, purpose: str, limit: int | None = None) -> list[str]:
        """Doc ids (sorted) whose tokens prefix-match every query term after normalization (ucp_kernel.text), restricted
        to documents allowing `purpose`; at most `limit`. Indexed: cost grows with matches, not with the collection."""


# ---- §25.5 Graph Store -----------------------------------------------------------------
@dataclass
class Edge:
    edge_id: str
    edge_type: str
    src: str
    dst: str
    valid_from: int | None = None
    valid_until: int | None = None
    verified: bool = True


class GraphStore(abc.ABC):
    @abc.abstractmethod
    def upsert_edge(self, ctx: Ctx, edge: Edge) -> int:
        """Returns a consistency token."""

    @abc.abstractmethod
    def remove_edge(self, ctx: Ctx, edge_id: str) -> int: ...

    @abc.abstractmethod
    def check(self, ctx: Ctx, src: str, edge_types: set[str], dst: str, max_depth: int,
              as_of: int | None = None, token: int | None = None) -> tuple[bool | None, int]:
        """(True/False, or None when a bound is exceeded; token observed)."""


# ---- §25.6 Workflow Engine ------------------------------------------------------------
class ActivityRetryable(Exception):
    """Raised by an activity for a transient failure; the engine retries."""


class ActivityFatal(Exception):
    """Raised by an activity for a permanent failure; the engine runs compensations."""


class WorkflowEngine(abc.ABC):
    @abc.abstractmethod
    def register(self, definition: dict) -> None: ...

    @abc.abstractmethod
    def start(self, ctx: Ctx, definition_id: str, instance_id: str, input: dict) -> str: ...

    @abc.abstractmethod
    def tick(self, now_ns: int) -> None:
        """Advances every instance until it waits on a timer, a signal, or completes."""

    @abc.abstractmethod
    def signal(self, instance_id: str, name: str, payload: dict) -> None: ...

    @abc.abstractmethod
    def cancel(self, instance_id: str, reason: str) -> None: ...

    @abc.abstractmethod
    def query(self, instance_id: str) -> dict:
        """{state, definition_version, history: [...], compensated: [...]}"""


# ---- §25.7.1 Key Manager ------------------------------------------------------------------
class KeyManager(abc.ABC):
    def prune_audit(self, before_ns: int) -> int:
        """Removes entries of the key-use log written before `before_ns`. Optional."""
        return 0

    AEAD_PREFERENCE = ("CHACHA20-POLY1305", "AES-256-GCM")

    @abc.abstractmethod
    def algorithms(self) -> dict[str, list[str]]:
        """Approved algorithms this provider implements, with their purposes. Callers choose from these
        (for example the first AEAD in AEAD_PREFERENCE) instead of assuming any one algorithm."""

    def preferred_aead(self) -> str:
        algs = self.algorithms()
        return next(a for a in self.AEAD_PREFERENCE if a in algs)

    @abc.abstractmethod
    def generate(self, ctx: Ctx, algorithm: str, purpose: set[str], protection: str, key_domain: str, exportable: bool = False) -> str: ...

    @abc.abstractmethod
    def get_public(self, ctx: Ctx, key_ref: str) -> bytes: ...

    @abc.abstractmethod
    def export(self, ctx: Ctx, key_ref: str) -> bytes: ...

    @abc.abstractmethod
    def sign(self, ctx: Ctx, key_ref: str, data: bytes) -> bytes: ...

    @abc.abstractmethod
    def verify(self, ctx: Ctx, algorithm: str, public_key: bytes, data: bytes, signature: bytes) -> bool: ...

    @abc.abstractmethod
    def encrypt(self, ctx: Ctx, key_ref: str, plaintext: bytes, aad: bytes = b"") -> bytes: ...

    @abc.abstractmethod
    def decrypt(self, ctx: Ctx, key_ref: str, ciphertext: bytes, aad: bytes = b"") -> bytes: ...

    @abc.abstractmethod
    def rotate(self, ctx: Ctx, key_ref: str) -> str: ...

    @abc.abstractmethod
    def set_state(self, ctx: Ctx, key_ref: str, state: str) -> None: ...

    @abc.abstractmethod
    def threshold_sign(self, ctx: Ctx, key_refs: list[str], k: int, data: bytes) -> list[tuple[bytes, bytes]]:
        """Signs with k of the given keys; returns [(public_key, signature)]."""

    @abc.abstractmethod
    def audit_log(self, ctx: Ctx) -> list[dict]: ...


# ---- §25.2 Compute Runtime -------------------------------------------------------------------
class ComputeRuntime(abc.ABC):
    @abc.abstractmethod
    def deploy(self, ctx: Ctx, spec: dict) -> str:
        """spec: {artifact: bytes, signature: bytes, signer: str, placement: str}. Rejects unsigned or untrusted artifacts."""

    @abc.abstractmethod
    def placement(self, deployment_ref: str) -> str: ...

    @abc.abstractmethod
    def attest(self, deployment_ref: str, nonce: bytes) -> dict:
        """{evidence: bytes, signature: bytes} signed by the runtime attestation key."""

    @abc.abstractmethod
    def attestation_public_key(self) -> bytes: ...

    @abc.abstractmethod
    def identity(self, deployment_ref: str, now_ns: int) -> dict:
        """Short-lived workload credential {subject, not_after_ns}."""


# ---- Integration adapters (anti-corruption layer, §05.2, §24.4): external services behind contracts ----------
class MessageChannel(abc.ABC):
    """Delivers a rendered message (email, SMS, push) to an address. Returns a provider message id."""

    @abc.abstractmethod
    def send(self, ctx: Ctx, channel: str, address: str, subject: str, body: str) -> str: ...


class IdentityVerificationProvider(abc.ABC):
    """Document and biometric verification vendor (Proofing Method Registry adapter)."""

    @abc.abstractmethod
    def verify_document(self, ctx: Ctx, document: dict, as_of: str) -> dict:
        """{checks: [{name, result: PASS|FAIL}], confidence: 0..1, attributes: {...}}; as_of is YYYY-MM-DD."""

    @abc.abstractmethod
    def verify_liveness(self, ctx: Ctx, capture: dict, document_attributes: dict) -> dict:
        """{checks: [...], confidence: 0..1}"""


class ScreeningListProvider(abc.ABC):
    """Sanctions, PEP and adverse-media list search (Screening Provider adapter)."""

    @abc.abstractmethod
    def lists(self) -> list[dict]:
        """[{list, version}] currently loaded."""

    @abc.abstractmethod
    def search(self, ctx: Ctx, name: str, birth_date: str | None = None) -> list[dict]:
        """[{hit_ref, list, list_type, name, match_score: 0..1}]"""


class ProvisioningConnector(abc.ABC):
    """Pushes accounts and group memberships to a downstream application (SCIM 2.0 or another protocol).

    Accounts are neutral dicts: {external_id, user_name, display_name?, given_name?, family_name?, email?,
    employee_number?, department?, title?, active}. Results carry the remote {id, etag}. Errors: NotFound (404),
    Conflict (409/412: uniqueness or a stale etag), Invalid (400), Permission (401/403), Unavailable (5xx, 429,
    timeouts: retry later)."""

    @abc.abstractmethod
    def create_account(self, ctx: Ctx, account: dict) -> dict: ...

    @abc.abstractmethod
    def get_account(self, ctx: Ctx, remote_id: str) -> dict: ...

    @abc.abstractmethod
    def find_account(self, ctx: Ctx, external_id: str) -> dict | None: ...

    @abc.abstractmethod
    def update_account(self, ctx: Ctx, remote_id: str, changes: dict, etag: str | None = None) -> dict:
        """Partial update: only the attributes in `changes` (None removes an attribute)."""

    @abc.abstractmethod
    def delete_account(self, ctx: Ctx, remote_id: str) -> None: ...

    @abc.abstractmethod
    def list_accounts(self, ctx: Ctx) -> list[dict]: ...

    @abc.abstractmethod
    def ensure_group(self, ctx: Ctx, name: str) -> str:
        """Remote id of the group with this display name, created if missing."""

    @abc.abstractmethod
    def set_membership(self, ctx: Ctx, group_id: str, remote_id: str, member: bool) -> None: ...

    @abc.abstractmethod
    def group_members(self, ctx: Ctx, group_id: str) -> list[str]: ...


class SpanExporter(abc.ABC):
    """Receives finished trace spans in batches (OTLP collector, vendor agent, or memory in tests).

    Span: {trace_id (32 hex), span_id (16 hex), parent_span_id, name, kind: SERVER|CLIENT|INTERNAL, start_ns, end_ns,
    attributes: {}, status: OK|ERROR, events: [{name, time_ns, attributes}]}. Raises Unavailable when the backend is
    unreachable; the caller drops the batch rather than block requests."""

    @abc.abstractmethod
    def export(self, spans: list[dict]) -> None: ...


class RateLimiter(abc.ABC):
    """Token buckets shared by every process that serves a deployment (§19.6 abuse protection).

    A bucket holds at most `burst` tokens and refills at `rate` tokens per second. `take` removes `cost` tokens if
    they are there. The caller supplies the time (one clock for the whole deployment, testable); a take is atomic
    even under concurrency. Returns (allowed, retry_after_seconds), where retry_after is 0 when allowed and otherwise
    the time until `cost` tokens will be available."""

    @abc.abstractmethod
    def take(self, key: str, rate: float, burst: float, now_ns: int, cost: float = 1.0) -> tuple[bool, float]: ...

    @abc.abstractmethod
    def available(self, key: str, rate: float, burst: float, now_ns: int) -> float:
        """Tokens in the bucket now, without taking any (refuse before doing work that a failure would be charged for)."""


class ModelServingPort(abc.ABC):
    """Registered ML model inference (architecture §24.4.1 Model Serving Port).

    The risk engine's model ensemble calls this; the reference rule estimator stays the primary scorer, so a model
    that is unreachable or wrong degrades gracefully instead of changing outcomes on its own. `infer` is
    deterministic for a given (model_ref, features) pair so a recorded decision can be replayed (§13.11 P-17);
    the model version is returned and stored in evidence. Raises Unavailable when the model server is unreachable;
    the caller drops the score rather than fail the request."""

    @abc.abstractmethod
    def infer(self, ctx: Ctx, model_ref: str, features: dict) -> dict:
        """{score: 0..1, model_version, contributions: {name: 0..1}?}; raises NotFound if the model is not registered."""

    @abc.abstractmethod
    def models(self, ctx: Ctx) -> list[dict]:
        """[{ref, version, purpose, state}] served by this port."""


class SecurityEventSink(abc.ABC):
    """Exports security-relevant events to a SIEM or security analytics backend (architecture §19.7, §28.0.3).

    Events are neutral dicts: {event_id, occurred_at, tenant, severity, category, action, actor, outcome,
    source, details}. The sink must not fail the request that produced the event: it raises Unavailable on a
    backend outage and the exporter retries the batch later. Secrets and personal data never leave the platform
    through this contract; the exporter scrubs them before handing an event over (§28.4)."""

    @abc.abstractmethod
    def export(self, ctx: Ctx, events: list[dict]) -> int:
        """Number of events accepted. Raises Unavailable when the backend is unreachable."""
