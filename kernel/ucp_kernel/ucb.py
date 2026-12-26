"""UCP Canonical Binary (UCB) encoding and signed artifacts (architecture §17.14).

encode(value) -> bytes        decode(bytes) -> value   (decode rejects every non-canonical input)
sign_artifact(fields, secret) -> bytes                 verify_artifact(bytes, public_key, ...) -> Verdict
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from decimal import Decimal

from .crypto import ed25519

T_UINT, T_NEG, T_BYTES, T_TEXT, T_ARRAY, T_MAP, T_FALSE, T_TRUE, T_NULL, T_DEC, T_TS, T_ALG = range(1, 13)


class NonCanonical(ValueError):
    """Input is not the single canonical encoding of any value."""


@dataclass(frozen=True)
class Timestamp:
    ns: int


@dataclass(frozen=True)
class AlgBytes:
    """Digest, signature or public key tagged with an Algorithm Registry identifier."""
    alg: str
    data: bytes


# ---- primitives ----------------------------------------------------------------------
def _varuint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varuint must be non-negative")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _uint_body(n: int) -> bytes:
    if n < 0 or n >= 1 << 64:
        raise ValueError("integer out of range for UCB (0..2^64-1)")
    if n == 0:
        return b"\x00"
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([len(raw)]) + raw


def _text_body(s: str) -> bytes:
    if unicodedata.normalize("NFC", s) != s:
        raise ValueError("text must be NFC-normalized")
    b = s.encode("utf-8")
    return _varuint(len(b)) + b


def encode(v) -> bytes:
    if v is None:
        return bytes([T_NULL])
    if v is True:
        return bytes([T_TRUE])
    if v is False:
        return bytes([T_FALSE])
    if isinstance(v, int):
        return bytes([T_UINT]) + _uint_body(v) if v >= 0 else bytes([T_NEG]) + _uint_body(-1 - v)
    if isinstance(v, (bytes, bytearray)):
        return bytes([T_BYTES]) + _varuint(len(v)) + bytes(v)
    if isinstance(v, str):
        return bytes([T_TEXT]) + _text_body(v)
    if isinstance(v, (list, tuple)):
        return bytes([T_ARRAY]) + _varuint(len(v)) + b"".join(encode(x) for x in v)
    if isinstance(v, dict):
        keys = sorted(v)
        if any(not isinstance(k, int) or isinstance(k, bool) or k < 0 for k in keys):
            raise ValueError("map keys must be unsigned integers")
        return bytes([T_MAP]) + _varuint(len(keys)) + b"".join(_varuint(k) + encode(v[k]) for k in keys)
    if isinstance(v, Decimal):
        sign, digits, exp = v.normalize().as_tuple() if v != 0 else (0, (0,), 0)
        scale = max(0, -exp)
        if scale > 18:
            raise ValueError("decimal scale above 18")
        unscaled = int(v.scaleb(scale))
        return bytes([T_DEC, scale]) + encode(unscaled)
    if isinstance(v, Timestamp):
        return bytes([T_TS]) + _uint_body(v.ns)
    if isinstance(v, AlgBytes):
        return bytes([T_ALG]) + _text_body(v.alg) + _varuint(len(v.data)) + v.data
    raise TypeError(f"cannot encode {type(v).__name__}")


class _Reader:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def byte(self) -> int:
        if self.i >= len(self.b):
            raise NonCanonical("truncated input")
        x = self.b[self.i]
        self.i += 1
        return x

    def take(self, n) -> bytes:
        if n < 0 or self.i + n > len(self.b):
            raise NonCanonical("truncated input")
        x = self.b[self.i:self.i + n]
        self.i += n
        return x

    def varuint(self) -> int:
        n, shift, count = 0, 0, 0
        while True:
            x = self.byte()
            count += 1
            n |= (x & 0x7F) << shift
            if not x & 0x80:
                if count > 1 and x == 0:
                    raise NonCanonical("varuint has a redundant trailing group")
                return n
            shift += 7
            if count > 10:
                raise NonCanonical("varuint too long")

    def uint_body(self) -> int:
        ln = self.byte()
        if ln > 8:
            raise NonCanonical("integer length above 8 bytes")
        if ln == 0:
            return 0
        raw = self.take(ln)
        if raw[0] == 0:
            raise NonCanonical("integer has a leading zero byte")
        return int.from_bytes(raw, "big")

    def text_body(self) -> str:
        raw = self.take(self.varuint())
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError as ex:
            raise NonCanonical("invalid UTF-8") from ex
        if unicodedata.normalize("NFC", s) != s:
            raise NonCanonical("text is not NFC-normalized")
        return s

    def value(self, depth=0):
        if depth > 32:
            raise NonCanonical("nesting deeper than 32")
        t = self.byte()
        if t == T_UINT:
            return self.uint_body()
        if t == T_NEG:
            return -1 - self.uint_body()
        if t == T_BYTES:
            return self.take(self.varuint())
        if t == T_TEXT:
            return self.text_body()
        if t == T_ARRAY:
            return [self.value(depth + 1) for _ in range(self.varuint())]
        if t == T_MAP:
            out, last = {}, -1
            for _ in range(self.varuint()):
                k = self.varuint()
                if k <= last:
                    raise NonCanonical("map keys not strictly ascending")
                last = k
                out[k] = self.value(depth + 1)
            return out
        if t == T_FALSE:
            return False
        if t == T_TRUE:
            return True
        if t == T_NULL:
            return None
        if t == T_DEC:
            scale = self.byte()
            if scale > 18:
                raise NonCanonical("decimal scale above 18")
            unscaled = self.value(depth + 1)
            if not isinstance(unscaled, int) or isinstance(unscaled, bool):
                raise NonCanonical("decimal value must be an integer")
            if scale > 0 and unscaled % 10 == 0:
                raise NonCanonical("decimal has trailing zeros or a non-zero scale for zero")
            return Decimal(unscaled).scaleb(-scale)
        if t == T_TS:
            return Timestamp(self.uint_body())
        if t == T_ALG:
            alg = self.text_body()
            return AlgBytes(alg, self.take(self.varuint()))
        raise NonCanonical(f"unknown type byte 0x{t:02x}")


def decode(b: bytes):
    r = _Reader(bytes(b))
    v = r.value()
    if r.i != len(r.b):
        raise NonCanonical("trailing bytes after value")
    return v


# ---- artifacts ----------------------------------------------------------------------------
K = {"text": str, "uint": int, "bytes": bytes, "ts": Timestamp, "alg": AlgBytes, "map": dict, "array": list, "bool": bool}

# field -> (name, kind, required); kinds may end with "?" for nullable
LAYOUTS = {
    "EDGE_BUNDLE": {3: ("bundle_ref", "text"), 4: ("seq", "uint"), 5: ("scope", "text"), 6: ("issued_at", "ts"), 7: ("not_after", "ts"),
                    8: ("cpl_version", "text"), 9: ("compiled_rules", "bytes"), 10: ("attribute_snapshot", "map"),
                    11: ("obligation_support", "array"), 12: ("previous_digest", "alg")},
    "STATUS_DELTA": {3: ("list_ref", "text"), 4: ("from_seq", "uint"), 5: ("to_seq", "uint"), 6: ("changes", "array"), 7: ("issued_at", "ts")},
    "KEY_LIST_DELTA": {3: ("target_scope", "text"), 4: ("from_seq", "uint"), 5: ("to_seq", "uint"), 6: ("added", "array"), 7: ("removed", "array")},
    "DIGITAL_KEY": {3: ("key_id", "text"), 4: ("target_refs", "array"), 5: ("permissions", "array"), 6: ("constraints", "map"),
                    7: ("not_before", "ts"), 8: ("not_after", "ts"), 9: ("holder_public_key", "alg"), 10: ("parent_key_id", "text?"),
                    11: ("max_uses", "uint?")},
    "ACCESS_CHALLENGE": {3: ("nonce", "bytes"), 4: ("portal_ref", "text"), 5: ("lock_time", "ts"), 6: ("lock_seq", "uint")},
    "ACCESS_RESPONSE": {3: ("key_id", "text"), 4: ("challenge_digest", "alg"), 5: ("user_verified", "bool"), 6: ("digital_key", "bytes?")},
    "EVIDENCE_SEGMENT": {3: ("producer_ref", "text"), 4: ("prev_head", "alg"), 5: ("records", "array"), 6: ("head", "alg")},
    "TELEMETRY_BATCH": {3: ("device_ref", "text"), 4: ("records", "array"), 5: ("boot_counter", "uint")},
    "ATTESTATION_EVIDENCE": {3: ("attester_ref", "text"), 4: ("nonce", "bytes"), 5: ("evidence_format", "text"), 6: ("evidence", "bytes"), 7: ("claims", "map")},
    "KEY_REQUEST": {3: ("subject_ref", "text"), 4: ("public_key", "alg"), 5: ("profile", "text"), 6: ("attestation_ref", "text?")},
    "OTA_MANIFEST": {3: ("campaign_ref", "text"), 4: ("release_ref", "text"), 5: ("artifact_digest", "alg"), 6: ("size", "uint"),
                     7: ("min_rollback_version", "text"), 8: ("install_window", "map"), 9: ("vendor_signature", "alg"), 10: ("tenant_countersignature", "alg")},
    "MISSION_TOKEN": {3: ("mission_ref", "text"), 4: ("subject_ref", "text"), 5: ("operator_ref", "text"), 6: ("zones_or_geo", "array"),
                      7: ("window_start", "ts"), 8: ("window_end", "ts"), 9: ("envelope", "map"), 10: ("abort_conditions", "array")},
    "RUN_TOKEN": {3: ("agent_ref", "text"), 4: ("run_ref", "text"), 5: ("mandate_ref", "text"), 6: ("agent_key_digest", "alg"), 7: ("not_after", "ts")},
}
UNSIGNED = {"ACCESS_CHALLENGE"}
SEQ_FIELD = {"EDGE_BUNDLE": 4, "STATUS_DELTA": 5, "KEY_LIST_DELTA": 5}
NOT_BEFORE = {"DIGITAL_KEY": 7, "MISSION_TOKEN": 7}
NOT_AFTER = {"EDGE_BUNDLE": 7, "DIGITAL_KEY": 8, "MISSION_TOKEN": 8, "RUN_TOKEN": 7}
SIZE_LIMIT = {"EDGE_BUNDLE": 4 * 1024 * 1024, "EVIDENCE_SEGMENT": 256 * 1024}
DEFAULT_LIMIT = 16 * 1024
SIGNATURE_ALGORITHMS = {"ED25519": "APPROVED", "ED25519-LEGACY-TEST": "PROHIBITED"}


def sign_artifact(artifact_type: str, fields: dict, secret: bytes, alg: str = "ED25519") -> bytes:
    return sign_artifact_with(artifact_type, fields, lambda data: ed25519.sign(secret, data), alg)


def sign_artifact_with(artifact_type: str, fields: dict, signer, alg: str = "ED25519") -> bytes:
    """Like sign_artifact, but signer(bytes) -> signature, so the key can stay inside a key manager or HSM."""
    m = dict(fields)
    m[1] = 1
    m[2] = artifact_type
    m.pop(0, None)
    if artifact_type not in UNSIGNED:
        m[0] = AlgBytes(alg, signer(encode({k: v for k, v in m.items() if k != 0})))
    return encode(m)


@dataclass
class Verdict:
    ok: bool
    code: str           # OK NON_CANONICAL MALFORMED UNKNOWN_FIELD TOO_LARGE UNSUPPORTED_VERSION UNKNOWN_TYPE
    detail: str = ""    # BAD_SIGNATURE ALGORITHM_PROHIBITED EXPIRED NOT_YET_VALID ROLLBACK
    fields: dict | None = None


def verify_artifact(blob: bytes, public_key: bytes | None, now_ns: int, last_seq: int | None = None) -> Verdict:
    try:
        m = decode(blob)
    except NonCanonical as ex:
        return Verdict(False, "NON_CANONICAL", str(ex))
    if not isinstance(m, dict):
        return Verdict(False, "MALFORMED", "artifact is not a map")
    if 1 not in m or 2 not in m or not isinstance(m[2], str):
        return Verdict(False, "MALFORMED", "missing format version or artifact type")
    if m[1] != 1:
        return Verdict(False, "UNSUPPORTED_VERSION", f"format version {m[1]!r}")
    atype = m[2]
    if atype not in LAYOUTS:
        return Verdict(False, "UNKNOWN_TYPE", atype)
    if len(blob) > SIZE_LIMIT.get(atype, DEFAULT_LIMIT):
        return Verdict(False, "TOO_LARGE", f"{len(blob)} bytes")
    layout = LAYOUTS[atype]
    for k in m:
        if k in (0, 1, 2) or k in layout or k >= 64:
            continue
        return Verdict(False, "UNKNOWN_FIELD", f"reserved field {k}")
    for k, (name, kind) in layout.items():
        nullable = kind.endswith("?")
        base = kind.rstrip("?")
        if k not in m:
            return Verdict(False, "MALFORMED", f"missing field {k} ({name})")
        v = m[k]
        if v is None and nullable:
            continue
        want = K[base]
        if base == "uint":
            good = isinstance(v, int) and not isinstance(v, bool) and v >= 0
        else:
            good = isinstance(v, want) and not (base != "bool" and isinstance(v, bool))
        if not good:
            return Verdict(False, "MALFORMED", f"field {k} ({name}) must be {kind}")
    if atype == "ACCESS_CHALLENGE" and len(m[3]) < 16:
        return Verdict(False, "MALFORMED", "nonce shorter than 16 bytes")
    if atype in ("STATUS_DELTA", "KEY_LIST_DELTA") and not m[4] < m[5]:
        return Verdict(False, "MALFORMED", "from_seq must be below to_seq")
    if atype not in UNSIGNED:
        sig = m.get(0)
        if not isinstance(sig, AlgBytes):
            return Verdict(False, "BAD_SIGNATURE", "missing signature")
        status = SIGNATURE_ALGORITHMS.get(sig.alg)
        if status not in ("APPROVED", "LEGACY_ALLOWED"):
            return Verdict(False, "ALGORITHM_PROHIBITED", sig.alg)
        if public_key is None or not ed25519.verify(public_key, encode({k: v for k, v in m.items() if k != 0}), sig.data):
            return Verdict(False, "BAD_SIGNATURE", "signature does not verify")
    if atype in NOT_BEFORE and now_ns < m[NOT_BEFORE[atype]].ns:
        return Verdict(False, "NOT_YET_VALID", "")
    if atype in NOT_AFTER and now_ns >= m[NOT_AFTER[atype]].ns:
        return Verdict(False, "EXPIRED", "")
    if atype in SEQ_FIELD and last_seq is not None and m[SEQ_FIELD[atype]] <= last_seq:
        return Verdict(False, "ROLLBACK", f"seq {m[SEQ_FIELD[atype]]} ≤ last accepted {last_seq}")
    return Verdict(True, "OK", "", m)
