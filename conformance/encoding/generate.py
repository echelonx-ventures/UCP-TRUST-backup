"""CT-ENC: conformance vectors for UCP Canonical Binary and signed artifacts (architecture §17.14).

Three groups:
  ENC-P  primitive encodings with expected bytes worked out by hand from §17.14.1
  ENC-R  byte strings every decoder must reject (hand-built non-canonical inputs)
  ENC-A  signed artifacts for every §17.14.2 type: reference bytes from the kernel codec plus
         variants that must be rejected with a specific code (tampered, wrong key, expired,
         rollback, reserved field, prohibited algorithm, malformed, non-canonical, too large)
Usage: python3 generate.py  -> vectors.jsonl
"""
import json
import os
import sys
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "kernel"))

from ucp_kernel import ucb  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

V = []


def add(**kw):
    V.append(kw)


# ---- ENC-P: primitives (hand-computed) -------------------------------------------------------
P = [
    ({"t": "uint", "v": "0"}, "0100"), ({"t": "uint", "v": "1"}, "010101"), ({"t": "uint", "v": "255"}, "0101ff"),
    ({"t": "uint", "v": "256"}, "01020100"), ({"t": "uint", "v": "18446744073709551615"}, "0108ffffffffffffffff"),
    ({"t": "int", "v": "-1"}, "0200"), ({"t": "int", "v": "-256"}, "0201ff"), ({"t": "int", "v": "-257"}, "02020100"),
    ({"t": "bytes", "v": ""}, "0300"), ({"t": "bytes", "v": "0102"}, "03020102"),
    ({"t": "text", "v": ""}, "0400"), ({"t": "text", "v": "a"}, "040161"), ({"t": "text", "v": "é"}, "0402c3a9"),
    ({"t": "text", "v": "€"}, "0403e282ac"),
    ({"t": "array", "v": []}, "0500"), ({"t": "array", "v": [{"t": "uint", "v": "1"}, {"t": "bool", "v": True}]}, "050201010108"),
    ({"t": "map", "v": []}, "0600"), ({"t": "map", "v": [[1, {"t": "bool", "v": True}]]}, "06010108"),
    ({"t": "map", "v": [[0, {"t": "null"}], [5, {"t": "text", "v": "x"}]]}, "0602000905040178"),
    ({"t": "map", "v": [[200, {"t": "bool", "v": False}]]}, "0601c80107"),
    ({"t": "bool", "v": False}, "07"), ({"t": "bool", "v": True}, "08"), ({"t": "null"}, "09"),
    ({"t": "dec", "v": "1.5"}, "0a0101010f"), ({"t": "dec", "v": "-0.25"}, "0a02020118"), ({"t": "dec", "v": "0"}, "0a000100"),
    ({"t": "dec", "v": "100"}, "0a00010164"), ({"t": "dec", "v": "12.34"}, "0a020102 04d2".replace(" ", "")),
    ({"t": "ts", "v": "0"}, "0b00"), ({"t": "ts", "v": "1"}, "0b0101"),
    ({"t": "alg", "alg": "ED25519", "v": "ab"}, "0c074544323535313901ab"),
    ({"t": "bytes", "v": "00" * 128}, "038001" + "00" * 128),
]
for i, (val, hexv) in enumerate(P, 1):
    add(id=f"ENC-P-{i:03d}", kind="primitive", value=val, hex=hexv)

# ---- ENC-R: must be rejected (hand-built) -----------------------------------------------------
R = [
    ("010100", "integer with leading zero byte"), ("01020001", "integer with leading zero byte (2 bytes)"),
    ("0109" + "01" * 9, "integer longer than 8 bytes"), ("0181", "integer length byte above 8"),
    ("038000", "varuint with redundant trailing group"), ("0602020801 08".replace(" ", ""), "map keys descending"),
    ("060201080108", "duplicate map key"), ("040361cc81", "text not NFC (a + combining acute)"),
    ("0402c328", "invalid UTF-8"), ("01010100", "trailing bytes after value"),
    ("0a01010114", "decimal with trailing zero"), ("0a010100", "decimal zero with non-zero scale"),
    ("0a13010105", "decimal scale above 18"), ("0a010400", "decimal value is not an integer"),
    ("0d", "unknown type byte"), ("", "empty input"), ("040561", "truncated text"),
    ("0502", "truncated array"), ("0c07454432", "truncated algorithm tag"),
]
for i, (hexv, why) in enumerate(R, 1):
    add(id=f"ENC-R-{i:03d}", kind="reject", hex=hexv, description=why)

# ---- ENC-A: signed artifacts ----------------------------------------------------------------
SK = bytes(range(1, 33))
PK = ed25519.public_key(SK)
OTHER_PK = ed25519.public_key(bytes(range(33, 65)))
NOW = 1_791_000_000_000_000_000                 # fixed verification time (ns)
T0, T1 = ucb.Timestamp(NOW - 3_600_000_000_000), ucb.Timestamp(NOW + 3_600_000_000_000)
DIG = ucb.AlgBytes("SHA-256", bytes(32))
PUB = ucb.AlgBytes("ED25519", PK)

SAMPLES = {
    "EDGE_BUNDLE": {3: "bundle-7", 4: 42, 5: "site:hq", 6: T0, 7: T1, 8: "1.0", 9: b"\x01\x02\x03", 10: {1: "x"}, 11: ["ANTI_PASSBACK"], 12: DIG},
    "STATUS_DELTA": {3: "list-1", 4: 10, 5: 12, 6: [{1: 3, 2: "REVOKED"}], 7: T0},
    "KEY_LIST_DELTA": {3: "site:hq", 4: 5, 5: 6, 6: [{1: "k1", 2: DIG, 3: {}, 4: T1}], 7: ["k0"]},
    "DIGITAL_KEY": {3: "k1", 4: ["portal:lab-1"], 5: ["bldg:door.unlock"], 6: {1: "weekday"}, 7: T0, 8: T1, 9: PUB, 10: None, 11: None},
    "ACCESS_CHALLENGE": {3: bytes(range(16)), 4: "portal:lab-1", 5: ucb.Timestamp(NOW), 6: 9},
    "ACCESS_RESPONSE": {3: "k1", 4: DIG, 5: True, 6: None},
    "EVIDENCE_SEGMENT": {3: "device:lock-9", 4: DIG, 5: [{1: 1, 2: T0, 3: "UNLOCK", 4: "p1", 5: "GRANTED", 6: DIG, 7: DIG}], 6: DIG},
    "TELEMETRY_BATCH": {3: "device:lock-9", 4: [{1: 1, 2: T0, 3: "battery", 4: Decimal("0.87")}], 5: 3},
    "ATTESTATION_EVIDENCE": {3: "device:lock-9", 4: bytes(16), 5: "TEST_PLATFORM", 6: b"opaque", 7: {1: DIG, 2: True, 3: False, 4: DIG}},
    "KEY_REQUEST": {3: "device:lock-9", 4: PUB, 5: "DEVICE_OPERATIONAL", 6: None},
    "OTA_MANIFEST": {3: "camp-1", 4: "rel-2.4.1", 5: DIG, 6: 1048576, 7: "2.3.0", 8: {1: "parked"},
                     9: ucb.AlgBytes("ED25519", bytes(64)), 10: ucb.AlgBytes("ED25519", bytes(64))},
    "MISSION_TOKEN": {3: "mission-1", 4: "robot:r2", 5: "op:alice", 6: ["zone:cell-3"], 7: T0, 8: T1, 9: {1: Decimal("1.5")}, 10: ["human_in_zone"]},
    "RUN_TOKEN": {3: "agent:a1", 4: "run-9", 5: "mandate-3", 6: DIG, 7: T1},
}


def art(atype, expect, blob, desc, pk=PK, now=NOW, last_seq=None):
    add(id=f"ENC-A-{len([v for v in V if v['kind'] == 'artifact']) + 1:03d}", kind="artifact", artifact_type=atype,
        description=desc, hex=blob.hex(), public_key=pk.hex(), now_ns=str(now), last_seq=last_seq, expect=expect)


def raw_map(entries):
    """Builds a map with entries in the given order (may be non-canonical)."""
    return bytes([ucb.T_MAP]) + ucb._varuint(len(entries)) + b"".join(ucb._varuint(k) + ucb.encode(v) for k, v in entries)


for atype, fields in SAMPLES.items():
    good = ucb.sign_artifact(atype, fields, SK)
    art(atype, "OK", good, "valid reference artifact")
    signed = atype not in ucb.UNSIGNED
    if signed:
        m = ucb.decode(good)
        m2 = dict(m)
        m2[3] = (m[3] + "-x") if isinstance(m[3], str) else (bytes(m[3]) + b"x")
        art(atype, "BAD_SIGNATURE", ucb.encode(m2), "field 3 changed after signing")
        art(atype, "BAD_SIGNATURE", good, "verified with the wrong public key", pk=OTHER_PK)
        art(atype, "ALGORITHM_PROHIBITED", ucb.sign_artifact(atype, fields, SK, alg="ED25519-LEGACY-TEST"), "signature algorithm is PROHIBITED")
        m3 = {k: v for k, v in m.items() if k != 0}
        art(atype, "BAD_SIGNATURE", ucb.encode(m3), "signature field missing")
    missing = {k: v for k, v in fields.items() if k != 3}
    art(atype, "MALFORMED", ucb.sign_artifact(atype, missing, SK), "required field 3 missing")
    wrong = dict(fields)
    wrong[3] = 12345
    art(atype, "MALFORMED", ucb.sign_artifact(atype, wrong, SK), "field 3 has the wrong type")
    art(atype, "UNKNOWN_FIELD", ucb.sign_artifact(atype, {**fields, 50: "x"}, SK), "reserved field 50 present")
    art(atype, "OK", ucb.sign_artifact(atype, {**fields, 70: "extension"}, SK), "unknown extension field ≥ 64 is ignored")
    v2 = ucb.decode(ucb.sign_artifact(atype, fields, SK))
    v2[1] = 2
    art(atype, "UNSUPPORTED_VERSION", ucb.encode(v2), "format version 2")
    art(atype, "NON_CANONICAL", good + b"\x00", "trailing byte after artifact")
    entries = sorted(ucb.decode(good).items())
    art(atype, "NON_CANONICAL", raw_map(list(reversed(entries))), "map entries in descending key order")
    if atype in ucb.NOT_AFTER:
        art(atype, "EXPIRED", good, "verified after not_after", now=NOW + 7_200_000_000_000)
    if atype in ucb.NOT_BEFORE:
        art(atype, "NOT_YET_VALID", good, "verified before not_before", now=NOW - 7_200_000_000_000)
    if atype in ucb.SEQ_FIELD:
        seq = fields[ucb.SEQ_FIELD[atype]]
        art(atype, "ROLLBACK", good, "sequence equal to last accepted", last_seq=seq)
        art(atype, "ROLLBACK", good, "sequence below last accepted", last_seq=seq + 5)
        art(atype, "OK", good, "sequence above last accepted", last_seq=seq - 1)

big = dict(SAMPLES["DIGITAL_KEY"])
big[6] = {1: b"\x00" * 17000}
art("DIGITAL_KEY", "TOO_LARGE", ucb.sign_artifact("DIGITAL_KEY", big, SK), "digital key above 16 KiB")
short = dict(SAMPLES["ACCESS_CHALLENGE"])
short[3] = bytes(8)
art("ACCESS_CHALLENGE", "MALFORMED", ucb.sign_artifact("ACCESS_CHALLENGE", short, SK), "challenge nonce shorter than 16 bytes")
bad_seq = dict(SAMPLES["STATUS_DELTA"])
bad_seq[4] = 12
art("STATUS_DELTA", "MALFORMED", ucb.sign_artifact("STATUS_DELTA", bad_seq, SK), "from_seq not below to_seq")
art("NOT_A_TYPE", "UNKNOWN_TYPE", ucb.sign_artifact("NOT_A_TYPE", {3: "x"}, SK), "unknown artifact type")

with open(os.path.join(HERE, "vectors.jsonl"), "w", encoding="utf-8") as f:
    for v in V:
        f.write(json.dumps(v, ensure_ascii=False, sort_keys=True) + "\n")
kinds = {}
for v in V:
    kinds[v["kind"]] = kinds.get(v["kind"], 0) + 1
print(f"wrote {len(V)} CT-ENC vectors: {kinds}")
