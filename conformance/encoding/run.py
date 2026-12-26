"""Runs CT-ENC vectors against a UCB implementation (default: the kernel reference codec)."""
import json
import os
import sys
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "kernel"))

from ucp_kernel import ucb  # noqa: E402


def to_value(j):
    t = j["t"]
    if t in ("uint", "int"):
        return int(j["v"])
    if t == "bytes":
        return bytes.fromhex(j["v"])
    if t == "text":
        return j["v"]
    if t == "array":
        return [to_value(x) for x in j["v"]]
    if t == "map":
        return {k: to_value(x) for k, x in j["v"]}
    if t == "bool":
        return j["v"]
    if t == "null":
        return None
    if t == "dec":
        return Decimal(j["v"])
    if t == "ts":
        return ucb.Timestamp(int(j["v"]))
    if t == "alg":
        return ucb.AlgBytes(j["alg"], bytes.fromhex(j["v"]))
    raise ValueError(t)


def check(v):
    if v["kind"] == "primitive":
        val = to_value(v["value"])
        got = ucb.encode(val).hex()
        if got != v["hex"]:
            return f"encode gave {got}, expected {v['hex']}"
        back = ucb.decode(bytes.fromhex(v["hex"]))
        if back != val or type(back) is not type(val):
            return f"decode gave {back!r}, expected {val!r}"
        return None
    if v["kind"] == "reject":
        try:
            ucb.decode(bytes.fromhex(v["hex"]))
        except ucb.NonCanonical:
            return None
        return "decoder accepted a non-canonical input"
    verdict = ucb.verify_artifact(bytes.fromhex(v["hex"]), bytes.fromhex(v["public_key"]), int(v["now_ns"]), v["last_seq"])
    if verdict.code != v["expect"]:
        return f"verdict {verdict.code} ({verdict.detail}), expected {v['expect']}"
    return None


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "vectors.jsonl")
    fails, n = [], 0
    for line in open(path, encoding="utf-8"):
        v = json.loads(line)
        n += 1
        try:
            err = check(v)
        except Exception as ex:
            err = f"raised {type(ex).__name__}: {ex}"
        if err:
            fails.append((v["id"], v.get("description", ""), err))
    print(f"CT-ENC: {n - len(fails)}/{n} vectors passed")
    for vid, d, e in fails[:30]:
        print(f"FAIL {vid} {d}: {e}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
