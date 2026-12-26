"""Runs CPL conformance vectors against the reference engine (or any engine exposing the same API).

Usage: python3 run.py [vectors/*.jsonl ...]   (defaults to every file in vectors/)
Exit status 0 only if every vector passes.
"""
from __future__ import annotations

import glob
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "engine"))

import cpl  # noqa: E402


def load_registry(name="registry.json"):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return json.load(f)


def check(vec, registry, cache):
    exp = vec["expect"]
    key = "\x00".join(vec["policies"])
    try:
        if key not in cache:
            cache[key] = cpl.compile_policies(vec["policies"], registry)
        bundle = cache[key]
    except cpl.ParseError as ex:
        if exp.get("error") == "PARSE":
            return None
        return f"unexpected parse error: {ex}"
    except cpl.CompileError as ex:
        want = exp.get("error")
        rules = {i.rule for i in ex.issues}
        if want and want in rules:
            return None
        return f"unexpected compile error(s): {ex}"
    if "error" in exp:
        return f"expected {exp['error']} error, but policies compiled"
    got = cpl.decide_json(bundle, vec["request"])
    if got["outcome"] != exp["outcome"]:
        return f"outcome {got['outcome']} != expected {exp['outcome']} ({got['deciding']}; matched {got['matched_rules']})"
    if "obligations" in exp:
        types = sorted(o["type"] for o in got["obligations"])
        if types != sorted(exp["obligations"]):
            return f"obligations {types} != expected {sorted(exp['obligations'])}"
    if "challenge" in exp and got.get("challenge") != exp["challenge"]:
        return f"challenge {got.get('challenge')} != expected {exp['challenge']}"
    if "defer" in exp and got.get("defer") != exp["defer"]:
        return f"defer {got.get('defer')} != expected {exp['defer']}"
    if "explanations" in exp and got["explanations"] != exp["explanations"]:
        return f"explanations {got['explanations']} != expected {exp['explanations']}"
    return None


def main(paths):
    if not paths:
        paths = sorted(glob.glob(os.path.join(HERE, "vectors", "*.jsonl")))
    registry = cpl.Registry(load_registry())
    total, failures, cache = 0, [], {}
    by_family: dict = {}
    t0 = time.time()
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                vec = json.loads(line)
                total += 1
                fam = vec["family"]
                ok_count, n = by_family.get(fam, (0, 0))
                try:
                    err = check(vec, registry, cache)
                except Exception as ex:  # an engine crash is a failure, not a harness error
                    err = f"engine raised {type(ex).__name__}: {ex}"
                by_family[fam] = (ok_count + (err is None), n + 1)
                if err:
                    failures.append((vec["id"], vec["description"], err))
    dt = time.time() - t0
    print(f"{total - len(failures)}/{total} vectors passed in {dt:.1f}s")
    for fam in sorted(by_family):
        ok_count, n = by_family[fam]
        print(f"  {fam:10} {ok_count}/{n}")
    for vid, desc, err in failures[:40]:
        print(f"FAIL {vid}: {desc}\n     {err}")
    if len(failures) > 40:
        print(f"... and {len(failures) - 40} more failures")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
