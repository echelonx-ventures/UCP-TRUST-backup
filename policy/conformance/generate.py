"""Generates CPL 1.0 conformance vectors (architecture §15.9).

Expected results are computed by small oracles in this file, written independently of the engine
in policy/engine. The generator never imports the engine. Output is deterministic (fixed seed).

Usage: python3 generate.py            -> writes vectors/generated.jsonl
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
import re
from collections import deque
from datetime import datetime, timedelta, timezone
from decimal import Decimal, getcontext

getcontext().prec = 38
SEED = 20261004
R = random.Random(SEED)
HERE = os.path.dirname(os.path.abspath(__file__))
NOW = "2026-10-05T09:30:00Z"
U = None   # oracle UNKNOWN

vectors = []


def add(family, desc, policies, attributes=None, data=None, expect=None, jurisdictions=None):
    attributes = dict(attributes or {})
    ctx = dict(attributes.get("context", {}))
    ctx.setdefault("time", {"$ts": NOW})
    attributes["context"] = ctx
    req = {"attributes": attributes}
    if data is not None:
        req["data"] = data
    if jurisdictions is not None:
        req["jurisdictions"] = jurisdictions
    vectors.append({"id": f"{family}-{sum(1 for v in vectors if v['family'] == family) + 1:05d}",
                    "family": family, "description": desc,
                    "policies": policies if isinstance(policies, list) else [policies],
                    "request": req, "expect": expect})


# ---- tri-state probe ----------------------------------------------------------------------
def probe(expr: str) -> str:
    return (f'cpl 1.0\npolicy "probe" v1 combining=first-applicable {{\n'
            f'  rule U DEFER{{queue: Q1}} when default({expr}, null) == null\n'
            f'  rule T PERMIT when {expr}\n'
            f'  rule F DENY otherwise\n}}\n')


def tri_expect(v):
    if v is True:
        return {"outcome": "PERMIT"}
    if v is False:
        return {"outcome": "DENY"}
    return {"outcome": "DEFER", "defer": {"queues": ["Q1"]}}


def kand(a, b):
    if a is False or b is False:
        return False
    if a is U or b is U:
        return U
    return True


def kor(a, b):
    if a is True or b is True:
        return True
    if a is U or b is U:
        return U
    return False


def knot(a):
    return U if a is U else (not a)


def set_x(attrs, name, jv):
    if jv is not None:
        attrs.setdefault("context", {}).setdefault("t", {})[name] = jv


# ---- literal helpers ----
def dec_lit(d: Decimal) -> str:
    s = format(d, "f")
    return s if "." in s else s + ".0"


def num_lit(v):
    if isinstance(v, int):
        return str(v)
    return dec_lit(v)


def neg_wrap(lit: str, v):
    return f"({lit})" if (isinstance(v, (int, Decimal)) and v < 0) else lit


def ts_str(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def cmp(a, b, op):
    if a is U or b is U:
        return U
    c = (a > b) - (a < b)
    return {"==": c == 0, "!=": c != 0, "<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[op]


OPS = ["==", "!=", "<", "<=", ">", ">="]


# ==== family CMP: comparisons over each orderable type =================================
def gen_cmp(n):
    for _ in range(n):
        kind = R.choice(["int", "dec", "mixed", "ts", "dur", "level", "str", "code"])
        op = R.choice(OPS if kind not in ("str", "code") else ["==", "!="])
        missing = R.random() < 0.12
        attrs = {}
        if kind == "int":
            a, b = R.randint(-50, 50), R.randint(-50, 50)
            set_x(attrs, "i", None if missing else a)
            expr, ov = f"context.t.i {op} {neg_wrap(num_lit(b), b)}", cmp(U if missing else a, b, op)
        elif kind == "dec":
            a, b = Decimal(R.randint(-5000, 5000)) / 100, Decimal(R.randint(-5000, 5000)) / 100
            if R.random() < 0.2:
                b = a
            set_x(attrs, "d", None if missing else {"$dec": format(a, "f")})
            expr, ov = f"context.t.d {op} {neg_wrap(dec_lit(b), b)}", cmp(U if missing else a, b, op)
        elif kind == "mixed":
            a, b = R.randint(-20, 20), Decimal(R.randint(-2000, 2000)) / 100
            set_x(attrs, "i", None if missing else a)
            expr, ov = f"context.t.i {op} {neg_wrap(dec_lit(b), b)}", cmp(U if missing else Decimal(a), b, op)
        elif kind == "ts":
            a = BASE + timedelta(seconds=R.randint(0, 86400 * 300))
            b = a + timedelta(seconds=R.choice([0, 1, -1, 3600, -86400, R.randint(-10**7, 10**7)]))
            set_x(attrs, "ts", None if missing else {"$ts": ts_str(a)})
            expr, ov = f"context.t.ts {op} @{ts_str(b)}", cmp(U if missing else a, b, op)
        elif kind == "dur":
            a, b = R.randint(0, 200), R.randint(0, 200)
            set_x(attrs, "dur", None if missing else {"$dur": f"PT{a}M"})
            expr, ov = f"context.t.dur {op} PT{b}M", cmp(U if missing else a, b, op)
        elif kind == "level":
            a, b = R.randint(0, 5), R.randint(0, 5)
            set_x(attrs, "tl", None if missing else {"$code": f"T{a}"})
            expr, ov = f"context.t.tl {op} T{b}", cmp(U if missing else a, b, op)
        elif kind == "str":
            pool = ["alpha", "beta", "Alpha", "", "alpha ", "βeta", "gamma"]
            a, b = R.choice(pool), R.choice(pool)
            set_x(attrs, "s", None if missing else a)
            expr, ov = f"context.t.s {op} {json.dumps(b, ensure_ascii=False)}", cmp(U if missing else a, b, op)
        else:
            pool = ["RED", "GREEN", "BLUE"]
            a, b = R.choice(pool), R.choice(pool)
            set_x(attrs, "code", None if missing else {"$code": a})
            expr, ov = f"context.t.code {op} {b}", cmp(U if missing else a, b, op)
        add("CMP", f"{kind} comparison: {expr}", probe(expr), attrs, expect=tri_expect(ov))


# ==== family LOGIC: Kleene three-valued logic ===========================================
def rand_bool_expr(depth):
    if depth == 0 or R.random() < 0.3:
        v = R.choice(["a", "b", "c"])
        return f"context.t.{v}", ("var", v)
    k = R.choice(["and", "or", "not", "implies", "and", "or"])
    if k == "not":
        s, t = rand_bool_expr(depth - 1)
        return f"not ({s})", ("not", t)
    ls, lt = rand_bool_expr(depth - 1)
    rs, rt = rand_bool_expr(depth - 1)
    return f"({ls}) {k} ({rs})", (k, lt, rt)


def eval_tree(t, env):
    if t[0] == "var":
        return env[t[1]]
    if t[0] == "not":
        return knot(eval_tree(t[1], env))
    a, b = eval_tree(t[1], env), eval_tree(t[2], env)
    if t[0] == "and":
        return kand(a, b)
    if t[0] == "or":
        return kor(a, b)
    return kor(knot(a), b)


def gen_logic(n):
    for _ in range(n):
        expr, tree = rand_bool_expr(R.randint(1, 4))
        env, attrs = {}, {}
        for v in "abc":
            val = R.choice([True, False, U])
            env[v] = val
            if val is not U:
                set_x(attrs, v, val)
        add("LOGIC", f"three-valued logic: {expr}", probe(expr), attrs, expect=tri_expect(eval_tree(tree, env)))


# ==== family ARITH ======================================================================
def gen_arith(n):
    for _ in range(n):
        i, j = R.randint(-30, 30), R.randint(-30, 30)
        d, e = Decimal(R.randint(-900, 900)) / 10, Decimal(R.randint(-900, 900)) / 10
        miss = R.random() < 0.1
        form = R.randint(0, 5)
        attrs = {}
        set_x(attrs, "i", None if miss else i)
        set_x(attrs, "j", j)
        set_x(attrs, "d", {"$dec": format(d, "f")})
        set_x(attrs, "e", {"$dec": format(e, "f")})
        k = R.randint(-50, 50)
        op = R.choice(OPS)
        I = U if miss else i
        if form == 0:
            expr, val = f"context.t.i + context.t.j * 3 {op} {neg_wrap(str(k), k)}", (U if I is U else I + j * 3)
        elif form == 1:
            expr, val = f"(context.t.i - context.t.j) * 2 {op} {neg_wrap(str(k), k)}", (U if I is U else (I - j) * 2)
        elif form == 2:
            expr = f"context.t.i / context.t.j {op} {neg_wrap(str(k), k)}"
            val = U if (I is U or j == 0) else Decimal(I) / Decimal(j)
        elif form == 3:
            expr, val = f"context.t.d + context.t.e {op} {neg_wrap(str(k), k)}", d + e
        elif form == 4:
            expr, val = f"context.t.d * context.t.i {op} {neg_wrap(str(k), k)}", (U if I is U else d * I)
        else:
            expr, val = f"-context.t.i {op} {neg_wrap(str(k), k)}", (U if I is U else -I)
        ov = cmp(val, Decimal(k) if val is not U else k, op) if val is not U else U
        add("ARITH", f"arithmetic: {expr}", probe(expr), attrs, expect=tri_expect(ov))


# ==== family LIST: membership, set relations, quantifiers ===============================
def kmember(x, coll):
    if x is U or coll is U:
        return U
    return x in coll


def gen_list(n):
    for _ in range(n):
        lst = [R.randint(0, 9) for _ in range(R.randint(0, 6))]
        lst2 = [R.randint(0, 9) for _ in range(R.randint(0, 6))]
        miss = R.random() < 0.1
        attrs = {}
        set_x(attrs, "list", None if miss else lst)
        set_x(attrs, "list2", lst2)
        L = U if miss else lst
        k = R.randint(0, 9)
        form = R.randint(0, 7)
        if form == 0:
            expr, ov = f"{k} in context.t.list", kmember(k, L)
        elif form == 1:
            expr, ov = f"context.t.list contains {k}", kmember(k, L)
        elif form == 2:
            expr = "context.t.list subset_of context.t.list2"
            ov = U if L is U else all(v in lst2 for v in L)
        elif form == 3:
            expr = "context.t.list intersects context.t.list2"
            ov = U if L is U else any(v in lst2 for v in L)
        elif form == 4:
            expr = f"any v in context.t.list : v > {k}"
            ov = U if L is U else any(v > k for v in L)
        elif form == 5:
            expr = f"all v in context.t.list : v >= {k}"
            ov = U if L is U else all(v >= k for v in L)
        elif form == 6:
            expr = f"none v in context.t.list : v == {k}"
            ov = U if L is U else not any(v == k for v in L)
        else:
            lit = [R.randint(0, 9) for _ in range(R.randint(1, 4))]
            expr = f"context.t.list intersects [{', '.join(map(str, lit))}]"
            ov = U if L is U else any(v in lit for v in L)
        add("LIST", f"list: {expr} with {L if L is not U else 'missing'}", probe(expr), attrs, expect=tri_expect(ov))


# ==== family STRING: matches, contains ===================================================
PATTERNS = [r"[a-z]+", r"[A-Z][a-z]*", r"a.c", r"(ab)+", r"\d{3}-\d{4}", r"[^@]+@[^@]+\.[a-z]{2,}", r"x?y+z*", r"(cat|dog)s?", r".*admin.*"]
STRINGS = ["abc", "Abc", "a-c", "abab", "555-1234", "user@example.com", "yyz", "dogs", "cat", "superadmin1", "", "ABC", "xz"]


def gen_string(n):
    for _ in range(n):
        attrs = {}
        s = R.choice(STRINGS)
        miss = R.random() < 0.1
        set_x(attrs, "s", None if miss else s)
        if R.random() < 0.6:
            p = R.choice(PATTERNS)
            expr = f"context.t.s matches {json.dumps(p)}"
            ov = U if miss else (re.fullmatch(p, s) is not None)
        else:
            sub = R.choice(["a", "b", "admin", "@", "-", "zz", ""])
            expr = f"context.t.s contains {json.dumps(sub)}"
            ov = U if miss else (sub in s)
        add("STRING", f"string: {expr} on {s!r}", probe(expr), attrs, expect=tri_expect(ov))


# ==== family TIME: timestamp and duration arithmetic ====================================
def gen_time(n):
    for _ in range(n):
        attrs = {}
        a = BASE + timedelta(seconds=R.randint(0, 86400 * 200))
        b = a + timedelta(seconds=R.randint(-86400 * 3, 86400 * 3))
        miss = R.random() < 0.1
        set_x(attrs, "ts", None if miss else {"$ts": ts_str(a)})
        set_x(attrs, "tt", {"$ts": ts_str(b)})
        hrs = R.randint(0, 72)
        op = R.choice(OPS)
        A = U if miss else a
        form = R.randint(0, 2)
        if form == 0:
            expr = f"context.t.ts + PT{hrs}H {op} context.t.tt"
            ov = cmp(U if A is U else A + timedelta(hours=hrs), b, op)
        elif form == 1:
            expr = f"context.t.tt - context.t.ts {op} PT{hrs}H"
            ov = cmp(U if A is U else (b - A), timedelta(hours=hrs), op)
        else:
            days = R.randint(0, 3)
            expr = f"context.t.ts {op} context.t.tt - P{days}D"
            ov = cmp(A, b - timedelta(days=days), op)
        add("TIME", f"time: {expr}", probe(expr), attrs, expect=tri_expect(ov))


# ==== family MONEY ==========================================================================
def gen_money(n):
    for _ in range(n):
        attrs = {}
        ca, cb = R.choice(["EUR", "USD"]), R.choice(["EUR", "EUR", "USD"])
        a, b = Decimal(R.randint(0, 100000)) / 100, Decimal(R.randint(0, 100000)) / 100
        if R.random() < 0.15:
            b = a
        miss = R.random() < 0.1
        set_x(attrs, "m", None if miss else {"$money": [format(a, "f"), ca]})
        op = R.choice(OPS)
        form = R.randint(0, 2)
        if form == 0:
            expr = f"context.t.m {op} money({dec_lit(b)}, {cb})"
            ov = U if (miss or ca != cb) else cmp(a, b, op)
        elif form == 1:
            set_x(attrs, "n", {"$money": [format(b, "f"), cb]})
            expr = f"context.t.m + context.t.n {op} money({dec_lit(a + b)}, {ca})"
            ov = U if (miss or ca != cb) else cmp(a + b, a + b, op)
        else:
            k = R.randint(1, 5)
            expr = f"context.t.m * {k} {op} money({dec_lit(b)}, {cb})"
            ov = U if (miss or ca != cb) else cmp(a * k, b, op)
        add("MONEY", f"money: {expr}", probe(expr), attrs, expect=tri_expect(ov))


# ==== family DEFAULT ========================================================================
def gen_default(n):
    for _ in range(n):
        attrs = {}
        miss = R.random() < 0.5
        i, f, k = R.randint(0, 20), R.randint(0, 20), R.randint(0, 20)
        set_x(attrs, "i", None if miss else i)
        op = R.choice(OPS)
        expr = f"default(context.t.i, {f}) {op} {k}"
        ov = cmp(f if miss else i, k, op)
        add("DEFAULT", f"default: {expr} (context.t.i {'missing' if miss else i})", probe(expr), attrs, expect=tri_expect(ov))


# ==== family PATH: relationship queries ======================================================
NODES = [f"urn:ucp:principal:eu:t:n{i}" for i in range(7)]


def oracle_related(edges, s, d, alts, depth, negatives=("BLOCKED", "EXCLUDED_FROM", "CONFLICTS_WITH")):
    for e in edges:
        if e["type"] in negatives and {e["from"], e["to"]} == {s, d}:
            return False
    adj = {}
    for e in edges:
        if e["type"] in negatives or not e.get("verified", True):
            continue
        for et, role in alts:
            if e["type"] == et and (role is None or e.get("attrs", {}).get("role") == role):
                adj.setdefault(e["from"], []).append(e["to"])
                break
    frontier, seen = deque([(s, 0)]), {s}
    while frontier:
        node, dist = frontier.popleft()
        if dist >= depth:
            continue
        for nx in adj.get(node, []):
            if nx == d:
                return True
            if nx not in seen:
                seen.add(nx)
                frontier.append((nx, dist + 1))
    return False


def gen_path(n):
    for _ in range(n):
        edges = []
        for _ in range(R.randint(0, 12)):
            a, b = R.sample(NODES, 2)
            t = R.choice(["LINK", "LINK", "LINK", "OWNS", "BLOCKED"])
            e = {"type": t, "from": a, "to": b}
            if t == "LINK":
                e["attrs"] = {"role": R.choice(["OWNER", "READER"])}
            if R.random() < 0.1:
                e["verified"] = False
            edges.append(e)
        s, d = R.choice(NODES), R.choice(NODES)
        depth = R.randint(1, 4)
        form = R.randint(0, 2)
        if form == 0:
            ex, alts = "LINK", [("LINK", None)]
        elif form == 1:
            ex, alts = "LINK{role == OWNER}", [("LINK", "OWNER")]
        else:
            ex, alts = "LINK|OWNS", [("LINK", None), ("OWNS", None)]
        miss = R.random() < 0.08
        no_graph = R.random() < 0.04
        attrs = {}
        set_x(attrs, "u", None if miss else {"$uid": s})
        set_x(attrs, "v", {"$uid": d})
        expr = f'related(context.t.u, "{ex}", context.t.v, {depth})'
        ov = U if (miss or no_graph) else oracle_related(edges, s, d, alts, depth)
        data = None if no_graph else {"graph": edges}
        add("PATH", f"path: {expr} over {len(edges)} edges", probe(expr), attrs, data=data, expect=tri_expect(ov))


# ==== family COMBINE: combining algorithms ======================================================
RANK = {"DENY": 4, "DEFER": 3, "CHALLENGE": 2, "PERMIT": 1}
ALGS = ["deny-overrides", "permit-overrides", "first-applicable", "only-one-applicable", "most-restrictive", "ordered-deny-overrides"]


def rule_src(rid, eff, ck, extra=""):
    head = {"PERMIT": "PERMIT", "DENY": "DENY", "CHALLENGE": f"CHALLENGE{{aal: {extra or 'AAL2'}}}", "DEFER": "DEFER{queue: Q1}"}[eff]
    return f"  rule {rid} {head} when context.data.{ck} == true"


def oracle_combine(alg, fired):
    """fired: list of (effect, payload) in evaluation order, already filtered to fired rules."""
    if not fired:
        return "NA", []
    if alg == "first-applicable":
        return fired[0][0], [fired[0]]
    if alg == "only-one-applicable":
        if len(fired) > 1:
            return "INDETERMINATE", []
        return fired[0][0], fired
    if alg == "permit-overrides" and any(e == "PERMIT" for e, _ in fired):
        w = "PERMIT"
    else:
        w = max((e for e, _ in fired), key=RANK.get)
    return w, [f for f in fired if f[0] == w]


def gen_combine(n):
    for _ in range(n):
        alg = R.choice(ALGS)
        k = R.randint(1, 5)
        lines, fired, data = [], [], {}
        for idx in range(k):
            eff = R.choice(["PERMIT", "PERMIT", "DENY", "CHALLENGE", "DEFER"])
            val = R.choice([True, False, U])
            ck = f"c{idx}"
            if val is not U:
                data[ck] = val
            aal = R.choice(["AAL2", "AAL3"]) if eff == "CHALLENGE" else ""
            obl = R.choice(["NOTIFY_OWNER", "LOG_ENHANCED", None]) if eff == "PERMIT" else None
            src = rule_src(f"R{idx}", eff, ck, aal)
            if obl:
                src += f" obligations: [{obl}]"
            lines.append(src)
            fires = val is True or (val is U and eff != "PERMIT")
            if fires:
                fired.append((eff, {"aal": aal, "obl": obl}))
        pol = f'cpl 1.0\npolicy "comb" v1 combining={alg} {{\n' + "\n".join(lines) + "\n}\n"
        w, contrib = oracle_combine(alg, fired)
        if w in ("NA",):
            exp = {"outcome": "DENY"}
        elif w == "INDETERMINATE":
            exp = {"outcome": "INDETERMINATE"}
        elif w == "PERMIT":
            obls = sorted({c[1]["obl"] for c in contrib if c[1]["obl"]})
            exp = {"outcome": "PERMIT_WITH_OBLIGATIONS" if obls else "PERMIT", "obligations": obls}
        elif w == "CHALLENGE":
            aal = "AAL3" if any(c[1]["aal"] == "AAL3" for c in contrib) else "AAL2"
            exp = {"outcome": "CHALLENGE", "challenge": {"aal": aal, "methods": None}}
        elif w == "DEFER":
            exp = {"outcome": "DEFER", "defer": {"queues": ["Q1"]}}
        else:
            exp = {"outcome": "DENY"}
        add("COMBINE", f"{alg} over {k} rules", pol, {"context": {"data": data}}, expect=exp)


# ==== family LAYER: cross-layer combination, overrides, mandatory permits ======================
LAYERS = ["CONSTITUTIONAL", "SOVEREIGN", "REGULATORY", "PLATFORM", "FRAMEWORK", "TENANT", "ORG_UNIT", "RESOURCE", "PRINCIPAL"]


def gen_layer(n):
    for _ in range(n):
        k = R.randint(1, 5)
        pols, data, specs = [], {}, []
        for idx in range(k):
            layer = R.choice(LAYERS)
            eff = R.choice(["PERMIT", "PERMIT", "DENY", "CHALLENGE", "DEFER"])
            val = R.choice([True, True, False, U])
            ck = f"c{idx}"
            if val is not U:
                data[ck] = val
            overridable = eff == "DENY" and layer not in ("CONSTITUTIONAL", "SOVEREIGN", "REGULATORY") and R.random() < 0.5
            oc_val = "NO_CONSTRAINT"
            attrs_line = f' layer={layer}'
            if overridable:
                attrs_line += " overridable=true"
            body = rule_src("R", eff, ck)
            if overridable and R.random() < 0.5:
                oc_val = R.choice([True, False, U])
                ock = f"o{idx}"
                if oc_val is not U:
                    data[ock] = oc_val
                body += f"\n  override_constraints: context.data.{ock} == true"
            pols.append(f'cpl 1.0\npolicy "p{idx}" v1{attrs_line} {{\n{body}\n}}\n')
            fires = val is True or (val is U and eff != "PERMIT")
            specs.append({"layer": layer, "eff": eff, "fires": fires, "overridable": overridable, "oc": oc_val})
        mandatory = False
        if R.random() < 0.15:
            mv = R.choice([True, False, U])
            if mv is not U:
                data["m"] = mv
            pols.append('cpl 1.0\npolicy "egress" v1 layer=CONSTITUTIONAL {\n  rule M PERMIT salience = S0 when context.data.m == true\n}\n')
            mandatory = mv is True
            specs.append({"layer": "CONSTITUTIONAL", "eff": "PERMIT", "fires": mv is True, "overridable": False, "oc": "NO_CONSTRAINT"})
        # oracle
        if mandatory:
            exp = {"outcome": "PERMIT"}
        else:
            layer_res = []
            for L in LAYERS:
                fired = [s for s in specs if s["layer"] == L and s["fires"]]
                if not fired:
                    layer_res.append((L, "NA", []))
                    continue
                w = max((s["eff"] for s in fired), key=RANK.get)
                layer_res.append((L, w, [s for s in fired if s["eff"] == w]))
            exp = None
            permit_found, restrict = False, None
            for i, (L, w, src) in enumerate(layer_res):
                if w == "DENY":
                    lower_permit = any(x[1] == "PERMIT" for x in layer_res[i + 1:])
                    ok = lower_permit and all(s["overridable"] and (s["oc"] == "NO_CONSTRAINT" or s["oc"] is True) for s in src)
                    if not ok:
                        exp = {"outcome": "DENY"}
                        break
                elif w == "PERMIT":
                    permit_found = True
                elif w in ("CHALLENGE", "DEFER"):
                    restrict = w if restrict is None else max(restrict, w, key=RANK.get)
            if exp is None:
                if restrict == "CHALLENGE":
                    exp = {"outcome": "CHALLENGE", "challenge": {"aal": "AAL2", "methods": None}}
                elif restrict == "DEFER":
                    exp = {"outcome": "DEFER", "defer": {"queues": ["Q1"]}}
                elif permit_found:
                    exp = {"outcome": "PERMIT"}
                else:
                    exp = {"outcome": "DENY"}
        add("LAYER", f"{len(pols)} policies across layers", pols, {"context": {"data": data}}, expect=exp)


# ==== family OBLIG: conditional obligations ====================================================
OBL_POOL = ["NOTIFY_OWNER", "LOG_ENHANCED", "RECORD_SESSION", "CONSENT_RECEIPT", "HUMAN_APPROVAL"]


def gen_oblig(n):
    for _ in range(n):
        k = R.randint(1, 4)
        chosen = R.sample(OBL_POOL, k)
        data, parts, expected = {}, [], set()
        for idx, o in enumerate(chosen):
            if R.random() < 0.3:
                parts.append(o)
                expected.add(o)
                continue
            v = R.choice([True, False, U])
            if v is not U:
                data[f"c{idx}"] = v
            parts.append(f"{o} if context.data.c{idx} == true")
            if v is not False:
                expected.add(o)
        limit = R.random() < 0.3
        if limit:
            parts.append("LIMIT_AMOUNT{max: money(100.0, EUR)}")
            expected.add("LIMIT_AMOUNT")
        pol = ('cpl 1.0\npolicy "obl" v1 {\n  rule P PERMIT when true obligations: [' + ", ".join(parts) + "]\n}\n")
        exp = {"outcome": "PERMIT_WITH_OBLIGATIONS" if expected else "PERMIT", "obligations": sorted(expected)}
        add("OBLIG", f"{k} conditional obligations", pol, {"context": {"data": data}}, expect=exp)


# ==== family CHALLENGE: merging step-up requirements ===========================================
METHODS = ["PASSKEY", "HW_SECURITY_KEY", "OTP", "PUSH"]


def gen_challenge(n):
    for _ in range(n):
        k = R.randint(2, 4)
        lines, aals, msets = [], [], []
        for idx in range(k):
            aal = R.choice(["AAL1", "AAL2", "AAL3"])
            aals.append(int(aal[-1]))
            if R.random() < 0.7:
                ms = R.sample(METHODS, R.randint(1, 3))
                msets.append(set(ms))
                lines.append(f"  rule C{idx} CHALLENGE{{aal: {aal}, methods: [{', '.join(ms)}]}} when true")
            else:
                lines.append(f"  rule C{idx} CHALLENGE{{aal: {aal}}} when true")
        lines.append("  rule P PERMIT when true")
        pol = 'cpl 1.0\npolicy "ch" v1 {\n' + "\n".join(lines) + "\n}\n"
        if msets:
            inter = set.intersection(*msets)
            if not inter:
                exp = {"outcome": "DENY"}
            else:
                exp = {"outcome": "CHALLENGE", "challenge": {"aal": f"AAL{max(aals)}", "methods": sorted(inter)}}
        else:
            exp = {"outcome": "CHALLENGE", "challenge": {"aal": f"AAL{max(aals)}", "methods": None}}
        add("CHALLENGE", f"merge of {k} step-up rules", pol, {}, expect=exp)


# ==== family FUNC: seed functions ================================================================
def gen_func(n):
    for _ in range(n):
        form = R.randint(0, 8)
        attrs, data = {}, None
        if form == 0:
            code = R.choice(["PRN.HUM", "PRN.HUM.WRK", "PRN.HUM.WRK.EMPLOYEE", "PRN.HUMAN", "PRN.DEV", "PRN.AGT.AI"])
            anc = R.choice(["PRN.HUM", "PRN.AGT", "PRN"])
            set_x(attrs, "code", {"$code": code})
            expr, ov = f"isa(context.t.code, {anc})", (code == anc or code.startswith(anc + "."))
        elif form == 1:
            ip = R.choice(["10.1.2.3", "192.168.1.5", "172.16.0.9", "8.8.8.8", "10.255.255.255", "2001:db8::1", "not-an-ip"])
            net = R.choice(["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "2001:db8::/32"])
            set_x(attrs, "s", ip)
            try:
                ov = ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)
            except ValueError:
                ov = U
            expr = f'cidr_match(context.t.s, "{net}")'
        elif form == 2:
            birth = datetime(R.randint(1990, 2012), R.randint(1, 12), R.randint(1, 28), tzinfo=timezone.utc)
            attrs["subject"] = {"birth_date": {"$ts": ts_str(birth)}}
            now = datetime(2026, 10, 5, 9, 30, tzinfo=timezone.utc)
            age = now.year - birth.year - ((now.month, now.day) < (birth.month, birth.day))
            th = R.choice([13, 16, 18, 21])
            expr, ov = f"age_at(subject.birth_date, context.time) >= {th}", age >= th
        elif form == 3:
            lst = [R.randint(-5, 9) for _ in range(R.randint(0, 6))]
            set_x(attrs, "list", lst)
            which = R.choice(["count", "sum", "min", "max"])
            k = R.randint(-5, 15)
            op = R.choice(OPS)
            if which == "count":
                val = len(lst)
            elif which == "sum":
                val = sum(lst)
            elif not lst:
                val = U
            else:
                val = min(lst) if which == "min" else max(lst)
            expr = f"{which}(context.t.list) {op} {neg_wrap(str(k), k)}"
            ov = cmp(val, k, op)
        elif form == 4:
            scopes = {"urn:ucp:resource:eu:t:s2": "urn:ucp:resource:eu:t:s1", "urn:ucp:resource:eu:t:s1": "urn:ucp:resource:eu:t:s0"}
            asg = R.choice(["urn:ucp:resource:eu:t:s0", "urn:ucp:resource:eu:t:s1", "urn:ucp:resource:eu:t:s2"])
            ask = R.choice(["urn:ucp:resource:eu:t:s0", "urn:ucp:resource:eu:t:s1", "urn:ucp:resource:eu:t:s2"])
            role = R.choice(["Editor", "Reader"])
            data = {"roles": [{"principal": "urn:ucp:principal:eu:t:p1", "role": "Editor", "scope": asg}], "scopes": scopes}
            attrs["subject"] = {"uid": {"$uid": "urn:ucp:principal:eu:t:p1"}}
            set_x(attrs, "u", {"$uid": ask})
            chain, cur = [], ask
            while cur:
                chain.append(cur)
                cur = scopes.get(cur)
            expr, ov = f'has_role(subject.uid, "{role}", scope=context.t.u)', (role == "Editor" and asg in chain)
        elif form == 5:
            dow = R.randint(0, 6)
            hour, minute = R.randint(0, 23), R.choice([0, 15, 30, 59])
            t = datetime(2026, 10, 5, tzinfo=timezone.utc) + timedelta(days=dow, hours=hour, minutes=minute)   # 2026-10-05 is a Monday
            offset = R.choice([0, 60, -300, 330])
            sched = {"utc_offset_minutes": offset, "windows": [{"days": ["MON", "TUE", "WED", "THU", "FRI"], "start": "08:00", "end": "18:00"}]}
            data = {"schedules": {"urn:ucp:resource:eu:t:sch": sched}}
            attrs["context"] = {"time": {"$ts": ts_str(t)}}
            attrs["resource"] = {"zone": {"schedule": {"$uid": "urn:ucp:resource:eu:t:sch"}}}
            local = t + timedelta(minutes=offset)
            m = local.hour * 60 + local.minute
            ov = local.weekday() < 5 and 480 <= m < 1080
            expr = "time_in_schedule(context.time, resource.zone.schedule)"
        elif form == 6:
            age_h = R.randint(0, 72)
            last = datetime(2026, 10, 5, 9, 30, tzinfo=timezone.utc) - timedelta(hours=age_h)
            have = R.random() < 0.85
            data = {"attestations": {"DEVICE_INTEGRITY": {"$ts": ts_str(last)}} if have else {}}
            maxh = R.choice([1, 24, 48])
            expr = f"attested(DEVICE_INTEGRITY, max_age=PT{maxh}H)"
            ov = have and age_h <= maxh
        elif form == 7:
            scopes = {"urn:ucp:resource:eu:t:s1": "urn:ucp:resource:eu:t:s0"}
            ceil0 = R.choice([["doc:*"], ["doc:file.read"], ["bank:*", "doc:file.read"]])
            ceil1 = R.choice([None, ["doc:file.read"], ["doc:*"]])
            ceilings = {"urn:ucp:resource:eu:t:s0": ceil0}
            if ceil1 is not None:
                ceilings["urn:ucp:resource:eu:t:s1"] = ceil1
            data = {"ceilings": ceilings, "scopes": scopes}
            action = R.choice(["doc:file.read", "doc:file.write", "bank:account.transfer"])
            set_x(attrs, "u", {"$uid": "urn:ucp:resource:eu:t:s1"})

            def allowed(pats):
                return any((p.endswith("*") and action.startswith(p[:-1])) or p == action for p in pats)
            ov = allowed(ceil0) and (ceil1 is None or allowed(ceil1))
            expr = f"within_ceiling({action}, context.t.u)"
        else:
            purposes = R.sample(["MARKETING", "SERVICE_DELIVERY", "PURCHASE_ON_BEHALF"], R.randint(0, 2))
            have = R.random() < 0.9
            data = {"consent_permitted": purposes} if have else {}
            p = R.choice(["MARKETING", "SERVICE_DELIVERY", "PURCHASE_ON_BEHALF"])
            expr, ov = f"consent_permits({p})", (p in purposes if have else U)
        add("FUNC", f"function: {expr}", probe(expr), attrs, data=data, expect=tri_expect(ov))


# ==== family MODE: shadow, disabled and jurisdiction-scoped policies =============================
def gen_mode(n):
    for _ in range(n):
        mode = R.choice(["ENFORCE", "MONITOR", "DISABLED", "SIMULATE"])
        eff = R.choice(["PERMIT", "DENY"])
        jur = R.choice([None, "EU", "US"])
        req_j = R.choice([None, ["EU"], ["US"], ["EU", "US"], []])
        attr = f" mode={mode}" + (f" jurisdictions=[{jur}]" if jur else "")
        pols = [f'cpl 1.0\npolicy "m" v1{attr} {{\n  rule R {eff} when true\n}}\n',
                'cpl 1.0\npolicy "base" v1 {\n  rule B PERMIT when true\n}\n']
        applies = mode == "ENFORCE" and (jur is None or req_j is None or jur in req_j)
        exp = {"outcome": "DENY"} if (applies and eff == "DENY") else {"outcome": "PERMIT"}
        add("MODE", f"mode={mode} jurisdiction={jur} request={req_j}", pols, {}, expect=exp, jurisdictions=req_j)


# ==== W-14 targeted families ========================================================================
def gen_pathneg(n):
    """Negative edges directly between the endpoints, in either direction, with and without a positive path."""
    for _ in range(n):
        s, m, d = NODES[0], NODES[1], NODES[2]
        edges = [{"type": "LINK", "from": s, "to": m, "attrs": {"role": "OWNER"}}, {"type": "LINK", "from": m, "to": d, "attrs": {"role": "OWNER"}}]
        if R.random() < 0.3:
            edges.append({"type": "LINK", "from": s, "to": d, "attrs": {"role": "READER"}})
        neg = R.choice(["BLOCKED", "EXCLUDED_FROM", "CONFLICTS_WITH", None])
        where = R.choice(["direct", "reverse", "elsewhere"])
        if neg:
            a, b = {"direct": (s, d), "reverse": (d, s), "elsewhere": (m, NODES[3])}[where]
            edges.append({"type": neg, "from": a, "to": b})
        R.shuffle(edges)
        attrs = {}
        set_x(attrs, "u", {"$uid": s})
        set_x(attrs, "v", {"$uid": d})
        depth = R.randint(1, 3)
        expr = f'related(context.t.u, "LINK", context.t.v, {depth})'
        ov = oracle_related(edges, s, d, [("LINK", None)], depth)
        add("PATHNEG", f"negative edge {neg} {where}, depth {depth}", probe(expr), attrs, data={"graph": edges}, expect=tri_expect(ov))


def gen_pathdepth(n):
    """Chains of exact length L queried at every depth 1..6, with distractor edges."""
    for _ in range(n):
        L = R.randint(1, 6)
        nodes = [f"urn:ucp:principal:eu:t:c{i}" for i in range(L + 1)]
        edges = [{"type": "LINK", "from": nodes[i], "to": nodes[i + 1]} for i in range(L)]
        for j in range(R.randint(0, 4)):
            edges.append({"type": "LINK", "from": R.choice(nodes), "to": f"urn:ucp:principal:eu:t:z{j}"})
        if R.random() < 0.2:
            edges.append({"type": "OWNS", "from": nodes[0], "to": nodes[-1]})
        d = R.randint(1, 6)
        attrs = {}
        set_x(attrs, "u", {"$uid": nodes[0]})
        set_x(attrs, "v", {"$uid": nodes[-1]})
        expr = f'related(context.t.u, "LINK", context.t.v, {d})'
        add("PATHDEPTH", f"chain length {L}, depth {d}", probe(expr), attrs, data={"graph": edges},
            expect=tri_expect(oracle_related(edges, nodes[0], nodes[-1], [("LINK", None)], d)))


def gen_override(n):
    """Higher-layer DENY against lower-layer PERMIT, varying overridability and constraint outcomes."""
    hi_layers = ["PLATFORM", "FRAMEWORK", "TENANT", "ORG_UNIT", "RESOURCE"]
    for _ in range(n):
        hi = R.randrange(len(hi_layers) - 1)
        lo = R.randrange(hi + 1, len(hi_layers) + 1)
        lo_layer = (hi_layers + ["PRINCIPAL"])[lo]
        overridable = R.random() < 0.7
        oc = R.choice(["none", True, False, U]) if overridable else "none"
        lower = R.choice(["PERMIT", "PERMIT", "PERMIT", "NONE", "DENY"])
        second_deny = R.random() < 0.2
        data = {}
        head = f'policy "hi" v1 layer={hi_layers[hi]}' + (" overridable=true" if overridable else "")
        body = "  rule D DENY when true"
        if oc != "none":
            body += "\n  override_constraints: context.data.oc == true"
            if oc is not U:
                data["oc"] = oc
        pols = [f"cpl 1.0\n{head} {{\n{body}\n}}\n"]
        if second_deny:
            pols.append(f'cpl 1.0\npolicy "hi2" v1 layer={hi_layers[hi]} {{\n  rule D2 DENY when true\n}}\n')
        if lower != "NONE":
            pols.append(f'cpl 1.0\npolicy "lo" v1 layer={lo_layer} {{\n  rule L {lower} when true\n}}\n')
        valid = overridable and not second_deny and (oc == "none" or oc is True) and lower == "PERMIT"
        exp = {"outcome": "PERMIT"} if valid else {"outcome": "DENY"}
        add("OVERRIDE", f"{hi_layers[hi]} deny (overridable={overridable}, constraint={oc}, second={second_deny}) vs {lo_layer} {lower}",
            pols, {"context": {"data": data}}, expect=exp)


def main():
    gen_cmp(2200)
    gen_logic(1600)
    gen_arith(1000)
    gen_list(1100)
    gen_string(450)
    gen_time(650)
    gen_money(500)
    gen_default(300)
    gen_path(900)
    gen_combine(1300)
    gen_layer(900)
    gen_oblig(400)
    gen_challenge(350)
    gen_func(900)
    gen_mode(250)
    gen_pathneg(300)
    gen_pathdepth(300)
    gen_override(300)
    os.makedirs(os.path.join(HERE, "vectors"), exist_ok=True)
    out = os.path.join(HERE, "vectors", "generated.jsonl")
    with open(out, "w", encoding="utf-8") as f:
        for v in vectors:
            f.write(json.dumps(v, ensure_ascii=False, sort_keys=True) + "\n")
    fams = {}
    for v in vectors:
        fams[v["family"]] = fams.get(v["family"], 0) + 1
    print(f"wrote {len(vectors)} vectors to {out}")
    for k in sorted(fams):
        print(f"  {k:10} {fams[k]}")


if __name__ == "__main__":
    main()
