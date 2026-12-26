"""Three-valued expression evaluator for CPL 1.0 (architecture §15.3)."""
from __future__ import annotations

import decimal
import re
from collections import deque

from . import ast as A
from .functions import IMPLS
from .parser import parse_edge_expr
from .values import (UNKNOWN, UID, Code, Duration, Money, Timestamp, level_of, parse_duration,
                     parse_timestamp)

MAX_FANOUT = 10_000
NEGATIVE_EDGE_TYPES = ("BLOCKED", "EXCLUDED_FROM", "CONFLICTS_WITH")


class EvalError(Exception):
    """Raised when a cost bound is exceeded; the decision becomes INDETERMINATE."""


# ---- three-valued logic ----------------------------------------------------------------
def t_and(a, b):
    if a is False or b is False:
        return False
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    return True


def t_or(a, b):
    if a is True or b is True:
        return True
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    return False


def t_not(a):
    return UNKNOWN if a is UNKNOWN else (not a)


def as_bool(v):
    if v is True or v is False or v is UNKNOWN:
        return v
    return UNKNOWN   # non-Bool runtime values (should be prevented statically)


# ---- comparisons -----------------------------------------------------------------------
def _norm(v):
    if isinstance(v, Code):
        return ("S", v.value)
    if isinstance(v, str):
        return ("S", v)
    if isinstance(v, UID):
        return ("U", v.value)
    if isinstance(v, bool):
        return ("B", v)
    if isinstance(v, (int, decimal.Decimal)):
        return ("N", decimal.Decimal(v))
    if isinstance(v, Timestamp):
        return ("T", v.ns)
    if isinstance(v, Duration):
        return ("D", v.ns)
    if isinstance(v, Money):
        return ("M", (v.currency, v.amount))
    if isinstance(v, tuple):
        return ("L", tuple(_norm(x) for x in v))
    if v is None:
        return ("0", None)
    if isinstance(v, dict):
        return ("O", tuple(sorted((k, _norm(x)) for k, x in v.items())))
    return ("?", repr(v))


def eq(a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    na, nb = _norm(a), _norm(b)
    if na[0] == "M" and nb[0] == "M" and na[1][0] != nb[1][0]:
        return UNKNOWN   # different currencies are not comparable
    return na == nb


def order(a, b):
    """Returns -1/0/1 or UNKNOWN."""
    if a is UNKNOWN or b is UNKNOWN or a is None or b is None:
        return UNKNOWN
    if isinstance(a, bool) or isinstance(b, bool):
        return UNKNOWN
    if isinstance(a, (int, decimal.Decimal)) and isinstance(b, (int, decimal.Decimal)):
        x, y = decimal.Decimal(a), decimal.Decimal(b)
    elif isinstance(a, Timestamp) and isinstance(b, Timestamp) or isinstance(a, Duration) and isinstance(b, Duration):
        x, y = a.ns, b.ns
    elif isinstance(a, Money) and isinstance(b, Money):
        if a.currency != b.currency:
            return UNKNOWN
        x, y = a.amount, b.amount
    elif isinstance(a, Code) and isinstance(b, Code):
        la, lb = level_of(a.value), level_of(b.value)
        if not la or not lb or la[0] != lb[0]:
            return UNKNOWN
        x, y = la[1], lb[1]
    else:
        return UNKNOWN
    return (x > y) - (x < y)


def member_of(x, coll):
    if coll is UNKNOWN or x is UNKNOWN or not isinstance(coll, tuple):
        return UNKNOWN
    res = False
    for c in coll:
        res = t_or(res, eq(x, c))
        if res is True:
            return True
    return res


class Evaluator:
    def __init__(self, attributes: dict, data: dict, now):
        self.attributes = attributes
        self.data = data
        self.now = now
        self.scopes: list[dict] = []
        self.lets: dict = {}
        self.let_cache: dict = {}

    # ---- name resolution ----
    def lookup_attr(self, root, path):
        cur = self.attributes.get(root, UNKNOWN)
        for p in path:
            if isinstance(cur, dict) and p in cur:
                cur = cur[p]
            elif isinstance(cur, Money) and p in ("amount", "currency"):
                cur = cur.amount if p == "amount" else Code(cur.currency)
            else:
                return UNKNOWN
        return cur

    def lookup_var(self, name):
        for s in reversed(self.scopes):
            if name in s:
                return s[name]
        if name in self.let_cache:
            return self.let_cache[name]
        if name in self.lets:
            self.let_cache[name] = UNKNOWN   # guards against self-reference
            v = self.ev(self.lets[name])
            self.let_cache[name] = v
            return v
        return UNKNOWN

    # ---- evaluation ----
    def ev(self, e):
        return getattr(self, "e_" + type(e).__name__)(e)

    def e_Lit(self, e: A.Lit):
        k = e.kind
        if k in ("BOOL", "INT", "STRING"):
            return e.value
        if k == "NULL":
            return None
        if k == "DEC":
            return decimal.Decimal(e.value)
        if k == "CODE":
            return Code(e.value)
        if k == "ACTION":
            return Code(e.value)
        if k == "UID":
            return UID(e.value)
        if k == "DUR":
            return parse_duration(e.value)
        if k == "TS":
            return parse_timestamp(e.value)
        return UNKNOWN

    def e_AttrRef(self, e: A.AttrRef):
        return self.lookup_attr(e.root, e.path)

    def e_Var(self, e: A.Var):
        return self.lookup_var(e.name)

    def e_Member(self, e: A.Member):
        b = self.ev(e.base)
        if isinstance(b, Money):
            return b.amount if e.name == "amount" else Code(b.currency) if e.name == "currency" else UNKNOWN
        if isinstance(b, dict):
            return b.get(e.name, UNKNOWN)
        return UNKNOWN

    def e_Index(self, e: A.Index):
        b, i = self.ev(e.base), self.ev(e.index)
        if isinstance(b, tuple) and isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(b):
            return b[i]
        return UNKNOWN

    def e_ListLit(self, e: A.ListLit):
        return tuple(self.ev(x) for x in e.items)

    def e_Call(self, e: A.Call):
        args = [self.ev(a) for a in e.args]
        kwargs = {k: self.ev(v) for k, v in e.kwargs.items()}
        if any(a is UNKNOWN for a in args) or any(v is UNKNOWN for v in kwargs.values()):
            return UNKNOWN
        fn = IMPLS.get(e.name)
        if fn is None:
            return UNKNOWN
        return fn(self, *args, **kwargs)

    def e_Unary(self, e: A.Unary):
        v = self.ev(e.operand)
        if e.op == "not":
            return t_not(as_bool(v))
        if v is UNKNOWN:
            return UNKNOWN
        if isinstance(v, Duration):
            return Duration(-v.ns)
        if isinstance(v, (int, decimal.Decimal)) and not isinstance(v, bool):
            return -v
        return UNKNOWN

    def e_Binary(self, e: A.Binary):
        op = e.op
        if op == "and":
            a = as_bool(self.ev(e.left))
            if a is False:
                return False
            return t_and(a, as_bool(self.ev(e.right)))
        if op == "or":
            a = as_bool(self.ev(e.left))
            if a is True:
                return True
            return t_or(a, as_bool(self.ev(e.right)))
        if op == "implies":
            a = as_bool(self.ev(e.left))
            if a is False:
                return True
            return t_or(t_not(a), as_bool(self.ev(e.right)))
        a, b = self.ev(e.left), self.ev(e.right)
        if op == "==":
            return eq(a, b)
        if op == "!=":
            return t_not(eq(a, b))
        if op in ("<", "<=", ">", ">="):
            c = order(a, b)
            if c is UNKNOWN:
                return UNKNOWN
            return {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[op]
        if op == "in":
            return member_of(a, b)
        if op == "contains":
            if isinstance(a, str) and isinstance(b, str):
                return b in a
            return member_of(b, a)
        if op == "subset_of":
            if not isinstance(a, tuple) or not isinstance(b, tuple):
                return UNKNOWN
            res = True
            for x in a:
                res = t_and(res, member_of(x, b))
                if res is False:
                    return False
            return res
        if op == "intersects":
            if not isinstance(a, tuple) or not isinstance(b, tuple):
                return UNKNOWN
            res = False
            for x in a:
                res = t_or(res, member_of(x, b))
                if res is True:
                    return True
            return res
        if op == "matches":
            if not isinstance(a, str) or not isinstance(b, str):
                return UNKNOWN
            return re.fullmatch(b, a) is not None
        return self.arith(op, a, b)

    def arith(self, op, a, b):
        if a is UNKNOWN or b is UNKNOWN or a is None or b is None:
            return UNKNOWN
        num = lambda v: isinstance(v, (int, decimal.Decimal)) and not isinstance(v, bool)
        try:
            if num(a) and num(b):
                if op == "+":
                    return a + b
                if op == "-":
                    return a - b
                if op == "*":
                    return a * b
                if op == "/":
                    if b == 0:
                        return UNKNOWN
                    return decimal.Decimal(a) / decimal.Decimal(b)
            if isinstance(a, Timestamp) and isinstance(b, Duration) and op in "+-":
                return Timestamp(a.ns + b.ns if op == "+" else a.ns - b.ns)
            if isinstance(a, Timestamp) and isinstance(b, Timestamp) and op == "-":
                return Duration(a.ns - b.ns)
            if isinstance(a, Duration) and isinstance(b, Duration) and op in "+-":
                return Duration(a.ns + b.ns if op == "+" else a.ns - b.ns)
            if isinstance(a, Money) and isinstance(b, Money) and op in "+-":
                if a.currency != b.currency:
                    return UNKNOWN
                return Money(a.amount + b.amount if op == "+" else a.amount - b.amount, a.currency)
            if isinstance(a, Money) and num(b) and op in "*/":
                if op == "/" and b == 0:
                    return UNKNOWN
                return Money(a.amount * b if op == "*" else a.amount / decimal.Decimal(b), a.currency)
        except decimal.InvalidOperation:
            return UNKNOWN
        return UNKNOWN

    def e_Quant(self, e: A.Quant):
        coll = self.ev(e.coll)
        if not isinstance(coll, tuple):
            return UNKNOWN
        acc = False if e.kind in ("any", "none") else True
        for x in coll:
            self.scopes.append({e.var: x})
            try:
                v = as_bool(self.ev(e.body))
            finally:
                self.scopes.pop()
            if e.kind == "all":
                acc = t_and(acc, v)
                if acc is False:
                    break
            else:
                acc = t_or(acc, v)
                if acc is True:
                    break
        return t_not(acc) if e.kind == "none" else acc

    def e_DefaultExpr(self, e: A.DefaultExpr):
        v = self.ev(e.expr)
        return self.ev(e.fallback) if v is UNKNOWN else v

    def e_PathQuery(self, e: A.PathQuery):
        src, dst = self.ev(e.src), self.ev(e.dst)
        if src is UNKNOWN or dst is UNKNOWN or "graph" not in self.data:
            return UNKNOWN
        at = self.ev(e.as_of) if e.as_of is not None else self.now
        if not isinstance(at, Timestamp):
            return UNKNOWN
        s = src.value if isinstance(src, UID) else src
        d = dst.value if isinstance(dst, UID) else dst
        alts = parse_edge_expr(e.edge_expr)
        edges = [x for x in self.data["graph"] if _valid_at(x, at)]
        negative = set(self.data.get("negative_edge_types", NEGATIVE_EDGE_TYPES))
        for x in edges:
            if x["type"] in negative and {x["from"], x["to"]} == {s, d}:
                return False
        allow_unverified = bool(self.data.get("allow_unverified_edges", False))
        adj: dict = {}
        for x in edges:
            if x["type"] in negative:
                continue
            if not allow_unverified and not x.get("verified", True):
                continue
            if any(_edge_matches(x, alt) for alt in alts):
                adj.setdefault(x["from"], []).append(x["to"])
        seen, frontier, visited_edges = {s}, deque([(s, 0)]), 0
        while frontier:
            node, depth = frontier.popleft()
            if depth >= e.depth:
                continue
            for nxt in adj.get(node, ()):
                visited_edges += 1
                if visited_edges > MAX_FANOUT:
                    return UNKNOWN
                if nxt == d:
                    return True
                if nxt not in seen:
                    seen.add(nxt)
                    frontier.append((nxt, depth + 1))
        return False


def _valid_at(edge, at: Timestamp) -> bool:
    vf, vu = edge.get("valid_from"), edge.get("valid_until")
    if isinstance(vf, Timestamp) and at.ns < vf.ns:
        return False
    if isinstance(vu, Timestamp) and at.ns >= vu.ns:
        return False
    return True


def _edge_matches(edge, alt) -> bool:
    etype, preds = alt
    if edge["type"] != etype:
        return False
    attrs = edge.get("attrs", {})
    for name, op, vals in preds:
        v = attrs.get(name)
        if v is None:
            return False
        sv = v.value if isinstance(v, Code) else str(v)
        if sv not in vals:
            return False
    return True
