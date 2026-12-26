"""Static checks for CPL 1.0: name resolution, typing and static rules SR-1..SR-9 (architecture §14.1.6)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import ast as A
from .functions import SIGNATURES
from .parser import parse_edge_expr
from .values import level_of, parse_duration

LAYERS = ["CONSTITUTIONAL", "SOVEREIGN", "REGULATORY", "PLATFORM", "FRAMEWORK", "TENANT", "ORG_UNIT", "RESOURCE", "PRINCIPAL"]
NON_OVERRIDABLE_LAYERS = {"CONSTITUTIONAL", "SOVEREIGN", "REGULATORY"}
COMBINING = {"deny-overrides", "permit-overrides", "first-applicable", "only-one-applicable", "most-restrictive", "ordered-deny-overrides"}
MODES = {"ENFORCE", "MONITOR", "SIMULATE", "DISABLED"}
SALIENCE = {"S0", "S1", "S2", "S3", "S4", "S5"}
MAX_PATH_DEPTH = 6
NUMERIC = {"Int", "Decimal", "Number"}


@dataclass
class Issue:
    rule: str
    line: int
    col: int
    message: str

    def __str__(self):
        return f"{self.line}:{self.col}: [{self.rule}] {self.message}"


class Registry:
    """Registry snapshot used for static checking (Attribute, Action, Obligation, Relationship Type,
    code lists, policy kinds). Loaded from a JSON-like dict."""

    def __init__(self, d: dict):
        self.attributes = d.get("attributes", {})
        self.actions = set(d.get("actions", []))
        self.action_prefixes = tuple(d.get("action_prefixes", []))
        self.codes = set(d.get("codes", []))
        self.code_prefixes = tuple(d.get("code_prefixes", []))
        self.obligations = d.get("obligations", {})
        self.relationship_types = set(d.get("relationship_types", []))
        self.policy_kinds = set(d.get("policy_kinds", []))
        self.functions = set(d.get("functions", list(SIGNATURES)))

    def attr(self, dotted: str):
        if dotted in self.attributes:
            return self.attributes[dotted]
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):
            wild = ".".join(parts[:i]) + ".*"
            if wild in self.attributes:
                return self.attributes[wild]
        return None

    def code_known(self, code: str) -> bool:
        return (code in self.codes or level_of(code) is not None or code in self.obligations
                or any(code == p.rstrip(".") or code.startswith(p) for p in self.code_prefixes))

    def action_known(self, a: str) -> bool:
        return a in self.actions or any(a.startswith(p) for p in self.action_prefixes)


def _split(t: str):
    if t.startswith("List<") and t.endswith(">"):
        return "List", t[5:-1]
    if t.startswith("Level:"):
        return "Level", t[6:]
    return t, None


def assignable(actual: str, expected: str) -> bool:
    if actual == "Any" or expected == "Any" or actual == expected:
        return True
    if actual == "Null":
        return True
    ab, ae = _split(actual)
    eb, ee = _split(expected)
    if expected == "Number" or (expected == "Decimal" and actual == "Int"):
        return actual in NUMERIC
    if eb == "Code" and ab in ("Code", "Level"):
        return True
    if eb == "List" and ab == "List":
        return assignable(ae, ee)
    if eb == "Level" and ab == "Level":
        return ae == ee
    return False


def unify(a: str, b: str) -> str:
    if a == b:
        return a
    if a in NUMERIC and b in NUMERIC:
        return "Decimal"
    if a == "Null":
        return b
    if b == "Null":
        return a
    if _split(a)[0] in ("Code", "Level") and _split(b)[0] in ("Code", "Level"):
        return "Code"
    return "Any"


class Checker:
    def __init__(self, reg: Registry):
        self.reg = reg
        self.issues: list[Issue] = []
        self.scope: dict[str, str] = {}

    def err(self, rule, node, msg):
        self.issues.append(Issue(rule, getattr(node, "line", 0), getattr(node, "col", 0), msg))

    # ---- declarations ----
    def document(self, doc: A.Document):
        if doc.cpl_version is not None and doc.cpl_version.split(".")[0] != "1":
            self.err("SR-1", doc, f"unsupported CPL version {doc.cpl_version}")
        for item in doc.items:
            self.item(item, None)
        return self.issues

    def item(self, it, inherited_layer):
        if isinstance(it, A.PolicySet):
            if it.layer is not None and it.layer not in LAYERS:
                self.err("SR-1", it, f"unknown layer {it.layer}")
            if it.combining not in COMBINING:
                self.err("SR-1", it, f"unknown combining algorithm {it.combining}")
            if it.mode not in MODES:
                self.err("SR-1", it, f"unknown mode {it.mode}")
            for m in it.members:
                self.item(m, it.layer or inherited_layer)
        else:
            self.policy(it, inherited_layer)

    def policy(self, p: A.Policy, inherited_layer):
        if p.layer not in LAYERS:
            self.err("SR-1", p, f"unknown layer {p.layer}")
        if inherited_layer and p.layer != inherited_layer:
            self.err("SR-8", p, f"policy layer {p.layer} differs from its policy set layer {inherited_layer}")
        if p.combining not in COMBINING:
            self.err("SR-1", p, f"unknown combining algorithm {p.combining}")
        if p.mode not in MODES:
            self.err("SR-1", p, f"unknown mode {p.mode}")
        if self.reg.policy_kinds and p.kind not in self.reg.policy_kinds:
            self.err("SR-1", p, f"unknown policy kind {p.kind}")
        if not -1000 <= p.priority <= 1000:
            self.err("SR-2", p, "priority must be within -1000..1000")
        for j in p.jurisdictions:
            if not self.reg.code_known(j):
                self.err("SR-1", p, f"unknown jurisdiction {j}")
        if p.layer in NON_OVERRIDABLE_LAYERS and (p.overridable or p.override_constraints is not None):
            self.err("SR-8", p, f"{p.layer} policies cannot be overridable")
        if p.override_constraints is not None and not p.overridable:
            self.err("SR-8", p, "override_constraints requires overridable = true")
        self.scope = {}
        if p.target is not None:
            self.expect_bool(p.target, "target")
        for name, e in p.lets:
            if name in self.scope:
                self.err("SR-1", e, f"duplicate let {name}")
            self.scope[name] = self.expr(e)
        ids = set()
        for i, r in enumerate(p.rules):
            if r.rule_id in ids:
                self.err("SR-1", r, f"duplicate rule id {r.rule_id}")
            ids.add(r.rule_id)
            self.rule(r, p, last=(i == len(p.rules) - 1))
        if p.override_constraints is not None:
            self.expect_bool(p.override_constraints, "override_constraints")
        for o in p.obligations + p.advice:
            self.obligation(o)

    def rule(self, r: A.Rule, p: A.Policy, last: bool):
        if r.cond is None and not last:
            self.err("SR-5", r, "'otherwise' is only allowed on the last rule")
        if r.cond is not None:
            self.expect_bool(r.cond, f"rule {r.rule_id} condition")
        if not -1000 <= r.priority <= 1000:
            self.err("SR-2", r, "priority must be within -1000..1000")
        if r.salience is not None:
            if r.salience not in SALIENCE:
                self.err("SR-1", r, f"unknown salience {r.salience}")
            elif r.salience == "S0" and p.layer != "CONSTITUTIONAL":
                self.err("SR-8", r, "salience S0 is reserved for the CONSTITUTIONAL layer")
        args = r.effect_args
        if r.effect == "CHALLENGE":
            if not ("aal" in args or "methods" in args):
                self.err("SR-5", r, "CHALLENGE requires aal or methods")
            for k in args:
                if k not in ("aal", "methods", "reason"):
                    self.err("SR-5", r, f"unknown CHALLENGE argument {k}")
            if "reason" in args and not assignable(self.expr(args["reason"]), "String"):
                self.err("SR-2", args["reason"], "reason must be a String")
            if "aal" in args and not assignable(self.expr(args["aal"]), "Level:AAL"):
                self.err("SR-2", args["aal"], "aal must be an AAL level")
            if "methods" in args and not assignable(self.expr(args["methods"]), "List<Code>"):
                self.err("SR-2", args["methods"], "methods must be a list of codes")
        elif r.effect == "DEFER":
            if "queue" not in args:
                self.err("SR-5", r, "DEFER requires queue")
            for k, e in args.items():
                if k not in ("queue", "reason"):
                    self.err("SR-5", r, f"unknown DEFER argument {k}")
                elif k == "queue" and not assignable(self.expr(e), "Code"):
                    self.err("SR-2", e, "queue must be a code")
                elif k == "reason" and not assignable(self.expr(e), "String"):
                    self.err("SR-2", e, "reason must be a String")
        for o in r.obligations + r.advice:
            self.obligation(o)
        if r.explain:
            for slot in re.findall(r"\{([A-Za-z_][A-Za-z0-9_.]*)\}", r.explain):
                if slot not in self.scope and self.reg.attr(slot) is None:
                    self.err("SR-1", r, f"explanation slot {{{slot}}} is neither a let nor a registered attribute")

    def obligation(self, o: A.ObligationSpec):
        spec = self.reg.obligations.get(o.code)
        if spec is None:
            self.err("SR-6", o, f"unknown obligation {o.code}")
            return
        params = spec.get("params", {})
        for k, e in o.args.items():
            if k not in params:
                self.err("SR-6", e, f"obligation {o.code} has no parameter {k}")
            elif not assignable(self.expr(e), params[k]):
                self.err("SR-6", e, f"obligation {o.code} parameter {k} expects {params[k]}")
        for k in spec.get("required", []):
            if k not in o.args:
                self.err("SR-6", o, f"obligation {o.code} requires parameter {k}")
        if o.cond is not None:
            self.expect_bool(o.cond, "obligation condition")

    # ---- expressions ----
    def expect_bool(self, e, what):
        t = self.expr(e)
        if not assignable(t, "Bool"):
            self.err("SR-2", e, f"{what} must be Bool, found {t}")

    def expr(self, e) -> str:
        m = getattr(self, "e_" + type(e).__name__)
        return m(e)

    def e_Lit(self, e: A.Lit):
        k = e.kind
        if k == "BOOL":
            return "Bool"
        if k == "INT":
            return "Int"
        if k == "DEC":
            return "Decimal"
        if k == "STRING":
            return "String"
        if k == "NULL":
            return "Null"
        if k == "TS":
            return "Timestamp"
        if k == "UID":
            return "UID"
        if k == "DUR":
            try:
                parse_duration(e.value)
            except ValueError as ex:
                self.err("SR-9", e, str(ex))
            return "Duration"
        if k == "ACTION":
            if not self.reg.action_known(e.value):
                self.err("SR-1", e, f"unknown action {e.value}")
            return "Action"
        if k == "CODE":
            lv = level_of(e.value)
            if lv:
                return "Level:" + lv[0]
            if not self.reg.code_known(e.value):
                self.err("SR-1", e, f"unknown code {e.value}")
            return "Code"
        return "Any"

    def e_AttrRef(self, e: A.AttrRef):
        if not e.path:
            return "Any"
        spec = self.reg.attr(e.dotted)
        if spec is None:
            self.err("SR-1", e, f"unknown attribute {e.dotted}")
            return "Any"
        purposes = spec.get("purposes")
        if purposes is not None and "ACCESS_DECISION" not in purposes:
            self.err("SR-3", e, f"attribute {e.dotted} is not permitted for purpose ACCESS_DECISION")
        return spec.get("type", "Any")

    def e_Var(self, e: A.Var):
        if e.name in self.scope:
            return self.scope[e.name]
        self.err("SR-1", e, f"unknown name {e.name}")
        return "Any"

    def e_Member(self, e: A.Member):
        bt = self.expr(e.base)
        if bt == "Money":
            if e.name == "amount":
                return "Decimal"
            if e.name == "currency":
                return "Code"
        if bt in ("Any", "Document"):
            return "Any"
        self.err("SR-2", e, f"type {bt} has no member {e.name}")
        return "Any"

    def e_Index(self, e: A.Index):
        bt = self.expr(e.base)
        it = self.expr(e.index)
        if not assignable(it, "Int"):
            self.err("SR-2", e, "index must be Int")
        b, inner = _split(bt)
        if b == "List":
            return inner
        if bt != "Any":
            self.err("SR-2", e, f"cannot index {bt}")
        return "Any"

    def e_ListLit(self, e: A.ListLit):
        if not e.items:
            return "List<Any>"
        t = self.expr(e.items[0])
        for it in e.items[1:]:
            t = unify(t, self.expr(it))
        return f"List<{t}>"

    def e_Call(self, e: A.Call):
        if e.name not in SIGNATURES or e.name not in self.reg.functions:
            self.err("SR-1", e, f"unknown function {e.name}")
            for a in e.args:
                self.expr(a)
            return "Any"
        params, named, ret = SIGNATURES[e.name]
        if len(e.args) != len(params):
            self.err("SR-2", e, f"{e.name} takes {len(params)} positional arguments, got {len(e.args)}")
        for a, pt in zip(e.args, params):
            at = self.expr(a)
            if not assignable(at, pt):
                self.err("SR-2", a, f"{e.name} expects {pt}, found {at}")
        for k, a in e.kwargs.items():
            if k not in named:
                self.err("SR-2", a, f"{e.name} has no named parameter {k}")
                continue
            at = self.expr(a)
            if not assignable(at, named[k]):
                self.err("SR-2", a, f"{e.name}({k}=) expects {named[k]}, found {at}")
        if e.name in ("min", "max") and e.args:
            b, inner = _split(self.expr(e.args[0]))
            return inner if b == "List" else "Any"
        return ret

    def e_Unary(self, e: A.Unary):
        t = self.expr(e.operand)
        if e.op == "not":
            if not assignable(t, "Bool"):
                self.err("SR-2", e, f"'not' needs Bool, found {t}")
            return "Bool"
        if t in NUMERIC or t in ("Duration", "Any"):
            return t
        self.err("SR-2", e, f"cannot negate {t}")
        return "Any"

    def e_Binary(self, e: A.Binary):
        op = e.op
        lt, rt = self.expr(e.left), self.expr(e.right)
        if op in ("and", "or", "implies"):
            for t, side in ((lt, e.left), (rt, e.right)):
                if not assignable(t, "Bool"):
                    self.err("SR-2", side, f"'{op}' needs Bool, found {t}")
            return "Bool"
        if op in ("==", "!="):
            if not (assignable(lt, rt) or assignable(rt, lt) or unify(lt, rt) != "Any"):
                self.err("SR-2", e, f"cannot compare {lt} with {rt}")
            return "Bool"
        if op in ("<", "<=", ">", ">="):
            lb, ls = _split(lt)
            rb, rs = _split(rt)
            ok = ("Any" in (lt, rt) or (lt in NUMERIC and rt in NUMERIC)
                  or (lt == rt and lt in ("Timestamp", "Duration", "Money"))
                  or (lb == "Level" and rb == "Level" and ls == rs))
            if not ok:
                self.err("SR-2", e, f"cannot order {lt} and {rt}")
            return "Bool"
        if op == "in":
            rb, ri = _split(rt)
            if rt != "Any" and (rb != "List" or not (assignable(lt, ri) or assignable(ri, lt))):
                self.err("SR-2", e, f"'in' needs a list of {lt}, found {rt}")
            return "Bool"
        if op == "contains":
            lb, li = _split(lt)
            if lt == "String" and rt in ("String", "Any"):
                return "Bool"
            if lt != "Any" and (lb != "List" or not (assignable(rt, li) or assignable(li, rt))):
                self.err("SR-2", e, f"'contains' needs a list of {rt} or a String, found {lt}")
            return "Bool"
        if op in ("subset_of", "intersects"):
            for t, side in ((lt, e.left), (rt, e.right)):
                if t != "Any" and _split(t)[0] != "List":
                    self.err("SR-2", side, f"'{op}' needs lists, found {t}")
            return "Bool"
        if op == "matches":
            if not assignable(lt, "String"):
                self.err("SR-2", e.left, f"'matches' needs String, found {lt}")
            if not (isinstance(e.right, A.Lit) and e.right.kind == "STRING"):
                self.err("SR-2", e.right, "'matches' needs a string literal pattern")
            else:
                pat = e.right.value
                if len(pat) > 256 or re.search(r"\\[1-9]|\(\?P=|\(\?<?[=!]", pat):
                    self.err("SR-4", e.right, "pattern must be ≤ 256 characters without back-references or look-around")
                else:
                    try:
                        re.compile(pat)
                    except re.error as ex:
                        self.err("SR-2", e.right, f"invalid pattern: {ex}")
            return "Bool"
        if op in ("+", "-"):
            if lt in NUMERIC and rt in NUMERIC:
                return "Decimal" if "Decimal" in (lt, rt) else "Int"
            if lt == "Timestamp" and rt == "Duration":
                return "Timestamp"
            if op == "-" and lt == "Timestamp" and rt == "Timestamp":
                return "Duration"
            if lt == rt and lt in ("Duration", "Money"):
                return lt
            if "Any" in (lt, rt):
                return "Any"
            self.err("SR-2", e, f"cannot apply '{op}' to {lt} and {rt}")
            return "Any"
        if op in ("*", "/"):
            if lt in NUMERIC and rt in NUMERIC:
                return "Decimal" if op == "/" or "Decimal" in (lt, rt) else "Int"
            if lt == "Money" and rt in NUMERIC:
                return "Money"
            if "Any" in (lt, rt):
                return "Any"
            self.err("SR-2", e, f"cannot apply '{op}' to {lt} and {rt}")
            return "Any"
        self.err("SR-2", e, f"unknown operator {op}")
        return "Any"

    def e_Quant(self, e: A.Quant):
        ct = self.expr(e.coll)
        b, inner = _split(ct)
        if ct != "Any" and b != "List":
            self.err("SR-2", e.coll, f"quantifier needs a list, found {ct}")
            inner = "Any"
        if isinstance(e.coll, A.AttrRef):
            spec = self.reg.attr(e.coll.dotted) or {}
            if spec.get("max_cardinality") is None:
                self.err("SR-4", e.coll, f"attribute {e.coll.dotted} has no declared max_cardinality")
        elif not isinstance(e.coll, (A.ListLit, A.Var)):
            self.err("SR-4", e.coll, "quantifiers range only over list literals, lets, or bounded attributes")
        saved = self.scope.get(e.var)
        self.scope[e.var] = inner or "Any"
        bt = self.expr(e.body)
        if saved is None:
            del self.scope[e.var]
        else:
            self.scope[e.var] = saved
        if not assignable(bt, "Bool"):
            self.err("SR-2", e.body, f"quantifier body must be Bool, found {bt}")
        return "Bool"

    def e_PathQuery(self, e: A.PathQuery):
        for side in (e.src, e.dst):
            t = self.expr(side)
            if not assignable(t, "UID"):
                self.err("SR-2", side, f"related() endpoints must be UID, found {t}")
        if not 1 <= e.depth <= MAX_PATH_DEPTH:
            self.err("SR-4", e, f"max_depth must be 1..{MAX_PATH_DEPTH}")
        try:
            for edge_type, _ in parse_edge_expr(e.edge_expr):
                if self.reg.relationship_types and edge_type not in self.reg.relationship_types:
                    self.err("SR-1", e, f"unknown relationship type {edge_type}")
        except ValueError as ex:
            self.err("SR-2", e, str(ex))
        if e.as_of is not None and not assignable(self.expr(e.as_of), "Timestamp"):
            self.err("SR-2", e.as_of, "as_of must be a Timestamp")
        return "Bool"

    def e_DefaultExpr(self, e: A.DefaultExpr):
        t = self.expr(e.expr)
        f = self.expr(e.fallback)
        u = unify(t, f)
        if u == "Any" and "Any" not in (t, f):
            self.err("SR-2", e, f"default() fallback {f} is incompatible with {t}")
        return u


def check(doc: A.Document, registry: Registry) -> list[Issue]:
    return Checker(registry).document(doc)
