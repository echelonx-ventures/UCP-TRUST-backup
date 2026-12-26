"""Reference decision engine: compiles CPL and decides requests (architecture §13.8, §14.3–14.6, §15.3–15.6).

Reference semantics fixed by this implementation (and recorded in architecture §15.3.5):
  * A rule whose condition is UNKNOWN counts as fired when its effect is restrictive
    (DENY, CHALLENGE, DEFER, OBLIGATE) and as not fired when its effect is PERMIT.
  * A policy whose target is UNKNOWN contributes only its restrictive results.
  * One precedence order is used everywhere: DENY > DEFER > CHALLENGE > PERMIT > NOT_APPLICABLE.
  * CHALLENGE results merge by the highest AAL and the intersection of allowed methods;
    an empty intersection is unsatisfiable and becomes DENY.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import ast as A
from .evaluator import EvalError, Evaluator, as_bool
from .parser import parse
from .typecheck import LAYERS, Registry, check
from .values import UNKNOWN, Code, from_json, level_of, render, to_json

MAX_CANDIDATE_RULES = 512
RESTRICTIVE = ("DENY", "CHALLENGE", "DEFER", "OBLIGATE")
RANK = {"DENY": 4, "DEFER": 3, "CHALLENGE": 2, "PERMIT": 1, "NA": 0}
SALIENCE_ORDER = {"S0": 0, "S1": 1, "S2": 2, "S3": 3, "S4": 4, "S5": 5, None: 4}


class CompileError(Exception):
    def __init__(self, issues):
        super().__init__("\n".join(str(i) for i in issues))
        self.issues = issues


@dataclass
class Bundle:
    documents: list
    registry: Registry


@dataclass
class Result:
    """Outcome of a rule, policy, set or layer."""
    effect: str = "NA"                       # DENY DEFER CHALLENGE PERMIT NA INDETERMINATE
    aal: str | None = None
    methods: tuple | None = None             # None = unrestricted
    queues: tuple = ()
    obligations: list = field(default_factory=list)
    advice: list = field(default_factory=list)
    matched: list = field(default_factory=list)
    explanations: list = field(default_factory=list)
    deny_sources: list = field(default_factory=list)   # policies that produced DENY (for overrides)
    mandatory_permit: bool = False


def compile_policies(sources, registry: dict | Registry) -> Bundle:
    reg = registry if isinstance(registry, Registry) else Registry(registry)
    if isinstance(sources, str):
        sources = [sources]
    docs, issues = [], []
    for s in sources:
        doc = parse(s)
        issues += check(doc, reg)
        docs.append(doc)
    if issues:
        raise CompileError(issues)
    return Bundle(docs, reg)


# ---- merging ---------------------------------------------------------------------------
def _aal_max(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return a if level_of(a)[1] >= level_of(b)[1] else b


def _merge_challenge(into: Result, other: Result):
    into.aal = _aal_max(into.aal, other.aal)
    if other.methods is not None:
        into.methods = other.methods if into.methods is None else tuple(m for m in into.methods if m in other.methods)


def combine(results: list[Result], algorithm: str) -> Result:
    """Combine ordered results with a combining algorithm (architecture §14.6.1)."""
    live = [r for r in results if r.effect != "NA"]
    if any(r.effect == "INDETERMINATE" for r in live):
        out = Result("INDETERMINATE")
        for r in live:
            out.matched += r.matched
        return out
    if not live:
        return Result("NA")
    if algorithm == "first-applicable":
        return live[0]
    if algorithm == "only-one-applicable":
        if len(live) > 1:
            out = Result("INDETERMINATE")
            for r in live:
                out.matched += r.matched
            return out
        return live[0]
    if algorithm == "permit-overrides":
        winner = "PERMIT" if any(r.effect == "PERMIT" for r in live) else max((r.effect for r in live), key=RANK.get)
    else:   # deny-overrides, ordered-deny-overrides, most-restrictive (equivalent under the single order)
        winner = max((r.effect for r in live), key=RANK.get)
    out = Result(winner)
    for r in live:
        if r.effect == winner:
            out.obligations += r.obligations
            out.advice += r.advice
            out.matched += r.matched
            out.explanations += r.explanations
            out.deny_sources += r.deny_sources
            out.mandatory_permit = out.mandatory_permit or r.mandatory_permit
            if winner == "CHALLENGE":
                _merge_challenge(out, r)
            if winner == "DEFER":
                out.queues = tuple(sorted(set(out.queues) | set(r.queues)))
    return _finalize_challenge(out)


def _finalize_challenge(r: Result) -> Result:
    if r.effect == "CHALLENGE" and r.methods is not None and len(r.methods) == 0:
        r.effect = "DENY"
        r.explanations.append("Step-up requirements cannot all be met (no allowed method satisfies every rule).")
    return r


# ---- evaluation ------------------------------------------------------------------------
class Decider:
    def __init__(self, bundle: Bundle, request: dict):
        self.bundle = bundle
        attrs = request.get("attributes", {})
        self.attributes = attrs
        self.data = request.get("data", {})
        now = request.get("now")
        if now is None:
            now = self.attributes.get("context", {}).get("time", UNKNOWN) if isinstance(self.attributes.get("context"), dict) else UNKNOWN
        self.now = now
        self.jurisdictions = request.get("jurisdictions")
        self.shadow: list = []
        self.mandatory: list = []
        self.rule_count = 0

    def obligations(self, ev: Evaluator, specs, where):
        out = []
        for o in specs:
            c = as_bool(ev.ev(o.cond)) if o.cond is not None else True
            if c is False:
                continue
            args = {k: ev.ev(v) for k, v in o.args.items()}
            out.append({"type": o.code, "parameters": args, "source": where})
        return out

    def rule(self, ev: Evaluator, p: A.Policy, r: A.Rule, target_unknown: bool) -> Result:
        self.rule_count += 1
        if self.rule_count > MAX_CANDIDATE_RULES:
            raise EvalError("candidate rule limit exceeded")
        cond = True if r.cond is None else as_bool(ev.ev(r.cond))
        indeterminate = cond is UNKNOWN or target_unknown
        if cond is False:
            return Result("NA")
        if indeterminate and r.effect == "PERMIT":
            return Result("NA")
        where = f"{p.name}@v{p.version}#{r.rule_id}"
        res = Result("NA" if r.effect == "OBLIGATE" else r.effect)
        res.matched.append({"policy": p.name, "version": p.version, "rule": r.rule_id, "effect": r.effect,
                            "indeterminate": indeterminate, "layer": p.layer})
        res.obligations = self.obligations(ev, r.obligations, where)
        res.advice = self.obligations(ev, r.advice, where)
        if r.effect == "CHALLENGE":
            aal = ev.ev(r.effect_args["aal"]) if "aal" in r.effect_args else None
            res.aal = (aal.value if isinstance(aal, Code) else "AAL3") if aal is not None else None
            if "methods" in r.effect_args:
                ms = ev.ev(r.effect_args["methods"])
                res.methods = tuple(sorted({m.value for m in ms if isinstance(m, Code)})) if isinstance(ms, tuple) else None
        if r.effect == "DEFER":
            q = ev.ev(r.effect_args["queue"])
            res.queues = (q.value if isinstance(q, Code) else "DEFAULT_REVIEW",)
        if r.effect == "DENY":
            res.deny_sources.append(p)
        if r.explain:
            res.explanations.append(self.render(ev, r.explain))
        if r.effect == "PERMIT" and r.salience == "S0" and p.layer == "CONSTITUTIONAL" and not indeterminate and p.mode == "ENFORCE":
            self.mandatory.append(res)
        return res

    def render(self, ev: Evaluator, template: str) -> str:
        import re

        def sub(m):
            name = m.group(1)
            if "." in name:
                root, *path = name.split(".")
                return render(ev.lookup_attr(root, path))
            return render(ev.lookup_var(name))
        return re.sub(r"\{([A-Za-z_][A-Za-z0-9_.]*)\}", sub, template)

    def policy(self, p: A.Policy) -> Result:
        if p.mode in ("DISABLED", "SIMULATE"):
            return Result("NA")
        if p.jurisdictions and self.jurisdictions is not None and not set(p.jurisdictions) & set(self.jurisdictions):
            return Result("NA")
        ev = Evaluator(self.attributes, self.data, self.now)
        ev.lets = dict(p.lets)
        target = True if p.target is None else as_bool(ev.ev(p.target))
        if target is False:
            return Result("NA")
        target_unknown = target is UNKNOWN
        order = sorted(range(len(p.rules)), key=lambda i: (SALIENCE_ORDER.get(p.rules[i].salience, 4), -p.rules[i].priority, i))
        results, obligate = [], []
        for i in order:
            r = p.rules[i]
            res = self.rule(ev, p, r, target_unknown)
            if r.effect == "OBLIGATE" and res.matched:
                obligate.append(res)
                continue
            results.append(res)
            if p.combining == "first-applicable" and res.effect != "NA":
                break
        out = combine(results, p.combining)
        if out.effect == "PERMIT":
            for o in obligate:
                out.obligations += o.obligations
                out.matched += o.matched
            out.obligations += self.obligations(ev, p.obligations, f"{p.name}@v{p.version}")
            out.advice += self.obligations(ev, p.advice, f"{p.name}@v{p.version}")
        if p.mode == "MONITOR":
            self.shadow.append({"policy": p.name, "version": p.version, "effect": out.effect})
            return Result("NA")
        return out

    def item(self, it) -> Result:
        if isinstance(it, A.PolicySet):
            if it.mode in ("DISABLED", "SIMULATE"):
                return Result("NA")
            ordered = sorted(it.members, key=lambda m: -getattr(m, "priority", 0))
            res = combine([self.item(m) for m in ordered], it.combining)
            if it.mode == "MONITOR":
                self.shadow.append({"policyset": it.name, "effect": res.effect})
                return Result("NA")
            return res
        return self.policy(it)

    def layer_of(self, it) -> str:
        if isinstance(it, A.PolicySet):
            return it.layer or "TENANT"
        return it.layer

    def override_valid(self, deny: Result, lower_permit: bool) -> bool:
        if not lower_permit or not deny.deny_sources:
            return False
        for p in deny.deny_sources:
            if not p.overridable:
                return False
            if p.override_constraints is not None:
                ev = Evaluator(self.attributes, self.data, self.now)
                ev.lets = dict(p.lets)
                if as_bool(ev.ev(p.override_constraints)) is not True:
                    return False
        return True

    def decide(self) -> dict:
        try:
            by_layer: dict[str, list] = {}
            items = [it for d in self.bundle.documents for it in d.items]
            for it in sorted(items, key=lambda m: -getattr(m, "priority", 0)):
                by_layer.setdefault(self.layer_of(it), []).append(it)
            layer_results = [(L, combine([self.item(it) for it in by_layer.get(L, [])], "deny-overrides")) for L in LAYERS]
        except EvalError as ex:
            return self.output("INDETERMINATE", Result("INDETERMINATE"), str(ex))
        # Constitutional mandatory permits (life-safety egress, override channels) win over everything.
        if self.mandatory:
            m = Result("PERMIT")
            for r in self.mandatory:
                m.obligations += r.obligations
                m.matched += r.matched
                m.explanations += r.explanations
            return self.output("PERMIT", m, "CONSTITUTIONAL_MANDATORY_PERMIT")
        # Layer combining rule (§14.6.2)
        permit_acc, restrict_acc = Result("PERMIT"), None
        permit_found = False
        for idx, (L, r) in enumerate(layer_results):
            if r.effect == "INDETERMINATE":
                return self.output("INDETERMINATE", r, f"LAYER_{L}")
            if r.effect == "DENY":
                lower_permit = any(lr.effect == "PERMIT" for _, lr in layer_results[idx + 1:])
                if not self.override_valid(r, lower_permit):
                    return self.output("DENY", r, f"LAYER_{L}")
                continue
            if r.effect == "PERMIT":
                permit_found = True
                permit_acc.obligations += r.obligations
                permit_acc.advice += r.advice
                permit_acc.matched += r.matched
                permit_acc.explanations += r.explanations
            elif r.effect in ("CHALLENGE", "DEFER"):
                restrict_acc = r if restrict_acc is None else combine([restrict_acc, r], "deny-overrides")
        if restrict_acc is not None:
            return self.output(restrict_acc.effect, restrict_acc, "COMBINED")
        if not permit_found:
            return self.output("DENY", Result("DENY"), "DEFAULT_DENY")
        return self.output("PERMIT", permit_acc, "COMBINED")

    def output(self, outcome: str, r: Result, deciding: str) -> dict:
        obligations = _dedupe(r.obligations)
        if outcome == "PERMIT" and obligations:
            outcome = "PERMIT_WITH_OBLIGATIONS"
        out = {
            "outcome": outcome,
            "deciding": deciding,
            "obligations": [{"type": o["type"], "parameters": to_json(o["parameters"])} for o in obligations],
            "matched_rules": [f"{m['policy']}@v{m['version']}#{m['rule']}" for m in r.matched],
            "explanations": r.explanations,
            "shadow": self.shadow,
        }
        if outcome == "CHALLENGE":
            out["challenge"] = {"aal": r.aal, "methods": list(r.methods) if r.methods is not None else None}
        if outcome == "DEFER":
            out["defer"] = {"queues": list(r.queues)}
        return out


def _dedupe(obls):
    seen, out = set(), []
    for o in obls:
        key = (o["type"], json.dumps(to_json(o["parameters"]), sort_keys=True))
        if key not in seen:
            seen.add(key)
            out.append(o)
    out.sort(key=lambda o: (o["type"], json.dumps(to_json(o["parameters"]), sort_keys=True)))
    return out


def decide(bundle: Bundle, request: dict) -> dict:
    """request: decoded values (see values.from_json) with keys attributes, data, jurisdictions, now."""
    return Decider(bundle, request).decide()


def decide_json(bundle: Bundle, request_json: dict) -> dict:
    return decide(bundle, from_json(request_json))
