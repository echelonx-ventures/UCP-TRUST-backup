"""Recursive-descent parser for CPL 1.0 (architecture §14.1.4 syntactic grammar)."""
from __future__ import annotations

import re

from . import ast as A
from .lexer import ROOTS, LexError, Token, tokenize

_VERSION = re.compile(r"^v(\d+)$")
CMP_OPS = {"==", "!=", "<", "<=", ">", ">="}
CMP_KWS = {"in", "contains", "subset_of", "intersects", "matches"}


class ParseError(Exception):
    def __init__(self, msg, tok: Token):
        super().__init__(f"{tok.line}:{tok.col}: {msg} (found {tok.kind} {tok.text!r})")
        self.line, self.col = tok.line, tok.col


class Parser:
    def __init__(self, src: str):
        self.toks = tokenize(src)
        self.i = 0
        self.let_names: set[str] = set()
        self.bound_vars: list[str] = []

    # ---- token helpers ----
    @property
    def tok(self) -> Token:
        return self.toks[self.i]

    def peek(self, k=1) -> Token:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def at(self, kind, text=None) -> bool:
        t = self.tok
        return t.kind == kind and (text is None or t.text == text)

    def at_kw(self, *words) -> bool:
        return self.tok.kind == "KW" and self.tok.text in words

    def at_op(self, op) -> bool:
        return self.tok.kind == "OP" and self.tok.text == op

    def take(self) -> Token:
        t = self.tok
        self.i += 1
        return t

    def expect(self, kind, text=None) -> Token:
        if not self.at(kind, text):
            raise ParseError(f"expected {text or kind}", self.tok)
        return self.take()

    def expect_kw(self, w):
        return self.expect("KW", w)

    def expect_op(self, o):
        return self.expect("OP", o)

    # ---- document ----
    def document(self) -> A.Document:
        doc = A.Document(line=1, col=1)
        if self.at_kw("cpl"):
            self.take()
            v = self.take()
            if v.kind not in ("DEC", "INT"):
                raise ParseError("expected language version", v)
            doc.cpl_version = v.text
        while not self.at("EOF"):
            if self.at_kw("policyset"):
                doc.items.append(self.policyset())
            elif self.at_kw("policy"):
                doc.items.append(self.policy())
            else:
                raise ParseError("expected 'policy' or 'policyset'", self.tok)
        if not doc.items:
            raise ParseError("document has no policies", self.tok)
        return doc

    def version_tag(self) -> int:
        t = self.take()
        m = _VERSION.match(t.text) if t.kind == "IDENT" else None
        if not m:
            raise ParseError("expected version tag such as v3", t)
        return int(m.group(1))

    def alg_name(self) -> str:
        parts = [self.expect("IDENT").text]
        while self.at_op("-"):
            self.take()
            parts.append(self.expect("IDENT").text)
        return "-".join(parts)

    def policyset(self) -> A.PolicySet:
        t = self.expect_kw("policyset")
        ps = A.PolicySet(line=t.line, col=t.col)
        ps.name = self.expect("STRING").value
        ps.version = self.version_tag()
        while self.at_kw("layer", "combining", "mode", "scope"):
            k = self.take().text
            self.expect_op("=")
            if k == "layer":
                ps.layer = self.expect("CODE").text
            elif k == "combining":
                ps.combining = self.alg_name()
            elif k == "mode":
                ps.mode = self.expect("CODE").text
            else:
                ps.scope = self.expect("UID").value
        self.expect_op("{")
        while not self.at_op("}"):
            if self.at_kw("policyset"):
                ps.members.append(self.policyset())
            elif self.at_kw("policy"):
                ps.members.append(self.policy())
            else:
                raise ParseError("expected policy or policyset", self.tok)
        self.expect_op("}")
        if not ps.members:
            raise ParseError("empty policyset", self.tok)
        return ps

    def policy(self) -> A.Policy:
        t = self.expect_kw("policy")
        p = A.Policy(line=t.line, col=t.col)
        p.name = self.expect("STRING").value
        p.version = self.version_tag()
        while self.at_kw("layer", "kind", "combining", "priority", "mode", "jurisdictions", "inherit", "overridable"):
            k = self.take().text
            self.expect_op("=")
            if k in ("layer", "kind", "mode"):
                setattr(p, k, self.expect("CODE").text)
            elif k == "combining":
                p.combining = self.alg_name()
            elif k == "priority":
                p.priority = self.int_lit()
            elif k == "jurisdictions":
                self.expect_op("[")
                p.jurisdictions.append(self.expect("CODE").text)
                while self.at_op(","):
                    self.take()
                    p.jurisdictions.append(self.expect("CODE").text)
                self.expect_op("]")
            else:
                b = self.take()
                if not (b.kind == "KW" and b.text in ("true", "false")):
                    raise ParseError("expected true or false", b)
                setattr(p, k, b.text == "true")
        self.expect_op("{")
        self.let_names = set()
        if self.at_kw("target"):
            self.take()
            self.expect_op(":")
            p.target = self.expr()
        while self.at_kw("let"):
            self.take()
            nt = self.take()
            if nt.kind not in ("IDENT", "CODE"):
                raise ParseError("expected let name", nt)
            self.expect_op("=")
            p.lets.append((nt.text, self.expr()))
            self.let_names.add(nt.text)
        while self.at_kw("rule"):
            p.rules.append(self.rule())
        if not p.rules:
            raise ParseError("policy needs at least one rule", self.tok)
        if self.at_kw("override_constraints"):
            self.take()
            self.expect_op(":")
            p.override_constraints = self.expr()
        if self.at_kw("obligations"):
            p.obligations = self.obligation_list("obligations")
        if self.at_kw("advice"):
            p.advice = self.obligation_list("advice")
        self.expect_op("}")
        return p

    def int_lit(self) -> int:
        neg = False
        if self.at_op("-"):
            self.take()
            neg = True
        v = int(self.expect("INT").text)
        return -v if neg else v

    def rule(self) -> A.Rule:
        t = self.expect_kw("rule")
        r = A.Rule(line=t.line, col=t.col)
        nt = self.take()
        if nt.kind not in ("IDENT", "CODE"):
            raise ParseError("expected rule name", nt)
        r.rule_id = nt.text
        et = self.take()
        if not (et.kind == "KW" and et.text in ("PERMIT", "DENY", "CHALLENGE", "DEFER", "OBLIGATE")):
            raise ParseError("expected effect", et)
        r.effect = et.text
        if self.at_op("{"):
            if r.effect not in ("CHALLENGE", "DEFER"):
                raise ParseError("only CHALLENGE and DEFER take arguments", self.tok)
            r.effect_args = self.arg_block()
        while self.at_kw("priority", "salience"):
            k = self.take().text
            self.expect_op("=")
            if k == "priority":
                r.priority = self.int_lit()
            else:
                r.salience = self.expect("CODE").text
        if self.at_kw("when"):
            self.take()
            r.cond = self.expr()
        elif self.at_kw("otherwise"):
            self.take()
            r.cond = None
        else:
            raise ParseError("expected 'when' or 'otherwise'", self.tok)
        if self.at_kw("obligations"):
            r.obligations = self.obligation_list("obligations")
        if self.at_kw("advice"):
            r.advice = self.obligation_list("advice")
        if self.at_kw("explain"):
            self.take()
            r.explain = self.expect("STRING").value
        return r

    def arg_block(self) -> dict:
        self.expect_op("{")
        args = {}
        while True:
            nt = self.take()
            if nt.kind not in ("IDENT", "KW"):
                raise ParseError("expected argument name", nt)
            self.expect_op(":")
            args[nt.text] = self.expr()
            if self.at_op(","):
                self.take()
                continue
            break
        self.expect_op("}")
        return args

    def obligation_list(self, kw) -> list:
        self.expect_kw(kw)
        self.expect_op(":")
        self.expect_op("[")
        out = [self.obligation()]
        while self.at_op(","):
            self.take()
            out.append(self.obligation())
        self.expect_op("]")
        return out

    def obligation(self) -> A.ObligationSpec:
        ct = self.expect("CODE")
        o = A.ObligationSpec(line=ct.line, col=ct.col, code=ct.text)
        if self.at_op("{"):
            o.args = self.arg_block()
        if self.at_kw("if"):
            self.take()
            o.cond = self.expr()
        return o

    # ---- expressions ----
    def expr(self):
        return self.implies()

    def implies(self):
        left = self.or_()
        if self.at_kw("implies"):
            t = self.take()
            right = self.or_()
            if self.at_kw("implies"):
                raise ParseError("'implies' is non-associative; use parentheses", self.tok)
            return A.Binary(t.line, t.col, "implies", left, right)
        return left

    def or_(self):
        left = self.and_()
        while self.at_kw("or"):
            t = self.take()
            left = A.Binary(t.line, t.col, "or", left, self.and_())
        return left

    def and_(self):
        left = self.not_()
        while self.at_kw("and"):
            t = self.take()
            left = A.Binary(t.line, t.col, "and", left, self.not_())
        return left

    def not_(self):
        if self.at_kw("not"):
            t = self.take()
            return A.Unary(t.line, t.col, "not", self.not_())
        return self.cmp()

    def cmp(self):
        left = self.add()
        t = self.tok
        if (t.kind == "OP" and t.text in CMP_OPS) or (t.kind == "KW" and t.text in CMP_KWS):
            self.take()
            right = self.add()
            nt = self.tok
            if (nt.kind == "OP" and nt.text in CMP_OPS) or (nt.kind == "KW" and nt.text in CMP_KWS):
                raise ParseError("comparisons are non-associative; use parentheses", nt)
            return A.Binary(t.line, t.col, t.text, left, right)
        return left

    def add(self):
        left = self.mul()
        while self.at_op("+") or self.at_op("-"):
            t = self.take()
            left = A.Binary(t.line, t.col, t.text, left, self.mul())
        return left

    def mul(self):
        left = self.unary()
        while self.at_op("*") or self.at_op("/"):
            t = self.take()
            left = A.Binary(t.line, t.col, t.text, left, self.unary())
        return left

    def unary(self):
        if self.at_op("-"):
            t = self.take()
            return A.Unary(t.line, t.col, "neg", self.unary())
        return self.postfix()

    def postfix(self):
        node = self.primary()
        while True:
            if self.at_op("."):
                self.take()
                nt = self.take()
                if nt.kind not in ("IDENT", "KW", "CODE"):
                    raise ParseError("expected member name", nt)
                if isinstance(node, A.AttrRef):
                    node = A.AttrRef(node.line, node.col, node.root, node.path + (nt.text,))
                else:
                    node = A.Member(nt.line, nt.col, node, nt.text)
            elif self.at_op("["):
                t = self.take()
                idx = self.expr()
                self.expect_op("]")
                node = A.Index(t.line, t.col, node, idx)
            else:
                return node

    def primary(self):
        t = self.tok
        k = t.kind
        if k == "STRING":
            self.take(); return A.Lit(t.line, t.col, "STRING", t.value)
        if k == "INT":
            self.take(); return A.Lit(t.line, t.col, "INT", int(t.text))
        if k == "DEC":
            self.take(); return A.Lit(t.line, t.col, "DEC", t.text)
        if k == "DUR":
            self.take(); return A.Lit(t.line, t.col, "DUR", t.text)
        if k == "TS":
            self.take(); return A.Lit(t.line, t.col, "TS", t.value)
        if k == "UID":
            self.take(); return A.Lit(t.line, t.col, "UID", t.value)
        if k == "ACTION":
            self.take(); return A.Lit(t.line, t.col, "ACTION", t.value)
        if k == "CODE":
            self.take()
            if t.text in self.let_names or t.text in self.bound_vars:
                return A.Var(t.line, t.col, t.text)
            return A.Lit(t.line, t.col, "CODE", t.text)
        if k == "KW":
            if t.text in ("true", "false"):
                self.take(); return A.Lit(t.line, t.col, "BOOL", t.text == "true")
            if t.text == "null":
                self.take(); return A.Lit(t.line, t.col, "NULL", None)
            if t.text in ("any", "all", "none"):
                return self.quant()
            if t.text == "related":
                return self.related()
            if t.text == "default":
                self.take(); self.expect_op("(")
                e = self.expr(); self.expect_op(",")
                d = self.expr(); self.expect_op(")")
                return A.DefaultExpr(t.line, t.col, e, d)
            raise ParseError("unexpected keyword", t)
        if k == "IDENT":
            if self.peek().kind == "OP" and self.peek().text == "(":
                return self.call()
            self.take()
            if t.text in ROOTS and self.at_op("."):
                return A.AttrRef(t.line, t.col, t.text, ())
            return A.Var(t.line, t.col, t.text)
        if k == "OP" and t.text == "(":
            self.take()
            e = self.expr()
            self.expect_op(")")
            return e
        if k == "OP" and t.text == "[":
            self.take()
            items = []
            if not self.at_op("]"):
                items.append(self.expr())
                while self.at_op(","):
                    self.take()
                    items.append(self.expr())
            self.expect_op("]")
            return A.ListLit(t.line, t.col, items)
        raise ParseError("expected expression", t)

    def call(self):
        nt = self.take()
        self.expect_op("(")
        c = A.Call(nt.line, nt.col, nt.text, [], {})
        if not self.at_op(")"):
            while True:
                if self.tok.kind in ("IDENT", "KW") and self.peek().kind == "OP" and self.peek().text == "=":
                    name = self.take().text
                    self.take()
                    c.kwargs[name] = self.expr()
                else:
                    if c.kwargs:
                        raise ParseError("positional argument after named argument", self.tok)
                    c.args.append(self.expr())
                if self.at_op(","):
                    self.take()
                    continue
                break
        self.expect_op(")")
        return c

    def quant(self):
        t = self.take()
        vt = self.take()
        if vt.kind not in ("IDENT", "CODE"):
            raise ParseError("expected variable name", vt)
        self.expect_kw("in")
        coll = self.add()
        self.expect_op(":")
        self.bound_vars.append(vt.text)
        try:
            body = self.expr()
        finally:
            self.bound_vars.pop()
        return A.Quant(t.line, t.col, t.text, vt.text, coll, body)

    def related(self):
        t = self.take()
        self.expect_op("(")
        src = self.expr(); self.expect_op(",")
        edge = self.expect("STRING").value; self.expect_op(",")
        dst = self.expr(); self.expect_op(",")
        depth = int(self.expect("INT").text)
        as_of = None
        if self.at_op(","):
            self.take()
            as_of = self.expr()
        self.expect_op(")")
        return A.PathQuery(t.line, t.col, src, edge, dst, depth, as_of)


def parse(src: str) -> A.Document:
    try:
        return Parser(src).document()
    except LexError as ex:
        raise ParseError(str(ex).split(": ", 1)[-1], Token("EOF", "", ex.line, ex.col)) from ex


# ---- Edge-type expressions (§14.1.5) --------------------------------------------------
_EDGE_ALT = re.compile(r"\s*([A-Z][A-Z0-9_]*(?:\.[A-Z0-9_]+)*)\s*(\{([^}]*)\})?\s*")
_EDGE_PRED = re.compile(r"\s*([a-z_][a-z0-9_]*)\s*(==|in)\s*(\[[^\]]*\]|\"[^\"]*\"|[A-Za-z0-9_.]+)\s*")


def parse_edge_expr(text: str):
    """Returns [(edge_type, [(attr, op, values_tuple)])]. Values may be bare codes or strings."""
    alts = []
    for part in text.split("|"):
        m = _EDGE_ALT.fullmatch(part)
        if not m:
            raise ValueError(f"invalid edge-type alternative {part!r}")
        preds = []
        if m.group(3):
            for pt in _split_top(m.group(3)):
                pm = _EDGE_PRED.fullmatch(pt)
                if not pm:
                    raise ValueError(f"invalid edge predicate {pt!r}")
                raw = pm.group(3)
                if raw.startswith("["):
                    vals = tuple(v.strip().strip('"') for v in raw[1:-1].split(",") if v.strip())
                else:
                    vals = (raw.strip('"'),)
                if pm.group(2) == "==" and len(vals) != 1:
                    raise ValueError("'==' takes one value")
                preds.append((pm.group(1), pm.group(2), vals))
        alts.append((m.group(1), preds))
    return alts


def _split_top(s: str):
    out, depth, cur = [], 0, []
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur))
    return out
