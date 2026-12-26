"""Abstract syntax tree for CPL 1.0."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Node:
    line: int = 0
    col: int = 0


# ---- Expressions ------------------------------------------------------------------------
@dataclass
class Lit(Node):
    kind: str = ""        # BOOL INT DEC STRING CODE ACTION DUR TS UID NULL
    value: object = None


@dataclass
class AttrRef(Node):
    root: str = ""
    path: tuple = ()

    @property
    def dotted(self) -> str:
        return ".".join((self.root,) + tuple(self.path))


@dataclass
class Var(Node):
    name: str = ""


@dataclass
class Member(Node):
    base: "Node" = None
    name: str = ""


@dataclass
class Index(Node):
    base: "Node" = None
    index: "Node" = None


@dataclass
class Call(Node):
    name: str = ""
    args: list = field(default_factory=list)
    kwargs: dict = field(default_factory=dict)


@dataclass
class Unary(Node):
    op: str = ""          # not, neg
    operand: "Node" = None


@dataclass
class Binary(Node):
    op: str = ""
    left: "Node" = None
    right: "Node" = None


@dataclass
class Quant(Node):
    kind: str = ""        # any all none
    var: str = ""
    coll: "Node" = None
    body: "Node" = None


@dataclass
class PathQuery(Node):
    src: "Node" = None
    edge_expr: str = ""
    dst: "Node" = None
    depth: int = 0
    as_of: Optional["Node"] = None


@dataclass
class DefaultExpr(Node):
    expr: "Node" = None
    fallback: "Node" = None


@dataclass
class ListLit(Node):
    items: list = field(default_factory=list)


# ---- Declarations ----------------------------------------------------------------------
@dataclass
class ObligationSpec(Node):
    code: str = ""
    args: dict = field(default_factory=dict)
    cond: Optional[Node] = None


@dataclass
class Rule(Node):
    rule_id: str = ""
    effect: str = ""      # PERMIT DENY CHALLENGE DEFER OBLIGATE
    effect_args: dict = field(default_factory=dict)
    priority: int = 0
    salience: Optional[str] = None
    cond: Optional[Node] = None   # None means `otherwise`
    obligations: list = field(default_factory=list)
    advice: list = field(default_factory=list)
    explain: Optional[str] = None


@dataclass
class Policy(Node):
    name: str = ""
    version: int = 0
    layer: str = "TENANT"
    kind: str = "ACCESS"
    combining: str = "deny-overrides"
    priority: int = 0
    mode: str = "ENFORCE"
    jurisdictions: list = field(default_factory=list)
    inherit: bool = True
    overridable: Optional[bool] = None
    target: Optional[Node] = None
    lets: list = field(default_factory=list)      # [(name, expr)]
    rules: list = field(default_factory=list)
    override_constraints: Optional[Node] = None
    obligations: list = field(default_factory=list)
    advice: list = field(default_factory=list)


@dataclass
class PolicySet(Node):
    name: str = ""
    version: int = 0
    layer: Optional[str] = None
    combining: str = "deny-overrides"
    mode: str = "ENFORCE"
    scope: Optional[str] = None
    members: list = field(default_factory=list)   # Policy | PolicySet


@dataclass
class Document(Node):
    cpl_version: Optional[str] = None
    items: list = field(default_factory=list)
