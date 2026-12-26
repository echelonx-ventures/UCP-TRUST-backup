# SECTION 14 — POLICY MODEL

> Policies are versioned, governed, machine-evaluable normative objects. One **Canonical Policy Language (CPL)** expresses RBAC, ABAC, ReBAC, capability, risk-adaptive, purpose, contract and physical policies. Concrete external policy languages are supported through import/export adapters that translate into CPL (never the reverse dependency).

---

## 14.1 Policy Schema

### 14.1.1 Structure

```
PolicySet
 ├── id, version, layer, scope_binding, combining_algorithm, mode
 ├── policies: [ Policy ]
 └── policy_sets: [ PolicySet ]           (nesting allowed, depth ≤ 4)

Policy
 ├── id, version, kind, layer, priority, mode, jurisdictions
 ├── target:      TargetExpression        (fast-indexable: subject types, actions, resource types, scopes)
 ├── variables:   [ let name = Expression ]
 ├── rules:       [ Rule ]
 ├── combining_algorithm
 ├── obligations: [ ObligationSpec ]      (attached on effect)
 ├── advice:      [ ObligationSpec ]
 ├── overridable_by_lower_layers: Boolean
 ├── override_constraints: Expression?    (what lower layers may change)
 ├── metadata: author, approvers, tests, rationale, control_refs, regulation_refs
 └── signature

Rule
 ├── id, description (LocalizedText), priority
 ├── effect: PERMIT | DENY | CHALLENGE{aal,methods} | DEFER{queue} | OBLIGATE
 ├── target?: TargetExpression
 ├── condition?: Expression               (boolean)
 ├── obligations / advice
 └── explanation_template (LocalizedText with parameter slots)
```

### 14.1.2 Canonical Policy Language — Expression Grammar (abstract)

```
Expression   := Literal | AttributeRef | VariableRef | FunctionCall | Unary | Binary | Quantifier | PathQuery
AttributeRef := ("subject"|"actor"|"principal_of_record"|"resource"|"action"|"context"|"env"|"trust"|"risk"
                 |"consent"|"jurisdiction"|"delegation"|"agent"|"device") "." path
Binary       := Expression op Expression     op ∈ {==, !=, <, <=, >, >=, in, contains, subset_of,
                                                   intersects, matches (bounded regex), and, or, implies}
Unary        := not Expression
Quantifier   := (any|all|none) x in Collection : Expression        (bounded collections only)
PathQuery    := related(from, edge_type_expr, to, max_depth, as_of?)  (ReBAC)
FunctionCall := registered function from Function Registry:
                time_in_schedule(), geo_within(), distance(), age_at(), ip_in_range(), within_ceiling(),
                has_role(), has_entitlement(), quota_remaining(), consent_permits(purpose),
                trust_level(purpose), risk_level(), attested(dimension, max_age), cidr_match(), ...
```

Language properties (normative):
- **Total & terminating:** no unbounded recursion or loops; quantifiers only over bounded collections; path queries bounded by `max_depth` and fan-out limit.
- **Side-effect free.**
- **Statically typed** against the Attribute Registry.
- **Three-valued logic** for missing attributes: `TRUE | FALSE | UNKNOWN`; a rule whose condition is UNKNOWN yields INDETERMINATE for that rule (handled by combining algorithm), unless the expression uses `default(attr, value)`.

### 14.1.3 Example Policies

The examples below are valid CPL under the grammar in §14.1.4.

```
cpl 1.0
policy "bank.transfer.high_value" v3 layer=TENANT kind=ACCESS combining=deny-overrides {
  target: action.code == bank:account.transfer
  let limit = subject.transfer_limit
  rule R1 DENY when context.transaction.amount > limit
    explain "Amount exceeds your transfer limit of {limit}"
  rule R2 CHALLENGE{aal: AAL2, methods: [PHISHING_RESISTANT]}
    when context.transaction.amount >= money(10000, EUR) and session.aal < AAL2
  rule R3 PERMIT
    when related(subject.uid, "HOLDS{role in [OWNER, JOINT_OWNER, AUTHORIZED_USER]}", resource.uid, 1)
    obligations: [ NOTIFY_OWNER if subject.uid != resource.primary_owner ]
}
```

```
cpl 1.0
policy "bldg.lab.entry" v12 layer=RESOURCE kind=PHYSICAL combining=first-applicable {
  target: action.code == bldg:door.unlock and resource.zone.security_level >= 4
  rule E0 PERMIT when env.threat_level == EVACUATION and resource.portal.direction == OUT   # LAW 13 echo
  rule E1 DENY when env.threat_level == LOCKDOWN and not has_role(subject.uid, "EmergencyResponder")
  rule E2 PERMIT
    when has_role(subject.uid, "LabMember", scope=resource.zone.uid)
     and time_in_schedule(context.time, resource.zone.schedule)
     and attested(DEVICE_INTEGRITY, max_age=P1D)
     and trust_level(PHYSICAL_ENTRY_L4) >= T3
    obligations: [ ANTI_PASSBACK, TWO_PERSON if resource.zone.security_level == 5 ]
  rule E3 DENY otherwise
}
```

```
cpl 1.0
policy "agent.spend" v2 layer=TENANT kind=AGENT_AUTONOMY combining=deny-overrides {
  target: isa(actor.type, PRN.AGT.AI) and action.side_effect_class == FINANCIAL
  rule A1 DENY when context.transaction.amount > delegation.remaining.spend_max
  rule A2 DEFER{queue: PRINCIPAL_OF_RECORD}
    when context.transaction.amount > money(200, EUR) or agent.autonomy_level < L3
  rule A3 PERMIT when consent_permits(PURCHASE_ON_BEHALF)
    obligations: [ CONSENT_RECEIPT, NOTIFY_OWNER ]
}
```

### 14.1.4 Formal Grammar (normative)

Notation: W3C EBNF. `?` optional, `*` zero or more, `+` one or more, `|` alternation, literals in quotes. Whitespace and comments may appear between any two tokens. Source text is UTF-8, NFC-normalized.

**Lexical grammar**

```ebnf
Comment        ::= "#" [^#xA]* | "/*" ( [^*] | "*"+ [^*/] )* "*"+ "/"
Identifier     ::= Letter ( Letter | Digit | "_" )*
Letter         ::= [a-zA-Z]
Digit          ::= [0-9]
QualifiedName  ::= Identifier ( "." Identifier )*
Code           ::= [A-Z] [A-Z0-9_]* ( "." [A-Z0-9_]+ )*        /* registry code, e.g. PRN.AGT.AI */
ActionCode     ::= Identifier ":" Identifier ( "." Identifier )* /* e.g. bank:account.transfer */
StringLit      ::= '"' ( [^"\#xA] | "\" ["\nt] | "\u" HexDigit HexDigit HexDigit HexDigit )* '"'
HexDigit       ::= [0-9a-fA-F]
IntegerLit     ::= "-"? Digit+
DecimalLit     ::= "-"? Digit+ "." Digit+
DurationLit    ::= "P" ( Digit+ [YMWD] )* ( "T" ( Digit+ [HMS] )+ )?   /* ISO-8601 duration */
TimestampLit   ::= "@" Digit{4} "-" Digit{2} "-" Digit{2} "T" Digit{2} ":" Digit{2} ":" Digit{2} ( "." Digit+ )? "Z"
UIDLit         ::= "urn:ucp:" [a-z_]+ ":" [a-z0-9_-]+ ":" [a-z0-9_-]+ ":" [A-Za-z0-9_-]+
BoolLit        ::= "true" | "false"
VersionTag     ::= "v" Digit+                                     /* policy version, e.g. v12 */
Keyword        ::= "cpl" | "policy" | "policyset" | "rule" | "target" | "when" | "otherwise" | "let" | "in" | "and" | "or"
                 | "not" | "implies" | "any" | "all" | "none" | "PERMIT" | "DENY" | "CHALLENGE" | "DEFER"
                 | "OBLIGATE" | "obligations" | "advice" | "explain" | "layer" | "kind" | "combining" | "priority"
                 | "mode" | "jurisdictions" | "inherit" | "overridable" | "override_constraints" | "true" | "false"
                 | "null" | "default" | "related" | "contains" | "subset_of" | "intersects" | "matches"
                 | "if" | "scope" | "salience"
```

Identifiers may not be keywords. `Digit{4}` means exactly four digits.

Token disambiguation (longest match first, then this order):
1. `VersionTag` immediately after a policy or policy-set name.
2. `DurationLit` when the token fully matches the ISO-8601 duration pattern (for example `P1D`, `PT15M`).
3. `ActionCode` when the token contains `:` outside a string.
4. `Code` when the token is all upper-case (with digits, `_` and `.` segments) and is not the name of a `let` binding in scope.
5. `Identifier` otherwise. Rule names (`rule R1`) are always read as identifiers.

**Syntactic grammar**

```ebnf
Document       ::= Header? ( PolicySet | Policy )+
Header         ::= "cpl" DecimalLit                               /* language version, e.g. cpl 1.0 */

PolicySet      ::= "policyset" StringLit VersionTag SetAttr* "{" ( Policy | PolicySet )+ "}"
SetAttr        ::= "layer" "=" Code | "combining" "=" AlgName | "mode" "=" Code | "scope" "=" UIDLit

Policy         ::= "policy" StringLit VersionTag PolicyAttr* PolicyBody
PolicyAttr     ::= "layer" "=" Code | "kind" "=" Code | "combining" "=" AlgName | "priority" "=" IntegerLit
                 | "mode" "=" Code | "jurisdictions" "=" "[" Code ( "," Code )* "]" | "inherit" "=" BoolLit
                 | "overridable" "=" BoolLit
AlgName        ::= Identifier ( "-" Identifier )*                 /* Combining Algorithm Registry, e.g. deny-overrides */
PolicyBody     ::= "{" Target? Let* Rule+ OverrideClause? Obligations? Advice? "}"
Target         ::= "target" ":" Expr
Let            ::= "let" Identifier "=" Expr
OverrideClause ::= "override_constraints" ":" Expr

Rule           ::= "rule" Identifier Effect RuleAttr* ( "when" Expr | "otherwise" ) Obligations? Advice? Explain?
Effect         ::= "PERMIT" | "DENY" | "DEFER" ( "{" ArgList "}" )? | "CHALLENGE" "{" ArgList "}" | "OBLIGATE"
RuleAttr       ::= "priority" "=" IntegerLit | "salience" "=" Code
Obligations    ::= "obligations" ":" "[" ObligationSpec ( "," ObligationSpec )* "]"
Advice         ::= "advice" ":" "[" ObligationSpec ( "," ObligationSpec )* "]"
ObligationSpec ::= Code ( "{" ArgList "}" )? ( "if" Expr )?
Explain        ::= "explain" StringLit                            /* template; {name} slots bind to lets/attributes */
ArgList        ::= Arg ( "," Arg )*
Arg            ::= Identifier ":" Expr

/* Expressions, lowest to highest precedence */
Expr           ::= ImpliesExpr
ImpliesExpr    ::= OrExpr ( "implies" OrExpr )?                   /* non-associative */
OrExpr         ::= AndExpr ( "or" AndExpr )*
AndExpr        ::= NotExpr ( "and" NotExpr )*
NotExpr        ::= "not" NotExpr | CmpExpr
CmpExpr        ::= AddExpr ( CmpOp AddExpr )?                     /* non-associative */
CmpOp          ::= "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "contains" | "subset_of" | "intersects" | "matches"
AddExpr        ::= MulExpr ( ( "+" | "-" ) MulExpr )*
MulExpr        ::= Unary ( ( "*" | "/" ) Unary )*
Unary          ::= "-" Unary | Postfix
Postfix        ::= Primary ( "." Identifier | "[" Expr "]" )*
Primary        ::= Literal | AttributeRef | Identifier | Call | Quantifier | PathQuery | DefaultExpr
                 | "(" Expr ")" | ListLit
Literal        ::= StringLit | IntegerLit | DecimalLit | DurationLit | TimestampLit | UIDLit | BoolLit
                 | "null" | Code | ActionCode
ListLit        ::= "[" ( Expr ( "," Expr )* )? "]"
AttributeRef   ::= Root "." QualifiedName
Root           ::= "subject" | "actor" | "principal_of_record" | "resource" | "action" | "context" | "env"
                 | "trust" | "risk" | "consent" | "jurisdiction" | "delegation" | "agent" | "device" | "session"
Call           ::= QualifiedName "(" ( CallArg ( "," CallArg )* )? ")"
CallArg        ::= ( Identifier "=" )? Expr
Quantifier     ::= ( "any" | "all" | "none" ) Identifier "in" Expr ":" Expr
PathQuery      ::= "related" "(" Expr "," StringLit "," Expr "," IntegerLit ( "," Expr )? ")"
                   /* related(from, edge_type_expr, to, max_depth, as_of?) ; edge_type_expr uses §14.1.5 */
DefaultExpr    ::= "default" "(" Expr "," Expr ")"
```

### 14.1.5 Edge-Type Expressions (inside `related`)

```ebnf
EdgeTypeExpr   ::= EdgeAlt ( "|" EdgeAlt )*
EdgeAlt        ::= Code ( "{" EdgePred ( "," EdgePred )* "}" )?
EdgePred       ::= Identifier ( "==" | "in" ) ( EdgeValue | "[" EdgeValue ( "," EdgeValue )* "]" )
EdgeValue      ::= StringLit | Code
```
Example: `related(subject.uid, "HOLDS{role in [OWNER, JOINT_OWNER]}", resource.uid, 1)`.

### 14.1.6 Type System and Static Semantics

| Type | Literals / Sources | Operators |
|---|---|---|
| `Bool` | `true`, `false`, comparisons | `and`, `or`, `not`, `implies` (three-valued, §15.3.2) |
| `Int`, `Decimal` | numeric literals, numeric attributes | `+ - * /`, comparisons; `/` by zero yields `UNKNOWN` |
| `String` | string literals, string attributes | `==`, `!=`, `in`, `matches` (bounded regular expressions: no back-references, max 256 states) |
| `Code` | registry codes | `==`, `!=`, `in`; `isa(code, ancestor)` for taxonomy hierarchy |
| `Timestamp`, `Duration` | literals, `context.time` | `Timestamp ± Duration`, `Timestamp − Timestamp → Duration`, comparisons |
| `UID` | UID literals, `*_ref` attributes | `==`, `!=`, `in` |
| `Money` | `{amount: Decimal, currency: Code}` attributes | comparisons only within the same currency; cross-currency comparison is a type error |
| `Geo` | location attributes | only via functions (`geo_within`, `distance`) |
| `List<T>` | list literals, multi-valued attributes | `in`, `contains`, `subset_of`, `intersects`, quantifiers |
| `Level` (trust `T0..T5`, risk `R0..R4`, `AAL1..3`, `IAL0..3`, `DAL0..4`, `GAL0..4`, `L0..L5`) | codes | ordered comparisons within the same scale only |

Static rules, enforced by the compiler (§15.2):

1. **SR-1 Name resolution.** Every `AttributeRef` resolves in the Attribute Registry for the target's subject/resource types; every `Call` resolves in the Function Registry; every `Code` and `ActionCode` resolves in its registry.
2. **SR-2 Typing.** Expressions type-check under the table above. `when` conditions and `target` must be `Bool`.
3. **SR-3 Purpose.** Attributes referenced must allow purpose `ACCESS_DECISION`.
4. **SR-4 Termination.** Quantifiers range only over attributes or lists with a declared maximum cardinality; `related` requires a literal `max_depth` ≤ the configured bound (default 6); no user-defined recursion exists in the language.
5. **SR-5 Effects.** `CHALLENGE` requires `aal` or `methods`; `DEFER` requires `queue`; `otherwise` may appear only on the last rule of a policy.
6. **SR-6 Obligations.** Every `ObligationSpec` code exists in the Obligation Registry and its arguments match the registered parameter schema.
7. **SR-7 Determinism.** No function in the Function Registry may read wall-clock time, randomness, or external state not supplied through the request or a registered PIP; the registry marks each function `pure`.
8. **SR-8 Layer rules.** `overridable` and `override_constraints` are permitted only on policies at layers PLATFORM and below; CONSTITUTIONAL, SOVEREIGN and REGULATORY policies are always non-overridable.
9. **SR-9 Fixed-length durations.** Duration literals may use only W, D, H, M (minutes, after T) and S. Years and months (Y, M before T) have no fixed length and are rejected.

### 14.1.7 Function Registry (seed signatures)

| Function | Signature | Notes |
|---|---|---|
| `time_in_schedule` | `(Timestamp, UID schedule) → Bool` | Schedule evaluated in its own timezone |
| `geo_within` | `(Geo, Geo region) → Bool` | |
| `distance` | `(Geo, Geo) → Decimal` (metres) | |
| `age_at` | `(Timestamp birth, Timestamp at) → Int` | |
| `ip_in_range` / `cidr_match` | `(String ip, String cidr) → Bool` | |
| `has_role` | `(UID principal, String role, scope=UID?) → Bool` | |
| `has_entitlement` | `(UID principal, Code feature) → Bool` | |
| `quota_remaining` | `(UID grant, Code feature) → Decimal` | |
| `consent_permits` | `(Code purpose) → Bool` | Evaluated for the request's data subject |
| `trust_level` | `(Code purpose) → Level` | For the acting subject |
| `risk_level` | `() → Level` | For the current occurrence |
| `attested` | `(Code dimension, max_age=Duration) → Bool` | |
| `within_ceiling` | `(ActionCode, UID scope) → Bool` | |
| `isa` | `(Code, Code ancestor) → Bool` | Taxonomy hierarchy |
| `money` | `(Decimal, Code currency) → Money` | Constructs a Money literal |
| `count` / `sum` / `min` / `max` | `(List<T>) → Int / Decimal / T / T` | |

New functions are added through the Function Registry with a signature, purity flag, cost class, and conformance vectors.

## 14.2 Policy Hierarchy

### 14.2.1 Layers (highest precedence first)

| # | Layer | Author | Scope | Overridable by lower? |
|---|---|---|---|---|
| 1 | CONSTITUTIONAL | Constitutional Council | Platform-wide | Never |
| 2 | SOVEREIGN | Sovereign domain authority | Sovereign domain | Never |
| 3 | REGULATORY | Compliance (per jurisdiction/regulation) | Applicable tenants/data | Never (may be *tightened*) |
| 4 | PLATFORM | Platform security/product | All tenants | Only where marked overridable |
| 5 | FRAMEWORK | Trust framework / industry profile | Member tenants | As marked |
| 6 | TENANT | Tenant governance | Tenant | As marked |
| 7 | ORG_UNIT | OU / account / project admins | Subtree | As marked |
| 8 | RESOURCE | Resource owners | Resource (+children) | As marked |
| 9 | PRINCIPAL | Subject preferences (e.g., "require security key for my transfers", parental settings) | Own resources/actions | Can only **tighten** |

### 14.2.2 Scope Tree

Policies bind to nodes in the Scope Tree (Platform → Sovereign Domain → Tenant → Org → OU → Account → Project → Resource collection → Resource). A binding at node *n* applies to *n* and descendants, subject to inheritance rules.

## 14.3 Policy Resolution

Given request *q* with resource scope path `s₀ (platform) → … → s_k (resource)`:

```
1. Candidate set C = { p | p.bound_to ∈ path(s₀..s_k) ∪ {jurisdiction-bound policies applicable to q}
                          ∪ {principal-layer policies of subject / resource owner}
                       and p.mode ∈ {ENFORCE, MONITOR} and p.target matches q }
2. Group C by layer L1..L9.
3. Within each layer, evaluate with the layer's combining algorithm (default deny-overrides),
   ordering by (scope depth desc, priority desc) for first-applicable algorithms.
4. Combine across layers top-down with the Layer Combining Rule (14.6.2).
5. MONITOR-mode policies are evaluated in parallel; their results are logged (shadow) but never affect outcome.
```

## 14.4 Policy Inheritance

| Rule | Statement |
|---|---|
| I-1 Downward inheritance | Policies bound at a node apply to all descendants unless the policy's target excludes them. |
| I-2 Ceiling inheritance | Authority ceilings intersect downward (a child can never exceed a parent ceiling). |
| I-3 Explicit non-inheritance | A policy may declare `inherit: false` (applies only at its node) — only for layers ≥ 6. |
| I-4 Move semantics | When a scope node moves, inherited policies are recomputed atomically; a simulation report is mandatory before move approval. |
| I-5 Version pinning | Descendants inherit the *active version*; no per-descendant version pinning except during staged rollout. |
| I-6 Template inheritance | Policy templates instantiated at a node with parameters; template updates propagate as new versions requiring approval per instance class. |

## 14.5 Policy Overrides

An **override** is a lower-layer policy that changes the effect of a higher-layer policy. Allowed only when:

1. Higher policy `overridable_by_lower_layers = true`, **and**
2. Override satisfies the higher policy's `override_constraints` (e.g., "lower layers may tighten session timeout but not loosen beyond 12h"; "OU may add PERMIT for role X only within business hours"), **and**
3. Override approval follows the higher policy's governance (approver from higher layer may be required).

Tightening (adding DENY, CHALLENGE, obligations) is **always** allowed at any lower layer for its own scope, except where it would violate LAW 13 (life-safety egress) or LAW 14 (override channels).

## 14.6 Policy Conflicts

### 14.6.1 Intra-Layer Combining Algorithms (registry; seed set)

| Algorithm | Semantics |
|---|---|
| `deny-overrides` | Any DENY ⇒ DENY; else any DEFER ⇒ DEFER; else any CHALLENGE ⇒ CHALLENGE (merged); else any PERMIT ⇒ PERMIT; else NOT_APPLICABLE. Unknown conditions resolve per §15.3.5. |
| `permit-overrides` | Any PERMIT ⇒ PERMIT (only allowed at layers ≥ 7 and never for actions with `impact ≥ HIGH`). |
| `first-applicable` | First matching rule by priority order decides. |
| `only-one-applicable` | Exactly one policy may match; else INDETERMINATE. |
| `most-restrictive` | Ordering DENY > DEFER > CHALLENGE > PERMIT. In CPL 1.0 this gives the same results as `deny-overrides`; it is kept so policies imported from other languages keep their declared algorithm. |
| `ordered-deny-overrides` | Deny-overrides with deterministic rule ordering for obligations. |

### 14.6.2 Layer Combining Rule (cross-layer, fixed)

```
for layer in [CONSTITUTIONAL, SOVEREIGN, REGULATORY, PLATFORM, FRAMEWORK, TENANT, ORG_UNIT, RESOURCE, PRINCIPAL]:
    r = result(layer)
    if r == DENY and not overridden_validly(r)                → return DENY
    if r in {CHALLENGE, DEFER}                                → accumulate (most restrictive wins at end)
    if r == PERMIT                                            → record permit_found = True, accumulate obligations
final:
    if any CHALLENGE/DEFER accumulated                        → the most restrictive of them (DEFER > CHALLENGE)
    else if PERMIT found at some layer                        → PERMIT(+obligations)
    else                                                      → NOT_APPLICABLE (→ default DENY)
```

Principle: **a DENY at a higher layer cannot be turned into PERMIT by a lower layer; a PERMIT at a higher layer does not compel PERMIT at a lower layer** (lower layers can restrict). Exception: constitutional default-permits (life-safety egress, override channels) are *mandatory permits* that no layer can deny.

### 14.6.3 Static Conflict Detection

At validation time, the policy analyzer detects:

| Finding | Description | Severity |
|---|---|---|
| Shadowed rule | Rule never reachable (earlier rule with superset target & same/higher priority) | Warning |
| Contradiction | Same target space, opposite effects, same layer & priority under `only-one-applicable` | Blocking |
| Unsafe permit | PERMIT on high-impact action without trust/risk gate | Blocking (platform policy) |
| Override violation | Lower layer attempts to override a non-overridable policy | Blocking |
| Life-safety violation | Any rule that could DENY egress in emergency mode | Blocking |
| Unbounded query | Path query without depth bound | Blocking |
| Missing attribute source | Attribute without registered PIP for scope | Blocking |
| Purpose violation | Policy reads attribute whose allowed purposes exclude ACCESS_DECISION | Blocking |

Analysis technique: target-space intersection over typed domains with SMT-style satisfiability checks for conditions on bounded domains; formal property verification for designated critical policies (e.g., "no principal outside group G can ever unlock zone Z").

### 14.6.4 Runtime Conflict Handling

If a conflict surfaces at runtime (e.g., `only-one-applicable` with two matches), outcome is INDETERMINATE → Fail-Safe Profile, and `policy.conflict.detected` event is emitted.

## 14.7 Policy Governance

| Aspect | Rule |
|---|---|
| Authorship | Authors hold `policy:author` authority for the target scope/layer. |
| Approval | Quorum per layer: CONSTITUTIONAL (Council ⅔), SOVEREIGN (sovereign authority + platform security), REGULATORY (compliance + legal), PLATFORM (security + product), TENANT/OU/RESOURCE (tenant-defined; minimum 1 approver ≠ author). |
| Testing | Mandatory test suite: positive, negative, boundary cases; coverage of every rule; critical policies need property proofs. |
| Simulation | Replay ≥ 7 days of decision history (or synthetic for new scopes); impact report (decisions flipped, by outcome type & subject segment). |
| Rollout | Shadow → canary scopes → full; automatic rollback on deny-rate anomaly thresholds. |
| Distribution | Compiled bundle signed by POL signing key; PDPs verify signature and anti-rollback sequence. |
| Review | Periodic review (risk-based: critical quarterly, others annually); unused-policy detection. |
| Evidence | Every lifecycle transition evidenced with approver signatures (LAW 16). |
| Emergency | Security Review Board emergency activation; auto-expiry 30 days unless ratified. |
| Natural-language authoring | AI-assisted drafting allowed; output is DRAFT only; human authorship & approval mandatory; generated policies flagged in metadata. |

## 14.8 Policy Kinds — Seed Catalog

| Kind | Purpose | Example Rules |
|---|---|---|
| ACCESS | Who can do what | RBAC/ABAC/ReBAC rules |
| AUTHENTICATION | Required methods/AAL by context | AAL3 for admin console |
| SESSION | Lifetimes, binding, concurrency | Max 4 concurrent streams |
| CREDENTIAL | Password/passkey rules | Deny SMS OTP for admin |
| CONSENT | Purpose requirements | Marketing requires explicit consent in jurisdictions J |
| RETENTION | Data lifetimes | Visitor data 90 days |
| RESIDENCY | Data placement | Health data stays in-domain |
| DELEGATION | Who may delegate what | No re-delegation of payment authority |
| SOD | Toxic combinations | Payment creator ≠ approver |
| PROVISIONING | Birthright & JML | Engineers get repo read |
| DEVICE_POSTURE | Device compliance | Disk encryption required |
| PHYSICAL | Spatial access | Lab entry schedule |
| EMERGENCY | Threat-level overlays | Lockdown policy |
| AGENT_AUTONOMY | Agent bounds | Checkpoint on irreversible actions |
| RISK_RESPONSE | Treatment matrix overrides | Tenant appetite |
| TRUST_REQUIREMENT | Minimum trust per purpose | T4 for admin |
| KEY_MANAGEMENT | Crypto policy | Min protection = protected module for signing keys |
| LIFECYCLE | Inactivity, recertification | Disable after 90 days inactivity |
