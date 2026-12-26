"""Hand-written CPL conformance vectors with manually derived expectations.

Covers: parse errors, every static rule SR-1..SR-9, explanation rendering, policy sets, the examples
in architecture §14.1.3, mandatory constitutional permits, shadow mode and target semantics.
Usage: python3 make_handwritten.py  -> writes vectors/handwritten.jsonl
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
V = []
NOW = {"$ts": "2026-10-05T09:30:00Z"}


def vec(vid, desc, policies, expect, attributes=None, data=None, jurisdictions=None):
    attrs = dict(attributes or {})
    ctx = dict(attrs.get("context", {}))
    ctx.setdefault("time", NOW)
    attrs["context"] = ctx
    req = {"attributes": attrs}
    if data is not None:
        req["data"] = data
    if jurisdictions is not None:
        req["jurisdictions"] = jurisdictions
    V.append({"id": f"HW-{vid}", "family": "HANDWRITTEN", "description": desc,
              "policies": policies if isinstance(policies, list) else [policies], "request": req, "expect": expect})


def P(body, head='policy "p" v1'):
    return f"cpl 1.0\n{head} {{\n{body}\n}}\n"


# ---- parse errors ----------------------------------------------------------------------
PARSE = [
    ("P01", "policy without rules", 'cpl 1.0\npolicy "p" v1 { }'),
    ("P02", "missing version tag", 'cpl 1.0\npolicy "p" { rule R PERMIT when true }'),
    ("P03", "malformed version tag", 'cpl 1.0\npolicy "p" version3 { rule R PERMIT when true }'),
    ("P04", "unterminated string", 'cpl 1.0\npolicy "p v1 { rule R PERMIT when true }'),
    ("P05", "chained implies is non-associative", P("  rule R PERMIT when true implies true implies true")),
    ("P06", "chained comparison is non-associative", P("  rule R PERMIT when 1 < 2 < 3")),
    ("P07", "positional argument after named argument", P("  rule R PERMIT when attested(max_age=P1D, DEVICE_INTEGRITY)")),
    ("P08", "unexpected character", P("  rule R PERMIT when 1 % 2 == 1")),
    ("P09", "rule without when/otherwise", P("  rule R PERMIT")),
    ("P10", "PERMIT does not take arguments", P("  rule R PERMIT{queue: Q1} when true")),
    ("P11", "unterminated block comment", 'cpl 1.0 /* no end\npolicy "p" v1 { rule R PERMIT when true }'),
    ("P12", "invalid timestamp literal", P("  rule R PERMIT when context.time > @2026-13-01")),
    ("P13", "missing closing brace", 'cpl 1.0\npolicy "p" v1 { rule R PERMIT when true'),
    ("P14", "empty document", "cpl 1.0\n"),
]
for vid, desc, src in PARSE:
    vec(vid, desc, src, {"error": "PARSE"})

# ---- static rules -------------------------------------------------------------------------
STATIC = [
    ("S01", "SR-1", "unknown attribute", P("  rule R PERMIT when subject.shoe_size > 40")),
    ("S02", "SR-1", "unknown function", P("  rule R PERMIT when is_vip(subject.uid)")),
    ("S03", "SR-1", "unknown code", P("  rule R PERMIT when env.threat_level == PURPLE_ALERT")),
    ("S04", "SR-1", "unknown action", P("  rule R PERMIT when action.code == shop:cart.explode")),
    ("S05", "SR-1", "duplicate rule id", P("  rule R PERMIT when true\n  rule R DENY when false")),
    ("S06", "SR-1", "unknown name", P("  rule R PERMIT when limit > 3")),
    ("S07", "SR-1", "unknown layer", 'cpl 1.0\npolicy "p" v1 layer=GALACTIC {\n  rule R PERMIT when true\n}\n'),
    ("S08", "SR-1", "unknown combining algorithm", 'cpl 1.0\npolicy "p" v1 combining=coin-flip {\n  rule R PERMIT when true\n}\n'),
    ("S09", "SR-1", "unknown relationship type", P('  rule R PERMIT when related(subject.uid, "FRIEND_OF", resource.uid, 2)')),
    ("S10", "SR-1", "explanation slot not resolvable", P('  rule R DENY when true explain "Limit is {nothing_here}"')),
    ("S11", "SR-1", "unsupported language version", 'cpl 2.0\npolicy "p" v1 {\n  rule R PERMIT when true\n}\n'),
    ("S12", "SR-2", "comparing Int with String", P('  rule R PERMIT when subject.age == "eighteen"')),
    ("S13", "SR-2", "condition is not Bool", P("  rule R PERMIT when subject.age")),
    ("S14", "SR-2", "ordering strings is not defined", P('  rule R PERMIT when subject.department < "M"')),
    ("S15", "SR-2", "ordering across level scales", P("  rule R PERMIT when context.t.tl < R2")),
    ("S16", "SR-2", "ordering Money against Int", P("  rule R PERMIT when context.t.m > 100")),
    ("S17", "SR-2", "wrong function argument type", P("  rule R PERMIT when cidr_match(subject.age, \"10.0.0.0/8\")")),
    ("S18", "SR-2", "'and' with non-Bool operand", P("  rule R PERMIT when subject.age and true")),
    ("S19", "SR-2", "'in' against a non-list", P("  rule R PERMIT when 3 in subject.age")),
    ("S20", "SR-2", "unknown named function parameter", P("  rule R PERMIT when attested(DEVICE_INTEGRITY, freshness=P1D)")),
    ("S21", "SR-2", "wrong arity", P("  rule R PERMIT when isa(subject.type)")),
    ("S22", "SR-2", "target is not Bool", 'cpl 1.0\npolicy "p" v1 {\n  target: subject.age\n  rule R PERMIT when true\n}\n'),
    ("S23", "SR-2", "rule priority out of range", P("  rule R PERMIT priority = 5000 when true")),
    ("S24", "SR-2", "matches with non-literal pattern", P("  rule R PERMIT when subject.email matches subject.department")),
    ("S25", "SR-3", "attribute not permitted for access decisions", P('  rule R PERMIT when subject.marketing_segment == "gold"')),
    ("S25b", "SR-3", "restricted attribute in a target", 'cpl 1.0\npolicy "p" v1 {\n  target: subject.marketing_segment == "gold"\n  rule R PERMIT when true\n}\n'),
    ("S25c", "SR-3", "restricted attribute in a let", P('  let seg = subject.marketing_segment\n  rule R PERMIT when seg == "gold"')),
    ("S25d", "SR-3", "restricted attribute in an obligation condition", P('  rule R PERMIT when true obligations: [NOTIFY_OWNER if subject.marketing_segment == "gold"]')),
    ("S25e", "SR-3", "restricted attribute inside a default()", P('  rule R PERMIT when default(subject.marketing_segment, "x") == "gold"')),
    ("S25f", "SR-3", "restricted attribute in CHALLENGE arguments", P('  rule R CHALLENGE{aal: AAL2, reason: subject.marketing_segment} when true')),
    ("S26", "SR-4", "quantifier over unbounded attribute", P("  rule R PERMIT when any v in context.t.unbounded : v > 3")),
    ("S27", "SR-4", "path depth above bound", P('  rule R PERMIT when related(subject.uid, "LINK", resource.uid, 7)')),
    ("S28", "SR-4", "pattern with back-reference", P('  rule R PERMIT when subject.email matches "(a)\\\\1"')),
    ("S29", "SR-4", "path depth zero", P('  rule R PERMIT when related(subject.uid, "LINK", resource.uid, 0)')),
    ("S30", "SR-5", "CHALLENGE without aal or methods", P("  rule R CHALLENGE{reason: \"x\"} when true")),
    ("S31", "SR-5", "DEFER without queue", P("  rule R DEFER{reason: \"x\"} when true")),
    ("S32", "SR-5", "otherwise before the last rule", P("  rule A DENY otherwise\n  rule B PERMIT when true")),
    ("S33", "SR-5", "unknown CHALLENGE argument", P("  rule R CHALLENGE{aal: AAL2, color: RED} when true")),
    ("S34", "SR-6", "unknown obligation", P("  rule R PERMIT when true obligations: [SING_A_SONG]")),
    ("S35", "SR-6", "missing required obligation parameter", P("  rule R PERMIT when true obligations: [LIMIT_AMOUNT]")),
    ("S36", "SR-6", "wrong obligation parameter type", P("  rule R PERMIT when true obligations: [LIMIT_AMOUNT{max: 100}]")),
    ("S37", "SR-6", "unknown obligation parameter", P("  rule R PERMIT when true obligations: [NOTIFY_OWNER{loudly: true}]")),
    ("S38", "SR-8", "regulatory policy cannot be overridable", 'cpl 1.0\npolicy "p" v1 layer=REGULATORY overridable=true {\n  rule R DENY when true\n}\n'),
    ("S39", "SR-8", "S0 salience outside constitutional layer", P("  rule R PERMIT salience = S0 when true")),
    ("S40", "SR-8", "override_constraints without overridable", 'cpl 1.0\npolicy "p" v1 layer=TENANT {\n  rule R DENY when true\n  override_constraints: true\n}\n'),
    ("S41", "SR-8", "policy layer differs from its policy set", 'cpl 1.0\npolicyset "s" v1 layer=PLATFORM {\n  policy "p" v1 layer=TENANT {\n    rule R PERMIT when true\n  }\n}\n'),
    ("S42", "SR-9", "calendar duration (years)", P("  rule R PERMIT when context.t.dur > P1Y")),
    ("S43", "SR-9", "calendar duration (months)", P("  rule R PERMIT when context.t.dur > P2M")),
]
for vid, rule, desc, src in STATIC:
    vec(vid, f"{rule}: {desc}", src, {"error": rule})

# ---- semantics -------------------------------------------------------------------------------
BANK = """cpl 1.0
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
"""
ALICE, BOB, ACCT = "urn:ucp:principal:eu:acme:alice", "urn:ucp:principal:eu:acme:bob", "urn:ucp:resource:eu:acme:acct1"


def bank_req(amount, aal, holder=True, owner=BOB, limit="50000"):
    return dict(attributes={
        "action": {"code": {"$code": "bank:account.transfer"}},
        "subject": {"uid": {"$uid": ALICE}, "transfer_limit": {"$money": [limit, "EUR"]}},
        "resource": {"uid": {"$uid": ACCT}, "primary_owner": {"$uid": owner}},
        "context": {"transaction": {"amount": {"$money": [amount, "EUR"]}}},
        "session": {"aal": {"$code": aal}}},
        data={"graph": [{"type": "HOLDS", "from": ALICE, "to": ACCT, "attrs": {"role": "JOINT_OWNER"}}] if holder else []})


vec("E01", "§14.1.3 bank: high value at AAL1 requires phishing-resistant step-up", BANK,
    {"outcome": "CHALLENGE", "challenge": {"aal": "AAL2", "methods": ["PHISHING_RESISTANT"]}}, **bank_req("12500", "AAL1"))
vec("E02", "§14.1.3 bank: joint owner at AAL2 is permitted and the primary owner is notified", BANK,
    {"outcome": "PERMIT_WITH_OBLIGATIONS", "obligations": ["NOTIFY_OWNER"]}, **bank_req("12500", "AAL2"))
vec("E03", "§14.1.3 bank: primary owner transferring is permitted without notification", BANK,
    {"outcome": "PERMIT", "obligations": []}, **bank_req("12500", "AAL2", owner=ALICE))
vec("E04", "§14.1.3 bank: over the limit is denied with an explanation", BANK,
    {"outcome": "DENY", "explanations": ["Amount exceeds your transfer limit of 50000 EUR"]}, **bank_req("60000", "AAL2"))
vec("E05", "§14.1.3 bank: non-holder falls to default deny", BANK, {"outcome": "DENY"}, **bank_req("10", "AAL2", holder=False))
vec("E06", "§14.1.3 bank: small amount at AAL1 needs no step-up", BANK, {"outcome": "PERMIT_WITH_OBLIGATIONS", "obligations": ["NOTIFY_OWNER"]},
    **bank_req("100", "AAL1"))
r = bank_req("100", "AAL1")
del r["attributes"]["subject"]["transfer_limit"]
vec("E07", "missing transfer limit makes the DENY rule fire (fail closed)", BANK, {"outcome": "DENY"}, **r)
r = bank_req("100", "AAL2")
r["attributes"]["action"]["code"] = {"$code": "bank:account.view"}
vec("E08", "target false: the bank policy does not apply, so default deny", BANK, {"outcome": "DENY"}, **r)

LAB = """cpl 1.0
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
"""
CAROL, LABZ, SCH = "urn:ucp:principal:eu:acme:carol", "urn:ucp:resource:eu:acme:lab", "urn:ucp:resource:eu:acme:sched1"


def lab_req(threat="NORMAL", direction="IN", level=5, time="2026-10-05T09:30:00Z", trust="T4", attest="2026-10-05T01:00:00Z", member=True):
    return dict(attributes={
        "action": {"code": {"$code": "bldg:door.unlock"}},
        "subject": {"uid": {"$uid": CAROL}},
        "resource": {"zone": {"uid": {"$uid": LABZ}, "security_level": level, "schedule": {"$uid": SCH}}, "portal": {"direction": {"$code": direction}}},
        "env": {"threat_level": {"$code": threat}},
        "context": {"time": {"$ts": time}}},
        data={"roles": [{"principal": CAROL, "role": "LabMember", "scope": LABZ}] if member else [],
              "schedules": {SCH: {"utc_offset_minutes": 0, "windows": [{"days": ["MON", "TUE", "WED", "THU", "FRI"], "start": "08:00", "end": "18:00"}]}},
              "attestations": {"DEVICE_INTEGRITY": {"$ts": attest}}, "trust": {"PHYSICAL_ENTRY_L4": trust}})


vec("E10", "§14.1.3 lab: member on a weekday morning, L5 zone", LAB, {"outcome": "PERMIT_WITH_OBLIGATIONS", "obligations": ["ANTI_PASSBACK", "TWO_PERSON"]}, **lab_req())
vec("E11", "§14.1.3 lab: L4 zone needs no two-person rule", LAB, {"outcome": "PERMIT_WITH_OBLIGATIONS", "obligations": ["ANTI_PASSBACK"]}, **lab_req(level=4))
vec("E12", "§14.1.3 lab: lockdown denies a non-responder", LAB, {"outcome": "DENY"}, **lab_req(threat="LOCKDOWN"))
vec("E13", "§14.1.3 lab: evacuation exit is permitted", LAB, {"outcome": "PERMIT"}, **lab_req(threat="EVACUATION", direction="OUT"))
vec("E14", "§14.1.3 lab: outside schedule (Saturday)", LAB, {"outcome": "DENY"}, **lab_req(time="2026-10-10T10:00:00Z"))
vec("E15", "§14.1.3 lab: stale device attestation", LAB, {"outcome": "DENY"}, **lab_req(attest="2026-10-03T09:00:00Z"))
vec("E16", "§14.1.3 lab: trust T2 is below T3", LAB, {"outcome": "DENY"}, **lab_req(trust="T2"))
vec("E17", "§14.1.3 lab: not a member", LAB, {"outcome": "DENY"}, **lab_req(member=False))
vec("E18", "§14.1.3 lab: L3 zone is outside the policy target", LAB, {"outcome": "DENY"}, **lab_req(level=3))

AGENT = """cpl 1.0
policy "agent.spend" v2 layer=TENANT kind=AGENT_AUTONOMY combining=deny-overrides {
  target: isa(actor.type, PRN.AGT.AI) and action.side_effect_class == FINANCIAL
  rule A1 DENY when context.transaction.amount > delegation.remaining.spend_max
  rule A2 DEFER{queue: PRINCIPAL_OF_RECORD}
    when context.transaction.amount > money(200, EUR) or agent.autonomy_level < L3
  rule A3 PERMIT when consent_permits(PURCHASE_ON_BEHALF)
    obligations: [ CONSENT_RECEIPT, NOTIFY_OWNER ]
}
"""


def agent_req(amount, remaining="500", level="L3", consent=True):
    return dict(attributes={
        "actor": {"type": {"$code": "PRN.AGT.AI.ASSISTANT"}},
        "action": {"side_effect_class": {"$code": "FINANCIAL"}},
        "context": {"transaction": {"amount": {"$money": [amount, "EUR"]}}},
        "delegation": {"remaining": {"spend_max": {"$money": [remaining, "EUR"]}}},
        "agent": {"autonomy_level": {"$code": level}}},
        data={"consent_permitted": ["PURCHASE_ON_BEHALF"] if consent else []})


vec("E20", "§14.1.3 agent: small purchase at L3 with consent", AGENT, {"outcome": "PERMIT_WITH_OBLIGATIONS", "obligations": ["CONSENT_RECEIPT", "NOTIFY_OWNER"]}, **agent_req("50"))
vec("E21", "§14.1.3 agent: above 200 EUR is deferred to the principal", AGENT, {"outcome": "DEFER", "defer": {"queues": ["PRINCIPAL_OF_RECORD"]}}, **agent_req("250"))
vec("E22", "§14.1.3 agent: above remaining mandate is denied", AGENT, {"outcome": "DENY"}, **agent_req("600"))
vec("E23", "§14.1.3 agent: autonomy L2 defers even small purchases", AGENT, {"outcome": "DEFER", "defer": {"queues": ["PRINCIPAL_OF_RECORD"]}}, **agent_req("50", level="L2"))
vec("E24", "§14.1.3 agent: no consent and no other permit means default deny", AGENT, {"outcome": "DENY"}, **agent_req("50", consent=False))
r = agent_req("50")
r["attributes"]["actor"]["type"] = {"$code": "PRN.HUM.CUS.CONSUMER"}
vec("E25", "§14.1.3 agent: human actor is outside the agent policy target", AGENT, {"outcome": "DENY"}, **r)

# Mandatory constitutional permit beats denies everywhere
EGRESS = 'cpl 1.0\npolicy "life.safety.egress" v1 layer=CONSTITUTIONAL {\n  rule EGRESS PERMIT salience = S0 when env.threat_level == EVACUATION and resource.portal.direction == OUT\n}\n'
LOCK = 'cpl 1.0\npolicy "site.lockdown" v1 layer=SOVEREIGN {\n  rule L DENY when true\n}\n'
vec("M01", "LAW 13: constitutional egress permit overrides a sovereign deny", [EGRESS, LOCK], {"outcome": "PERMIT"},
    attributes={"env": {"threat_level": {"$code": "EVACUATION"}}, "resource": {"portal": {"direction": {"$code": "OUT"}}}})
vec("M02", "mandatory permit does not apply to entry during evacuation", [EGRESS, LOCK], {"outcome": "DENY"},
    attributes={"env": {"threat_level": {"$code": "EVACUATION"}}, "resource": {"portal": {"direction": {"$code": "IN"}}}})
vec("M03", "mandatory permit needs a definite TRUE condition (unknown threat level)", [EGRESS, LOCK], {"outcome": "DENY"},
    attributes={"resource": {"portal": {"direction": {"$code": "OUT"}}}})

# Shadow mode, policy sets, only-one-applicable
SHADOW = 'cpl 1.0\npolicy "new.rule" v2 mode=MONITOR {\n  rule R DENY when true\n}\n'
BASE = 'cpl 1.0\npolicy "base" v1 {\n  rule B PERMIT when true\n}\n'
vec("X01", "MONITOR policy never changes the outcome", [SHADOW, BASE], {"outcome": "PERMIT"})
SET_PO = 'cpl 1.0\npolicyset "s" v1 combining=permit-overrides {\n  policy "a" v1 {\n    rule A DENY when true\n  }\n  policy "b" v1 {\n    rule B PERMIT when true\n  }\n}\n'
vec("X02", "policy set with permit-overrides", SET_PO, {"outcome": "PERMIT"})
SET_DO = SET_PO.replace("permit-overrides", "deny-overrides")
vec("X03", "policy set with deny-overrides", SET_DO, {"outcome": "DENY"})
SET_OO = SET_PO.replace("permit-overrides", "only-one-applicable")
vec("X04", "only-one-applicable with two applicable policies is INDETERMINATE", SET_OO, {"outcome": "INDETERMINATE"})
SET_FA = 'cpl 1.0\npolicyset "s" v1 combining=first-applicable {\n  policy "a" v1 priority=1 {\n    rule A PERMIT when true\n  }\n  policy "b" v1 priority=9 {\n    rule B DENY when true\n  }\n}\n'
vec("X05", "first-applicable over policies orders by priority (higher first)", SET_FA, {"outcome": "DENY"})
PRIO = P("  rule A DENY priority = 1 when true\n  rule B PERMIT priority = 5 when true", 'policy "p" v1 combining=first-applicable')
vec("X06", "first-applicable over rules orders by priority (higher first)", PRIO, {"outcome": "PERMIT"})
DECL = P("  rule A DENY when true\n  rule B PERMIT when true", 'policy "p" v1 combining=first-applicable')
vec("X07", "equal priority keeps declaration order", DECL, {"outcome": "DENY"})
UNK_TARGET = 'cpl 1.0\npolicy "p" v1 {\n  target: subject.age > 17\n  rule A PERMIT when true\n}\n'
vec("X08", "unknown target: PERMIT does not apply", UNK_TARGET, {"outcome": "DENY"})
UNK_TARGET_D = 'cpl 1.0\npolicy "p" v1 {\n  target: subject.age > 17\n  rule A DENY when true\n}\n'
vec("X09", "unknown target: DENY still applies (fail closed)", [UNK_TARGET_D, BASE], {"outcome": "DENY"})
OVR = 'cpl 1.0\npolicy "plat" v1 layer=PLATFORM overridable=true {\n  rule D DENY when true\n  override_constraints: context.channel == API\n}\n'
TEN = 'cpl 1.0\npolicy "ten" v1 layer=TENANT {\n  rule P PERMIT when true\n}\n'
vec("X10", "lower layer overrides an overridable platform deny when constraints hold", [OVR, TEN], {"outcome": "PERMIT"},
    attributes={"context": {"channel": {"$code": "API"}}})
vec("X11", "override not allowed when constraints are false", [OVR, TEN], {"outcome": "DENY"},
    attributes={"context": {"channel": {"$code": "WEB"}}})
NONOVR = OVR.replace(" overridable=true", "").replace("\n  override_constraints: context.channel == API", "")
vec("X12", "non-overridable deny cannot be overridden by a lower layer", [NONOVR, TEN], {"outcome": "DENY"})
CH_ONLY = P("  rule C CHALLENGE{aal: AAL3} when true")
vec("X13", "a CHALLENGE with no permit anywhere is still returned as CHALLENGE", CH_ONLY, {"outcome": "CHALLENGE", "challenge": {"aal": "AAL3", "methods": None}})
MIX = ['cpl 1.0\npolicy "a" v1 layer=PLATFORM {\n  rule C CHALLENGE{aal: AAL2} when true\n}\n',
       'cpl 1.0\npolicy "b" v1 layer=TENANT {\n  rule D DEFER{queue: SECURITY_REVIEW} when true\n}\n', BASE]
vec("X14", "across layers DEFER outranks CHALLENGE", MIX, {"outcome": "DEFER", "defer": {"queues": ["SECURITY_REVIEW"]}})
JUR = 'cpl 1.0\npolicy "eu.only" v1 jurisdictions=[EU] {\n  rule D DENY when true\n}\n'
vec("X15", "jurisdiction-scoped policy applies to EU requests", [JUR, BASE], {"outcome": "DENY"}, jurisdictions=["EU"])
vec("X16", "jurisdiction-scoped policy skipped for US requests", [JUR, BASE], {"outcome": "PERMIT"}, jurisdictions=["US"])
NEG = P('  rule R PERMIT when related(context.t.u, "LINK", context.t.v, 3)')
G = [{"type": "LINK", "from": "urn:ucp:principal:eu:t:a", "to": "urn:ucp:principal:eu:t:b"},
     {"type": "LINK", "from": "urn:ucp:principal:eu:t:b", "to": "urn:ucp:principal:eu:t:c"}]
uv = {"context": {"t": {"u": {"$uid": "urn:ucp:principal:eu:t:a"}, "v": {"$uid": "urn:ucp:principal:eu:t:c"}}}}
vec("X17", "two-hop path within depth 3", NEG, {"outcome": "PERMIT"}, attributes=uv, data={"graph": G})
vec("X18", "a BLOCKED edge between the endpoints wins over any path", NEG, {"outcome": "DENY"}, attributes=uv,
    data={"graph": G + [{"type": "BLOCKED", "from": "urn:ucp:principal:eu:t:c", "to": "urn:ucp:principal:eu:t:a"}]})
vec("X19", "edges outside their validity window are ignored", NEG, {"outcome": "DENY"}, attributes=uv,
    data={"graph": [G[0], dict(G[1], valid_until={"$ts": "2026-01-01T00:00:00Z"})]})
vec("X20", "unverified edges are ignored by default", NEG, {"outcome": "DENY"}, attributes=uv, data={"graph": [G[0], dict(G[1], verified=False)]})
DIV = P("  rule R PERMIT when context.t.i / context.t.j > 1")
vec("X21", "division by zero is UNKNOWN, so the PERMIT does not apply", DIV, {"outcome": "DENY"}, attributes={"context": {"t": {"i": 5, "j": 0}}})
EXPL = P('  let who = subject.department\n  rule R DENY when true explain "Department {who} at {context.channel}"')
vec("X22", "explanation renders lets and attribute paths", EXPL, {"outcome": "DENY", "explanations": ["Department Finance at WEB"]},
    attributes={"subject": {"department": "Finance"}, "context": {"channel": {"$code": "WEB"}}})
OB = P("  rule R PERMIT when true obligations: [LIMIT_AMOUNT{max: money(100.0, EUR)}, LIMIT_AMOUNT{max: money(100.0, EUR)}]")
vec("X23", "identical obligations are de-duplicated", OB, {"outcome": "PERMIT_WITH_OBLIGATIONS", "obligations": ["LIMIT_AMOUNT"]})
DIS = 'cpl 1.0\npolicy "off" v1 mode=DISABLED {\n  rule R DENY when true\n}\n'
vec("X24", "DISABLED policy is skipped", [DIS, BASE], {"outcome": "PERMIT"})

os.makedirs(os.path.join(HERE, "vectors"), exist_ok=True)
with open(os.path.join(HERE, "vectors", "handwritten.jsonl"), "w", encoding="utf-8") as f:
    for v in V:
        f.write(json.dumps(v, ensure_ascii=False, sort_keys=True) + "\n")
print(f"wrote {len(V)} hand-written vectors")
