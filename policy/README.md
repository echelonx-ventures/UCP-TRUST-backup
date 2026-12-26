# UCP-TRUST Policy Language — Reference Engine and Conformance Suite

Reference implementation of the Canonical Policy Language (CPL) 1.0 specified in
`architecture/14-policy-model.md` and `architecture/15-rule-engine-model.md`.

It exists to make the specification executable and testable. It is a reference, not a production
engine: it favours clarity over speed and has no compiled bundle format, caching or edge packaging.

## Layout

```
policy/
  engine/cpl/          reference engine (Python 3.10+, standard library only)
    lexer.py           tokens and disambiguation (§14.1.4)
    parser.py          recursive-descent parser and edge-type expressions (§14.1.4–14.1.5)
    typecheck.py       name resolution, typing, static rules SR-1..SR-9 (§14.1.6)
    functions.py       Function Registry seed functions (§14.1.7)
    evaluator.py       three-valued evaluation, relationship queries (§15.3)
    engine.py          rule, policy, set and layer combination; decisions (§13.8, §14.6, §15.3.5)
    values.py          runtime values and typed JSON
  conformance/
    registry.json      registry snapshot the vectors compile against
    generate.py        generates vectors with independent oracles (never imports the engine)
    make_handwritten.py  hand-written vectors with manually derived expectations
    run.py             runs vectors against the engine; exit status 0 only if all pass
    vectors/           generated.jsonl (13,700) and handwritten.jsonl (112)
```

## Use

```python
import sys, json
sys.path.insert(0, "policy/engine")
import cpl

registry = json.load(open("policy/conformance/registry.json"))
bundle = cpl.compile_policies([open("my_policy.cpl").read()], registry)   # raises CompileError with SR codes
decision = cpl.decide_json(bundle, {
    "attributes": {"action": {"code": {"$code": "bank:account.transfer"}}, "...": "..."},
    "data": {"graph": [...], "roles": [...]},          # inputs for functions and relationship queries
    "jurisdictions": ["EU"],
})
print(decision["outcome"], decision["obligations"], decision.get("challenge"))
```

Typed JSON values: `{"$dec": "1.5"}`, `{"$money": ["12.50", "EUR"]}`, `{"$ts": "2026-10-05T09:30:00Z"}`,
`{"$dur": "PT15M"}`, `{"$code": "T3"}`, `{"$uid": "urn:ucp:..."}`. A missing attribute is UNKNOWN.

## Conformance

```
python3 policy/conformance/generate.py          # regenerate vectors (deterministic)
python3 policy/conformance/make_handwritten.py
python3 policy/conformance/run.py               # 13812/13812 vectors passed
```

Another engine conforms when it produces the same outcome, obligations, challenge and deferral for
every vector. To test another engine, adapt `run.py`'s `check()` to call it.
