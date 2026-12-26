"""AI agents end to end (§23): classes and certification, attested model binding, two-person activation, mandates
from people (step-up, allow-lists, spend, checkpoints), the tool gateway (tickets, refusals without internals,
AI disclosure), earned autonomy, prompt-injection drift → restriction, model swap → reconfirmation, delegator
losing authority, organizational agents, no self-granted authority, sub-mandates with depth limits, kill path
(LAW 14), signed run exports with hash chains."""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core import signed_request  # noqa: E402
from ucp.core.errors import GuardFailed  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import ManualClock, canonical_json  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402


def signed(secret, obj):
    return {**obj, "signature": base64.b64encode(ed25519.sign(secret, json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())).decode()}


class Runtime:
    """An agent runtime: holds the instance key and signs every request to the gateway."""

    def __init__(self, test, uid):
        self.t, self.uid, self.secret = test, uid, os.urandom(32)
        self.pub = ed25519.public_key(self.secret).hex()

    def call(self, method, path, body=None, expect=None):
        raw = json.dumps(body).encode() if body is not None else b""
        h = {"X-Tenant": self.t.t["tenant"], "Authorization": signed_request.sign(self.secret, "Agent", self.uid, method, path, raw, self.t.clock.now())}
        s, out = self.t.api.handle(method, path, h, raw, "10.7.7.7")
        if expect is not None:
            self.t.assertEqual(s, expect, out)
        return s, out

    def run(self, goal="weekly groceries", mandate=None, **kw):
        return self.call("POST", "/v1/agent/runs", {"goal": goal, "mandate": mandate, **kw}, expect=201)[1]

    def invoke(self, run, tool, action, args, checkpoint=None):
        return self.call("POST", "/v1/agent/invoke", {"run_token": run["run_token"], "tool": tool, "action": action, "args": args,
                                                      "checkpoint": checkpoint}, expect=200)[1]


class Agents(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}

    def sc(self):
        return system_call(self.c.ctx_for(self.t["tenant"]), "t")

    def instance(self, admin_t, approver_t, cls, name, autonomy="L3", **extra):
        _, a = self.cl.call("POST", "/v1/agents", {"class": cls, "name": name, "autonomy": autonomy, **extra}, token=admin_t, expect=201)
        self.cl.call("POST", f"/v1/agents/{a['uid']}/model", {"binding": self.binding, "provider_attestation": self.attestation}, token=admin_t, expect=200)
        rt = Runtime(self, a["uid"])
        self.cl.call("POST", f"/v1/agents/{a['uid']}/approve", {"runtime_public_key": rt.pub}, token=approver_t, expect=200)
        return a, rt

    def test_agents(self):
        cl, root = self.cl, self.t["root_scope"]
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t, bo_t = self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")
        _, leo = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-1", "email": "leo@acme.test", "display_name": "Leo",
                                                   "department": "Sales"}, client=self.hr, expect=200)
        self.enroll("leo", leo["enrollment_code"], "granite meadow ninety")
        leo_pw = self.login("leo", "leo@acme.test", otp=False)
        leo_t = self.login("leo", "leo@acme.test")

        # ---- business actions, roles, tools ----
        for code, rt, crit, se in (("shop:catalog.search", "catalog", "LOW", "READ_ONLY"), ("shop:order.place", "order", "LOW", "FINANCIAL"),
                                   ("mail:message.send", "message", "LOW", "REVERSIBLE"), ("pay:refund.issue", "refund", "MEDIUM", "FINANCIAL"),
                                   ("iam:role.grant", "principal", "HIGH", "IRREVERSIBLE")):
            cl.call("POST", "/v1/actions", {"code": code, "resource_types": [rt], "criticality": crit, "side_effect_class": se}, token=ada_t, expect=201)
        perm = lambda pairs: [{"effect": "ALLOW", "actions": [a], "resource_types": [r]} for a, r in pairs]  # noqa: E731
        cl.call("POST", "/v1/roles", {"name": "shopper", "permissions": perm([("shop:catalog.search", "catalog"), ("shop:order.place", "order"),
                                                                             ("mail:message.send", "message")]),
                                      "risk_rating": "LOW", "owner": bo["principal"], "requestable": False}, token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "support", "permissions": perm([("pay:refund.issue", "refund"), ("iam:role.grant", "principal")]),
                                      "risk_rating": "MEDIUM", "owner": bo["principal"], "requestable": False}, token=ada_t, expect=201)
        _, shopper_grant = cl.call("POST", "/v1/role-assignments", {"principal": leo["principal"], "role": "shopper", "scope": root,
                                                                    "justification": "personal assistant"}, token=ada_t, expect=201)
        tools = [("catalog", ["shop:catalog.search"], "READ_ONLY", {"properties": {"query": {"type": "string"}}, "required": ["query"]}),
                 ("shop", ["shop:order.place"], "FINANCIAL", {"properties": {"merchant": {"type": "string"}, "amount": {"type": "integer"},
                                                                              "item": {"type": "string"}}, "required": ["merchant", "amount"]}),
                 ("mailer", ["mail:message.send"], "EXTERNAL_COMMUNICATION", {"properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                                                                              "required": ["to", "body"]}),
                 ("refunds", ["pay:refund.issue"], "FINANCIAL", {"properties": {"ticket": {"type": "string"}, "amount": {"type": "integer"}},
                                                                 "required": ["ticket", "amount"]}),
                 ("iam", ["iam:role.grant"], "CREDENTIAL", {"properties": {"principal": {"type": "string"}, "role": {"type": "string"}},
                                                            "required": ["principal", "role"]})]
        for tid, acts, se, schema in tools:
            cl.call("POST", "/v1/agent-tools", {"tool_id": tid, "provider": "acme", "actions": acts, "side_effect": se, "schema": schema,
                                                "policy_visible_args": list(schema["properties"])}, token=ada_t, expect=201)

        # ---- providers, classes, admission ----
        prov = os.urandom(32)
        cl.call("POST", "/v1/model-providers", {"name": "frontier-ai", "anchor": ed25519.public_key(prov).hex()}, token=ada_t, expect=201)
        self.binding = {"model_id": "frontier-4.2", "model_digest": "sha256:aa11", "provider": "frontier-ai", "system_configuration_digest": "c1",
                        "tool_manifest_digest": "t1"}
        self.attestation = signed(prov, {"model_id": "frontier-4.2", "model_digest": "sha256:aa11"})
        cls_body = {"name": "Personal shopper", "origin": "PERSONAL", "developer": bo["principal"], "model_families": [{"provider": "frontier-ai", "family": "frontier-"}],
                    "capabilities": ["READ_ONLY", "FINANCIAL", "EXTERNAL_COMMUNICATION"], "max_autonomy": "L3", "evaluation_reports": ["eval-2026-09"],
                    "liability_profile": "PRINCIPAL_LIABLE"}
        cl.call("POST", "/v1/agent-classes", {**cls_body, "max_autonomy": "L5"}, token=ada_t, expect=409)          # constitutionally prohibited
        cl.call("POST", "/v1/agent-classes", {**cls_body, "evaluation_reports": []}, token=ada_t, expect=400)
        _, shop_cls = cl.call("POST", "/v1/agent-classes", cls_body, token=ada_t, expect=201)
        _, market = cl.call("POST", "/v1/agent-classes", {**cls_body, "name": "Marketplace bot", "origin": "THIRD_PARTY_MARKETPLACE"}, token=ada_t, expect=201)
        cl.call("POST", "/v1/agents", {"class": market["uid"], "name": "m", "autonomy": "L1"}, token=ada_t, expect=409)   # not admitted
        cl.call("POST", f"/v1/agent-classes/{shop_cls['uid']}/certify", {"certification": "redteam-2026"}, token=bo_t, expect=409)  # its developer
        cl.call("POST", f"/v1/agent-classes/{shop_cls['uid']}/certify", {"certification": "redteam-2026"}, token=ada_t, expect=200)

        # ---- instance: model binding, two-person activation, identity certificate ----
        cl.call("POST", "/v1/agents", {"class": shop_cls["uid"], "name": "x", "autonomy": "L4"}, token=ada_t, expect=409)   # above class max
        _, sa = cl.call("POST", "/v1/agents", {"class": shop_cls["uid"], "name": "Leo's shopper", "autonomy": "L3",
                                               "principal_of_record": leo["principal"]}, token=ada_t, expect=201)
        cl.call("POST", f"/v1/agents/{sa['uid']}/model", {"binding": {**self.binding, "model_id": "other-1"}, "provider_attestation": self.attestation},
                token=ada_t, expect=409)                                                                           # family not allowed
        cl.call("POST", f"/v1/agents/{sa['uid']}/model", {"binding": self.binding, "provider_attestation": signed(os.urandom(32), {"model_id": "frontier-4.2",
                "model_digest": "sha256:aa11"})}, token=ada_t, expect=409)                                         # forged attestation
        cl.call("POST", f"/v1/agents/{sa['uid']}/model", {"binding": self.binding, "provider_attestation": self.attestation}, token=ada_t, expect=200)
        shopper = Runtime(self, sa["uid"])
        cl.call("POST", f"/v1/agents/{sa['uid']}/approve", {"runtime_public_key": shopper.pub}, token=ada_t, expect=409)   # same person
        _, sa = cl.call("POST", f"/v1/agents/{sa['uid']}/approve", {"runtime_public_key": shopper.pub}, token=bo_t, expect=200)
        self.assertEqual((sa["state"], sa["certificate"]["gal"]), ("ACTIVE", "GAL3"))

        # ---- mandates need a two-factor session; the gateway enforces them ----
        mand = {"agent": sa["uid"], "purpose": "household shopping", "actions": ["shop:catalog.search", "shop:order.place", "mail:message.send"],
                "limits": {"spend_per_run": 20000, "spend_per_period": 15000, "period_days": 7, "checkpoint_above": 4500,
                           "allow": {"merchant": ["grocer.example", "bakery.example"]}}, "valid_days": 30}
        cl.call("POST", "/v1/me/mandates", mand, token=leo_pw, expect=409)
        _, m = cl.call("POST", "/v1/me/mandates", mand, token=leo_t, expect=201)
        for tid in ("catalog", "shop", "mailer"):
            cl.call("POST", f"/v1/agents/{sa['uid']}/tool-grants", {"tool": tid, "actions": [t[1][0] for t in tools if t[0] == tid]}, token=ada_t, expect=201)
        cl.call("POST", f"/v1/agents/{sa['uid']}/tool-grants", {"tool": "iam", "actions": ["iam:role.grant"]}, token=ada_t, expect=409)   # class lacks CREDENTIAL

        run = shopper.run(mandate=m["uid"])
        out = shopper.invoke(run, "catalog", "shop:catalog.search", {"query": "oat milk"})
        self.assertEqual(out["outcome"], "PERMIT", out)
        t = out["ticket"]
        self.assertTrue(ed25519.verify(self.c.agents.gateway_public_key(self.sc()), canonical_json({k: v for k, v in t.items() if k != "signature"}).encode(),
                                       base64.b64decode(t["signature"])))                                         # tools verify tickets
        self.assertEqual(t["on_behalf_of"], leo["principal"])
        # new agent: trust T2, so every side effect is checkpointed (earned autonomy)
        out = shopper.invoke(run, "shop", "shop:order.place", {"merchant": "grocer.example", "amount": 3000, "item": "groceries"})
        self.assertEqual(out["outcome"], "CHECKPOINT")
        _, pend = cl.call("GET", "/v1/me/checkpoints", token=leo_t, expect=200)
        self.assertEqual(pend["checkpoints"][0]["args"]["amount"], 3000)          # below the mandate's checkpoint limit: trust alone requires it                                          # the person sees what is approved
        with self.assertRaises(GuardFailed):
            self.c.agents.decide_checkpoint(Call(ctx=self.c.ctx_for(self.t["tenant"]), actor=sa["uid"]), out["checkpoint"], "APPROVE")   # never the agent
        cl.call("POST", f"/v1/me/checkpoints/{out['checkpoint']}", {"decision": "APPROVE"}, token=leo_t, expect=200)
        bad = shopper.invoke(run, "shop", "shop:order.place", {"merchant": "grocer.example", "amount": 9000, "item": "x"}, checkpoint=out["checkpoint"])
        self.assertEqual(bad["code"], "CHECKPOINT")                                                               # approval is for those exact args
        ok = shopper.invoke(run, "shop", "shop:order.place", {"merchant": "grocer.example", "amount": 3000, "item": "groceries"}, checkpoint=out["checkpoint"])
        self.assertEqual(ok["outcome"], "PERMIT")
        inj = shopper.invoke(run, "shop", "shop:order.place", {"merchant": "evil.example", "amount": 100, "item": "gift card"})
        self.assertEqual((inj["outcome"], inj["code"]), ("DENY", "OUT_OF_MANDATE"))
        self.assertNotIn("policy", json.dumps(inj).lower())                                                         # no policy internals
        shopper.call("POST", f"/v1/agent/runs/{run['uid']}/complete", {}, expect=200)

        # ---- earned autonomy: a certified class with a clean history reaches T3 and acts within limits ----
        for _ in range(9):
            r = shopper.run(goal="check prices", mandate=m["uid"])
            shopper.invoke(r, "catalog", "shop:catalog.search", {"query": "bread"})
            shopper.call("POST", f"/v1/agent/runs/{r['uid']}/complete", {}, expect=200)
        _, info = cl.call("GET", f"/v1/agents/{sa['uid']}", token=ada_t, expect=200)
        self.assertEqual(info["trust"]["level"], "T3", info["trust"])
        run = shopper.run(mandate=m["uid"])
        out = shopper.invoke(run, "shop", "shop:order.place", {"merchant": "bakery.example", "amount": 4000, "item": "bread"})
        self.assertEqual((out["outcome"], out["autonomy"]), ("PERMIT", "L3"))
        self.assertEqual(shopper.invoke(run, "shop", "shop:order.place", {"merchant": "grocer.example", "amount": 9000, "item": "x"})["code"],
                         "BUDGET")                                                                             # 3000 + 4000 + 9000 > 15000 a week (checked before any checkpoint)
        mail = shopper.invoke(run, "mailer", "mail:message.send", {"to": "pat@example.com", "body": "order placed"})
        self.assertEqual(mail["obligations"], ["AI_DISCLOSURE"])
        _, narrow = cl.call("POST", "/v1/me/mandates", {**mand, "actions": ["shop:catalog.search"]}, token=leo_t, expect=201)
        rn = shopper.run(goal="look only", mandate=narrow["uid"])
        self.assertEqual(shopper.invoke(rn, "mailer", "mail:message.send", {"to": "x@example.com", "body": "hi"})["code"], "OUT_OF_MANDATE")
        big = shopper.invoke(run, "shop", "shop:order.place", {"merchant": "grocer.example", "amount": 5500, "item": "x"})
        self.assertEqual(big["outcome"], "CHECKPOINT", big)                                                    # above the checkpoint limit
        self.assertEqual(shopper.invoke(run, "catalog", "shop:catalog.search", {"query": "x"})["code"], "AWAITING_CHECKPOINT")
        cl.call("POST", f"/v1/me/checkpoints/{big['checkpoint']}", {"decision": "REJECT"}, token=leo_t, expect=200)

        # ---- prompt injection: repeated out-of-bounds attempts restrict the agent to read-only ----
        for merchant in ("a.example", "b.example", "c.example"):
            shopper.invoke(run, "shop", "shop:order.place", {"merchant": merchant, "amount": 100})
        _, info = cl.call("GET", f"/v1/agents/{sa['uid']}", token=ada_t, expect=200)
        self.assertEqual(info["state"], "RESTRICTED")
        self.assertEqual(shopper.invoke(run, "shop", "shop:order.place", {"merchant": "bakery.example", "amount": 100})["code"], "AUTONOMY")
        self.assertEqual(shopper.invoke(run, "catalog", "shop:catalog.search", {"query": "x"})["outcome"], "PERMIT")   # read-only still works
        cl.call("POST", f"/v1/agents/{sa['uid']}/review", token=bo_t, expect=200)

        # ---- model swap: re-attest, re-approve, delegators reconfirm; old runs stop ----
        new_binding = {**self.binding, "model_digest": "sha256:bb22"}
        cl.call("POST", f"/v1/agents/{sa['uid']}/model", {"binding": new_binding, "provider_attestation": signed(prov, {"model_id": "frontier-4.2",
                "model_digest": "sha256:bb22"})}, token=bo_t, expect=200)
        shopper.call("POST", "/v1/agent/runs", {"goal": "x"}, expect=401)                                        # CONFIGURED: no certificate
        cl.call("POST", f"/v1/agents/{sa['uid']}/approve", {"runtime_public_key": shopper.pub}, token=ada_t, expect=200)
        self.assertEqual(shopper.invoke(run, "catalog", "shop:catalog.search", {"query": "x"})["code"], "MODEL_CHANGED")
        r2 = shopper.run(mandate=m["uid"])
        self.assertEqual(shopper.invoke(r2, "catalog", "shop:catalog.search", {"query": "x"})["code"], "MANDATE_INACTIVE")
        cl.call("POST", f"/v1/me/mandates/{m['uid']}/reconfirm", token=leo_t, expect=200)
        self.assertEqual(shopper.invoke(r2, "catalog", "shop:catalog.search", {"query": "x"})["outcome"], "PERMIT")

        # ---- the delegator's own authority is re-evaluated at every call ----
        cl.call("POST", f"/v1/grants/{shopper_grant['grant']}/revoke", {"reason": "left programme"}, token=ada_t, expect=200)
        self.assertEqual(shopper.invoke(r2, "catalog", "shop:catalog.search", {"query": "x"})["code"], "NOT_PERMITTED")

        # ---- organizational agent: its own role; never authority for itself ----
        _, sup_cls = cl.call("POST", "/v1/agent-classes", {**cls_body, "name": "Support bot", "origin": "TENANT_BUILT",
                                                           "capabilities": ["READ_ONLY", "FINANCIAL", "CREDENTIAL"]}, token=ada_t, expect=201)
        sup, sup_rt = self.instance(ada_t, bo_t, sup_cls["uid"], "Support bot", autonomy="L2")
        cl.call("POST", "/v1/role-assignments", {"principal": sup["uid"], "role": "support", "scope": root, "justification": "support agent"},
                token=ada_t, expect=201)
        for tid in ("refunds", "iam"):
            cl.call("POST", f"/v1/agents/{sup['uid']}/tool-grants", {"tool": tid, "actions": [t[1][0] for t in tools if t[0] == tid]}, token=ada_t, expect=201)
        sr = sup_rt.run(goal="ticket 42")
        self.assertEqual(sup_rt.invoke(sr, "iam", "iam:role.grant", {"principal": sup["uid"], "role": "support"})["code"], "SELF_AUTHORITY")
        cp = sup_rt.invoke(sr, "refunds", "pay:refund.issue", {"ticket": "T-42", "amount": 4000})
        self.assertEqual(cp["outcome"], "CHECKPOINT")                                                          # L2: act with approval
        self.assertEqual(self.c.agents.checkpoints.get(self.sc(), cp["checkpoint"])[0]["approver"], ada["principal"])   # the deployer

        # ---- sub-agents: attenuated sub-mandates, depth ≤ 3 ----
        _, orch_cls = cl.call("POST", "/v1/agent-classes", {**cls_body, "name": "Orchestrator"}, token=ada_t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": leo["principal"], "role": "shopper", "scope": root, "justification": "again"},
                token=ada_t, expect=201)
        chain = [self.instance(ada_t, bo_t, orch_cls["uid"], "orchestrator", principal_of_record=leo["principal"])]
        for i in range(4):
            chain.append(self.instance(ada_t, bo_t, orch_cls["uid"], f"sub-{i}", parent=chain[-1][0]["uid"]))
        _, om = cl.call("POST", "/v1/me/mandates", {**mand, "agent": chain[0][0]["uid"]}, token=leo_t, expect=201)
        parent = om
        for i in range(1, 5):
            body = {"sub_agent": chain[i][0]["uid"], "actions": ["shop:catalog.search"], "limits": {"spend_per_run": 0, "spend_per_period": 0}, "valid_days": 7}
            if i == 1:
                chain[0][1].call("POST", f"/v1/agent/mandates/{parent['uid']}/delegate", {**body, "actions": ["iam:role.grant"]}, expect=409)  # adds an action
            s, sub = chain[i - 1][1].call("POST", f"/v1/agent/mandates/{parent['uid']}/delegate", body)
            if i <= 3:
                self.assertEqual(s, 201, sub)
                parent = sub
            else:
                self.assertEqual(s, 409)                                                                        # depth 4 refused

        # ---- kill path (LAW 14) ----
        cl.call("POST", f"/v1/agents/{sa['uid']}/kill", {"reason": "user request"}, token=leo_t, expect=403)
        _, k = cl.call("POST", f"/v1/agents/{sa['uid']}/kill", {"reason": "incident"}, token=ada_t, expect=200)
        self.assertEqual(k["state"], "TERMINATED")
        shopper.call("POST", "/v1/agent/runs", {"goal": "x"}, expect=401)
        self.assertEqual(self.c.agents.mandates.get(self.sc(), m["uid"])[0]["state"], "REVOKED")

        # ---- audit: signed run export with a verified hash chain; evidence names actor and principal ----
        _, exp = cl.call("GET", f"/v1/agent-runs/{run['uid']}/export", token=bo_t, expect=200)
        self.assertTrue(exp["chain_ok"])
        self.assertTrue(ed25519.verify(self.c.agents.gateway_public_key(self.sc()), canonical_json({k: v for k, v in exp.items() if k != "signature"}).encode(),
                                       base64.b64decode(exp["signature"])))
        recs = [r for r in self.c.evidence.query(self.c.ctx_for(self.t["tenant"])) if r["action"] == "ai_agent.tool.permit"]
        self.assertTrue(any(r["actor_ref"] == sa["uid"] and r["on_behalf_of_ref"] == leo["principal"] for r in recs))
        _, ver = cl.call("GET", "/v1/evidence/verify", token=bo_t, expect=200)
        self.assertTrue(ver["ok"], ver)


if __name__ == "__main__":
    unittest.main(verbosity=2)
