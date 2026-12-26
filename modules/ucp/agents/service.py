"""AI and software agents (architecture §23, §05.27–05.28, §06.8, §07.24–07.25, LAW 6, LAW 14).

Who the agent is, what it may do and for whom, how far it can be relied on, who answers for it, and what it did
are all held outside the agent and enforced at the tool gateway, so content the agent reads cannot talk it past
its bounds.

- Classes: developer, declared side-effect capabilities, max autonomy (L5 prohibited), allowed model families,
  evaluation reports, liability profile. Third-party classes need tenant admission; certification raises GAL.
- Instances: own principal (PRN.AGT.AI) accountable to the deployer; a model binding verified against the model
  provider's signed attestation; activation by a person other than the one who created it; an Agent Identity
  Certificate (≤ 30 days) binding the runtime key. Any model change forces CONFIGURED and suspends mandates until
  their delegators reconfirm.
- Authority: EffAuth = mandate ∩ delegator's current authority ∩ tool grant ∩ autonomy profile ∩ class capability
  ∩ tenant policy ∩ ceilings. Sub-mandates attenuate, depth ≤ 3; spend aggregates at the root mandate.
- Gateway: signed agent requests + RUN_TOKEN (≤ 15 min) → tool and action mapping → argument schema and mandate
  predicates → decision → PERMIT (signed execution ticket with constraints and AI_DISCLOSURE where needed) |
  CHECKPOINT (a human approves this exact call; timeout aborts) | DENY (structured refusal, no policy internals).
  Every step is appended to the run's hash chain and to the evidence ledger, with actor (agent) and on_behalf_of.
- Invariants: agents never grant themselves authority, approve checkpoints, or change mandates and policies;
  kill is always permitted (LAW 14) and terminates the instance, its runs, mandates and tool grants.
- Trust: computed for the agent itself (model attestation, certification, history, compliance, reputation, drift).
  L3 needs T3 and L4 needs T4; falling short, or repeated out-of-mandate attempts (drift), restricts the agent
  to L1 pending review.
"""
from __future__ import annotations

import base64
import hashlib
import json

from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519

from ..core import signed_request
from ..core.errors import GuardFailed, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, MINUTE, canonical_json, local_id, new_uid

LEVEL_RANK = {f"L{i}": i for i in range(6)}
SIDE_EFFECTS = ("READ_ONLY", "REVERSIBLE", "IRREVERSIBLE", "FINANCIAL", "EXTERNAL_COMMUNICATION", "PHYSICAL", "CREDENTIAL")
INSTANCE_SM = StateMachine("AgentInstance", {
    ("REGISTERED", "bind"): "CONFIGURED", ("CONFIGURED", "bind"): "CONFIGURED", ("ACTIVE", "bind"): "CONFIGURED",
    ("RESTRICTED", "bind"): "CONFIGURED", ("CONFIGURED", "approve"): "ACTIVE", ("ACTIVE", "pause"): "PAUSED", ("PAUSED", "resume"): "ACTIVE",
    ("ACTIVE", "restrict"): "RESTRICTED", ("RESTRICTED", "review"): "ACTIVE", ("ACTIVE", "suspend"): "SUSPENDED",
    ("SUSPENDED", "rebind"): "ACTIVE", ("ACTIVE", "kill"): "TERMINATED", ("PAUSED", "kill"): "TERMINATED",
    ("RESTRICTED", "kill"): "TERMINATED", ("CONFIGURED", "kill"): "TERMINATED", ("REGISTERED", "kill"): "TERMINATED",
    ("SUSPENDED", "kill"): "TERMINATED", ("ACTIVE", "update"): "ACTIVE", ("RESTRICTED", "update"): "RESTRICTED"})
MANDATE_SM = StateMachine("Mandate", {("ACTIVE", "revoke"): "REVOKED", ("ACTIVE", "suspend"): "NEEDS_RECONFIRMATION",
                                      ("NEEDS_RECONFIRMATION", "reconfirm"): "ACTIVE", ("NEEDS_RECONFIRMATION", "revoke"): "REVOKED",
                                      ("ACTIVE", "expire"): "EXPIRED"})
RUN_SM = StateMachine("AgentRun", {("RUNNING", "step"): "RUNNING", ("RUNNING", "checkpoint"): "AWAITING_CHECKPOINT",
                                   ("AWAITING_CHECKPOINT", "approved"): "RUNNING", ("AWAITING_CHECKPOINT", "rejected"): "RUNNING",
                                   ("AWAITING_CHECKPOINT", "timeout"): "ABORTED", ("RUNNING", "complete"): "COMPLETED",
                                   ("RUNNING", "budget"): "BUDGET_EXHAUSTED", ("RUNNING", "kill"): "KILLED", ("AWAITING_CHECKPOINT", "kill"): "KILLED",
                                   ("RUNNING", "fail"): "FAILED"})
AUTONOMY = {  # §23.2.3 default autonomy profiles
    "L0": {"allowed": ("READ_ONLY", "REVERSIBLE", "IRREVERSIBLE", "FINANCIAL", "EXTERNAL_COMMUNICATION"), "checkpoint": "NONE"},
    "L1": {"allowed": ("READ_ONLY",), "checkpoint": "NONE"},
    "L2": {"allowed": SIDE_EFFECTS[:5], "checkpoint": "ALL_SIDE_EFFECTS"},
    "L3": {"allowed": SIDE_EFFECTS[:5], "checkpoint": "ABOVE_LIMITS"},
    "L4": {"allowed": SIDE_EFFECTS[:5], "checkpoint": "NONE"},
}
TRUST_FOR = {"L3": "T3", "L4": "T4"}
T_RANK = {f"T{i}": i for i in range(6)}
RUN_TOKEN_TTL, CHECKPOINT_TTL, CERT_TTL, MAX_DEPTH, DRIFT_DENIALS = 15 * MINUTE, 15 * MINUTE, 30 * DAY, 3, 3


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class AgentService:
    def __init__(self, store, identity, entitlements, decisions, trust, evidence, kms, clock, tenant_keys, system):
        self.identity, self.entitlements, self.decisions, self.trust = identity, entitlements, decisions, trust
        self.evidence, self.kms, self.clock, self.tenant_keys, self.system = evidence, kms, clock, tenant_keys, system
        self.classes = Repository(store, "agent_class", clock)
        self.providers = Repository(store, "model_provider", clock)
        self.instances = Repository(store, "agent_instance", clock)
        self.tools = Repository(store, "agent_tool", clock)
        self.grants = Repository(store, "tool_grant", clock)
        self.mandates = Repository(store, "mandate", clock)
        self.runs = Repository(store, "agent_run", clock)
        self.checkpoints = Repository(store, "agent_checkpoint", clock)

    def _key(self, call: Call) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get("agents") or keys["authority"]

    def gateway_public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call))

    def _sign(self, call: Call, obj: dict) -> dict:
        sig = self.kms.sign(call.ctx, self._key(call), canonical_json(obj).encode())
        return {**obj, "signature": base64.b64encode(sig).decode()}

    @staticmethod
    def _is_agent(principal: dict) -> bool:
        return principal["principal_type"].startswith("PRN.AGT")

    def _human(self, call: Call) -> None:
        if call.actor.startswith("urn:ucp:system:") or self._is_agent(self.identity.get(call, call.actor)):
            raise GuardFailed("agents cannot do this (they may not change their own authority, mandates or checkpoints)")

    # ---- model providers and classes ------------------------------------------------------------------------------
    def register_provider(self, call: Call, name: str, anchor_hex: str) -> dict:
        bytes.fromhex(anchor_hex)
        doc = {"uid": name, "name": name, "anchor": anchor_hex, "state": "ACTIVE"}
        self.providers.create(call, name, doc, "ai_agent.provider.registered", {"provider": name})
        return doc

    def register_class(self, call: Call, name: str, origin: str, developer: str, model_families: list[dict], capabilities: list[str],
                       max_autonomy: str, evaluation_reports: list[str], liability_profile: str, risk_rating: str = "MEDIUM",
                       version: str = "1") -> dict:
        if max_autonomy == "L5":
            raise GuardFailed("self-directed agents (L5) are prohibited by the constitution")
        if max_autonomy not in LEVEL_RANK or not set(capabilities) <= set(SIDE_EFFECTS) or not capabilities:
            raise InvalidRequest(f"max_autonomy L0–L4; capabilities from {SIDE_EFFECTS}")
        if not evaluation_reports:
            raise InvalidRequest("safety and capability evaluation reports are required")
        if origin not in ("FIRST_PARTY", "TENANT_BUILT", "THIRD_PARTY_MARKETPLACE", "PERSONAL"):
            raise InvalidRequest("unknown origin")
        if liability_profile not in ("PRINCIPAL_LIABLE", "DEPLOYER_LIABLE", "OPERATOR_LIABLE", "SHARED", "INSURED"):
            raise InvalidRequest("unknown liability profile")
        for m in model_families:
            self.providers.get(call, m["provider"])
        uid = new_uid("agent_class", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "name": name, "origin": origin, "developer": developer, "model_families": model_families,
               "capabilities": sorted(set(capabilities)), "max_autonomy": max_autonomy, "evaluation_reports": evaluation_reports,
               "liability_profile": liability_profile, "risk_rating": risk_rating, "version": version, "certifications": [],
               "admitted": origin != "THIRD_PARTY_MARKETPLACE", "state": "REGISTERED"}
        self.classes.create(call, uid, doc, "ai_agent.class.registered", {"class_ref": uid, "max_autonomy": max_autonomy})
        return doc

    def certify_class(self, call: Call, uid: str, certification: str, admit: bool = False) -> dict:
        self._human(call)
        d, v = self.classes.get(call, uid)
        if call.actor == d["developer"]:
            raise GuardFailed("a class cannot be certified by its own developer")
        d["certifications"] = sorted(set(d["certifications"]) | {certification})
        d["admitted"] = d["admitted"] or admit
        d["state"] = "CERTIFIED"
        self.classes.update(call, uid, v, d, "ai_agent.class.certified", {"class_ref": uid, "certification": certification})
        return d

    # ---- instances --------------------------------------------------------------------------------------------------
    def create_instance(self, call: Call, agent_class: str, name: str, autonomy: str, principal_of_record: str | None = None,
                        parent: str | None = None, kill_owners: list[str] | None = None) -> dict:
        self._human(call)
        c = self.classes.get(call, agent_class)[0]
        if not c["admitted"]:
            raise GuardFailed("this third-party class has not been admitted by the tenant")
        if LEVEL_RANK.get(autonomy, 9) > LEVEL_RANK[c["max_autonomy"]]:
            raise GuardFailed(f"autonomy {autonomy} exceeds the class maximum {c['max_autonomy']}")
        if autonomy == "L4" and c["state"] != "CERTIFIED":
            raise GuardFailed("L4 autonomy needs a certified class")
        if parent:
            self.instance(call, parent)
        sc = system_call(call.ctx, "agents")
        uid = self.identity.create_principal(sc, "PRN.AGT.AI", name, [{"namespace": "USERNAME", "value": f"agent-{local_id(self.clock.now())}"}],
                                             verified_by="DEPLOYER_REGISTRATION", accountable=[call.actor])
        doc = {"uid": uid, "class": agent_class, "name": name, "deployer": call.actor, "principal_of_record": principal_of_record, "parent": parent,
               "autonomy": autonomy, "model_binding": None, "certificate": None, "runtime_key": None, "kill_path": {"owners": sorted({call.actor, *(kill_owners or [])})},
               "incidents": [], "last_request_ts": 0, "stats": {"runs_completed": 0, "denials": 0, "checkpoint_rejections": 0},
               "state": "REGISTERED"}
        self.instances.create(call, uid, doc, "ai_agent.instance.created", {"agent_ref": uid, "class_ref": agent_class, "deployer_ref": call.actor},
                              evidence={"evidence_class": "AGENT", "subject_refs": [uid]})
        return doc

    def instance(self, call: Call, uid: str) -> dict:
        return self.instances.get(call, uid)[0]

    def bind_model(self, call: Call, uid: str, binding: dict, provider_attestation: dict) -> dict:
        """binding: {model_id, model_digest, provider, system_configuration_digest, tool_manifest_digest}."""
        self._human(call)
        d = self.instance(call, uid)
        c = self.classes.get(call, d["class"])[0]
        family = next((m for m in c["model_families"] if m["provider"] == binding.get("provider") and binding.get("model_id", "").startswith(m["family"])), None)
        if not family:
            raise GuardFailed("this model family is not allowed for the agent's class")
        p = self.providers.get(call, binding["provider"])[0]
        body = {k: v for k, v in provider_attestation.items() if k != "signature"}
        try:
            ok = ed25519.verify(bytes.fromhex(p["anchor"]), _canonical(body), base64.b64decode(provider_attestation.get("signature", "")))
        except (ValueError, TypeError):
            ok = False
        if not ok or body.get("model_id") != binding["model_id"] or body.get("model_digest") != binding["model_digest"]:
            raise GuardFailed("the model binding is not backed by the provider's signed model attestation")
        was_active = d["state"] in ("ACTIVE", "RESTRICTED")
        out = self.instances.transition(call, uid, INSTANCE_SM, "bind", "ai_agent.instance.configured",
                                        mutate=lambda x: x.update(model_binding={**binding, "attested": True, "bound_at": self.clock.now(), "bound_by": call.actor},
                                                                  certificate=None),
                                        payload={"agent_ref": uid, "model_digest": binding["model_digest"], "rebind": was_active},
                                        evidence={"evidence_class": "AGENT", "subject_refs": [uid]})
        if was_active:                                   # no silent capability change: delegators must reconfirm
            for m in self._mandates_of(call, uid):
                if m["state"] == "ACTIVE":
                    self.mandates.transition(call, m["uid"], MANDATE_SM, "suspend", "agent.mandate.needs_reconfirmation",
                                             payload={"mandate_ref": m["uid"], "reason": "MODEL_CHANGED"})
        return out

    def approve_instance(self, call: Call, uid: str, runtime_public_key: str) -> dict:
        self._human(call)
        d = self.instance(call, uid)
        if not d["model_binding"]:
            raise GuardFailed("bind and attest a model first")
        if d["model_binding"].get("bound_by") == call.actor:
            raise GuardFailed("activation needs a second person (not the one who bound the model)")
        if len(bytes.fromhex(runtime_public_key)) != 32:
            raise InvalidRequest("runtime_public_key must be a 32-byte Ed25519 key in hex")
        now = self.clock.now()
        cert = self._sign(call, {"agent": uid, "class": d["class"], "model_digest": d["model_binding"]["model_digest"] if d["model_binding"] else None,
                                 "deployer": d["deployer"], "autonomy_ceiling": d["autonomy"], "public_key": runtime_public_key,
                                 "gal": None, "not_after": now + CERT_TTL})
        cert = self._sign(call, {**{k: v for k, v in cert.items() if k != "signature"}, "gal": self.gal(call, d)})
        out = self.instances.transition(call, uid, INSTANCE_SM, "approve", "ai_agent.instance.activated",
                                        mutate=lambda x: x.update(certificate=cert, runtime_key=runtime_public_key, approved_by=call.actor),
                                        payload={"agent_ref": uid, "approved_by": call.actor})
        p = self.identity.get(call, uid)
        if p["state"] == "PENDING":
            self.identity.activate(system_call(call.ctx, "agents"), uid)
        return out

    def gal(self, call: Call, d: dict) -> str:
        c = self.classes.get(call, d["class"])[0]
        if not d.get("model_binding") or not d["model_binding"].get("attested"):
            return "GAL1"
        if c["state"] == "CERTIFIED":
            return "GAL3"
        return "GAL2"

    def kill(self, call: Call, uid: str, reason: str) -> dict:
        """LAW 14: always permitted to the deployer, kill-path owners and administrators; needs no agent cooperation."""
        d = self.instance(call, uid)
        sc = system_call(call.ctx, "agents")
        for m in self._mandates_of(sc, uid):
            if m["state"] in ("ACTIVE", "NEEDS_RECONFIRMATION"):
                self.mandates.transition(sc, m["uid"], MANDATE_SM, "revoke", "agent.mandate.revoked", payload={"mandate_ref": m["uid"], "reason": "KILLED"})
        for g in self.grants.find(sc, "agent", uid):
            gd, gv = self.grants.get(sc, g)
            gd["state"] = "REVOKED"
            self.grants.update(sc, g, gv, gd, "ai_agent.tool_grant.revoked", {"grant_ref": g})
        for r in self.runs.find(sc, "agent", uid):
            if self.runs.get(sc, r)[0]["state"] in ("RUNNING", "AWAITING_CHECKPOINT"):
                self.runs.transition(sc, r, RUN_SM, "kill", "ai_agent.run.killed", payload={"run_ref": r})
        out = self.instances.transition(call, uid, INSTANCE_SM, "kill", "ai_agent.instance.terminated",
                                        mutate=lambda x: x.update(terminated_by=call.actor, termination_reason=reason, runtime_key=None),
                                        payload={"agent_ref": uid, "reason": reason}, evidence={"evidence_class": "AGENT", "subject_refs": [uid]})
        if self.identity.get(sc, uid)["state"] == "ACTIVE":
            self.identity.deactivate(sc, uid, "AGENT_TERMINATED")
        return out

    def can_kill(self, call: Call, uid: str) -> bool:
        return call.actor in self.instance(call, uid)["kill_path"]["owners"]

    def review(self, call: Call, uid: str) -> dict:
        self._human(call)
        return self.instances.transition(call, uid, INSTANCE_SM, "review", "ai_agent.instance.reviewed", payload={"agent_ref": uid, "by": call.actor})

    def pause(self, call: Call, uid: str) -> dict:
        return self.instances.transition(call, uid, INSTANCE_SM, "pause", "ai_agent.instance.paused", payload={"agent_ref": uid})

    def resume(self, call: Call, uid: str) -> dict:
        return self.instances.transition(call, uid, INSTANCE_SM, "resume", "ai_agent.instance.resumed", payload={"agent_ref": uid})

    # ---- trust ------------------------------------------------------------------------------------------------------
    def agent_trust(self, call: Call, uid: str) -> dict:
        d = self.instance(call, uid)
        c = self.classes.get(call, d["class"])[0]
        now = self.clock.now()
        at = d["model_binding"]["bound_at"] if d.get("model_binding") else now
        sig = []
        if d.get("model_binding", {}) and d["model_binding"].get("attested"):
            sig.append({"dim": "D-PRV", "pol": 1, "mag": "0.80", "rho": "0.90", "at": at, "reason": "model binding attested by its provider"})
        if c["state"] == "CERTIFIED":
            sig.append({"dim": "D-PRV", "pol": 1, "mag": "0.90", "rho": "0.95", "at": at, "reason": "class certified (evals, red team)"})
        st = d["stats"]
        if st["runs_completed"]:
            sig.append({"dim": "D-HIS", "pol": 1, "mag": str(min(1, st["runs_completed"] / 10)), "rho": "0.80", "at": now,
                        "reason": f"{st['runs_completed']} runs completed without incident"})
            sig.append({"dim": "D-CMP", "pol": 1, "mag": str(min(1, st["runs_completed"] / 10)), "rho": "0.70", "at": now, "reason": "runs within bounds"})
        if st["denials"]:
            sig.append({"dim": "D-CMP", "pol": -1, "mag": str(min(1, st["denials"] / 5)), "rho": "0.80", "at": now,
                        "reason": f"{st['denials']} out-of-mandate attempts"})
        if st["checkpoint_rejections"]:
            sig.append({"dim": "D-REP", "pol": -1, "mag": str(min(1, st["checkpoint_rejections"] / 5)), "rho": "0.80", "at": now,
                        "reason": "checkpoints rejected by people"})
        for inc in d["incidents"]:
            sig.append({"dim": "D-BEH", "pol": -1, "mag": "0.80", "rho": "0.90", "at": inc["at"], "reason": inc["what"]})
        return self.trust.compute(sig, "AGENT")

    # ---- tools ---------------------------------------------------------------------------------------------------------
    def register_tool(self, call: Call, tool_id: str, provider: str, actions: list[str], side_effect: str, schema: dict,
                      policy_visible_args: list[str] | None = None, data_classes: list[str] | None = None) -> dict:
        if side_effect not in SIDE_EFFECTS:
            raise InvalidRequest(f"side_effect in {SIDE_EFFECTS}")
        for a in actions:
            self.entitlements.action(call, a)
        doc = {"uid": tool_id, "provider": provider, "actions": actions, "side_effect": side_effect, "schema": schema,
               "policy_visible_args": policy_visible_args or [], "data_classes": data_classes or [], "state": "ACTIVE"}
        self.tools.create(call, tool_id, doc, "ai_agent.tool.registered", {"tool": tool_id, "side_effect": side_effect})
        return doc

    def grant_tool(self, call: Call, agent: str, tool_id: str, actions: list[str], constraints: dict | None = None,
                   requires_checkpoint: bool | None = None, valid_days: int | None = None) -> dict:
        self._human(call)
        d = self.instance(call, agent)
        t = self.tools.get(call, tool_id)[0]
        c = self.classes.get(call, d["class"])[0]
        if t["side_effect"] not in c["capabilities"]:
            raise GuardFailed(f"{t['side_effect']} tools exceed the class's declared capabilities")
        if not set(actions) <= set(t["actions"]):
            raise GuardFailed("a grant can only cover actions the tool exposes")
        uid = new_uid("tool_grant", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "agent": agent, "tool": tool_id, "actions": actions, "constraints": constraints or {},
               "requires_checkpoint": t["side_effect"] in ("IRREVERSIBLE", "PHYSICAL") if requires_checkpoint is None else requires_checkpoint,
               "valid_until": self.clock.now() + valid_days * DAY if valid_days else None, "granted_by": call.actor, "state": "ACTIVE"}
        self.grants.create(call, uid, doc, "ai_agent.tool_grant.issued", {"grant_ref": uid, "agent_ref": agent, "tool": tool_id})
        return doc

    # ---- mandates --------------------------------------------------------------------------------------------------------
    def issue_mandate(self, call: Call, agent: str, purpose: str, actions: list[str], limits: dict, valid_days: int,
                      session: dict | None = None) -> dict:
        """A person delegates bounded authority. limits: {spend_per_run, spend_per_period, period_days,
        checkpoint_above, allow: {arg: [values]}} (amounts in minor units)."""
        self._human(call)
        if session is None or session["aal"] not in ("AAL2", "AAL3"):
            raise GuardFailed("issuing a mandate needs a two-factor session (step-up)")
        d = self.instance(call, agent)
        if d["state"] != "ACTIVE":
            raise GuardFailed("the agent is not active")
        return self._create_mandate(call, d, call.actor, purpose, actions, limits, valid_days, None, 0)

    def _create_mandate(self, call, d, delegator, purpose, actions, limits, valid_days, parent, depth):
        now = self.clock.now()
        uid = new_uid("mandate", call.ctx.sovereign, call.ctx.tenant, now)
        body = {"mandate": uid, "delegator": delegator, "agent": d["uid"], "agent_key": d["runtime_key"], "purpose": purpose, "actions": sorted(actions),
                "limits": limits, "not_after": now + valid_days * DAY, "parent": parent, "depth": depth}
        credential = self._sign(call, body)
        doc = {"uid": uid, "agent": d["uid"], "delegator": delegator, "purpose": purpose, "actions": sorted(actions), "limits": limits,
               "not_after": body["not_after"], "parent": parent, "root": self.mandates.get(call, parent)[0]["root"] if parent else uid,
               "depth": depth, "credential": credential, "spent": [], "state": "ACTIVE"}
        self.mandates.create(call, uid, doc, "agent.mandate.issued", {"mandate_ref": uid, "agent_ref": d["uid"], "delegator_ref": delegator},
                             evidence={"evidence_class": "AGENT", "subject_refs": [d["uid"], delegator, uid]})
        return doc

    def delegate(self, call: Call, parent_mandate: str, sub_agent: str, actions: list[str], limits: dict, valid_days: int) -> dict:
        """An orchestrator agent hands an attenuated sub-mandate to a sub-agent (depth ≤ 3)."""
        p = self.mandates.get(call, parent_mandate)[0]
        if call.actor != p["agent"] or p["state"] != "ACTIVE":
            raise GuardFailed("only the holder of an active mandate can delegate from it")
        if p["depth"] + 1 > MAX_DEPTH:
            raise GuardFailed(f"agent delegation chains are limited to depth {MAX_DEPTH}")
        sub = self.instance(call, sub_agent)
        if sub.get("parent") != call.actor:
            raise GuardFailed("delegate only to your own sub-agents")
        if not set(actions) <= set(p["actions"]):
            raise GuardFailed("a sub-mandate cannot add actions")
        for k in ("spend_per_run", "spend_per_period"):
            if p["limits"].get(k) is not None and (limits.get(k) is None or limits[k] > p["limits"][k]):
                raise GuardFailed(f"a sub-mandate cannot raise {k}")
        allow = {arg: sorted(set(vals) & set((limits.get("allow") or {}).get(arg, vals))) for arg, vals in (p["limits"].get("allow") or {}).items()}
        limits = {**limits, "allow": allow}                  # allow-lists only narrow
        return self._create_mandate(call, sub, p["delegator"], p["purpose"], actions, limits,
                                    min(valid_days, max(0, (p["not_after"] - self.clock.now()) // DAY)), parent_mandate, p["depth"] + 1)

    def revoke_mandate(self, call: Call, uid: str) -> int:
        self._human(call)
        m = self.mandates.get(call, uid)[0]
        if call.actor != m["delegator"]:
            raise GuardFailed("only the delegator can revoke a mandate")
        n, stack = 0, [uid]
        while stack:
            u = stack.pop()
            stack += [c for c in self.mandates.find(call, "parent", u)]
            if self.mandates.get(call, u)[0]["state"] in ("ACTIVE", "NEEDS_RECONFIRMATION"):
                self.mandates.transition(call, u, MANDATE_SM, "revoke", "agent.mandate.revoked", payload={"mandate_ref": u})
                n += 1
        return n

    def reconfirm_mandate(self, call: Call, uid: str) -> dict:
        self._human(call)
        m = self.mandates.get(call, uid)[0]
        if call.actor != m["delegator"]:
            raise GuardFailed("only the delegator can reconfirm")
        d = self.instance(call, m["agent"])
        if d["state"] != "ACTIVE":
            raise GuardFailed("re-attest and re-approve the agent first")
        return self.mandates.transition(call, uid, MANDATE_SM, "reconfirm", "agent.mandate.reconfirmed",
                                        mutate=lambda x: x.update(model_digest=d["model_binding"]["model_digest"]), payload={"mandate_ref": uid})

    def _mandates_of(self, call: Call, agent: str) -> list[dict]:
        return [self.mandates.get(call, u)[0] for u in self.mandates.find(call, "agent", agent)]

    # ---- authentication and runs --------------------------------------------------------------------------------------
    def authenticate(self, ctx, header: str, method: str, target: str, body: bytes) -> str:
        sc = system_call(ctx, "agents")
        uid, ts, sig = signed_request.parse(header)
        try:
            d = self.instance(sc, uid)
        except NotFound:
            raise Unauthenticated("unknown agent") from None
        if not d["runtime_key"] or not d["certificate"] or self.clock.now() > d["certificate"]["not_after"]:
            raise Unauthenticated("the agent has no valid identity certificate")
        if d["state"] not in ("ACTIVE", "RESTRICTED"):
            raise Unauthenticated(f"the agent is {d['state'].lower()}")
        signed_request.verify(d["runtime_key"], method, target, body, ts, sig, self.clock.now(), d["last_request_ts"])
        self.instances.transition(sc, uid, INSTANCE_SM, "update", "ai_agent.request.authenticated", mutate=lambda x: x.update(last_request_ts=ts))
        return uid

    def start_run(self, call: Call, goal: str, mandate: str | None = None, trigger: str = "USER", parent_run: str | None = None) -> dict:
        d = self.instance(call, call.actor)
        if mandate:
            m = self.mandates.get(call, mandate)[0]
            if m["agent"] != d["uid"]:
                raise GuardFailed("that mandate belongs to another agent")
        now = self.clock.now()
        uid = new_uid("agent_run", call.ctx.sovereign, call.ctx.tenant, now)
        mb = hashlib.sha256(_canonical(d["model_binding"])).hexdigest()
        doc = {"uid": uid, "agent": d["uid"], "trigger": trigger, "parent_run": parent_run, "goal_digest": hashlib.sha256(goal.encode()).hexdigest(),
               "mandate": mandate, "model_binding_digest": mb, "autonomy": d["autonomy"] if d["state"] == "ACTIVE" else "L1",
               "steps": [], "spend_total": 0, "head": "0" * 64, "state": "RUNNING", "started_at": now}
        self.runs.create(call, uid, doc, "ai_agent.run.started", {"run_ref": uid, "mandate_ref": mandate, "autonomy": doc["autonomy"]},
                         evidence={"evidence_class": "AGENT", "subject_refs": [d["uid"], uid]})
        token = ucb.sign_artifact_with("RUN_TOKEN", {3: d["uid"], 4: uid, 5: mandate or "", 6: ucb.AlgBytes("SHA-256", hashlib.sha256(bytes.fromhex(d["runtime_key"])).digest()),
                                                     7: ucb.Timestamp(now + RUN_TOKEN_TTL)}, lambda data: self.kms.sign(call.ctx, self._key(call), data))
        return {**doc, "run_token": base64.b64encode(token).decode()}

    def complete_run(self, call: Call, uid: str) -> dict:
        r = self.runs.get(call, uid)[0]
        if r["agent"] != call.actor:
            raise GuardFailed("not your run")
        out = self.runs.transition(call, uid, RUN_SM, "complete", "ai_agent.run.completed",
                                   mutate=lambda x: x.update(head_signature=self._sign(call, {"run": uid, "head": x["head"]})["signature"]),
                                   payload={"run_ref": uid, "steps": len(r["steps"]), "spend_total": r["spend_total"]})
        d, v = self.instances.get(call, r["agent"])
        d["stats"]["runs_completed"] += 1
        self.instances.update(call, r["agent"], v, d, "ai_agent.instance.stats", {"agent_ref": r["agent"]})
        return out

    # ---- the tool gateway ---------------------------------------------------------------------------------------------
    def invoke(self, call: Call, run_token_b64: str, tool_id: str, action: str, args: dict, checkpoint: str | None = None) -> dict:
        agent = call.actor
        now = self.clock.now()
        try:
            token = base64.b64decode(run_token_b64)
        except (ValueError, TypeError):
            return self._refuse(call, None, tool_id, action, args, "INVALID_RUN_TOKEN", "run token is malformed", count=False)
        v = ucb.verify_artifact(token, self.gateway_public_key(call), now)
        d = self.instance(call, agent)
        if not v.ok or v.fields[3] != agent or v.fields[6].data != hashlib.sha256(bytes.fromhex(d["runtime_key"])).digest():
            return self._refuse(call, None, tool_id, action, args, "INVALID_RUN_TOKEN", "run token invalid or expired", count=False)
        run = self.runs.get(call, v.fields[4])[0]
        if run["state"] == "AWAITING_CHECKPOINT":
            return self._refuse(call, run, tool_id, action, args, "AWAITING_CHECKPOINT", "the run is waiting for a person to decide", count=False)
        if run["state"] != "RUNNING":
            return self._refuse(call, run, tool_id, action, args, "RUN_NOT_ACTIVE", f"run is {run['state'].lower()}", count=False)
        if run["model_binding_digest"] != hashlib.sha256(_canonical(d["model_binding"])).hexdigest():
            return self._refuse(call, run, tool_id, action, args, "MODEL_CHANGED", "the model changed during the run", count=False)
        # 2–3: tool, grant, arguments
        try:
            tool = self.tools.get(call, tool_id)[0]
        except NotFound:
            return self._refuse(call, run, tool_id, action, args, "UNKNOWN_TOOL", "no such tool")
        grant = next((g for g in (self.grants.get(call, u)[0] for u in self.grants.find(call, "agent", agent))
                      if g["tool"] == tool_id and g["state"] == "ACTIVE" and (g["valid_until"] is None or now < g["valid_until"])), None)
        if grant is None or action not in grant["actions"]:
            return self._refuse(call, run, tool_id, action, args, "NO_TOOL_GRANT", "the agent is not granted this tool action")
        problem = self._validate_args(tool["schema"], args)
        if problem:
            return self._refuse(call, run, tool_id, action, args, "INVALID_ARGUMENTS", problem)
        # invariants
        if tool["side_effect"] == "CREDENTIAL" and args.get("principal") in (agent, d.get("principal_of_record")):
            return self._refuse(call, run, tool_id, action, args, "SELF_AUTHORITY", "agents cannot grant themselves authority")
        # autonomy, class, trust
        level = run["autonomy"] if d["state"] == "ACTIVE" else "L1"
        if level in TRUST_FOR:                          # earned autonomy: trust must support the configured level
            t = self.agent_trust(call, agent)
            while level in TRUST_FOR and T_RANK[t["level"]] < T_RANK[TRUST_FOR[level]]:
                level = f"L{LEVEL_RANK[level] - 1}"
        prof = AUTONOMY[level]
        cls = self.classes.get(call, d["class"])[0]
        if tool["side_effect"] not in prof["allowed"] or tool["side_effect"] not in cls["capabilities"]:
            return self._refuse(call, run, tool_id, action, args, "AUTONOMY", f"{tool['side_effect'].lower()} actions are not allowed at {level}")
        # mandate ∩ delegator's current authority (or the agent's own role for organizational agents)
        mandate = self.mandates.get(call, run["mandate"])[0] if run["mandate"] else None
        on_behalf = None
        if mandate:
            if mandate["state"] != "ACTIVE" or now >= mandate["not_after"]:
                return self._refuse(call, run, tool_id, action, args, "MANDATE_INACTIVE", f"mandate is {mandate['state'].lower()}")
            if action not in mandate["actions"]:
                return self._refuse(call, run, tool_id, action, args, "OUT_OF_MANDATE", "the mandate does not cover this action")
            for arg, allowed in (mandate["limits"].get("allow") or {}).items():
                # applies to tools that take this argument; their schemas make it required, so it cannot be skipped
                if arg in tool["schema"].get("properties", {}) and args.get(arg) not in allowed:
                    return self._refuse(call, run, tool_id, action, args, "OUT_OF_MANDATE", f"{arg} is outside the mandate")
            on_behalf = mandate["delegator"]
        subject = on_behalf or agent
        resource = {"type": self.entitlements.action(call, action)["resource_types"][0], "uid": f"urn:ucp:tool:{tool_id}",
                    "scope": self.system(call.ctx)["root_scope"], "classification": "CONFIDENTIAL"}
        decision = self.decisions.decide(Call(ctx=call.ctx, actor=self.system(call.ctx)["pep_principal"]), {
            "subject": subject, "action": action, "resource": resource, "context": {"channel": "AGENT"}})
        if decision["outcome"] not in ("PERMIT", "PERMIT_WITH_OBLIGATIONS"):
            who = "the delegator" if on_behalf else "the agent"
            return self._refuse(call, run, tool_id, action, args, "NOT_PERMITTED", f"{who} is not allowed to do this", decision=decision["decision_id"])
        # spend and steps
        amount = int(args.get("amount", 0) or 0)
        limits = mandate["limits"] if mandate else {}
        cap_run = min(x for x in (limits.get("spend_per_run"), grant["constraints"].get("spend_max"), 10**15) if x is not None)
        if run["spend_total"] + amount > cap_run:
            self.runs.transition(call, run["uid"], RUN_SM, "budget", "ai_agent.run.budget_exhausted", payload={"run_ref": run["uid"]})
            return self._refuse(call, run, tool_id, action, args, "BUDGET", "spend limit for this run reached", count=False)
        if mandate and limits.get("spend_per_period") is not None:
            root = self.mandates.get(call, mandate["root"])[0]
            window = now - limits.get("period_days", 7) * DAY
            period = sum(s["amount"] for m in self._tree(call, root["uid"]) for s in m["spent"] if s["at"] > window)
            if period + amount > limits["spend_per_period"]:
                return self._refuse(call, run, tool_id, action, args, "BUDGET", "spend limit for this period reached")
        if len(run["steps"]) >= grant["constraints"].get("max_steps", 100):
            return self._refuse(call, run, tool_id, action, args, "STEP_LIMIT", "step limit reached", count=False)
        # checkpoints
        args_digest = hashlib.sha256(_canonical(args)).hexdigest()
        needs = (grant["requires_checkpoint"]
                 or (prof["checkpoint"] == "ALL_SIDE_EFFECTS" and tool["side_effect"] != "READ_ONLY")
                 or (prof["checkpoint"] == "ABOVE_LIMITS" and limits.get("checkpoint_above") is not None and amount > limits["checkpoint_above"]))
        if needs:
            if checkpoint:
                cp = self.checkpoints.get(call, checkpoint)[0]
                if cp["run"] != run["uid"] or cp["args_digest"] != args_digest or cp["state"] != "APPROVED" or cp.get("used"):
                    return self._refuse(call, run, tool_id, action, args, "CHECKPOINT", "no approval for this exact call", count=False)
                cpd, cpv = self.checkpoints.get(call, checkpoint)
                cpd["used"] = True
                self.checkpoints.update(call, checkpoint, cpv, cpd, "ai_agent.checkpoint.consumed", {"checkpoint_ref": checkpoint})
            else:
                return self._checkpoint(call, run, d, tool, action, args, args_digest, on_behalf)
        # permit: signed execution ticket for the tool adapter
        obligations = ["AI_DISCLOSURE"] if tool["side_effect"] == "EXTERNAL_COMMUNICATION" else []
        ticket = self._sign(call, {"run": run["uid"], "step": len(run["steps"]) + 1, "agent": agent, "on_behalf_of": on_behalf, "tool": tool_id,
                                   "action": action, "args_digest": args_digest, "constraints": {**grant["constraints"], "amount_max": amount},
                                   "obligations": obligations, "not_after": now + 5 * MINUTE})
        self._append_step(call, run["uid"], {"tool": tool_id, "action": action, "args_digest": args_digest, "outcome": "PERMIT",
                                             "decision": decision["decision_id"], "amount": amount, "on_behalf_of": on_behalf})
        if amount and mandate:
            mm, mv = self.mandates.get(call, mandate["uid"])
            mm["spent"].append({"amount": amount, "at": now, "run": run["uid"]})
            self.mandates.update(call, mandate["uid"], mv, mm, "agent.mandate.exercised", {"mandate_ref": mandate["uid"], "amount": amount})
        return {"outcome": "PERMIT", "ticket": ticket, "obligations": obligations, "autonomy": level}

    def _tree(self, call: Call, root: str) -> list[dict]:
        out, stack = [], [root]
        while stack:
            u = stack.pop()
            out.append(self.mandates.get(call, u)[0])
            stack += self.mandates.find(call, "parent", u)
        return out

    @staticmethod
    def _validate_args(schema: dict, args: dict) -> str | None:
        types = {"string": str, "integer": int, "boolean": bool}
        for name, spec in schema.get("properties", {}).items():
            if name in args and not isinstance(args[name], types.get(spec.get("type"), object)):
                return f"{name} must be {spec.get('type')}"
            if spec.get("type") == "integer" and name in args and isinstance(args[name], bool):
                return f"{name} must be integer"
        missing = [r for r in schema.get("required", []) if r not in args]
        if missing:
            return f"missing arguments: {missing}"
        extra = set(args) - set(schema.get("properties", {}))
        if extra and not schema.get("additional", False):
            return f"unexpected arguments: {sorted(extra)}"
        return None

    def _append_step(self, call: Call, run_uid: str, step: dict) -> None:
        def apply(r):
            n = len(r["steps"]) + 1
            body = {**step, "step": n, "at": self.clock.now()}
            h = hashlib.sha256(bytes.fromhex(r["head"]) + _canonical(body)).hexdigest()
            r["steps"].append({**body, "prev": r["head"], "hash": h})
            r["head"] = h
            r["spend_total"] += step.get("amount", 0) if step["outcome"] == "PERMIT" else 0
        r = self.runs.transition(call, run_uid, RUN_SM, "step", "ai_agent.tool.invoked" if step["outcome"] == "PERMIT" else "ai_agent.tool.denied",
                                 mutate=apply, payload={"run_ref": run_uid, "tool": step["tool"], "outcome": step["outcome"]})
        last = r["steps"][-1]
        self.evidence.append(call.ctx, {"evidence_class": "AGENT", "action": f"ai_agent.tool.{step['outcome'].lower()}", "actor_ref": r["agent"],
                                        "on_behalf_of_ref": step.get("on_behalf_of"), "subject_refs": [r["agent"], run_uid],
                                        "outcome": step["outcome"], "occurred_at": last["at"], "correlation_id": call.correlation_id,
                                        "details": {"run": run_uid, "step": last["step"], "tool": step["tool"], "action": step["action"],
                                                    "args_digest": step["args_digest"], "hash": last["hash"], "decision": step.get("decision"),
                                                    "reason": step.get("reason")}})

    def _refuse(self, call, run, tool_id, action, args, code, message, decision=None, count=True):
        if run is not None and run["state"] == "RUNNING":
            self._append_step(call, run["uid"], {"tool": tool_id, "action": action, "args_digest": hashlib.sha256(_canonical(args)).hexdigest(),
                                                 "outcome": "DENY", "reason": code, "decision": decision})
        if count and run is not None:
            d, v = self.instances.get(call, call.actor)
            d["stats"]["denials"] += 1
            self.instances.update(call, call.actor, v, d, "ai_agent.instance.stats", {"agent_ref": call.actor})
            recent = [s for s in self.runs.get(call, run["uid"])[0]["steps"] if s["outcome"] == "DENY" and s.get("reason") in
                      ("OUT_OF_MANDATE", "NO_TOOL_GRANT", "SELF_AUTHORITY", "NOT_PERMITTED")]
            if len(recent) >= DRIFT_DENIALS and d["state"] == "ACTIVE":
                self._restrict(call, call.actor, f"{len(recent)} out-of-bounds attempts in one run (possible injection or drift)")
        return {"outcome": "DENY", "code": code, "message": message}

    def _restrict(self, call: Call, agent: str, what: str) -> None:
        d = self.instance(call, agent)
        if d["state"] != "ACTIVE":
            return
        self.instances.transition(call, agent, INSTANCE_SM, "restrict", "ai_agent.drift.detected",
                                  mutate=lambda x: x.update(incidents=x["incidents"] + [{"at": self.clock.now(), "what": what}]),
                                  payload={"agent_ref": agent, "reason": what}, evidence={"evidence_class": "AGENT", "subject_refs": [agent]})

    def _checkpoint(self, call, run, d, tool, action, args, args_digest, on_behalf):
        approver = on_behalf or d["deployer"]
        uid = new_uid("checkpoint", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.checkpoints.create(call, uid, {"uid": uid, "run": run["uid"], "agent": d["uid"], "tool": tool["uid"], "action": action,
                                            "args": {k: v for k, v in args.items() if k in tool["policy_visible_args"]}, "args_digest": args_digest,
                                            "approver": approver, "expires_at": self.clock.now() + CHECKPOINT_TTL, "state": "PENDING"},
                                "ai_agent.checkpoint.requested", {"checkpoint_ref": uid, "run_ref": run["uid"], "approver_ref": approver})
        self.runs.transition(call, run["uid"], RUN_SM, "checkpoint", "ai_agent.run.awaiting_checkpoint", payload={"run_ref": run["uid"]})
        return {"outcome": "CHECKPOINT", "checkpoint": uid, "message": "a person must approve this action"}

    def decide_checkpoint(self, call: Call, uid: str, decision: str) -> dict:
        self._human(call)                               # agents never approve checkpoints, not even other agents'
        cp = self.checkpoints.get(call, uid)[0]
        if call.actor != cp["approver"]:
            raise GuardFailed("this checkpoint is for someone else to decide")
        run = self.runs.get(call, cp["run"])[0]
        if self.clock.now() > cp["expires_at"]:
            self.runs.transition(call, run["uid"], RUN_SM, "timeout", "ai_agent.run.aborted", payload={"run_ref": run["uid"], "reason": "CHECKPOINT_TIMEOUT"})
            raise GuardFailed("the checkpoint expired; the run was aborted (fail-safe)")
        if decision not in ("APPROVE", "REJECT"):
            raise InvalidRequest("decision must be APPROVE or REJECT")
        signature = self._sign(call, {"checkpoint": uid, "approver": call.actor, "decision": decision, "args_digest": cp["args_digest"]})["signature"]
        cpd, v = self.checkpoints.get(call, uid)
        cpd.update(state="APPROVED" if decision == "APPROVE" else "REJECTED", decided_at=self.clock.now(), approval_signature=signature)
        self.checkpoints.update(call, uid, v, cpd, f"ai_agent.checkpoint.{'approved' if decision == 'APPROVE' else 'rejected'}",
                                {"checkpoint_ref": uid, "approver_ref": call.actor}, evidence={"evidence_class": "AGENT", "subject_refs": [cp["agent"], uid]})
        self.runs.transition(call, run["uid"], RUN_SM, "approved" if decision == "APPROVE" else "rejected", "ai_agent.run.resumed",
                             mutate=lambda r: r.update(human_interventions=r.get("human_interventions", []) + [
                                 {"checkpoint": uid, "approver": call.actor, "outcome": decision, "signature": signature}]), payload={"run_ref": run["uid"]})
        if decision == "REJECT":
            d, dv = self.instances.get(call, cp["agent"])
            d["stats"]["checkpoint_rejections"] += 1
            self.instances.update(call, cp["agent"], dv, d, "ai_agent.instance.stats", {"agent_ref": cp["agent"]})
        return cpd

    def pending_checkpoints(self, call: Call) -> list[dict]:
        return [c for c in (self.checkpoints.get(call, u)[0] for u in self.checkpoints.find(call, "approver", call.actor)) if c["state"] == "PENDING"]

    def run_export(self, call: Call, uid: str) -> dict:
        """Signed auditor package: the run with its chain, the mandate as it stood, and the class (§23.6.3)."""
        r = self.runs.get(call, uid)[0]
        d = self.instance(call, r["agent"])
        prev = "0" * 64
        for s in r["steps"]:
            body = {k: v for k, v in s.items() if k not in ("prev", "hash")}
            if s["prev"] != prev or hashlib.sha256(bytes.fromhex(prev) + _canonical(body)).hexdigest() != s["hash"]:
                raise GuardFailed(f"the run's evidence chain is broken at step {s['step']}")
            prev = s["hash"]
        package = {"run": r, "agent": {k: d[k] for k in ("uid", "class", "deployer", "principal_of_record", "model_binding", "autonomy")},
                   "class": self.classes.get(call, d["class"])[0], "mandate": self.mandates.get(call, r["mandate"])[0] if r["mandate"] else None}
        return self._sign(call, {"package": package, "chain_ok": True})
