"""In-memory reference provider: WorkflowEngine (architecture §25.6).

All instance state lives in the `store` dict passed to the constructor, so a new engine built on the
same store resumes exactly where a crashed one stopped (durable execution).
"""
from __future__ import annotations

import copy

from ucp_contracts import ActivityFatal, ActivityRetryable, Conflict, Ctx, Invalid, NotFound, SimulatedCrash, WorkflowEngine

RetryableError = ActivityRetryable
FatalError = ActivityFatal


class MemoryWorkflowEngine(WorkflowEngine):
    MAX_ATTEMPTS = 3

    def __init__(self, store: dict, activities: dict):
        self.store = store
        self.store.setdefault("definitions", {})     # id -> {version: definition}
        self.store.setdefault("instances", {})
        self.activities = activities
        self.crash_after_activity = None             # test hook: (instance_id, step_name)

    def register(self, definition):
        did, ver = definition["id"], int(definition["version"])
        for s in definition["steps"]:
            if s.get("type", "activity") == "activity" and s["activity"] not in self.activities:
                raise Invalid(f"unknown activity {s['activity']}")
        defs = self.store["definitions"].setdefault(did, {})
        if str(ver) in defs:
            raise Conflict("definition version already registered")
        defs[str(ver)] = copy.deepcopy(definition)

    def start(self, ctx, definition_id, instance_id, input):
        if instance_id in self.store["instances"]:
            return instance_id                        # idempotent by instance_id
        defs = self.store["definitions"].get(definition_id)
        if not defs:
            raise NotFound(definition_id)
        ver = max(defs, key=int)
        self.store["instances"][instance_id] = {
            "tenant": ctx.tenant, "definition_id": definition_id, "definition_version": int(ver), "step": 0,
            "state": "RUNNING", "input": copy.deepcopy(input), "outputs": {}, "history": [], "completed": [],
            "compensated": [], "attempts": 0, "wait_until": None, "signals": {}, "cancel": None}
        return instance_id

    def _def(self, inst):
        return self.store["definitions"][inst["definition_id"]][str(inst["definition_version"])]

    def tick(self, now_ns):
        for iid in list(self.store["instances"]):
            self._advance(iid, now_ns)

    def _advance(self, iid, now_ns):
        inst = self.store["instances"][iid]
        while inst["state"] in ("RUNNING", "WAITING"):
            if inst["cancel"]:
                self._compensate(iid, inst, "CANCELLED")
                return
            steps = self._def(inst)["steps"]
            if inst["step"] >= len(steps):
                inst["state"] = "COMPLETED"
                inst["history"].append({"event": "completed"})
                return
            s = steps[inst["step"]]
            kind = s.get("type", "activity")
            if kind == "timer":
                if inst["wait_until"] is None:
                    inst["wait_until"] = now_ns + int(s["duration_ns"])
                if now_ns < inst["wait_until"]:
                    inst["state"] = "WAITING"
                    return
                inst["wait_until"] = None
                self._done(inst, s, None)
                continue
            if kind == "signal":
                if s["signal"] not in inst["signals"]:
                    inst["state"] = "WAITING"
                    return
                self._done(inst, s, inst["signals"][s["signal"]])
                continue
            key = f"{iid}:{s['name']}"
            try:
                out = self.activities[s["activity"]]({"idempotency_key": key, "input": inst["input"], "outputs": inst["outputs"]})
            except RetryableError as ex:
                inst["attempts"] += 1
                inst["history"].append({"event": "retry", "step": s["name"], "error": str(ex)})
                if inst["attempts"] >= self.MAX_ATTEMPTS:
                    self._compensate(iid, inst, "FAILED")
                return
            except FatalError as ex:
                inst["history"].append({"event": "fatal", "step": s["name"], "error": str(ex)})
                self._compensate(iid, inst, "FAILED")
                return
            if self.crash_after_activity == (iid, s["name"]):
                self.crash_after_activity = None
                raise SimulatedCrash("crash after activity, before recording completion")
            self._done(inst, s, out)

    def _done(self, inst, s, out):
        inst["outputs"][s["name"]] = out
        inst["completed"].append(s["name"])
        inst["history"].append({"event": "step_completed", "step": s["name"]})
        inst["step"] += 1
        inst["attempts"] = 0
        inst["state"] = "RUNNING"

    def _compensate(self, iid, inst, final_state):
        steps = {s["name"]: s for s in self._def(inst)["steps"]}
        for name in reversed(inst["completed"]):
            comp = steps[name].get("compensation")
            if comp and name not in inst["compensated"]:
                self.activities[comp]({"idempotency_key": f"{iid}:{name}:compensate", "input": inst["input"], "outputs": inst["outputs"]})
                inst["compensated"].append(name)
                inst["history"].append({"event": "compensated", "step": name})
        inst["state"] = "COMPENSATED" if inst["compensated"] else final_state
        if final_state == "CANCELLED":
            inst["state"] = "CANCELLED"

    def signal(self, instance_id, name, payload):
        inst = self.store["instances"].get(instance_id)
        if inst is None:
            raise NotFound(instance_id)
        inst["signals"][name] = copy.deepcopy(payload)

    def cancel(self, instance_id, reason):
        inst = self.store["instances"].get(instance_id)
        if inst is None:
            raise NotFound(instance_id)
        inst["cancel"] = reason

    def query(self, instance_id):
        inst = self.store["instances"].get(instance_id)
        if inst is None:
            raise NotFound(instance_id)
        return copy.deepcopy(inst)
