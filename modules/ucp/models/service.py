"""Model serving (architecture §24.4.1 Model Serving Port, §12 risk ensemble): registered ML model inference behind
an abstract port, so the risk engine's rule estimator stays primary and a model only adds to it.

- Models are *registered* (action `ucp:model.manage`): a ref, a version, a purpose and, when one exists, a fairness
  evaluation reference. Registration is evidence; retiring a model is too.
- Inference goes through the port (`ModelServingPort` in `ucp_contracts`): the reference provider is deterministic and
  in-process, the production one is an HTTP adapter to a model server. Nothing in the domain knows which.
- The risk ensemble asks for scores by purpose (`risk.scorer`); the returned score and model version are folded into
  the §12 group weights and stored in the decision evidence, so a recorded decision replays (§13.11 P-17).
- Ad-hoc inference is available over the API (`ucp:model.invoke`) for operations and testing, with the features and
  the score recorded as evidence. A model that is unreachable raises Unavailable and the caller carries on without it.
"""
from __future__ import annotations

from ..core.errors import InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import new_uid

PURPOSES = ("RISK", "FRAUD", "TRUST", "FAIRNESS")


class ModelService:
    def __init__(self, store, port, clock):
        self.store, self.port, self.clock = store, port, clock
        self.models = Repository(store, "ml_model", clock)
        self.inferences = Repository(store, "ml_inference", clock)
        self.on_changed: list = []     # fn(call): the decision cache bumps its epoch (model versions are a cache key)

    def _notify(self, call: Call) -> None:
        for fn in self.on_changed:
            fn(call)

    def register(self, call: Call, ref: str, version: str, purpose: str, description: str = "",
                fairness_ref: str | None = None) -> dict:
        ref, version = str(ref).strip(), str(version).strip()
        if not ref or not version:
            raise InvalidRequest("a model needs a ref and a version")
        if purpose not in PURPOSES:
            raise InvalidRequest(f"purpose must be one of {PURPOSES}")
        uid = new_uid("ml_model", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "ref": ref, "version": version, "purpose": purpose, "description": description,
               "fairness_evaluation_ref": fairness_ref, "registered_by": call.actor, "registered_at": self.clock.now(),
               "state": "ACTIVE"}
        self.models.create(call, uid, doc, "model.registered", {"model_ref": ref, "version": version, "purpose": purpose},
                           evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._notify(call)
        return doc

    def retire(self, call: Call, uid: str) -> dict:
        d, v = self.models.get(call, uid)
        d = dict(d, state="RETIRED", retired_by=call.actor, retired_at=self.clock.now())
        self.models.update(call, uid, v, d, "model.retired", {"model_ref": d["ref"]})
        self._notify(call)
        return d

    def list(self, call: Call, purpose: str | None = None) -> list[dict]:
        out = [self.models.get(call, u)[0] for u in self.models.find(call, "state", "ACTIVE")]
        return [m for m in out if purpose is None or m["purpose"] == purpose]

    def _active(self, call: Call, ref: str) -> dict:
        hit = [m for m in self.list(call) if m["ref"] == ref]
        if not hit:
            raise NotFound(f"no active model {ref}")
        return hit[0]

    # ---- inference ------------------------------------------------------------------------------------------------------
    def infer(self, call: Call, ref: str, features: dict) -> dict:
        """Governed ad-hoc inference (API). Records what was asked and what came back, never the caller's secrets."""
        if not isinstance(features, dict):
            raise InvalidRequest("features must be an object")
        m = self._active(call, ref)
        out = self.port.infer(call.ctx, m["ref"], features)
        uid = new_uid("ml_inference", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "model": m["uid"], "model_ref": m["ref"], "version": out.get("model_version", m["version"]),
               "purpose": m["purpose"], "features": _scrub(features), "score": out["score"],
               "contributions": out.get("contributions"), "invoked_by": call.actor, "invoked_at": self.clock.now(),
               "state": "RECORDED"}
        self.inferences.create(call, uid, doc, "model.inferred",
                               {"model_ref": doc["model_ref"], "version": doc["version"], "score": doc["score"]},
                               evidence={"evidence_class": "SECURITY", "subject_refs": [m["uid"]]})
        return doc

    # ---- risk ensemble (internal: no authorization, the decision itself is the authorization) -----------------------------
    def scorer(self, call: Call, purpose: str, features: dict) -> list[dict]:
        """Scores for every active model of this purpose; a model that is unreachable is skipped, not fatal."""
        out = []
        for m in self.list(call, purpose):
            try:
                r = self.port.infer(call.ctx, m["ref"], features)
                out.append({"ref": m["ref"], "score": float(r["score"]), "model_version": r.get("model_version", m["version"]),
                            "contributions": r.get("contributions")})
            except Exception:  # noqa: BLE001 — one bad model must not break a decision
                out.append({"ref": m["ref"], "score": None, "model_version": m["version"], "unavailable": True})
        return out

    def versions(self, call: Call) -> dict:
        """Active model versions — part of the decision cache key and the evidence record."""
        return {m["ref"]: m["version"] for m in self.list(call)}


def _scrub(features: dict) -> dict:
    """Only the shape of the request is recorded; values that could hold personal data are reduced to their type."""
    return {k: (v if isinstance(v, (int, float, bool)) else type(v).__name__) for k, v in features.items()}
