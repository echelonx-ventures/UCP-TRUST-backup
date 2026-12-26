"""Reference model server (the memory profile and tests): deterministic in-process models behind the
ModelServingPort contract.

The scores are a fixed function of the feature dict, so a recorded decision replays exactly (§13.11 P-17) and the
fairness suites can reason about them. Real model servers plug in through the same contract
(`adapters/infrastructure/modelhttp`); the domain never knows which one is serving.
"""
from __future__ import annotations

import math

from ucp_contracts import ModelServingPort, NotFound

# ref -> {version, purpose, fn(features) -> (score, contributions)}
MODELS = {
    "risk-anomaly-1.0": {"version": "1.0.2", "purpose": "RISK"},
    "fraud-velocity-1.0": {"version": "0.9.7", "purpose": "FRAUD"},
}


def _nums(features: dict) -> dict:
    return {k: v for k, v in features.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def _logistic(z: float) -> float:
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def anomaly(features: dict) -> tuple[float, dict]:
    """Anomaly score from the §12 rule factors: the more groups firing, the higher the score."""
    x = _nums(features)
    if not x:
        return 0.05, {}
    top = sorted(x.items(), key=lambda kv: -kv[1])[:5]
    z = -2.5 + sum(v for _, v in top) * 1.8
    return _logistic(z), {k: round(v, 4) for k, v in top}


def velocity(features: dict) -> tuple[float, dict]:
    """Velocity and network novelty only — a narrow model, so the ensemble is demonstrably different from either alone."""
    x = _nums(features)
    picks = {k: x[k] for k in ("F-VEL-01", "F-GEO-02", "F-DEV-01", "F-CRD-02") if k in x}
    if not picks:
        return 0.05, {}
    z = -1.8 + sum(picks.values()) * 2.2
    return _logistic(z), {k: round(v, 4) for k, v in picks.items()}


SCORERS = {"risk-anomaly-1.0": anomaly, "fraud-velocity-1.0": velocity}


class InMemoryModelServer(ModelServingPort):
    """Deterministic reference models. `faulty` makes a named model raise Unavailable, to test graceful degradation."""

    def __init__(self, faulty: set | None = None):
        self.faulty = set(faulty or [])
        self.served = []

    def infer(self, ctx, model_ref: str, features: dict) -> dict:
        from ucp_contracts import Unavailable
        if model_ref not in MODELS:
            raise NotFound(f"the reference server does not serve {model_ref}")
        if model_ref in self.faulty:
            raise Unavailable(f"model {model_ref} is unreachable (fault injection)")
        score, contributions = SCORERS[model_ref](features)
        out = {"score": round(score, 6), "model_version": MODELS[model_ref]["version"], "contributions": contributions}
        self.served.append({"ctx": ctx, "model_ref": model_ref, "features": features, "out": out})
        return out

    def models(self, ctx) -> list[dict]:
        return [{"ref": r, "version": m["version"], "purpose": m["purpose"], "state": "SERVED"} for r, m in MODELS.items()]
