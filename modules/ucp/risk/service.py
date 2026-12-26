"""Risk scoring (architecture §12): rule estimator with the §12.1.3 factor formulas, §12.2 group weights,
trust adjustment, noisy-OR impact, level thresholds and the §12.5.1 treatment matrix.
"""
from __future__ import annotations

import math

from ..core.util import DAY

MODEL = "risk-rules-1.0"
WEIGHTS = {"Device": 1.5, "Velocity": 1.6, "Behavior": 1.3, "Credential": 1.4, "History": 0.9, "Context": 1.2,
           "Model": 1.0}
B0, LAMBDA, L_FLOOR = -4.0, 0.5, 0.001
THRESHOLDS = [("R4", 0.70), ("R3", 0.40), ("R2", 0.15), ("R1", 0.05), ("R0", 0.0)]
CLASS_IMPACT = {"PUBLIC": 0.0, "INTERNAL": 0.2, "CONFIDENTIAL": 0.4, "RESTRICTED": 0.6, "SECRET": 0.9}
STRONG = {"aal": "AAL2", "methods": ["DEVICE_KEY"]}            # phishing-resistant step-up available in this slice
MATRIX = {   # §12.5.1, criticality -> [R0..R4]
    "LOW": ["PERMIT", "PERMIT", "MONITOR", "CHALLENGE", "DENY"],
    "MEDIUM": ["PERMIT", "PERMIT", "CHALLENGE", "CHALLENGE_STRONG", "DENY"],
    "HIGH": ["PERMIT", "CHALLENGE", "CHALLENGE_STRONG", "DEFER", "DENY"],
    "CRITICAL": ["PERMIT_OBLIGATED", "CHALLENGE_STRONG", "DEFER", "DENY", "DENY"],
}


def ramp(x, a, b):
    return min(1.0, max(0.0, (x - a) / (b - a)))


def decay(dt, h):
    return 2 ** (-dt / h)


def novelty(c, n):
    return 1 - (c + 1) / (n + 2)


def rarity(c, n, bins):
    return 1 - min(1.0, max(0.0, ((c + 1) / (n + bins)) * bins))


def _time_kernel(a: int, b: int) -> float:
    """Similarity of two hours of the week: Gaussian on the hour of day (σ 1.5 h, circular), and weekday/weekend type."""
    dh = abs(a % 24 - b % 24)
    dh = min(dh, 24 - dh)
    same_type = (a // 24 >= 5) == (b // 24 >= 5)
    return math.exp(-(dh * dh) / (2 * 1.5 * 1.5)) * (1.0 if same_type else 0.3)


def unusual_time(how: int, history: list[int]) -> float:
    """How unusual this hour of the week is for this person, relative to their own typical density (fairness: someone who
    works at all hours is not unusual at any of them; someone who never signs in at 3 a.m. on a Sunday is, there)."""
    if not history:
        return 0.3
    sample = history[-200:]
    dens = sum(_time_kernel(how, h) for h in sample) / len(sample)
    typical = sum(sum(_time_kernel(a, b) for b in sample) / len(sample) for a in sample) / len(sample)
    return 1 - min(1.0, dens / (0.3 * typical)) if typical else 0.3


def noisy_or(xs):
    p = 1.0
    for x in xs:
        p *= (1 - x)
    return 1 - p


class RiskService:
    def __init__(self, clock):
        self.clock = clock

    def factors(self, session: dict | None, profile: dict | None, device_id: str | None, ip: str | None) -> list[dict]:
        now = self.clock.now()
        logins = profile["logins"] if profile else []
        prior = logins[:-1] if logins else []
        out = []
        # F-DEV-01 new/unrecognized device
        first = profile["devices"].get(device_id) if (profile and device_id) else None
        out.append({"code": "F-DEV-01", "group": "Device", "x": 1.0 if first is None else decay((now - first) / DAY, 7.0),
                    "reason": "unrecognized device" if first is None else "device first seen recently"})
        # F-VEL-01 recent failures
        fails = [t for t in (profile["failures"] if profile else []) if t > now - 5 * 60 * 1_000_000_000]
        out.append({"code": "F-VEL-01", "group": "Velocity", "x": ramp(len(fails), 3, 10), "reason": f"{len(fails)} failures in 5 minutes"})
        # F-BEH-02 unusual hour of week
        how = (now // 1_000_000_000 // 3600 + 72) % 168
        if len(prior) >= 20:
            out.append({"code": "F-BEH-02", "group": "Behavior", "x": unusual_time(how, [l["hour_of_week"] for l in prior if "hour_of_week" in l]),
                        "reason": "time of week versus this person's own pattern"})
        else:
            out.append({"code": "F-BEH-02", "group": "Behavior", "x": 0.3, "reason": "not enough history (missing-input value)"})
        # F-CRD-02 credential tier used
        if session is None:
            x, why = 0.4, "machine client"
        elif session["phishing_resistant"]:
            x, why = 0.1, "phishing-resistant authenticator"
        else:
            x, why = 0.4, "standard authenticator"
        out.append({"code": "F-CRD-02", "group": "Credential", "x": x, "reason": why})
        # F-ACC-03 dormancy before this activity
        prev = profile.get("previous_login_at") if profile else None
        out.append({"code": "F-ACC-03", "group": "History", "x": ramp((now - prev) / DAY, 90, 365) if prev else 0.0,
                    "reason": "dormancy before this session"})
        # F-GEO-02 unfamiliar network (address prefix novelty)
        if ip:
            prefix = ".".join(ip.split(".")[:3])
            c = sum(1 for l in prior if (l.get("ip") or "").startswith(prefix + "."))
            out.append({"code": "F-GEO-02", "group": "Context", "x": novelty(c, len(prior)), "reason": "network seen before?"})
        else:
            out.append({"code": "F-GEO-02", "group": "Context", "x": 0.5, "reason": "no network information (missing-input value)"})
        return out

    def assess(self, factors: list[dict], trust_access: dict | None, action: dict, classification: str,
               model_scores: list[dict] | None = None) -> dict:
        groups = {}
        for f in factors:
            groups.setdefault(f["group"], []).append(f["x"])
        # §24.4.1 risk ensemble: registered models add a Model group to the rule estimator's own factors. A model that
        # was unreachable contributes nothing (its score is None); its absence is recorded, never silently averaged in.
        models, model_factors = {}, []
        for m in (model_scores or []):
            models[m["ref"]] = None if m.get("unavailable") else {"score": round(float(m["score"]), 6),
                                                                  "version": m.get("model_version")}
            if not m.get("unavailable") and m.get("score") is not None:
                model_factors.append({"code": f"M-{m['ref']}", "group": "Model", "x": min(1.0, max(0.0, float(m["score"]))),
                                      "reason": f"model {m['ref']} ensemble score"})
        contributions = {g: WEIGHTS[g] * noisy_or(xs) for g, xs in groups.items()}
        if model_factors:
            contributions["Model"] = WEIGHTS["Model"] * noisy_or([f["x"] for f in model_factors])
        z = B0 + sum(contributions.values())
        l_raw = 1 / (1 + math.exp(-z))
        tc = float(trust_access["score"]) * float(trust_access["confidence"]) if trust_access else 0.0
        likelihood = max(L_FLOOR, l_raw * (1 - LAMBDA * tc))
        impact = noisy_or([action["impact"], CLASS_IMPACT.get(classification, 0.4)])
        score = likelihood * impact
        level = next(l for l, t in THRESHOLDS if score >= t)
        treatment = MATRIX[action["criticality"]][int(level[1])]
        return {"model": MODEL, "likelihood": round(likelihood, 6), "impact": round(impact, 6), "score": round(score, 6),
                "level": level, "treatment": treatment, "trust_adjustment": round(tc, 6),
                "factors": [dict(f, x=round(f["x"], 6)) for f in (*factors, *model_factors)],
                "group_contributions": {g: round(v, 6) for g, v in contributions.items()},
                "models": models}
