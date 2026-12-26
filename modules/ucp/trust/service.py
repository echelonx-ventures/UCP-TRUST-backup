"""Trust computation (architecture §11): Beta-evidence model per dimension, purpose-specific composites,
decay by half-life, weakest-link floors, discrete levels T0–T5. Fixed-point decimal arithmetic (§11.4.5).

Model "trust-workforce-1.0" (a §11.10 model version): confidence constant k = 0.5 for every dimension
so that a verified employee on a strong session can reach T3; negativity amplifier ν = 3.
"""
from __future__ import annotations

from decimal import Decimal, getcontext

from ..core.util import DAY, HOUR

getcontext().prec = 28
Q = Decimal("0.000000001")
MODEL = "trust-workforce-1.0"
NU = Decimal(3)
K = Decimal("0.5")
HALF_LIFE = {"D-IDA": 730 * DAY, "D-AUS": 12 * HOUR, "D-DIN": 7 * DAY, "D-BEH": 30 * DAY,
             "D-PRV": 365 * DAY, "D-HIS": 180 * DAY, "D-CMP": 30 * DAY, "D-REP": 30 * DAY}       # agent dimensions (§23.3)
PROFILES = {
    "ACCESS": {"weights": {"D-IDA": "0.30", "D-AUS": "0.30", "D-DIN": "0.20", "D-BEH": "0.20"}, "floors": {}},
    "ADMIN": {"weights": {"D-IDA": "0.25", "D-AUS": "0.35", "D-DIN": "0.20", "D-BEH": "0.20"}, "floors": {"D-AUS": "0.60"}},
    "LOGIN": {"weights": {"D-IDA": "0.40", "D-AUS": "0.20", "D-DIN": "0.20", "D-BEH": "0.20"}, "floors": {}},
    # model "trust-agent-1.0": an agent's own trust, never inherited from its principal (§11.7, §23.3)
    "AGENT": {"weights": {"D-PRV": "0.35", "D-HIS": "0.25", "D-BEH": "0.15", "D-CMP": "0.15", "D-REP": "0.10"}, "floors": {"D-CMP": "0.40"}},
}
LEVELS = [("T5", "0.90", "0.80"), ("T4", "0.75", "0.65"), ("T3", "0.55", "0.50"), ("T2", "0.35", "0.30"), ("T1", "0.15", "0")]


def _d(x) -> Decimal:
    return Decimal(str(x))


def freshness(age_ns: int, half_life_ns: int) -> Decimal:
    return (Decimal(2) ** (-_d(max(age_ns, 0)) / _d(half_life_ns))).quantize(Q)


def level_for(score: Decimal, conf: Decimal) -> str:
    for lvl, s_min, c_min in LEVELS:
        if score >= _d(s_min) and conf >= _d(c_min):
            return lvl
    return "T0"


class TrustService:
    def __init__(self, clock):
        self.clock = clock

    def signals(self, principal: dict, session: dict | None, profile: dict | None, device_id: str | None) -> list[dict]:
        """Derives trust signals from identity, session and history facts (sources per §11.2)."""
        out = []
        verified = [i for i in principal["identifiers"] if i["verification"]["status"] == "VERIFIED"]
        if verified:
            hr = any(i["verification"]["method"] in ("HR_AUTHORITATIVE", "PLATFORM_BOOTSTRAP") for i in verified)
            out.append({"dim": "D-IDA", "pol": 1, "mag": "0.80", "rho": "0.90" if hr else "0.50", "at": principal["created_at"],
                        "reason": "identity verified by authoritative HR source" if hr else "identifier verified"})
        if session:
            mag = "0.95" if session["phishing_resistant"] else ("0.80" if session["aal"] == "AAL2" else "0.50")
            out.append({"dim": "D-AUS", "pol": 1, "mag": mag, "rho": "0.95", "at": session["auth_time"],
                        "reason": f"{'phishing-resistant ' if session['phishing_resistant'] else ''}{session['aal']} authentication"})
        if profile is not None:
            first = profile["devices"].get(device_id) if device_id else None
            if first is not None:
                out.append({"dim": "D-DIN", "pol": 1, "mag": "0.60", "rho": "0.50", "at": first, "reason": "known device"})
            else:
                out.append({"dim": "D-DIN", "pol": -1, "mag": "0.30", "rho": "0.50", "at": self.clock.now(), "reason": "unrecognized device"})
            n_fail = len(profile["failures"])
            if n_fail:
                out.append({"dim": "D-BEH", "pol": -1, "mag": str(min(Decimal(1), _d(n_fail) / 5)), "rho": "0.60", "at": self.clock.now(),
                            "reason": f"{n_fail} recent failed sign-in attempts"})
            n_ok = len(profile["logins"])
            if n_ok:
                out.append({"dim": "D-BEH", "pol": 1, "mag": str(min(Decimal(1), _d(n_ok) / 20)), "rho": "0.60",
                            "at": profile["logins"][-1]["at"], "reason": f"{n_ok} successful sign-ins"})
        return out

    def compute(self, signals: list[dict], purpose: str) -> dict:
        now = self.clock.now()
        alpha = {d: Decimal(1) for d in HALF_LIFE}
        beta = {d: Decimal(1) for d in HALF_LIFE}
        contrib = {d: [] for d in HALF_LIFE}
        for s in signals:
            e = (_d(s["mag"]) * _d(s["rho"]) * freshness(now - s["at"], HALF_LIFE[s["dim"]])).quantize(Q)
            if s["pol"] > 0:
                alpha[s["dim"]] += e
            else:
                beta[s["dim"]] += e * NU
            contrib[s["dim"]].append({"reason": s["reason"], "polarity": s["pol"], "weight": str(e)})
        dims = {}
        for d in HALF_LIFE:
            ev = alpha[d] + beta[d] - 2
            dims[d] = {"score": (alpha[d] / (alpha[d] + beta[d])).quantize(Q), "confidence": (ev / (ev + K)).quantize(Q),
                       "contributors": contrib[d]}
        prof = PROFILES[purpose]
        w = {d: _d(x) for d, x in prof["weights"].items()}
        num = sum(w[d] * dims[d]["confidence"] * dims[d]["score"] for d in w)
        den = sum(w[d] * dims[d]["confidence"] for d in w)
        score = (num / den).quantize(Q) if den > 0 else Decimal("0.5")
        conf = (den / sum(w.values())).quantize(Q)
        failed = [d for d, f in prof["floors"].items() if dims[d]["score"] < _d(f)]
        if failed:
            score = min([score] + [dims[d]["score"] for d in failed])
        lvl = level_for(score, conf)
        return {"purpose": purpose, "model": MODEL, "score": str(score), "confidence": str(conf), "level": lvl,
                "floors_failed": failed, "dimensions": {d: {"score": str(v["score"]), "confidence": str(v["confidence"]),
                                                             "contributors": v["contributors"]} for d, v in dims.items()}}

    def evaluate(self, principal: dict, session: dict | None, profile: dict | None, device_id: str | None) -> dict:
        sig = self.signals(principal, session, profile, device_id)
        return {p: self.compute(sig, p) for p in PROFILES}
