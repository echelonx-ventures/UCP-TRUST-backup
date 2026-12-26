"""Fairness evaluation (architecture §11.x trust model changes, §12 risk model "Fairness", §29.4.1 Fairness suite).

Outcome disparities between segments of an evaluation dataset, for a decision where one outcome is favorable (passed
proofing without review, not flagged by screening, not stepped up):
- selection rate per segment with a Wilson 95 % interval;
- disparate impact ratio against the most favored segment (the four-fifths rule: ≥ 0.8), and the gap in adverse
  outcomes (≤ 5 points), because when nearly everyone passes the ratio hides large differences in who is turned away;
- statistical parity difference, and a two-proportion z-test so small samples are not over-read;
- with ground truth labels: true and false positive rate differences (equal opportunity, equalized odds).
Segments below a minimum sample size are reported as inconclusive and excluded from the gate.

Segments are lawful proxies on synthetic or privacy-approved evaluation data (§29.4.2), never live personal data.
Each evaluation is stored with its dataset digest and recorded as compliance evidence.
"""
from __future__ import annotations

import math

from ..core.errors import InvalidRequest
from ..core.store import Call, Repository
from ..core.util import digest, new_uid

FOUR_FIFTHS = 0.8
MAX_GAP = 0.05          # at most 5 percentage points more adverse outcomes than the most favored segment
MIN_N = 50


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def two_proportion_p(k1: int, n1: int, k2: int, n2: int) -> float:
    if not n1 or not n2:
        return 1.0
    p = (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    if se == 0:
        return 1.0
    z = abs(k1 / n1 - k2 / n2) / se
    return math.erfc(z / math.sqrt(2))


def analyze(records: list[dict], min_n: int = MIN_N, threshold: float = FOUR_FIFTHS, alpha: float = 0.05, max_gap: float = MAX_GAP) -> dict:
    """records: [{segment, favorable: bool, label: bool | None (ground truth: the favorable outcome was deserved)}]."""
    if not records:
        raise InvalidRequest("no records")
    seg: dict = {}
    for r in records:
        s = seg.setdefault(str(r["segment"]), {"n": 0, "fav": 0, "pos": 0, "tp": 0, "neg": 0, "fp": 0})
        s["n"] += 1
        s["fav"] += bool(r["favorable"])
        if r.get("label") is not None:
            if r["label"]:
                s["pos"] += 1
                s["tp"] += bool(r["favorable"])
            else:
                s["neg"] += 1
                s["fp"] += bool(r["favorable"])
    rows = {}
    for name, s in seg.items():
        lo, hi = wilson(s["fav"], s["n"])
        rows[name] = {"n": s["n"], "favorable": s["fav"], "rate": round(s["fav"] / s["n"], 4), "ci95": [round(lo, 4), round(hi, 4)],
                      "sufficient": s["n"] >= min_n,
                      "tpr": round(s["tp"] / s["pos"], 4) if s["pos"] else None, "fpr": round(s["fp"] / s["neg"], 4) if s["neg"] else None}
    usable = {k: v for k, v in rows.items() if v["sufficient"]}
    if len(usable) < 2:
        return {"segments": rows, "verdict": "INCONCLUSIVE", "reason": f"fewer than two segments with n ≥ {min_n}"}
    ref = max(usable, key=lambda k: usable[k]["rate"])
    breaches = []
    for k, v in rows.items():
        ref_rate = usable[ref]["rate"]
        v["di_ratio"] = round(v["rate"] / ref_rate, 4) if ref_rate else None
        v["parity_diff"] = round(v["rate"] - ref_rate, 4)
        v["p_value"] = round(two_proportion_p(v["favorable"], v["n"], usable[ref]["favorable"], usable[ref]["n"]), 6)
        adverse_ref, adverse = 1 - ref_rate, 1 - v["rate"]
        v["adverse_gap"] = round(adverse - adverse_ref, 4)
        ratio_breach = v["di_ratio"] is not None and v["di_ratio"] < threshold
        gap_breach = v["adverse_gap"] > max_gap          # near-100 % pass rates hide large differences in who is turned away
        if v["sufficient"] and k != ref and (ratio_breach or gap_breach) and v["p_value"] < alpha:
            breaches.append({"segment": k, "di_ratio": v["di_ratio"], "adverse_gap": v["adverse_gap"], "p_value": v["p_value"],
                             "rule": "four-fifths" if ratio_breach else "adverse-outcome gap"})
    tprs = [v["tpr"] for v in usable.values() if v["tpr"] is not None]
    fprs = [v["fpr"] for v in usable.values() if v["fpr"] is not None]
    return {"segments": rows, "reference": ref, "breaches": breaches,
            "equal_opportunity_gap": round(max(tprs) - min(tprs), 4) if len(tprs) > 1 else None,
            "false_positive_gap": round(max(fprs) - min(fprs), 4) if len(fprs) > 1 else None,
            "threshold": threshold, "max_gap": max_gap, "alpha": alpha, "min_n": min_n, "verdict": "FAIL" if breaches else "PASS"}


class FairnessService:
    def __init__(self, store, clock):
        self.clock = clock
        self.evaluations = Repository(store, "fairness_evaluation", clock)

    def evaluate(self, call: Call, subject: str, decision: str, records: list[dict], dataset: str, model_version: str = "",
                 min_n: int = MIN_N, threshold: float = FOUR_FIFTHS) -> dict:
        """subject: what is evaluated (e.g. 'screening.matcher'); decision: the favorable outcome (e.g. 'not flagged')."""
        if len(records) > 200_000:
            raise InvalidRequest("at most 200 000 records per evaluation")
        if not 0.5 <= threshold <= 1.0:
            raise InvalidRequest("threshold between 0.5 and 1.0")
        result = analyze(records, min_n, threshold)
        uid = new_uid("fairness_eval", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "subject": subject, "decision": decision, "dataset": dataset, "dataset_digest": digest(records),
               "model_version": model_version, "records": len(records), "result": result, "evaluated_by": call.actor,
               "evaluated_at": self.clock.now(), "state": result["verdict"]}
        self.evaluations.create(call, uid, doc, "fairness.evaluated",
                                {"subject": subject, "verdict": result["verdict"], "breaches": len(result.get("breaches", []))},
                                evidence={"evidence_class": "COMPLIANCE", "subject_refs": [uid]})
        return doc

    def history(self, call: Call, subject: str) -> list[dict]:
        return sorted((self.evaluations.get(call, u)[0] for u in self.evaluations.find(call, "subject", subject)), key=lambda d: d["evaluated_at"])
