"""Fairness (§29.4.1, §12 Fairness, §11 trust-model change review): outcome disparities on governed synthetic datasets,
driven through the real code paths, with the security side measured alongside so a fairness fix cannot quietly weaken a
control.

- Screening: innocent people of six naming traditions are screened against a synthetic sanctions list. With birth dates
  (how proofing screens) every segment meets the four-fifths rule and the adverse-outcome gap; listed people are still
  found under spelling variants. The matcher this replaced (unweighted Jaccard) fails the same dataset.
  Name-only screening is reported, not gated: exact namesakes cannot be told apart without a second attribute.
- Proofing: genuine applicants whose vendor biometric scores run lower for their group are not rejected by the
  platform; a shortfall goes to a person (with an alternative path) and impostors are never admitted automatically.
- Risk: day, night-shift and on-call workers are challenged at similar rates on their own routine sign-ins.
Every evaluation is recorded through the fairness service as compliance evidence.
"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.app.container import Container  # noqa: E402
from ucp.assurance import fairness as F  # noqa: E402
from ucp.assurance import synthetic as S  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp_contracts import Ctx  # noqa: E402
from ucp.risk.service import RiskService  # noqa: E402
from ucp_memory.integrations import ReferenceScreeningList  # noqa: E402

# Genuine-user biometric score distributions per skin-tone proxy group (synthetic, shaped after published demographic
# differentials in face analysis: lower and wider for some groups). Impostors are presentation attacks.
GROUPS = {"I-II": (0.94, 0.04), "III-IV": (0.91, 0.06), "V-VI": (0.85, 0.09)}
IMPOSTOR = (0.18, 0.10)


class Metrics(unittest.TestCase):
    def test_metrics(self):
        lo, hi = F.wilson(80, 100)
        self.assertTrue(0.70 < lo < 0.8 < hi < 0.88)
        self.assertEqual(F.wilson(0, 0), (0.0, 1.0))
        self.assertLess(F.two_proportion_p(90, 100, 60, 100), 0.001)
        self.assertGreater(F.two_proportion_p(9, 10, 8, 10), 0.05)
        recs = [{"segment": "a", "favorable": i < 90} for i in range(100)] + [{"segment": "b", "favorable": i < 60} for i in range(100)]
        r = F.analyze(recs)
        self.assertEqual((r["verdict"], r["reference"], r["segments"]["b"]["di_ratio"]), ("FAIL", "a", 0.6667))
        small = [{"segment": "a", "favorable": True}] * 10 + [{"segment": "b", "favorable": False}] * 10
        self.assertEqual(F.analyze(small)["verdict"], "INCONCLUSIVE")                       # too little data to judge
        noisy = [{"segment": "a", "favorable": i < 9} for i in range(60)] + [{"segment": "b", "favorable": i < 6} for i in range(60)]
        self.assertEqual(F.analyze(noisy, min_n=50)["verdict"], "PASS")                     # 0.67 ratio but not significant
        lab = [{"segment": "a", "favorable": i < 50, "label": i < 50} for i in range(100)] + \
              [{"segment": "b", "favorable": i < 40, "label": i < 50} for i in range(100)]
        self.assertEqual(F.analyze(lab)["equal_opportunity_gap"], 0.2)


class Evaluations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vendor = ScoredVendor()
        cls.c = Container(clock=ManualClock(), platform_key="k", identity_verifier=cls.vendor)
        t = cls.c.bootstrap_tenant("Fair", "eu", [{"email": "a@f.test", "display_name": "A"}, {"email": "b@f.test", "display_name": "B"}])
        cls.ctx = cls.c.ctx_for(t["tenant"])
        cls.sc = system_call(cls.ctx, "fairness")
        cls.reviewer = t["admins"][1]["principal"]
        cls.c.consent.record_lawful_basis(cls.sc, "identity_verification", "LEGAL_OBLIGATION", ["EU-GDPR"], t["admins"][0]["principal"])

    def test_screening(self):
        wl = S.watchlist(11, 60)
        lst, ctx = ReferenceScreeningList(wl), Ctx("t", "eu")
        listed = {e[3] for e in wl}
        people = [p for p in S.population(12, 300) if p["name"] not in listed]
        with_dob = [{"segment": p["origin"], "favorable": not lst.search(ctx, p["name"], p["birth_date"])} for p in people]
        ev = self.c.fairness.evaluate(self.sc, "screening.matcher", "not flagged (innocent, birth date known)", with_dob,
                                      "synthetic-screening/seed-11-12", "idf-jaccard+dob/1")
        self.assertEqual(ev["state"], "PASS", ev["result"])
        name_only = F.analyze([{"segment": p["origin"], "favorable": not lst.search(ctx, p["name"], None)} for p in people])
        self.assertEqual(name_only["verdict"], "FAIL")           # exact namesakes: why proofing always screens with the verified birth date
        rnd, found, n = random.Random(13), 0, 0
        for ref, _, _, name, dob in wl:
            for _ in range(3):
                n += 1
                found += any(h["hit_ref"] == ref for h in lst.search(ctx, S.variant(rnd, name), dob))
        self.assertGreaterEqual(found / n, 0.95, "fairness must not cost sanctions recall")
        legacy = [{"segment": p["origin"], "favorable": not _jaccard_hits(wl, p)} for p in people]
        self.assertEqual(F.analyze(legacy)["verdict"], "FAIL")                               # the unweighted matcher this replaced

    def test_matcher_rules(self):
        ctx = Ctx("t", "eu")
        crowd = [(f"C{i}", "L", "SANCTIONS", f"Kim Lee {n}", None) for i, n in enumerate(["Jiwoo", "Seoyeon", "Dohyun", "Hayun", "Jimin", "Yuna",
                                                                                            "Siwoo", "Chaewon", "Jihoon", "Sua"])]
        lst = ReferenceScreeningList(crowd + [("T1", "L", "SANCTIONS", "Kim Lee Taejun", "1970-05-06"),
                                              ("T2", "L", "SANCTIONS", "Ondrej Vavrinec Kralicek", "1970-05-06")])
        self.assertEqual(lst.search(ctx, "Kim Lee Minho", "1970-05-06"), [])                 # shares only very common tokens
        self.assertTrue(lst.search(ctx, "Ondrej Kralicek Bartos", "1970-05-06"))             # shares rare ones
        self.assertEqual(lst.search(ctx, "Kim Lee Taejun", "1981-11-23"), [])                # namesake, clearly different birth date
        self.assertTrue(lst.search(ctx, "Kim Lee Taejun", "1970-06-05"))                     # day and month swapped
        self.assertTrue(lst.search(ctx, "Kim Lee Taejun", "1970-05-06"))

    def proof(self, score: float) -> str:
        sc = self.sc
        uid = self.c.identity.create_principal(sc, "PRN.HUM.CUS.CONSUMER", "Applicant",
                                               [{"namespace": "EMAIL", "value": f"p{random.random()}@f.test"}], verified_by="EMAIL_OTP")
        self.c.identity.activate(sc, uid)
        me = Call(ctx=self.ctx, actor=uid)
        pc = self.c.proofing.start(me, uid)
        self.c.proofing.submit(me, pc["uid"], "DOCUMENT", {"type": "PASSPORT"})
        return self.c.proofing.submit(me, pc["uid"], "LIVENESS", {"score": score})["state"]

    def test_proofing(self):
        rnd = random.Random(21)
        genuine, impostor_states = [], []
        for group, (mu, sd) in GROUPS.items():
            for _ in range(120):
                state = self.proof(min(1.0, max(0.0, rnd.gauss(mu, sd))))
                genuine.append({"segment": group, "favorable": state != "FAILED", "state": state})
        for _ in range(120):
            impostor_states.append(self.proof(min(1.0, max(0.0, rnd.gauss(*IMPOSTOR)))))
        ev = self.c.fairness.evaluate(self.sc, "proofing.ial2", "not rejected (genuine applicants)",
                                      [{"segment": r["segment"], "favorable": r["favorable"]} for r in genuine], "synthetic-proofing/seed-21",
                                      "auto≥0.90,review≥0.30")
        self.assertEqual(ev["state"], "PASS", ev["result"])
        self.assertNotIn("DETERMINED", impostor_states, "an impostor was admitted without a person looking")
        self.assertGreaterEqual(impostor_states.count("FAILED") / len(impostor_states), 0.9, "clear presentation attacks are still refused")
        review = F.analyze([{"segment": r["segment"], "favorable": r["state"] == "DETERMINED"} for r in genuine])
        self.assertTrue(review["segments"]["V-VI"]["rate"] < review["segments"]["I-II"]["rate"])   # the vendor gap shows up as review load

    def test_risk_step_up(self):
        rnd = random.Random(31)
        patterns = {"day": lambda: (rnd.randrange(5), rnd.randrange(9, 17)),                     # weekdays, office hours
                    "night-shift": lambda: (rnd.randrange(7), (22 + rnd.randrange(8)) % 24),
                    "on-call": lambda: (rnd.randrange(7), rnd.randrange(24)),                   # any day, any hour
                    "weekend": lambda: (rnd.choice([5, 6]), rnd.randrange(8, 20))}
        out = []
        for seg, when in patterns.items():
            for _ in range(150):
                history = [{"hour_of_week": d * 24 + h, "ip": "10.2.0.9", "at": 0} for d, h in (when() for _ in range(40))]
                d, h = when()                                                                     # a routine sign-in
                prof = {"logins": history + [{"hour_of_week": d * 24 + h}], "devices": {"dev": 0}, "failures": [], "previous_login_at": None}
                x = next(f["x"] for f in RiskService(At(d * 24 + h)).factors(None, prof, "dev", "10.2.0.9") if f["code"] == "F-BEH-02")
                out.append({"segment": seg, "favorable": x < 0.5})
        ev = self.c.fairness.evaluate(self.sc, "risk.F-BEH-02", "routine sign-in not flagged as unusual", out, "synthetic-logins/seed-31",
                                      "relative-density/2")
        self.assertEqual(ev["state"], "PASS", ev["result"])
        # the factor still does its job: a day worker at 3 a.m. on a Sunday is unusual
        history = [{"hour_of_week": rnd.randrange(5) * 24 + rnd.randrange(9, 17)} for _ in range(40)]
        x = next(f["x"] for f in RiskService(At(6 * 24 + 3)).factors(None, {"logins": history + [{}], "devices": {}, "failures": [],
                                                                               "previous_login_at": None}, None, None) if f["code"] == "F-BEH-02")
        self.assertGreater(x, 0.9)
        self.assertEqual(len(self.c.fairness.history(self.sc, "risk.F-BEH-02")), 1)

    def test_api(self):
        from ucp.api.http import Api
        from tests.harness import Client
        cl = Client(Api(self.c), self.ctx.tenant)
        tok = self.c.authn._new_session(self.sc, self.reviewer, "AAL2", ["pwd", "hwk"], True, "laptop-1", "10.1.2.3")["token"]
        recs = [{"segment": "a", "favorable": i % 10 != 0} for i in range(100)] + [{"segment": "b", "favorable": i % 2 == 0} for i in range(100)]
        _, ev = cl.call("POST", "/v1/fairness/evaluations", {"subject": "custom.model", "decision": "approved", "records": recs,
                                                              "dataset": "uploaded/1"}, token=tok, expect=201)
        self.assertEqual(ev["state"], "FAIL")
        cl.call("POST", "/v1/fairness/evaluations", {"subject": "x", "decision": "d", "records": [{"a": 1}], "dataset": "d"}, token=tok, expect=400)
        _, hist = cl.call("GET", "/v1/fairness/evaluations?subject=custom.model", token=tok, expect=200)
        self.assertEqual([e["uid"] for e in hist["evaluations"]], [ev["uid"]])


class At:
    """A clock fixed at an hour of the week (the risk service counts weeks from a Thursday epoch)."""

    def __init__(self, hour_of_week):
        self.t = ((hour_of_week - 72) % 168 + 168 * 2900) * 3600 * 1_000_000_000

    def now(self):
        return self.t


class ScoredVendor:
    """Document checks pass; the biometric score is whatever the synthetic capture says."""

    def verify_document(self, ctx, document, as_of):
        return {"checks": [{"name": "mrz_check_digits", "result": "PASS"}], "confidence": 0.99,
                "attributes": {"surname": "X", "given_names": "Y", "birth_date": "1990-01-01", "nationality": "UTO", "document_number": "1"}}

    def verify_liveness(self, ctx, capture, document_attributes):
        s = float(capture["score"])
        return {"checks": [{"name": "liveness", "result": "PASS" if s >= 0.75 else "FAIL"}], "confidence": s}


def _jaccard_hits(wl, p):
    from ucp_memory.search_graph import normalize_tokens
    q = set(normalize_tokens(p["name"]))
    for _, _, _, n, dob in wl:
        t = set(normalize_tokens(n))
        s = len(q & t) / len(q | t)
        if dob:
            s = min(1.0, s + 0.15) if dob == p["birth_date"] else s * 0.6
        if s >= 0.5:
            return True
    return False



if __name__ == "__main__":
    unittest.main()
