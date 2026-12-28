"""Importing people from a CSV file, and searching the evidence through its index."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import Client, Harness, fresh_container  # noqa: E402

FILE = """\ufeffFirst name;Last name;Work email;Team;Manager;Job title;Shoe size
Kim;Roy;kim@acme.test;Sales;SAM@acme.test;Account manager;41
Sam;Lee;sam@acme.test;Sales;;Head of Sales;40
;;;;;;
Ada;Again;ada@acme.test;Administration;;;
Kim;Two;kim@acme.test;Sales;;;
Bad;Mail;not-an-email;Sales;;;
Lone;Wolf;lone@acme.test;Ops;ghost@acme.test;;
A;Aa;a@acme.test;Ops;b@acme.test;;
B;Bb;b@acme.test;Ops;a@acme.test;;
"""


class People(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.api, self.secrets = Api(self.c), {}
        _, self.t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        self.cl, self.sc = Client(self.api, self.t["tenant"]), system_call(self.c.ctx_for(self.t["tenant"]), "test")
        self.enroll("ada", self.t["admins"][0]["enrollment_code"], "correct horse battery staple")
        self.tok = self.admin_session("ada", "ada@acme.test")

    def check(self, text, expect=200):
        return self.cl.call("POST", "/v1/people/import/check", {"csv": text}, token=self.tok, expect=expect)[1]

    def add(self, people, expect=200):
        return self.cl.call("POST", "/v1/people/import", {"people": people}, token=self.tok, expect=expect)[1]

    def test_a_file(self):
        got = self.check(FILE)
        self.assertEqual([p["email"] for p in got["people"]], ["sam@acme.test", "kim@acme.test"])                       # the manager first
        self.assertEqual((got["already_here"], got["ignored_columns"]), (["ada@acme.test"], ["Shoe size"]))
        why = {p["line"]: p["problem"] for p in got["problems"]}
        self.assertEqual(sorted(why), [6, 7, 8, 9, 10])
        self.assertIn("line 2", why[6]), self.assertIn("circle", why[9]), self.assertIn("neither", why[8])
        with self.assertRaises(Exception):
            self.c.identity.resolve(self.sc, "EMAIL", "sam@acme.test")                                                  # checking adds nobody
        self.assertEqual([r["result"] for r in self.add(got["people"])["results"]], ["INVITED"] * 2)
        self.assertEqual([r["result"] for r in self.add(got["people"])["results"]], ["ALREADY_HERE"] * 2)               # repeatable
        kim, sam = (self.c.identity.resolve(self.sc, "EMAIL", f"{x}@acme.test") for x in ("kim", "sam"))
        self.assertEqual(self.c.relationships.manager_of(self.sc, kim), sam)
        self.assertEqual(self.c.relationships.manager_of(self.sc, sam), self.t["admins"][0]["principal"])
        self.assertEqual(self.c.identity.attr(self.c.identity.get(self.sc, kim), "title"), "Account manager")
        self.assertIn("#enroll", self.c.channel.last_to("kim@acme.test")["body"])

    def test_files_that_make_no_sense(self):
        for bad in ("name,email\nA B,a@x.test", "name,email,department", 'name,email,department\n"A,a@x.test,Ops'):
            self.check(bad, 400)
        self.check("name,email,department\n" + "\n".join(f"Per Son,p{i}@acme.test,Ops" for i in range(2001)), 400)

    def test_a_batch_is_checked_again(self):
        ok = {"name": "Per Son", "email": "p@acme.test", "department": "Ops"}
        out = self.add([{**ok, "name": "see www.evil.example"}, {**ok, "manager": "nobody@acme.test"}, {**ok, "employment_type": "ROBOT"}, {**ok, "principal_type": "PRN.SYS.IGA"}])["results"]
        self.assertEqual([r["result"] for r in out], ["REFUSED"] * 3 + ["INVITED"])
        self.assertTrue(self.c.identity.get(self.sc, self.c.identity.resolve(self.sc, "EMAIL", "p@acme.test"))["principal_type"].startswith("PRN.HUM.WRK."))
        self.add([ok] * 11, 400)
        self.add("x", 400)

    def test_only_administrators(self):
        self.add([{"name": "Per Son", "email": "p@acme.test", "department": "Ops"}])
        code = self.c.authn.issue_enrollment(self.sc, self.c.identity.resolve(self.sc, "EMAIL", "p@acme.test"))
        self.enroll("p", code, "copper meadow whistle")
        self.tok = self.admin_session("p", "p@acme.test")
        self.check(FILE, 403), self.add([{"name": "X Y", "email": "x@acme.test", "department": "Ops"}], 403)

    # ---- searching evidence ------------------------------------------------------------------------------------------
    def test_searches_are_complete_whatever_is_indexed(self):
        ctx, ev, ada = self.sc.ctx, self.c.evidence, self.t["admins"][0]["principal"]
        self.c.flush(ctx)
        everything = ev.records(ctx)
        want = [r["position"] for r in everything if ada in r["subject_refs"]]
        catch_up, ev.catch_up = ev.catch_up, lambda c: self.c.ledger.indexed_to(c, "evidence")
        got = lambda **k: [r["position"] for r in ev.query(ctx, **k)]                 # noqa: E731
        self.assertEqual(self.c.ledger.indexed_to(ctx, "evidence"), 0)
        self.assertEqual(got(subject=ada), want)                                      # nothing indexed: a ledger from before the index
        half = len(everything) // 2
        self.c.ledger.index(ctx, "evidence", 0, half, [e for r in everything[:half] for e in [(ev._term("subject", s), r["position"]) for s in set(r["subject_refs"])]
                                                       + ([(ev._term("actor", r["actor_ref"]), r["position"])] if r.get("actor_ref") else [])])
        self.assertEqual(got(subject=ada), want)
        ev.catch_up = catch_up
        self.assertEqual(got(subject=ada), want)
        self.assertEqual(self.c.ledger.indexed_to(ctx, "evidence"), len(everything))
        self.assertEqual(got(actor=ada), [r["position"] for r in everything if r["actor_ref"] == ada])
        self.assertEqual(got(subject=ada, limit=3), want[-3:])
        self.assertEqual(got(action_prefix="authn."), [r["position"] for r in everything if r["action"].startswith("authn.")])
        self.assertEqual(ev.shred(ctx, ada), len(want))
        self.assertTrue(all(r["details"] is None for r in ev.query(ctx, subject=ada)))
        self.assertTrue(ev.verify(ctx)["ok"])

    def test_the_first_record_of_a_time(self):
        ctx, ev = self.sc.ctx, self.c.evidence
        self.c.flush(ctx)
        n = self.c.ledger.head(ctx, "evidence")[0]
        self.assertEqual(ev.first_since(ctx, 0), 0)
        self.clock.advance(3600)
        now = self.clock.now()
        self.assertEqual(ev.first_since(ctx, now), n + 1)
        ev.append(ctx, {"action": "x", "subject_refs": [], "actor_ref": "a"})
        self.assertEqual(ev.first_since(ctx, now), n + 1)


if __name__ == "__main__":
    unittest.main()
