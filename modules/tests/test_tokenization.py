"""Tokenization (replacing card or ID numbers with stand-ins), over the API."""
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import Client, Harness, fresh_container  # noqa: E402

CARD = "4111111111111111"


class Tokenization(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.api, self.secrets = Api(self.c), {}

    def tenant(self, sovereign):
        t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": sovereign, "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)[1]
        self.cl = Client(self.api, t["tenant"])
        self.enroll("ada", t["admins"][0]["enrollment_code"], "violet harbor lantern")
        return t, self.admin_session("ada", "ada@acme.test")

    def test_the_whole_way_in_every_region(self):
        for sovereign in ("eu", "us", "in"):
            t, ada = self.tenant(sovereign)
            ask = lambda path, body, expect=200: self.cl.call("POST", f"/v1/tokens{path}", body, token=ada, expect=expect)[1]      # noqa: E731
            a = ask("", {"value": CARD, "kind": "PAN", "subject": t["admins"][1]["principal"]}, 201)
            self.assertNotIn(CARD, str(a))
            self.assertEqual(ask("", {"value": CARD, "kind": "PAN"}, 201)["token"], a["token"])
            self.assertEqual(ask("/lookup", {"value": CARD, "kind": "PAN"})["token"], a["token"])
            ask("", {"value": "4111111111111112", "kind": "PAN"}, 400)
            self.assertEqual(ask("/detokenize", {"token": a["token"], "purpose": "refund"})["value"], CARD)
            ask("/key/rotate", {})
            self.assertEqual(ask("/detokenize", {"token": a["token"], "purpose": "refund"})["value"], CARD)       # tokens from before still work
            self.assertNotEqual(ask("", {"value": CARD, "kind": "PAN"}, 201)["token"], a["token"])
            ask(f"/{a['token']}/revoke", {})
            ask("/detokenize", {"token": a["token"], "purpose": "refund"}, 409)
            self.cl.call("POST", "/v1/tokens", {"value": CARD, "kind": "PAN"}, expect=401)

    def test_rotating_before_first_use(self):
        _, ada = self.tenant("eu")
        self.cl.call("POST", "/v1/tokens/key/rotate", {}, token=ada, expect=200)

    def test_first_use_by_several_at_once(self):
        t, _ = self.tenant("eu")
        call, out, gate = system_call(self.c.ctx_for(t["tenant"]), "test"), [], threading.Barrier(6)

        def one(n):
            gate.wait()
            try:
                out.append(self.c.tokens.tokenize(call, f"member-{n}", "ACCOUNT")["token"])
            except Exception as e:  # noqa: BLE001
                out.append(repr(e))
        ts = [threading.Thread(target=one, args=(n,)) for n in range(6)]
        for x in ts:
            x.start()
        for x in ts:
            x.join()
        self.assertTrue(all(x.startswith("tok_ACCOUNT_") for x in out), out)
        self.assertEqual(sorted(self.c.tokens.lookup(call, f"member-{n}", "ACCOUNT")["token"] for n in range(6)), sorted(out))    # all with the key that stayed


if __name__ == "__main__":
    unittest.main()
