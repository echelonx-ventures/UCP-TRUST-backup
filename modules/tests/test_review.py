"""The independent-review packages are complete and current: every route, control, parameter and question appears;
every code path and test the evidence map cites exists (a stale map stops the build); the manifest identifies the
reviewed version."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review"))
sys.path.insert(0, os.path.join(ROOT, "modules"))

import ucp  # noqa: E402,F401
import build  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.jurisdiction.service import REGISTRY  # noqa: E402


class ReviewPackages(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="ucp-review-")

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def read(self, *p):
        with open(os.path.join(self.out, *p)) as f:
            return f.read()

    def test_packages(self):
        man = build.build(self.out)
        for p in ("legal/00-README.md", "legal/01-control-evidence.md", "legal/02-regulation-mappings.md", "legal/03-parameters.md",
                  "legal/04-questions.md", "legal/05-signoff.md", "security/00-README.md", "security/02-attack-surface.md",
                  "security/03-crypto-inventory.md", "security/05-threat-model.md", "security/07-known-limitations.md", "manifest.json"):
            self.assertTrue(os.path.getsize(os.path.join(self.out, p)) > 200, p)
        surface = self.read("security", "02-attack-surface.md")
        for method, _, _, _, template in Api(Container(platform_key="x")).routes:
            self.assertIn(f"| {method} | `{template}` |", surface)
        controls = self.read("legal", "01-control-evidence.md")
        for i in range(1, 43):
            self.assertIn(f"| CCS-{i:02d} |", controls)
        params = self.read("legal", "03-parameters.md")
        for code, j in REGISTRY.items():
            for name in j.get("params", {}):
                self.assertIn(f"| {code} |", params)
                self.assertIn(f"| {name} |", params)
        self.assertIn("Placeholder (720 h)", params)
        questions = self.read("legal", "04-questions.md")
        self.assertTrue(all(f"| CR-{i:02d} |" in questions for i in range(1, 23)))
        mappings = self.read("legal", "02-regulation-mappings.md")
        for regime in ("20.1 GDPR", "20.2 CCPA", "20.3 DPDP", "20.4", "20.5", "20.6", "20.7", "20.8"):
            self.assertIn(regime, mappings)
        self.assertIn("NOT_IMPLEMENTED", mappings)                                    # honest about gaps
        threat = self.read("security", "05-threat-model.md")
        cat = json.load(open(os.path.join(ROOT, "conformance", "redteam", "catalog.json")))
        self.assertTrue(all(a["id"] in threat for a in cat["attacks"]))
        m = json.loads(self.read("manifest.json"))
        self.assertEqual(m["tree_sha256"], man["tree_sha256"])
        p = "modules/ucp/authentication/webauthn.py"
        self.assertEqual(m["files"][p], hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest())
        self.assertFalse(any("__pycache__" in f or f.startswith("review/out") for f in m["files"]))

    def test_stale_evidence_stops_the_build(self):
        path = os.path.join(ROOT, "review", "evidence_map.json")
        original = open(path).read()
        ev = json.loads(original)
        ev["CCS-01"]["tests"] = ["tests.test_units.Nothing.test_gone"]
        ev["CCS-02"]["code"] = ["modules/ucp/nowhere.py"]
        ev["CCS-03"]["status"] = "DONE-ISH"
        try:
            with open(path, "w") as f:
                json.dump(ev, f)
            with self.assertRaises(build.PackageError) as e:
                build.build(self.out)
            for needle in ("missing test tests.test_units.Nothing.test_gone", "missing code path modules/ucp/nowhere.py", "unknown status DONE-ISH"):
                self.assertIn(needle, str(e.exception))
        finally:
            with open(path, "w") as f:
                f.write(original)


if __name__ == "__main__":
    unittest.main()
