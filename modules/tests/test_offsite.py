"""Off-site copies of backups: signed the way storage providers expect, complete, set up on screen, and usable for a restore."""
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qsl, unquote, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
import backup  # noqa: E402
import ucp_s3  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.ops import archive, offsite  # noqa: E402
from ucp_contracts import Invalid, Unavailable  # noqa: E402

from tests.harness import Client  # noqa: E402

SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
BACKUP = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backup.py"))


class Store(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url, self.files, self.parts, self.calls, self.fail, self.page = f"http://127.0.0.1:{self.server_address[1]}", {}, {}, [], [], 1000
        threading.Thread(target=self.serve_forever, daemon=True).start()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, body=b"", **h):
        self.send_response(code)
        for k, v in h.items():
            self.send_header(k, v)
        if "Content_Length" not in h:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _do(self):
        s, u = self.server, urlsplit(self.path)
        body, q = self.rfile.read(int(self.headers.get("Content-Length") or 0)), dict(parse_qsl(u.query, keep_blank_values=True))
        s.calls.append((self.command, u.path, q))
        if s.fail and s.fail[0]:
            return self.answer(s.fail.pop(0), b"<Error><Code>SlowDown</Code></Error>")
        s.fail[:1] = []
        # the signature is checked against what really arrived
        a = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=ak/(\d{8})/eu-1/s3/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})", self.headers["Authorization"])
        signed = {n: self.headers[n] for n in a[2].split(";")}
        text, _, _ = ucp_s3.canonical_request(self.command, u.path, q, signed, hashlib.sha256(body).hexdigest())
        if ucp_s3.signature(SECRET, self.headers["x-amz-date"], "eu-1", "s3", text)[1] != a[3] or self.headers["x-amz-content-sha256"] != hashlib.sha256(body).hexdigest() \
                or not {"host", "x-amz-date", "x-amz-content-sha256"} <= set(signed):
            return self.answer(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
        key = unquote(u.path)[len("/copies/"):]
        if self.command == "POST" and "uploads" in q:
            s.parts["u&1"] = {}
            return self.answer(200, b"<R><UploadId>u&amp;1</UploadId></R>")
        if self.command == "PUT" and "uploadId" in q:
            s.parts[q["uploadId"]][int(q["partNumber"])] = body
            return self.answer(200, ETag=f'"{len(body)}"')
        if self.command == "POST":
            got = re.findall(r"<PartNumber>(\d+)</PartNumber><ETag>([^<]*)</ETag>", body.decode())
            parts = s.parts.pop(q["uploadId"])
            assert [(int(n), html.unescape(t)) for n, t in got] == [(n, f'"{len(p)}"') for n, p in sorted(parts.items())]
            s.files[key] = b"".join(p for _, p in sorted(parts.items()))
            return self.answer(200, b"<Done/>")
        if self.command == "DELETE":
            s.parts.pop(q["uploadId"], None)
            return self.answer(204)
        if self.command == "PUT":
            s.files[key] = body
            return self.answer(200)
        if not key:
            names = sorted(k for k in s.files if k.startswith(q["prefix"]) and k > q.get("continuation-token", ""))
            more = len(names) > s.page
            keys = "".join(f"<Contents><Key>{html.escape(k)}</Key></Contents>" for k in names[:s.page])
            return self.answer(200, f"<L><IsTruncated>{str(more).lower()}</IsTruncated>{keys}{f'<NextContinuationToken>{names[s.page - 1]}</NextContinuationToken>' if more else ''}</L>".encode())
        if key not in s.files:
            return self.answer(404)
        self.answer(200, s.files[key] if self.command == "GET" else b"", **({"Content_Length": "0", "Content-Length": str(len(s.files[key]))} if self.command == "HEAD" else {}))
    do_GET = do_PUT = do_POST = do_HEAD = do_DELETE = _do


class Offsite(unittest.TestCase):
    def setUp(self):
        self.svc, self.tmp = Store(), tempfile.mkdtemp(prefix="ucp-offsite-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.svc.server_close)
        self.addCleanup(self.svc.shutdown)
        self.values = {"endpoint": self.svc.url, "region": "eu-1", "bucket": "copies", "folder": "ucp prod".replace(" ", "-"), "access_key": "ak", "secret_key": SECRET}

    def storage(self, **kw):
        v = self.values
        return ucp_s3.S3BackupStorage(v["endpoint"], v["region"], v["bucket"], v["access_key"], v["secret_key"], v["folder"], allow_loopback=True, retry_wait=0.01, **kw)

    def file(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_signatures_match_the_published_examples(self):
        """From Amazon's documentation of Signature Version 4 for S3."""
        empty = hashlib.sha256(b"").hexdigest()
        base = {"host": "examplebucket.s3.amazonaws.com", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"}
        for path, q, more, want in (("/test.txt", {}, {"range": "bytes=0-9"}, "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
                                    ("/", {"max-keys": "2", "prefix": "J"}, {}, "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")):
            text, _, _ = ucp_s3.canonical_request("GET", path, q, {**base, **more}, empty)
            self.assertEqual(ucp_s3.signature(SECRET, "20130524T000000Z", "us-east-1", "s3", text)[1], want)

    def test_files_of_all_sizes(self):
        s = self.storage(part_size=1000)
        for name, n in (("a/empty", 0), ("a/small.enc", 1000), ("a/large.enc", 3500)):
            data = os.urandom(n)
            s.put(name, self.file("x", data))
            s.get(name, os.path.join(self.tmp, "back"))
            with open(os.path.join(self.tmp, "back"), "rb") as f:
                self.assertEqual(f.read(), data)
        self.assertEqual(s.names("a/"), ["a/empty", "a/large.enc", "a/small.enc"])
        self.svc.page = 2
        self.assertEqual(len(s.names()), 3)                                                     # over several pages
        self.assertIsNone(s.size("a/none"))
        self.assertTrue(all(k.startswith("ucp-prod/") for k in self.svc.files))

    def test_trouble(self):
        s, p = self.storage(part_size=1000), self.file("x", b"y" * 2500)
        self.svc.fail = [503, 500]
        s.put("a", p)                                                                          # tried again
        self.svc.fail = [None, None, 403]
        with self.assertRaises(Unavailable):
            s.put("b", p)
        self.assertEqual(self.svc.parts, {})                                                   # nothing half-stored is left to be charged for
        self.assertNotIn("ucp-prod/b", self.svc.files)
        for bad in ("../x", "/x", "a b"):
            with self.assertRaises(Invalid):
                s.put(bad, p)
        self.values["secret_key"] = "wrong"
        with self.assertRaises(Unavailable) as e:
            self.storage().put("c", p)
        self.assertIn("SignatureDoesNotMatch", str(e.exception))
        for bad in ("http://storage.example", "https://h/path", "s3.example"):
            with self.assertRaises(Invalid):
                ucp_s3.S3BackupStorage(bad, "r", "bucket", "a", "b")

    def test_backup_copy_and_restore(self):
        data, key = os.path.join(self.tmp, "data"), "ab" * 32
        env = {"UCP_DEV_LOOPBACK_TARGETS": "1", "UCP_BACKUP_KEY": key, "UCP_MASTER_KEY": "cd" * 32, "UCP_PLATFORM_KEY": "pk", "UCP_PROFILE": "sqlite", "UCP_DATA_DIR": data}
        with mock.patch.dict(os.environ, env):
            c = Container(profile="sqlite", data_dir=data, platform_key="pk")
            api = Api(c)
            Client(api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
                {"email": "a@acme.test", "display_name": "A"}, {"email": "b@acme.test", "display_name": "B"}]}, platform="pk", expect=201)

            def op(method, path, body=None):
                s, out = api.handle(method, path, {"X-Platform-Key": "pk", "X-Operator": "sam"}, json.dumps(body).encode() if body is not None else b"")
                self.assertEqual(s, 200, out)
                return out
            doc = op("POST", "/v1/platform/integrations", {"kind": "BACKUP", "name": "Copies", "values": self.values})
            self.assertNotIn(SECRET, json.dumps(op("GET", "/v1/platform/console")))
            self.assertTrue(op("POST", f"/v1/platform/integrations/{doc['uid']}/test", {})["ok"])
            op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
            root = os.path.join(self.tmp, "backups")
            os.makedirs(os.path.join(root, "notes"))                                            # not ours: never touched

            def run(*args, ok=True, **more):
                r = subprocess.run([sys.executable, BACKUP, *args], env={**os.environ, **more}, capture_output=True, text=True)
                self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr)
                return r.stdout + r.stderr
            names = [f"2026010{i}T000000Z" for i in (1, 2, 3)]
            for n in names:
                run("create", "--profile", "sqlite", "--data", data, "--out", os.path.join(root, n), "--report", "--keep", "2")
            self.assertEqual(sorted(os.listdir(root)), [*names[1:], "notes"])
            self.assertEqual(offsite.available(self.storage()), names)                          # the copies stay
            self.assertIn("drill passed", run("drill", "--offsite", "--report"))
            st = op("GET", "/v1/platform/console")["backups"]
            self.assertEqual((st["backup"]["ok"], st["backup"]["offsite"], st["drill"]["ok"]), (True, True, True))

            # a disaster: the server and its database are gone
            del self.svc.files[f"ucp-prod/{names[2]}/manifest.json"]                            # the last upload was interrupted
            env_only = {f"UCP_OFFSITE_{k.upper()}": v for k, v in self.values.items()}
            out = os.path.join(self.tmp, "fetched")
            self.assertIn(names[1], run("fetch", "--out", out, UCP_DATA_DIR="/nonexistent", UCP_PROFILE="production", **env_only))
            restored = os.path.join(self.tmp, "restored")
            run("restore", "--in", out, "--data", restored)
            self.assertTrue(backup.check("sqlite", data_dir=restored)["ok"])

            # changed at the provider
            k = next(k for k in self.svc.files if k.startswith(f"ucp-prod/{names[1]}/") and k.endswith(".enc"))
            self.svc.files[k] = self.svc.files[k][:-1] + b"\x00"
            self.assertIn("backup error", run("drill", "--offsite", "--report", ok=False))

            # the storage refuses: the operator learns of it, and when the last good one was
            self.svc.fail = [403] * 9
            run("create", "--profile", "sqlite", "--data", data, "--out", os.path.join(root, "20260104T000000Z"), "--report", ok=False)
            st = op("GET", "/v1/platform/console")["backups"]["backup"]
            self.assertFalse(st["ok"])
            self.assertIn("403", st["problem"])
            self.assertGreater(st["last"], st["last_good"])

    def test_an_unfinished_folder_is_not_uploaded(self):
        os.makedirs(os.path.join(self.tmp, "half"))
        with self.assertRaises(archive.BackupError):
            offsite.upload(self.storage(), os.path.join(self.tmp, "half"))


if __name__ == "__main__":
    unittest.main()
