"""Off-site copies of backups in any storage that speaks the S3 protocol (AWS, Cloudflare R2, Backblaze B2, Google Cloud Storage
with HMAC keys, MinIO, ...). Standard library only: requests are signed with AWS Signature Version 4 over TLS.

Only what a backup needs: put a file (in parts when it is large), read one back, its size, and list names. There is no delete:
the access key does not need that right, so whoever breaks into the server cannot destroy the copies. Old copies are removed
by a lifecycle rule at the provider."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import http.client
import os
import re
import ssl
import time
import urllib.parse

from ucp_contracts import BackupStorage, Invalid, Unavailable

PART = 32 << 20
EMPTY = hashlib.sha256(b"").hexdigest()
NAME = re.compile(r"^[A-Za-z0-9._/-]{1,512}$")


def signature(secret: str, stamp: str, region: str, service: str, canonical: str) -> tuple[str, str]:
    """(credential scope, signature) of a canonical request."""
    scope = f"{stamp[:8]}/{region}/{service}/aws4_request"
    key = ("AWS4" + secret).encode()
    for part in scope.split("/"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    text = "\n".join(("AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    return scope, hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


def canonical_request(method: str, path: str, query: dict, headers: dict, payload: str) -> tuple[str, str, str]:
    """(canonical request, signed header names, query string)"""
    q = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}" for k, v in sorted(query.items()))
    low = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    names = ";".join(sorted(low))
    return "\n".join((method, path, q, *(f"{k}:{low[k]}" for k in sorted(low)), "", names, payload)), names, q


class S3BackupStorage(BackupStorage):
    def __init__(self, endpoint: str, region: str, bucket: str, access_key: str, secret_key: str, folder: str = "", allow_loopback: bool = False,
                 part_size: int = PART, retry_wait: float = 1.0):
        u = urllib.parse.urlsplit(endpoint)
        self.tls = u.scheme == "https"
        if not u.hostname or u.path.strip("/") or u.query or not (self.tls or (allow_loopback and u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost"))):
            raise Invalid("the storage address must look like https://s3.eu-central-1.amazonaws.com, without a path")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{1,62}", bucket or ""):
            raise Invalid("the bucket name is not valid")
        folder = (folder or "").strip("/")
        if folder and not NAME.match(folder):
            raise Invalid("the folder may contain letters, digits and . _ - /")
        if not region or not access_key or not secret_key:
            raise Invalid("region, access key and secret key are needed")
        self.host, self.netloc, self.port = u.hostname, u.netloc, u.port
        self.region, self.bucket, self.access_key, self.secret_key = region, bucket, access_key, secret_key
        self.prefix, self.part_size, self.retry_wait = f"{folder}/" if folder else "", part_size, retry_wait

    def _once(self, method, path, query, body, headers, sink):
        payload = hashlib.sha256(body).hexdigest() if body else EMPTY
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        signed = {"host": self.netloc, "x-amz-content-sha256": payload, "x-amz-date": stamp, **headers}
        canonical, names, q = canonical_request(method, path, query, signed, payload)
        scope, sig = signature(self.secret_key, stamp, self.region, "s3", canonical)
        signed["Authorization"] = f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, SignedHeaders={names}, Signature={sig}"
        c = (http.client.HTTPSConnection(self.host, self.port, timeout=60, context=ssl.create_default_context()) if self.tls
             else http.client.HTTPConnection(self.host, self.port, timeout=60))
        try:
            c.request(method, path + (f"?{q}" if q else ""), body=body or None, headers=signed)
            r = c.getresponse()
            if sink is not None and r.status == 200:
                want, got = r.headers.get("Content-Length"), 0
                while chunk := r.read(1 << 20):
                    sink.write(chunk)
                    got += len(chunk)
                if want is not None and int(want) != got:
                    raise OSError("the answer ended early")
                return r.status, r.headers, b""
            return r.status, r.headers, r.read(4 << 20)
        finally:
            c.close()

    def _call(self, method, name="", query=None, body=b"", headers=None, sink=None, ok=(200,)):
        path = urllib.parse.quote(f"/{self.bucket}/{self.prefix}{name}" if name else f"/{self.bucket}", safe="/-_.~")
        for attempt in range(4):
            if attempt:
                time.sleep(self.retry_wait * 2 ** (attempt - 1))
                if sink is not None:
                    sink.seek(0)
                    sink.truncate()
            try:
                status, h, data = self._once(method, path, query or {}, body, headers or {}, sink)
            except (OSError, http.client.HTTPException) as e:
                why = f"{self.host} is unreachable: {e}"
                continue
            if status in ok:
                return status, h, data
            code = re.search(rb"<Code>([A-Za-z0-9]{1,60})</Code>", data)
            why = f"{self.host} refused {method} ({status}{' ' + code.group(1).decode() if code else ''})"
            if status < 500 and status != 429:
                break
        raise Unavailable(why)

    @staticmethod
    def _name(name: str) -> str:
        if not NAME.match(name) or ".." in name or name.startswith("/"):
            raise Invalid("invalid name")
        return name

    def put(self, name: str, path: str) -> None:
        self._name(name)
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size <= self.part_size:
                self._call("PUT", name, body=f.read())
            else:
                _, _, xml = self._call("POST", name, {"uploads": ""})
                m = re.search(rb"<UploadId>([^<]+)</UploadId>", xml)
                if not m:
                    raise Unavailable(f"{self.host} did not start the upload")
                upload, tags, n = html.unescape(m.group(1).decode()), [], 0
                try:
                    while part := f.read(max(self.part_size, size // 9000 + 1)):              # at most 10,000 parts
                        n += 1
                        tags.append(self._call("PUT", name, {"partNumber": n, "uploadId": upload}, body=part)[1].get("ETag", ""))
                    done = "<CompleteMultipartUpload>" + "".join(f"<Part><PartNumber>{i}</PartNumber><ETag>{html.escape(t, quote=False)}</ETag></Part>" for i, t in enumerate(tags, 1)) + "</CompleteMultipartUpload>"
                    _, _, answer = self._call("POST", name, {"uploadId": upload}, body=done.encode())
                    if b"<Error>" in answer:                                                  # this call can fail with status 200
                        raise Unavailable(f"{self.host} could not finish the upload")
                except Unavailable:
                    try:
                        self._call("DELETE", name, {"uploadId": upload}, ok=(204, 200, 404))      # the parts, not a stored file
                    except Unavailable:
                        pass
                    raise
        if self.size(name) != size:
            raise Unavailable(f"{self.host} stored {name} incompletely")

    def get(self, name: str, path: str) -> None:
        with open(path, "wb") as f:
            self._call("GET", self._name(name), sink=f)

    def size(self, name: str) -> int | None:
        status, h, _ = self._call("HEAD", self._name(name), ok=(200, 404))
        return int(h.get("Content-Length", "-1")) if status == 200 else None

    def names(self, prefix: str = "") -> list[str]:
        out, token = [], None
        while True:
            q = {"list-type": "2", "prefix": self.prefix + prefix, **({"continuation-token": token} if token else {})}
            text = self._call("GET", query=q)[2].decode("utf-8", "replace")
            out += [html.unescape(k)[len(self.prefix):] for k in re.findall(r"<Key>([^<]*)</Key>", text)]
            more = re.search(r"<NextContinuationToken>([^<]+)</NextContinuationToken>", text)
            if not more or "<IsTruncated>true</IsTruncated>" not in text:
                return sorted(out)
            token = html.unescape(more.group(1))
