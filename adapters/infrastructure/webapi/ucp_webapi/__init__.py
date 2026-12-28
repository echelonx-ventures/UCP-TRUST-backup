"""HTTPS calls to services an operator configured (payment providers). Standard library only.

TLS certificates are always verified, redirects are never followed (they could carry credentials to another host), and
answers are bounded. Plain http is accepted for the loopback interface only, with an explicit development flag."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from ucp_contracts import Invalid, Unavailable

MAX_ANSWER = 1 << 20


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class HttpsCaller:
    def __init__(self, allow_loopback: bool = False, timeout: float = 15.0, text_limit: int = 300):
        self.allow_loopback, self.timeout, self.text_limit = allow_loopback, timeout, text_limit
        self._open = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context())).open

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, object]:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" and not (self.allow_loopback and u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
            raise Invalid("the provider's address must start with https://")
        if any(c in f"{k}{v}" for k, v in headers.items() for c in "\r\n"):
            raise Invalid("a header value contains a line break")
        req = urllib.request.Request(url, data=body, method=method, headers={"Accept": "application/json", "User-Agent": "ucp-trust", **headers})
        try:
            with self._open(req, timeout=self.timeout) as r:
                status, raw = r.status, r.read(MAX_ANSWER + 1)
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read(MAX_ANSWER + 1)
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Unavailable(f"{u.hostname} is unreachable: {getattr(e, 'reason', e)}") from None
        if len(raw) > MAX_ANSWER:
            raise Invalid(f"{u.hostname} sent too long an answer")
        try:
            return status, json.loads(raw) if raw else {}
        except ValueError:
            return status, {"text": raw[:self.text_limit].decode("utf-8", "replace")}
