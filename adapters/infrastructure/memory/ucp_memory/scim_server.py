"""Reference SCIM 2.0 service provider (RFC 7643 / RFC 7644 subset) that stands in for a downstream application.

Runs over real HTTP so the SCIM client adapter is tested on the wire. Supported: bearer-token authentication;
/ServiceProviderConfig; Users and Groups with POST, GET (by id, or a list with `filter` on `userName`, `externalId`
or `displayName` using `eq`, plus `startIndex`/`count` paging), PUT, PATCH (add, replace, remove; simple paths,
`name.givenName`-style sub-attributes, and `members[value eq "id"]` removal) and DELETE; versioned ETags with
If-Match (412 on a stale version); userName uniqueness (409, scimType uniqueness). Fault injection (`fail_next`)
simulates outages and rate limiting.
"""
from __future__ import annotations

import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
FILTER = re.compile(r'^\s*(userName|externalId|displayName)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$', re.I)
MEMBER_PATH = re.compile(r'^members\[value eq "([^"]+)"\]$')


class ScimError(Exception):
    def __init__(self, status, detail, scim_type=None):
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type


class ReferenceScimServer:
    def __init__(self, token: str, host: str = "127.0.0.1", port: int = 0):
        self.token = token
        self.users: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}
        self.requests: list[tuple[str, str]] = []
        self._faults: list[int] = []
        self._lock = threading.RLock()
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                status, out, headers = server.handle(self.command, self.path, dict(self.headers), body)
                data = json.dumps(out).encode() if out is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/scim+json")
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _go

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.base_url = f"http://{host}:{self.httpd.server_address[1]}/scim/v2"

    def start(self) -> "ReferenceScimServer":
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def fail_next(self, n: int, status: int = 503) -> None:
        with self._lock:
            self._faults.extend([status] * n)

    # ---- request handling -----------------------------------------------------------------------------------------
    def handle(self, method, path, headers, body):
        headers = {k.lower(): v for k, v in headers.items()}
        with self._lock:
            self.requests.append((method, path))
            if self._faults:
                st = self._faults.pop(0)
                return st, _err(st, "injected fault"), ({"Retry-After": "1"} if st == 429 else {})
            if headers.get("authorization") != f"Bearer {self.token}":
                return 401, _err(401, "invalid token"), {"WWW-Authenticate": "Bearer"}
            u = urlparse(path)
            parts = [p for p in u.path.split("/") if p][2:]           # strip scim/v2
            try:
                doc = json.loads(body) if body else {}
                return self._route(method, parts, parse_qs(u.query), headers, doc)
            except ScimError as e:
                return e.status, _err(e.status, e.detail, e.scim_type), {}
            except (ValueError, KeyError, TypeError) as e:
                return 400, _err(400, f"invalid request: {e}", "invalidSyntax"), {}

    def _route(self, method, parts, q, headers, doc):
        if parts == ["ServiceProviderConfig"]:
            return 200, {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"], "patch": {"supported": True},
                         "filter": {"supported": True, "maxResults": 200}, "etag": {"supported": True}, "bulk": {"supported": False},
                         "changePassword": {"supported": False}, "sort": {"supported": False}}, {}
        if not parts or parts[0] not in ("Users", "Groups"):
            raise ScimError(404, "unknown endpoint")
        store, kind = (self.users, "User") if parts[0] == "Users" else (self.groups, "Group")
        if len(parts) == 1:
            if method == "POST":
                return self._create(store, kind, doc)
            if method == "GET":
                return 200, self._list(store, q), {}
            raise ScimError(405, "method not allowed")
        rid = parts[1]
        if rid not in store:
            raise ScimError(404, f"{kind} {rid} not found")
        cur = store[rid]
        if method == "GET":
            return 200, cur, {"ETag": cur["meta"]["version"]}
        if method in ("PUT", "PATCH", "DELETE"):
            want = headers.get("if-match")
            if want and want != "*" and want != cur["meta"]["version"]:
                raise ScimError(412, "version mismatch")
        if method == "DELETE":
            del store[rid]
            if kind == "User":
                for g in self.groups.values():
                    g["members"] = [m for m in g.get("members", []) if m["value"] != rid]
            return 204, None, {}
        if method == "PUT":
            new = {k: v for k, v in doc.items() if k not in ("id", "meta")}
            self._check_unique(store, kind, new, rid)
            new.update(id=rid, meta=cur["meta"])
            store[rid] = new
        elif method == "PATCH":
            if PATCH not in doc.get("schemas", []):
                raise ScimError(400, "PatchOp schema required", "invalidSyntax")
            for op in doc["Operations"]:
                self._apply(cur, kind, op)
            self._check_unique(store, kind, cur, rid)
        else:
            raise ScimError(405, "method not allowed")
        _bump(store[rid])
        return 200, store[rid], {"ETag": store[rid]["meta"]["version"]}

    def _check_unique(self, store, kind, doc, rid=None):
        key = "userName" if kind == "User" else "displayName"
        if not doc.get(key):
            raise ScimError(400, f"{key} is required", "invalidValue")
        for other in store.values():
            if other["id"] != rid and str(other.get(key, "")).casefold() == str(doc[key]).casefold():
                raise ScimError(409, f"{key} already exists", "uniqueness")

    def _create(self, store, kind, doc):
        schema = USER if kind == "User" else GROUP
        if schema not in doc.get("schemas", []):
            raise ScimError(400, f"{schema} schema required", "invalidSyntax")
        self._check_unique(store, kind, doc)
        rid = str(uuid.uuid4())
        new = {k: v for k, v in doc.items() if k not in ("id", "meta")}
        new.update(id=rid, meta={"resourceType": kind, "location": f"{self.base_url}/{kind}s/{rid}", "version": ""})
        if kind == "User":
            new.setdefault("active", True)
        else:
            new.setdefault("members", [])
        _bump(new, first=True)
        store[rid] = new
        return 201, new, {"ETag": new["meta"]["version"], "Location": new["meta"]["location"]}

    def _list(self, store, q):
        items = list(store.values())
        if "filter" in q:
            m = FILTER.match(q["filter"][0])
            if not m:
                raise ScimError(400, "unsupported filter", "invalidFilter")
            attr, val = m.group(1), m.group(2).replace('\\"', '"')
            key = {"username": "userName", "externalid": "externalId", "displayname": "displayName"}[attr.lower()]
            items = [i for i in items if str(i.get(key, "")).casefold() == val.casefold()] if key != "externalId" else \
                [i for i in items if i.get("externalId") == val]
        start = max(1, int(q.get("startIndex", ["1"])[0]))
        count = min(200, max(0, int(q.get("count", ["100"])[0])))
        page = items[start - 1:start - 1 + count]
        return {"schemas": [LIST], "totalResults": len(items), "startIndex": start, "itemsPerPage": len(page), "Resources": page}

    def _apply(self, cur, kind, op):
        kind_op = op["op"].lower()
        path, value = op.get("path"), op.get("value")
        if kind_op not in ("add", "replace", "remove"):
            raise ScimError(400, "op must be add, replace or remove", "invalidSyntax")
        if path is None:
            if kind_op == "remove" or not isinstance(value, dict):
                raise ScimError(400, "a path is required", "noTarget")
            for k, v in value.items():
                _set(cur, k, v)
            return
        m = MEMBER_PATH.match(path)
        if kind == "Group" and m and kind_op == "remove":
            cur["members"] = [x for x in cur["members"] if x["value"] != m.group(1)]
            return
        if kind == "Group" and path == "members":
            if kind_op == "remove" and value is None:
                cur["members"] = []
                return
            ids = [v["value"] for v in value]
            for i in ids:
                if i not in self.users:
                    raise ScimError(400, f"unknown member {i}", "invalidValue")
            if kind_op == "remove":
                cur["members"] = [x for x in cur["members"] if x["value"] not in ids]
            elif kind_op == "replace":
                cur["members"] = [{"value": i} for i in ids]
            else:
                have = {x["value"] for x in cur["members"]}
                cur["members"] += [{"value": i} for i in ids if i not in have]
            return
        if kind_op == "remove":
            _del(cur, path)
        else:
            _set(cur, path, value)


def _set(doc, path, value):
    if path.startswith(ENTERPRISE + ":"):
        doc.setdefault(ENTERPRISE, {})[path[len(ENTERPRISE) + 1:]] = value
        return
    if "." in path:
        a, b = path.split(".", 1)
        doc.setdefault(a, {})[b] = value
    else:
        doc[path] = value


def _del(doc, path):
    if path.startswith(ENTERPRISE + ":"):
        doc.get(ENTERPRISE, {}).pop(path[len(ENTERPRISE) + 1:], None)
    elif "." in path:
        a, b = path.split(".", 1)
        doc.get(a, {}).pop(b, None)
    else:
        doc.pop(path, None)


def _bump(doc, first=False):
    n = 1 if first else int(doc["meta"]["version"][3:-1]) + 1
    doc["meta"]["version"] = f'W/"{n}"'


def _err(status, detail, scim_type=None):
    out = {"schemas": [ERROR], "status": str(status), "detail": detail}
    if scim_type:
        out["scimType"] = scim_type
    return out
