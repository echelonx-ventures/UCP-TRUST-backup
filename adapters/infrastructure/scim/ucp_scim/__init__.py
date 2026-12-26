"""SCIM 2.0 client (RFC 7643 / RFC 7644) implementing the ProvisioningConnector contract, standard library only.

Neutral account attributes map to the SCIM core User schema and the enterprise extension (employeeNumber,
department). Updates are PATCH operations on just the changed attributes, sent with If-Match when the caller has
an ETag. HTTP statuses become contract errors: 404 NotFound, 409/412 Conflict, 400 Invalid, 401/403 Permission,
429/5xx and network failures Unavailable (retry later). Plain HTTP is refused unless the target is the loopback
interface and `allow_insecure_loopback` is set (tests and local development).
"""
from __future__ import annotations

import ipaddress
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from ucp_contracts import Conflict, Invalid, NotFound, Permission, ProvisioningConnector, Unavailable

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
PATHS = {"user_name": "userName", "display_name": "displayName", "given_name": "name.givenName", "family_name": "name.familyName",
         "title": "title", "active": "active", "employee_number": f"{ENTERPRISE}:employeeNumber", "department": f"{ENTERPRISE}:department"}
MAX_PAGES = 500


def to_scim(a: dict) -> dict:
    doc = {"schemas": [USER], "externalId": a["external_id"], "userName": a["user_name"], "active": bool(a.get("active", True))}
    if a.get("display_name"):
        doc["displayName"] = a["display_name"]
    name = {k2: a[k] for k, k2 in (("given_name", "givenName"), ("family_name", "familyName")) if a.get(k)}
    if name:
        doc["name"] = name
    if a.get("email"):
        doc["emails"] = [{"value": a["email"], "type": "work", "primary": True}]
    if a.get("title"):
        doc["title"] = a["title"]
    ext = {k2: a[k] for k, k2 in (("employee_number", "employeeNumber"), ("department", "department")) if a.get(k)}
    if ext:
        doc["schemas"].append(ENTERPRISE)
        doc[ENTERPRISE] = ext
    return doc


def from_scim(d: dict) -> dict:
    ext = d.get(ENTERPRISE, {})
    email = next((e["value"] for e in d.get("emails", []) if e.get("primary")), None) or next((e["value"] for e in d.get("emails", [])), None)
    out = {"id": d["id"], "etag": d.get("meta", {}).get("version"), "external_id": d.get("externalId"), "user_name": d.get("userName"),
           "display_name": d.get("displayName"), "given_name": d.get("name", {}).get("givenName"),
           "family_name": d.get("name", {}).get("familyName"), "email": email, "title": d.get("title"),
           "employee_number": ext.get("employeeNumber"), "department": ext.get("department"), "active": d.get("active", True)}
    return out


class ScimConnector(ProvisioningConnector):
    def __init__(self, base_url: str, token: str, timeout: float = 10.0, allow_insecure_loopback: bool = False,
                 tls_context: ssl.SSLContext | None = None):
        u = urllib.parse.urlparse(base_url)
        if u.scheme != "https":
            loopback = False
            try:
                loopback = u.hostname == "localhost" or ipaddress.ip_address(u.hostname or "").is_loopback
            except ValueError:
                pass
            if not (u.scheme == "http" and loopback and allow_insecure_loopback):
                raise Invalid("SCIM targets must use https")
        self.base, self.token, self.timeout = base_url.rstrip("/"), token, timeout
        self.tls = tls_context or ssl.create_default_context()

    def _req(self, method: str, path: str, body: dict | None = None, etag: str | None = None) -> tuple[int, dict | None, dict]:
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/scim+json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/scim+json"
        if etag:
            headers["If-Match"] = etag
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.tls if self.base.startswith("https") else None) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None), dict(r.headers)
        except urllib.error.HTTPError as e:
            raw = e.read()
            e.close()
            try:
                detail = json.loads(raw).get("detail", "") if raw else ""
            except ValueError:
                detail = raw[:200].decode(errors="replace")
            msg = f"SCIM {method} {path}: {e.code} {detail}"
            if e.code == 404:
                raise NotFound(msg) from None
            if e.code in (409, 412):
                raise Conflict(msg) from None
            if e.code in (401, 403):
                raise Permission(msg) from None
            if e.code == 429 or e.code >= 500:
                raise Unavailable(msg) from None
            raise Invalid(msg) from None
        except (urllib.error.URLError, OSError) as e:
            raise Unavailable(f"SCIM {method} {path}: {e}") from None

    def create_account(self, ctx, account):
        _, d, _ = self._req("POST", "/Users", to_scim(account))
        return from_scim(d)

    def get_account(self, ctx, remote_id):
        _, d, _ = self._req("GET", f"/Users/{urllib.parse.quote(remote_id)}")
        return from_scim(d)

    def find_account(self, ctx, external_id):
        f = urllib.parse.quote('externalId eq "' + external_id.replace('"', '\\"') + '"')
        _, d, _ = self._req("GET", f"/Users?filter={f}")
        res = d.get("Resources", [])
        return from_scim(res[0]) if res else None

    def update_account(self, ctx, remote_id, changes, etag=None):
        ops = []
        for k, v in changes.items():
            if k == "email":
                ops.append({"op": "replace", "path": "emails", "value": [{"value": v, "type": "work", "primary": True}]} if v else
                           {"op": "remove", "path": "emails"})
            elif k in PATHS:
                ops.append({"op": "remove", "path": PATHS[k]} if v is None else {"op": "replace", "path": PATHS[k], "value": v})
            else:
                raise Invalid(f"unsupported attribute {k}")
        _, d, _ = self._req("PATCH", f"/Users/{urllib.parse.quote(remote_id)}", {"schemas": [PATCH], "Operations": ops}, etag)
        return from_scim(d)

    def delete_account(self, ctx, remote_id):
        self._req("DELETE", f"/Users/{urllib.parse.quote(remote_id)}")

    def list_accounts(self, ctx):
        out, start = [], 1
        for _ in range(MAX_PAGES):
            _, d, _ = self._req("GET", f"/Users?startIndex={start}&count=100")
            res = d.get("Resources", [])
            out += [from_scim(r) for r in res]
            start += len(res)
            if not res or start > d.get("totalResults", 0):
                return out
        raise Unavailable("too many pages")

    def ensure_group(self, ctx, name):
        f = urllib.parse.quote('displayName eq "' + name.replace('"', '\\"') + '"')
        _, d, _ = self._req("GET", f"/Groups?filter={f}")
        if d.get("Resources"):
            return d["Resources"][0]["id"]
        _, g, _ = self._req("POST", "/Groups", {"schemas": [GROUP], "displayName": name, "members": []})
        return g["id"]

    def set_membership(self, ctx, group_id, remote_id, member):
        op = {"op": "add", "path": "members", "value": [{"value": remote_id}]} if member else \
            {"op": "remove", "path": f'members[value eq "{remote_id}"]'}
        self._req("PATCH", f"/Groups/{urllib.parse.quote(group_id)}", {"schemas": [PATCH], "Operations": [op]})

    def group_members(self, ctx, group_id):
        _, g, _ = self._req("GET", f"/Groups/{urllib.parse.quote(group_id)}")
        return [m["value"] for m in g.get("members", [])]
