"""Runs a payment provider from its description, which is data an operator can edit; there is no code per provider.

A description has: `base_url`, `headers`, `auth`, `encoding` (json | form), the `requests` test, checkout, fetch and optionally
quantity, cancel and portal, how to read a `subscription`, what each provider status means (`statuses`), and how `webhook`
messages are signed and which subscription they are about.

Templates: "{name}" inserts a value (a string that is only "{name}" keeps the value's type). {"$each": "items", "do": …} repeats
for a list, {"$if": "name", "value": …} is left out when the value is empty.
Paths: "a.b.0.c", and "list[price.id={seat_price}].id" for the first element whose field has that value."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import re
from urllib.parse import quote, urlencode, urlsplit

from ..core.errors import InvalidRequest

VAR = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
STATES = ("ACTIVE", "PAST_DUE", "PENDING", "ENDED")
REQUIRED = ("test", "checkout", "fetch")
OPTIONAL = ("quantity", "cancel", "portal")
SAMPLE_ITEM = {"price_ref": "price", "quantity": 1, "per_user": True, "label": "x"}
VARIABLES = {"tenant": "t", "company": "c", "email": "e@example.com", "plan": "p", "people": 1, "quantity": 1, "success_url": "https://x", "cancel_url": "https://x",
             "items": [SAMPLE_ITEM], "first_price": "price", "seat_price": "price", "trial_days": 0, "trial_end": 0, "subscription_id": "s", "customer_id": "c",
             "item_id": "i"}


def render(t, v: dict, quoted: bool = False):
    if isinstance(t, str):
        m = VAR.fullmatch(t)
        if m and not quoted:
            return _value(m.group(1), v)
        return VAR.sub(lambda m: _segment(m.group(1), v) if quoted else str(_value(m.group(1), v)), t)
    if isinstance(t, list):
        return [render(x, v, quoted) for x in t]
    if isinstance(t, dict):
        if "$each" in t:
            return [render(t["do"], {**v, **item}, quoted) for item in _value(t["$each"], v)]
        out = {}
        for k, x in t.items():
            if isinstance(x, dict) and "$if" in x:
                if not _value(x["$if"], v):
                    continue
                x = x["value"]
            out[k] = render(x, v, quoted)
        return out
    return t


def _segment(name: str, v: dict) -> str:
    x = _value(name, v)
    if x in (None, ""):
        raise InvalidRequest(f"the payment provider has not told us {{{name}}} yet")
    return quote(str(x), safe="")


def _value(name: str, v: dict):
    if name not in v:
        raise InvalidRequest(f"the provider description uses {{{name}}}, which has no value")
    return v[name]


def find(doc, path: str, v: dict | None = None):
    """None when anything on the way is missing or has another shape."""
    for seg in re.findall(r"[^.\[\]]+|\[[^\]]*\]", render(path, v or {}) if v else path):
        if seg.startswith("["):
            key, _, want = seg[1:-1].partition("=")
            doc = next((x for x in doc if str(find(x, key)) == want), None) if isinstance(doc, list) else None
        elif isinstance(doc, list) and seg.isdigit():
            doc = doc[int(seg)] if int(seg) < len(doc) else None
        else:
            doc = doc.get(seg) if isinstance(doc, dict) else None
        if doc is None:
            return None
    return doc


def form(doc, prefix: str = "") -> list[tuple[str, str]]:
    if isinstance(doc, (dict, list)):
        out = []
        for k, x in (doc.items() if isinstance(doc, dict) else enumerate(doc)):
            out += form(x, f"{prefix}[{k}]" if prefix else str(k))
        return out
    return [] if doc is None else [(prefix, str(doc).lower() if isinstance(doc, bool) else str(doc))]


def when(x) -> int | None:
    """Unix seconds or ISO 8601 → nanoseconds."""
    if isinstance(x, bool) or x in (None, ""):
        return None
    try:
        if isinstance(x, (int, float)) or str(x).isdigit():
            return int(x) * 1_000_000_000
        d = dt.datetime.fromisoformat(re.sub(r"\.(\d{6})\d+", r".\1", str(x)).replace("Z", "+00:00"))
        return int((d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()) * 1_000_000_000
    except (ValueError, OverflowError):
        return None


class Provider:
    def __init__(self, definition: dict, values: dict, call):
        self.d, self.values, self._call = definition, values, call

    def request(self, name: str, v: dict | None = None) -> tuple[int, object]:
        r, v = self.d["requests"][name], {**self.values, **(v or {})}
        headers = render({**self.d.get("headers", {}), **r.get("headers", {})}, v)
        auth = self.d.get("auth") or {}
        if auth.get("type") == "basic":
            pair = f"{render(auth['username'], v)}:{render(auth.get('password', ''), v)}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        elif auth.get("type") == "bearer":
            headers["Authorization"] = f"Bearer {render(auth['token'], v)}"
        body = None
        if r.get("body") is not None:
            doc = render(r["body"], v)
            if (r.get("encoding") or self.d.get("encoding", "json")) == "form":
                headers["Content-Type"], body = "application/x-www-form-urlencoded", urlencode(form(doc)).encode()
            else:
                headers["Content-Type"], body = "application/json", json.dumps(doc).encode()
        return self._call(r["method"], render(self.d["base_url"], v).rstrip("/") + render(r["path"], v, quoted=True), {k: str(x) for k, x in headers.items()}, body)

    def subscription(self, answer, v: dict | None = None) -> dict:
        """The provider's answer in our terms. An unknown status is reported, never guessed."""
        m, v = self.d["subscription"], {**self.values, "seat_price": "", **(v or {})}
        got = {k: find(answer, m[k], v) if m.get(k) else None for k in ("id", "status", "customer_id", "item_id", "period_end", "tenant", "plan")}
        got["period_end"] = when(got["period_end"])
        got["state"] = self.d["statuses"].get(str(got["status"]))
        return got

    # ---- webhooks --------------------------------------------------------------------------------------------------------
    def authentic(self, headers: dict, body: bytes, now_s: int) -> bool:
        s = self.d["webhook"]["signature"]
        raw = headers.get(s["header"].lower(), "")
        stamp, given = "", [raw.strip()]
        if s.get("format") == "pairs":
            pairs = [tuple(x.strip() for x in p.split("=", 1)) for p in raw.split(s.get("separator", ",")) if "=" in p]
            stamp, given = next((x for k, x in pairs if k == s["timestamp"]), ""), [x for k, x in pairs if k == s["signature"]]
            if not stamp.isdigit() or abs(now_s - int(stamp)) > int(s.get("tolerance_s", 300)):
                return False
        secret = render(s["secret"], self.values)
        if not secret:
            return False
        head, _, tail = s.get("payload", "{body}").partition("{body}")
        message = head.replace("{timestamp}", stamp).encode() + body + tail.replace("{timestamp}", stamp).encode()
        mac = hmac.new(secret.encode(), message, getattr(hashlib, s.get("algorithm", "sha256"))).digest()
        want = base64.b64encode(mac).decode() if s.get("encoding") == "base64" else mac.hex()
        return any(hmac.compare_digest(want.encode(), g.encode()) for g in given)

    def about(self, event) -> str | None:
        """The subscription a message is about, or None for messages that do not matter here."""
        w = self.d["webhook"]
        kind = str(find(event, w["event_type"]) or "")
        for pattern, path in w["events"].items():
            if kind == pattern or (pattern.endswith("*") and kind.startswith(pattern[:-1])):
                got = find(event, path)
                return str(got) if got else None
        return None


def hosts(definition: dict, values: dict) -> list[str]:
    return [urlsplit(render(str(definition.get("base_url", "")), {**{f["name"]: "" for f in definition.get("fields", [])}, **values})).netloc.lower()]


def _need(ok, why: str) -> None:
    if not ok:
        raise InvalidRequest(f"provider description: {why}")


def check_fields(d) -> None:
    _need(isinstance(d, dict), "must be an object")
    fields = d.get("fields")
    _need(isinstance(fields, list) and all(isinstance(f, dict) and VAR.fullmatch("{" + str(f.get("name")) + "}") and isinstance(f.get("label"), str) for f in fields),
          "fields must be a list of {name, label, secret}")


def _check_webhook(w: dict, v: dict) -> None:
    sig = w.get("signature") or {}
    _need(isinstance(sig.get("header"), str) and isinstance(sig.get("secret"), str) and VAR.search(sig["secret"]), "webhook.signature needs a header and a secret such as {webhook_secret}")
    render(sig["secret"], v)
    _need(sig.get("algorithm", "sha256") in ("sha256", "sha384", "sha512") and sig.get("encoding", "hex") in ("hex", "base64"), "webhook.signature supports sha256/384/512 in hex or base64")
    _need("{body}" in sig.get("payload", "{body}"), "webhook.signature.payload must contain {body}: otherwise the message is not protected")
    _need(sig.get("format", "plain") in ("plain", "pairs") and (sig.get("format") != "pairs" or (sig.get("timestamp") and sig.get("signature")
          and "{timestamp}" in sig.get("payload", ""))), "a pairs signature needs the names timestamp and signature, and {timestamp} in its payload")
    _need(isinstance(w.get("event_type"), str) and isinstance(w.get("events"), dict) and w["events"], "webhook needs event_type and events")


def check_api(d, required: tuple, optional: tuple, variables: dict, pages: tuple, webhook: str, more=None) -> None:
    """Refuses a description that could not work, with the reason, before it is saved. webhook: needed | optional | none."""
    check_fields(d)
    v = {**variables, **{f["name"]: "x" for f in d["fields"]}}
    _need(isinstance(d.get("base_url"), str) and d["base_url"], "base_url is missing")
    _need(d.get("encoding", "json") in ("json", "form"), "encoding must be json or form")
    auth, reqs = d.get("auth") or {}, d.get("requests")
    _need(isinstance(auth, dict) and auth.get("type", "none") in ("basic", "bearer", "none"), "auth.type must be basic, bearer or none")
    _need(isinstance(reqs, dict) and all(k in reqs for k in required), f"requests must include {', '.join(required)}")
    _need(set(reqs) <= set(required + optional), f"requests may be {', '.join(required + optional)}")
    try:
        for name, r in reqs.items():
            _need(isinstance(r, dict) and r.get("method") in ("GET", "POST", "PUT", "PATCH", "DELETE") and str(r.get("path", "")).startswith("/"), f"requests.{name} needs a method and a path starting with /")
            render([r.get("headers", {}), r.get("body")], v), render(r["path"], v, quoted=True)
        for name in pages:
            _need(name not in reqs or isinstance(reqs[name].get("url"), str), f"requests.{name} needs url, the path of the page address in the answer")
        render([d.get("headers", {}), auth, d["base_url"]], v)
        if webhook == "needed" or (webhook == "optional" and "webhook" in d):
            _check_webhook(d.get("webhook") or {}, v)
        if more:
            more(v)
    except (TypeError, AttributeError, KeyError, ValueError) as e:
        raise InvalidRequest(f"provider description: {type(e).__name__} near {e}") from None


def check(d) -> None:
    """A payment provider."""
    def more(v):
        s, st, reqs = d.get("subscription") or {}, d.get("statuses"), d["requests"]
        _need(all(isinstance(s.get(k), str) for k in ("id", "status", "tenant", "plan")), "subscription needs the paths id, status, tenant and plan")
        _need("quantity" not in reqs or "{item_id}" not in json.dumps(reqs["quantity"]) or s.get("item_id"), "requests.quantity uses item_id, so subscription.item_id is needed")
        for p in s.values():
            find({}, p, v)
        _need(isinstance(st, dict) and st and set(st.values()) <= set(STATES) and "ACTIVE" in st.values(), f"statuses must map the provider's words to {', '.join(STATES)}")
    check_api(d, REQUIRED, OPTIONAL, VARIABLES, ("checkout", "portal"), "needed", more)
