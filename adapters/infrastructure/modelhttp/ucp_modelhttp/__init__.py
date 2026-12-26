"""HTTP model-serving adapter (ModelServingPort): inference delegated to an external model server.

POSTs `{features}` to `<endpoint>/v1/models/<model_ref>/infer` and expects `{score: 0..1, model_version, contributions?}`.
Any transport failure becomes `Unavailable`, so the risk ensemble carries on without the score. Standard library only,
like every other adapter; the endpoint is an anti-corruption layer (§05.2), never imported into the domain.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from ucp_contracts import Invalid, ModelServingPort, NotFound, Unavailable


class HttpModelServer(ModelServingPort):
    def __init__(self, endpoint: str, timeout: float = 5.0, headers: dict | None = None):
        if not endpoint.startswith(("http://", "https://")):
            raise Invalid("the model-serving endpoint must be http(s)://…")
        self.endpoint = endpoint.rstrip("/")
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", **(headers or {})}

    def infer(self, ctx, model_ref: str, features: dict) -> dict:
        url = f"{self.endpoint}/v1/models/{urllib.parse.quote(model_ref, safe='')}/infer"
        body = json.dumps({"features": features, "tenant": ctx.tenant, "sovereign": ctx.sovereign}).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                payload = json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotFound(f"the model server does not serve {model_ref}") from None
            raise Unavailable(f"model server returned {e.code} for {model_ref}") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Unavailable(f"model server unreachable: {e}") from None
        try:
            score = float(payload["score"])
        except (KeyError, TypeError, ValueError):
            raise Invalid(f"the model server returned no usable score for {model_ref}") from None
        if not 0.0 <= score <= 1.0:
            raise Invalid(f"the model server returned a score outside 0..1 for {model_ref}")
        return {"score": score, "model_version": str(payload.get("model_version", "unknown")),
                "contributions": payload.get("contributions")}

    def models(self, ctx) -> list[dict]:
        url = f"{self.endpoint}/v1/models"
        req = urllib.request.Request(url, method="GET", headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Unavailable(f"model server unreachable: {e}") from None
