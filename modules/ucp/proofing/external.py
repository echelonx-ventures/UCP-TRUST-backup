"""Identity checks and sanctions screening by services the operator configured on screen (ops/provider_presets.json shows how
they are described). Without one, a live server refuses both; the reference checks in ucp_memory are for tests and demos."""
from __future__ import annotations

import json
import logging

from ucp_contracts import ContractError, Ctx, ScreeningListProvider

from ..billing import engine
from ..core.errors import DomainError, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, system_call
from ..core.util import digest
from ..ops.platform_settings import PLATFORM

log = logging.getLogger("ucp.proofing")
OUTCOMES = ("VERIFIED", "PENDING", "FAILED")


class CheckError(DomainError):
    code, status = "CHECK_PROVIDER", 502


def check_identity(d: dict, _values) -> None:
    engine.check_api(d, ("test", "start", "fetch"), (), {"reference": "r", "return_url": "https://x", "session_id": "s"}, pages=("start",), webhook="optional")
    r, st = d.get("result"), d.get("statuses")
    if not isinstance(r, dict) or not all(isinstance(r.get(k), str) for k in ("session_id", "status", "reference", "given_names", "surname")):
        raise InvalidRequest("provider description: result needs the paths session_id, status, reference, given_names and surname")
    if not isinstance(st, dict) or not set(st.values()) <= set(OUTCOMES) or "VERIFIED" not in st.values():
        raise InvalidRequest(f"provider description: statuses must map the service's words to {', '.join(OUTCOMES)}")


def check_screening(d: dict, _values) -> None:
    engine.check_api(d, ("test", "search"), (), {"name": "n", "birth_date": "2000-01-01"}, pages=(), webhook="none")
    h = d.get("hits")
    if not isinstance(h, dict) or not all(isinstance(h.get(k), str) for k in ("list", "id", "name", "score")) or not isinstance(d.get("pep_topics", []), list):
        raise InvalidRequest("provider description: hits needs the paths list, id, name and score")


def ask(provider: engine.Provider, who: str, name: str, v: dict | None = None):
    try:
        status, answer = provider.request(name, v)
    except ContractError as e:
        log.warning("%s: %s", who, e)
        raise CheckError(f"{who} cannot be reached right now; try again later") from None
    if not 200 <= status < 300:
        log.warning("%s refused %s: %d", who, name, status)                     # its answer may repeat personal data: not logged
        raise CheckError(f"{who} refused the request ({status})", provider_status=status)
    return answer


class HostedIdentity:
    """A check on the service's own page: start gives the address, result reads the outcome."""

    def __init__(self, store, clock, settings, call_out):
        self.settings, self.call_out = settings, call_out
        self.sessions = Repository(store, "identity_session", clock)      # platform-wide: the service's session -> whose case it is

    def remember(self, provider: str, session: str, call: Call, case: str) -> None:
        self.sessions.create(system_call(PLATFORM, "proofing"), digest([provider, session]), {"tenant": call.ctx.tenant, "sovereign": call.ctx.sovereign, "case": case, "state": "ACTIVE"},
                             "proofing.session.opened", {"tenant_ref": call.ctx.tenant})

    def case_of(self, provider: str, session: str) -> tuple[Ctx, str] | None:
        try:
            d = self.sessions.get(system_call(PLATFORM, "proofing"), digest([provider, session]))[0]
            return Ctx(d["tenant"], d["sovereign"]), d["case"]
        except NotFound:
            return None

    @property
    def ready(self) -> bool:
        return self.settings.active("IDENTITY") is not None

    def _provider(self, uid: str | None = None):
        doc, values = self.settings.opened(uid) if uid else self.settings.active("IDENTITY") or (None, None)
        if doc is None:
            raise GuardFailed("identity checks are not set up on this server")
        return doc, engine.Provider(doc["definition"], values, self.call_out)

    def start(self, reference: str, return_url: str) -> dict:
        doc, p = self._provider()
        answer = ask(p, doc["name"], "start", {"reference": reference, "return_url": return_url})
        sid, url = engine.find(answer, doc["definition"]["result"]["session_id"]), engine.find(answer, doc["definition"]["requests"]["start"]["url"])
        if not sid or not isinstance(url, str) or not url.startswith("https://"):
            raise CheckError(f"{doc['name']} did not return a page for the check")
        return {"provider": doc["uid"], "session": str(sid), "url": url}

    def result(self, uid: str, session: str, reference: str) -> dict:
        doc, p = self._provider(uid)
        d = doc["definition"]
        answer = ask(p, doc["name"], "fetch", {"session_id": session})
        got = {k: engine.find(answer, path) for k, path in d["result"].items()}
        if str(got["session_id"]) != session or str(got["reference"]) != reference:
            raise CheckError(f"{doc['name']} answered about another check")
        outcome = d["statuses"].get(str(got["status"]))
        if outcome is None:
            log.error("%s reported an unknown status: %s", doc["name"], str(got["status"])[:60])
            outcome = "PENDING"
        born = got.get("birth_date")
        if not born and all(got.get(f"birth_{x}") for x in ("year", "month", "day")):
            born = f"{int(got['birth_year']):04d}-{int(got['birth_month']):02d}-{int(got['birth_day']):02d}"
        url = got.get("url")
        return {"outcome": outcome, "service": doc["name"], "url": url if isinstance(url, str) and url.startswith("https://") else None,
                "attributes": {"given_names": str(got["given_names"] or ""), "surname": str(got["surname"] or ""), "birth_date": str(born or ""), "nationality": str(got.get("nationality") or "")}}

    def session_of(self, uid: str, headers: dict, body: bytes, event, now_s: int) -> str | None:
        """The session a signed message is about; raises PermissionError when the signature is wrong."""
        doc, p = self._provider(uid)
        if doc["kind"] != "IDENTITY" or "webhook" not in doc["definition"] or not p.authentic(headers, body, now_s):
            raise PermissionError
        return p.about(event)


class ConfiguredScreening(ScreeningListProvider):
    def __init__(self, settings, call_out, reference):
        self.settings, self.call_out, self.reference = settings, call_out, reference

    def _now(self):
        on = self.settings.active("SCREENING")
        if on is None and self.reference is None:
            raise GuardFailed("screening is not set up on this server")
        return on

    def lists(self):
        on = self._now()
        return [{"list": on[0]["name"], "version": "live"}] if on else self.reference.lists()

    def search(self, ctx, name, birth_date=None):
        on = self._now()
        if on is None:
            return self.reference.search(ctx, name, birth_date)
        doc, values = on
        h, pep = doc["definition"]["hits"], set(doc["definition"].get("pep_topics", []))
        answer = ask(engine.Provider(doc["definition"], values, self.call_out), doc["name"], "search", {"name": name, "birth_date": birth_date or ""})
        found = engine.find(answer, h["list"])
        if not isinstance(found, list):                       # never mistake a changed answer for "nobody found"
            log.error("%s: no list of results at %s", doc["name"], h["list"])
            raise CheckError(f"{doc['name']} sent an answer without results")
        hits = []
        for x in found:
            if h.get("counts") and engine.find(x, h["counts"]) is not True:
                continue
            topics = engine.find(x, h["topics"]) if h.get("topics") else []
            topics = {str(t) for t in (topics if isinstance(topics, list) else [topics])}
            try:
                score = round(float(engine.find(x, h["score"])), 4)
            except (TypeError, ValueError):
                score = 1.0                                    # no score: a person decides
            hits.append({"hit_ref": str(engine.find(x, h["id"]) or json.dumps(x)[:40]), "list": doc["name"], "list_type": "PEP" if topics and topics <= pep else "SANCTIONS",
                         "name": str(engine.find(x, h["name"]) or ""), "match_score": score})
        return sorted(hits, key=lambda x: -x["match_score"])
