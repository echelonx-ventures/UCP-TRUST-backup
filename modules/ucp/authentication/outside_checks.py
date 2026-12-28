"""Two checks by services the operator sets up on screen (ops/provider_presets.json shows how they are described):

- Leaked passwords: is a new password in a known data leak? Only the first few characters of its hash leave this server; the
  service answers with every match for them and the comparison happens here. If the service does not answer, the password is
  judged by the built-in rules alone, because nobody should be locked out of choosing one, and the failure is counted.
- Bots: public forms carry a token from the service's widget, which the service confirms. If it does not answer, the form is
  refused: an attacker must not be able to pass by waiting for an outage."""
from __future__ import annotations

import hashlib
import hmac
import logging
import re

from ucp_contracts import ContractError

from ..billing import engine
from ..core.errors import DomainError, InvalidRequest

log = logging.getLogger("ucp.checks")
SOURCE = re.compile(r"^https://(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?(/[A-Za-z0-9_./-]*)?$")
LOCAL = re.compile(r"^http://127\.0\.0\.1:\d+(/[A-Za-z0-9_./-]*)?$")
FORMS = ("signup", "registration", "password_reset", "find_organization")


class BotCheckUnavailable(DomainError):
    code, status = "BOT_CHECK_UNAVAILABLE", 503


def check_leaks(d: dict, _values) -> None:
    engine.check_api(d, ("test", "search"), (), {"hash_prefix": "00000"}, pages=(), webhook="none")
    n = d.get("prefix_length")
    if d.get("hash") not in ("sha1", "sha256") or not isinstance(n, int) or isinstance(n, bool) or not 4 <= n <= 8:
        raise InvalidRequest("provider description: hash must be sha1 or sha256, and prefix_length 4 to 8, so that a password's hash is never sent")


def check_bots(d: dict, _values, local: bool = False) -> None:
    engine.check_api(d, ("verify",), (), {"token": "t"}, pages=(), webhook="none")
    w, r = d.get("widget"), d.get("result")
    ok = lambda u: isinstance(u, str) and (SOURCE.match(u) or (local and LOCAL.match(u)))       # noqa: E731 — they go into a header
    if not isinstance(w, dict) or not ok(str(w.get("script", "")).split("?")[0]) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(w.get("global", ""))) \
            or not isinstance(w.get("sources"), list) or not w["sources"] or not all(ok(s) for s in w["sources"]):
        raise InvalidRequest("provider description: widget needs script (https), global (the script's JavaScript name) and sources (https addresses it loads from)")
    if not isinstance(r, dict) or not isinstance(r.get("passed"), str):
        raise InvalidRequest("provider description: result needs passed, the path of true or false in the answer")
    engine.render(str(w.get("site_key", "")), {f["name"]: "x" for f in d["fields"] if not f.get("secret")})      # it is shown to everyone: never a secret


class LeakedPasswords:
    def __init__(self, settings, call_out):
        self.settings, self.call_out = settings, call_out
        self.on_result = lambda result: None

    def _ask(self, doc: dict, values: dict, password: str, request: str = "search") -> bool:
        d = doc["definition"]
        full = hashlib.new(d["hash"], password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        head, tail = full[:d["prefix_length"]], full[d["prefix_length"]:]
        status, answer = engine.Provider(d, values, self.call_out).request(request, {"hash_prefix": head})
        lines = answer.get("text", "").split() if isinstance(answer, dict) else []
        if status == 404 or (status == 200 and answer == {}):          # nothing starts with it
            return False
        if status != 200 or not lines or not all(re.fullmatch(r"[0-9A-Fa-f]{%d}:\d+" % len(tail), x) for x in lines[:5]):
            raise ContractError(f"unexpected answer ({status})")
        found = False
        for x in lines:
            rest, _, count = x.partition(":")
            found |= hmac.compare_digest(rest.upper().encode(), tail.encode()) and count != "0"       # 0: padding
        return found

    def __call__(self, password: str) -> bool:
        on = self.settings.active("LEAKED_PASSWORDS")
        if on is None:
            return False
        try:
            found = self._ask(*on, password)
        except (ContractError, DomainError, ValueError) as e:
            log.warning("leaked-password check skipped: %s", e)
            self.on_result("unavailable")
            return False
        self.on_result("found" if found else "clean")
        return found

    def test(self, uid: str) -> dict:
        doc, values = self.settings.opened(uid)
        try:
            if self._ask(doc, values, "password"):
                return {"ok": True, "message": "The service answers and recognizes a password that is known to be leaked."}
            return {"ok": False, "message": "The service answers, but does not recognize the most common password there is. Check the description."}
        except (ContractError, DomainError) as e:
            return {"ok": False, "message": str(e)}


class BotCheck:
    def __init__(self, settings, call_out):
        self.settings, self.call_out = settings, call_out

    def forms(self) -> list[str]:
        on = self.settings.active("BOT_CHECK")
        return [f for f in FORMS if on and (f != "registration" or on[1].get("registration") != "no")]

    def widget(self) -> dict | None:
        """What a page needs to show it. Nothing here is secret."""
        on = self.settings.active("BOT_CHECK")
        if on is None:
            return None
        w = on[0]["definition"]["widget"]
        public = {f["name"]: on[1].get(f["name"], "") for f in on[0]["definition"]["fields"] if not f.get("secret")}
        return {"script": w["script"], "global": w["global"], "site_key": engine.render(w["site_key"], public), "sources": w["sources"], "forms": self.forms()}

    def need(self, form: str, token) -> None:
        if form not in self.forms():
            return
        if not isinstance(token, str) or not 1 <= len(token) <= 8192:
            raise InvalidRequest("please complete the check that you are not a robot")
        doc, values = self.settings.active("BOT_CHECK")
        try:
            status, answer = engine.Provider(doc["definition"], values, self.call_out).request("verify", {"token": token})
        except ContractError as e:
            log.warning("bot check failed: %s", e)
            status, answer = 0, None
        if status == 0 or status >= 500:
            raise BotCheckUnavailable("the check that you are not a robot does not answer right now; try again in a few minutes")
        if engine.find(answer, doc["definition"]["result"]["passed"]) is not True:
            bad = engine.find(answer, doc["definition"]["result"].get("problems", "")) if doc["definition"]["result"].get("problems") else None
            log.info("bot check refused a form: %s", str(bad)[:200])
            raise InvalidRequest("please complete the check that you are not a robot again")

    def test(self, uid: str) -> dict:
        """Nobody solved a widget here, so the service must refuse the token but accept our secret."""
        doc, values = self.settings.opened(uid)
        r = doc["definition"]["result"]
        try:
            status, answer = engine.Provider(doc["definition"], values, self.call_out).request("verify", {"token": "test"})
        except ContractError as e:
            return {"ok": False, "message": str(e)}
        problems = engine.find(answer, r["problems"]) if r.get("problems") else None
        if status >= 500 or engine.find(answer, r["passed"]) is None:
            return {"ok": False, "message": f"The service did not answer as described ({status})."}
        if any(x in (problems or []) for x in r.get("bad_secret", [])):
            return {"ok": False, "message": "The service does not accept the secret key."}
        return {"ok": True, "message": "The service accepted the secret key. Now open the sign-up page to see the widget."}
