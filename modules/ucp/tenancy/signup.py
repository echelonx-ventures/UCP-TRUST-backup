"""Company self sign-up (architecture §05.6, §08.2): a person creates a tenant for their organization without an operator.

- Off unless the operator turns it on and names the terms people accept (UCP_SIGNUP=on, UCP_SIGNUP_TERMS_URL).
- Asking only sends a link to the founder's address. The tenant, its keys and its administrators exist only after the link is
  used, so an unverified stranger can neither create anything nor cause mail to the colleague they name.
- A tenant needs two root administrators (continuity), so the founder names a colleague, who gets their own code by email.
- What was typed is kept until the link is used or expires, then deleted with its history.
- The region chooses the privacy rules that apply by default. It is not a promise about where data is stored.
"""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
from urllib.parse import urlencode

from ucp_contracts import ContractError

from ..core.errors import DomainError, GuardFailed, InvalidRequest, NotFound
from ..core.store import Repository, system_call
from ..core.util import DAY, HOUR, digest
from ..fraud.service import DISPOSABLE
from .service import TenancyService

log = logging.getLogger("ucp.signup")
REGIONS = {"eu": "European Union", "us": "United States", "in": "India"}
LINK_TTL, INVITE_TTL, TENANTS_PER_ADDRESS = 24 * HOUR, 7 * DAY, 3
EMAIL_RE = re.compile(r"^[^@\s<>\"',;:\\()\[\]]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


class SignupUnavailable(DomainError):
    code, status = "EMAIL_UNAVAILABLE", 503


def clean_name(value: str, what: str) -> str:
    """Names end up in mail to other people, so they must not carry links or line breaks."""
    v = " ".join((value or "").split())
    if not 2 <= len(v) <= 80 or "www." in v.lower() or any(c in v for c in "<>/\\{}") or not v.isprintable():
        raise InvalidRequest(f"{what} must be 2 to 80 characters, without links or the characters < > / \\ {{ }}")
    return v


def clean_email(value: str, what: str) -> str:
    v = (value or "").strip().casefold()
    if len(v) > 254 or not EMAIL_RE.match(v):
        raise InvalidRequest(f"{what} must be an email address")
    if v.rsplit("@", 1)[1] in DISPOSABLE:
        raise InvalidRequest(f"{what} must not be a throw-away address")
    return v


class SignupService:
    def __init__(self, store, clock, channel, bootstrap, tenancy, notifications, origin: str, enabled: bool, terms_url: str, configured=lambda: None):
        self.clock, self.channel, self.bootstrap, self.tenancy, self.notifications = clock, channel, bootstrap, tenancy, notifications
        self.origin, self._enabled, self._terms_url = origin.rstrip("/"), enabled, terms_url
        self.configured = configured            # fn() -> {enabled, terms_url} set by the operator on screen; it wins over the environment
        self.on_created: list = []              # fn(ctx): e.g. the billing account
        self.pending = Repository(store, "company_signup", clock)
        self.owners = Repository(store, "signup_owner", clock)

    @property
    def enabled(self) -> bool:
        return (self.configured() or {"enabled": self._enabled})["enabled"]

    @enabled.setter
    def enabled(self, x: bool) -> None:
        self._enabled = x

    @property
    def terms_url(self) -> str:
        return (self.configured() or {"terms_url": self._terms_url})["terms_url"]

    @terms_url.setter
    def terms_url(self, x: str) -> None:
        self._terms_url = x

    def settings(self) -> dict:
        return {"enabled": self.enabled, "terms_url": self.terms_url if self.enabled else None,
                "regions": [{"code": k, "name": v} for k, v in REGIONS.items()] if self.enabled else []}

    def _need_enabled(self) -> None:
        if not self.enabled:
            raise GuardFailed("sign-up is not open on this server")

    def start(self, company: str, name: str, email: str, region: str, colleague_name: str, colleague_email: str, accept_terms) -> dict:
        self._need_enabled()
        if accept_terms is not True:
            raise InvalidRequest("the terms must be accepted")
        if region not in REGIONS:
            raise InvalidRequest(f"region must be one of {sorted(REGIONS)}")
        doc = {"company": clean_name(company, "the organization's name"), "name": clean_name(name, "your name"),
               "email": clean_email(email, "your email"), "region": region, "colleague_name": clean_name(colleague_name, "your colleague's name"),
               "colleague_email": clean_email(colleague_email, "your colleague's email"), "terms_url": self.terms_url,
               "accepted_at": self.clock.now(), "expires_at": self.clock.now() + LINK_TTL, "state": "ISSUED"}
        if doc["email"] == doc["colleague_email"]:
            raise InvalidRequest("the second administrator must be another person with their own email address")
        code, pc = secrets.token_urlsafe(32), TenancyService.platform_call(region)
        key = self._key(code)
        self.pending.create(pc, key, doc, "tenant.signup.requested", {"region": region})
        try:
            _, subject, body = self.notifications.render(pc, "signup_confirm", {"link": f"{self.origin}/ui/#signup?{urlencode({'code': code})}"}, ["en"])
            self.channel().send(pc.ctx, "EMAIL", doc["email"], subject, body)
        except ContractError as e:
            self._forget(pc, key)
            log.warning("sign-up link not sent: %s", e)
            raise SignupUnavailable("we could not send the confirmation email; check the address or try again later") from None
        return {"next": "CHECK_EMAIL"}

    @staticmethod
    def _key(code: str) -> str:
        return hashlib.sha256(code.encode()).hexdigest()

    def _forget(self, pc, key: str) -> None:
        try:
            _, v = self.pending.get(pc, key)
            self.pending.store.delete(pc.ctx, "company_signup", key, v, "HARD")
        except (NotFound, ContractError):
            pass

    def confirm(self, code: str) -> dict:
        """Creates the tenant. The founder has just proved their address, so their enrollment code is returned to them here and
        mailed as well, in case they close the page."""
        self._need_enabled()
        key = self._key(code)
        for region in REGIONS:
            pc = TenancyService.platform_call(region)
            try:
                d, v = self.pending.get(pc, key)
                break
            except NotFound:
                continue
        else:
            raise GuardFailed("this link has expired or was already used; if you confirmed before, the next steps are in your inbox")
        if d["state"] != "ISSUED" or self.clock.now() > d["expires_at"]:
            raise GuardFailed("this link has expired or is being used right now; try again in a minute or sign up again")
        owner = digest(d["email"])
        try:
            count, ov = self.owners.get(pc, owner)
        except NotFound:
            count, ov = {"tenants": 0, "state": "ACTIVE"}, 0
        if count["tenants"] >= TENANTS_PER_ADDRESS:
            raise GuardFailed("this address already created several organizations; contact support for more")
        v = self.pending.update(pc, key, v, {**d, "state": "CREATING"}, "tenant.signup.confirmed", {"region": d["region"]})     # one winner
        try:
            out = self.bootstrap(d["company"], d["region"], [{"email": d["email"], "display_name": d["name"]},
                                                              {"email": d["colleague_email"], "display_name": d["colleague_name"]}],
                                 enrollment_ttl_ns=INVITE_TTL)
        except Exception:
            self.pending.update(pc, key, v, d, "tenant.signup.failed", {"region": d["region"]})          # the link stays usable
            raise
        tid, (founder, colleague) = out["tenant"], out["admins"]
        self.tenancy.annotate(d["region"], tid, {"signup": {"founder": founder["principal"], "terms_url": d["terms_url"], "terms_accepted_at": d["accepted_at"],
                                                            "confirmed_at": self.clock.now()}})
        try:
            if ov:
                self.owners.update(pc, owner, ov, {**count, "tenants": count["tenants"] + 1}, "tenant.signup.counted", {})
            else:
                self.owners.create(pc, owner, {**count, "tenants": 1}, "tenant.signup.counted", {})
        except DomainError:
            pass                                             # counted at the same moment by another sign-up of the same address
        ctx = pc.ctx.__class__(tid, d["region"])
        for fn in self.on_created:
            fn(ctx)
        sc = system_call(ctx, "signup")
        link = lambda a: f"{self.origin}/ui/#enroll?{urlencode({'tenant': tid, 'email': a['email'], 'code': a['enrollment_code']})}"    # noqa: E731
        sign_in = f"{self.origin}/ui/#login?{urlencode({'tenant': tid})}"
        self.notifications.send(sc, "tenant_ready", d["email"], {"company": d["company"], "tenant": tid, "link": link(founder), "sign_in": sign_in},
                                recipient=founder["principal"])
        self.notifications.send(sc, "admin_invite", d["colleague_email"], {"company": d["company"], "inviter": d["name"], "tenant": tid,
                                                                           "link": link(colleague), "sign_in": sign_in}, recipient=colleague["principal"])
        self._forget(pc, key)
        return {"ctx": ctx, "tenant": tid, "company": d["company"], "email": d["email"], "enrollment_code": founder["enrollment_code"]}

    def purge(self) -> int:
        """Deletes what was typed into sign-ups that were never confirmed."""
        n = 0
        for region in REGIONS:
            pc = TenancyService.platform_call(region)
            for state in ("ISSUED", "CREATING"):
                for key in self.pending.find(pc, "state", state):
                    if self.pending.get(pc, key)[0]["expires_at"] < self.clock.now():
                        self._forget(pc, key)
                        n += 1
        return n
