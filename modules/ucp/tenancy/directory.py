"""Finding an organization without its 26-character ID (architecture §05.6).

- Address: every organization has a short name of its own, such as `acme`, unique on the platform. It is chosen from the company
  name when the organization is created and can be changed by an administrator. Earlier addresses stay reserved for the same
  organization, so an old link can never lead people to someone else's sign-in page.
- By email: a person enters their address and gets a mail listing the organizations where it has an account. The answer on
  screen is always the same. The index behind it holds a digest of the address, kept per region, and every hit is checked
  against the live account before it is mailed.
"""
from __future__ import annotations

import re
import secrets
import unicodedata

from ucp_contracts import Ctx

from ..core.errors import AlreadyExists, ConflictVersion, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Generation, Repository, system_call
from ..core.util import digest

ADDRESS_RE = re.compile(r"^[a-z](?:[a-z0-9]|-(?!-)){1,28}[a-z0-9]$")       # starts with a letter; organization IDs start with a digit
RESERVED = {"admin", "api", "app", "billing", "console", "help", "login", "mail", "operator", "platform", "root", "security", "signin", "signup", "status",
            "support", "system", "ucp", "ui", "www"}
MAX_ADDRESSES = 5
REGIONS = ("eu", "us", "in")
PLATFORM = Ctx("platform", "eu")


def suggestion(name: str) -> str:
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    s = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")
    if not s:
        return "org"                                    # a name in another script
    s = s[:24].strip("-")
    return s if ADDRESS_RE.match(s) and s not in RESERVED else f"org-{s}"


class OrganizationDirectory:
    def __init__(self, store, clock, tenancy, identity, notifications, channel, origin: str):
        self.tenancy, self.identity, self.notifications, self.channel, self.origin = tenancy, identity, notifications, channel, origin.rstrip("/")
        self.addresses = Repository(store, "tenant_address", clock)
        self.emails = Repository(store, "email_directory", clock)
        self.built = Generation(store, "email-directory-built", clock)

    # ---- addresses -----------------------------------------------------------------------------------------------
    def _claim(self, call: Call, address: str, ctx: Ctx) -> bool:
        pc = Call(ctx=PLATFORM, actor=call.actor)
        try:
            self.addresses.create(pc, address, {"tenant": ctx.tenant, "sovereign": ctx.sovereign, "state": "ACTIVE"}, "tenancy.address.claimed",
                                  {"address": address, "tenant_ref": ctx.tenant})
            return True
        except AlreadyExists:
            return self.addresses.get(pc, address)[0]["tenant"] == ctx.tenant

    def assign(self, ctx: Ctx, name: str) -> str:
        """For a new organization, or one from before addresses existed."""
        call, base = system_call(ctx, "tenancy"), suggestion(name)
        tries = [base] + [f"{base}-{n}" for n in range(2, 6)] + [f"{base}-{secrets.token_hex(3)}" for _ in range(5)]
        for a in tries:
            if ADDRESS_RE.match(a) and a not in RESERVED and self._claim(call, a, ctx):
                self.tenancy.annotate(ctx.sovereign, ctx.tenant, {"address": a})
                return a
        raise ConflictVersion("no free address found; try again")

    def assign_missing(self) -> int:
        n = 0
        for sov in REGIONS:
            for t in self.tenancy.list_tenants(sov):
                if not t.get("address"):
                    self.assign(Ctx(t["tenant"], sov), t["name"])
                    n += 1
        return n

    def change(self, call: Call, address: str) -> dict:
        a = (address or "").strip().lower()
        if not ADDRESS_RE.match(a) or a in RESERVED:
            raise InvalidRequest("an address has 3 to 30 lower-case letters, digits or single hyphens, starts with a letter and is not a reserved word")
        mine = self.addresses.find(Call(ctx=PLATFORM, actor=call.actor), "tenant", call.ctx.tenant)
        if a not in mine and len(mine) >= MAX_ADDRESSES:
            raise GuardFailed(f"an organization can use {MAX_ADDRESSES} addresses in all; choose one of {', '.join(mine)}")
        if not self._claim(call, a, call.ctx):
            raise GuardFailed("this address is taken")
        self.tenancy.annotate(call.ctx.sovereign, call.ctx.tenant, {"address": a})
        return self.profile(call.ctx)

    def profile(self, ctx: Ctx) -> dict:
        t = self.tenancy.tenant(ctx.sovereign, ctx.tenant)
        a = t.get("address")
        return {"tenant": ctx.tenant, "name": t["name"], "address": a, "link": f"{self.origin}/ui/#login?org={a}" if a else None}

    def resolve(self, address: str) -> dict:
        a = (address or "").strip().lower()
        if ADDRESS_RE.match(a):
            try:
                d = self.addresses.get(system_call(PLATFORM, "tenancy"), a)[0]
                return {"tenant": d["tenant"], "name": self.tenancy.tenant(d["sovereign"], d["tenant"])["name"]}
            except NotFound:
                pass
        raise NotFound("there is no organization with this address")

    # ---- by email -------------------------------------------------------------------------------------------------
    def note(self, call: Call, email: str, added: bool) -> None:
        """An address was given to a person, or taken away."""
        pc, key = Call(ctx=Ctx("platform", call.ctx.sovereign), actor=call.actor), digest(email.strip().casefold())
        for _ in range(20):
            try:
                d, v = self.emails.get(pc, key)
            except NotFound:
                d, v = {"tenants": [], "state": "ACTIVE"}, 0
            tenants = sorted(set(d["tenants"]) | {call.ctx.tenant}) if added else [t for t in d["tenants"] if t != call.ctx.tenant]
            if tenants == d["tenants"]:
                return
            try:                                             # an index, not a decision: no event, no evidence
                if tenants:
                    self.emails.store.save(pc.ctx, "email_directory", key, v, {**d, "tenants": tenants}, [])
                else:
                    self.emails.store.delete(pc.ctx, "email_directory", key, v, "HARD")
                return
            except Exception as e:  # noqa: BLE001 — someone else changed it: read again
                if type(e).__name__ not in ("Conflict", "NotFound"):
                    raise

    def build(self, call: Call) -> int:
        """Once per tenant: people from before the index existed."""
        if self.built.current(call):
            return 0
        n = 0
        for state in ("ACTIVE", "LOCKED", "SUSPENDED", "PENDING"):
            for uid in self.identity.principals.find(call, "state", state):
                p = self.identity.get(call, uid)
                for i in p["identifiers"]:
                    if i["namespace"] == "EMAIL" and p["principal_type"].startswith("PRN.HUM."):
                        self.note(call, i["value"], True)
                        n += 1
        self.built.bump(call)
        return n

    def organizations_of(self, email: str) -> list[dict]:
        out = []
        for sov in REGIONS:
            try:
                tenants = self.emails.get(system_call(Ctx("platform", sov), "tenancy"), digest(email.strip().casefold()))[0]["tenants"]
            except NotFound:
                continue
            for t in tenants:
                ctx = Ctx(t, sov)
                try:
                    if self.tenancy.tenant(sov, t)["state"] != "ACTIVE":
                        continue
                    p = self.identity.get(system_call(ctx, "tenancy"), self.identity.resolve(system_call(ctx, "tenancy"), "EMAIL", email))
                except NotFound:
                    continue
                if p["state"] in ("ACTIVE", "LOCKED"):
                    out.append(self.profile(ctx))
        return out

    def mail_list(self, email: str) -> int:
        """Mails the person their organizations; nothing if there are none. Callers must not tell the requester which."""
        found = self.organizations_of(email)
        if found:
            lines = "\n\n".join(f"{o['name']}\n{o['link'] or self.origin + '/ui/#login?tenant=' + o['tenant']}" for o in found)
            _, subject, body = self.notifications.render(system_call(PLATFORM, "tenancy"), "find_organization", {"organizations": lines}, ["en"])
            self.channel().send(PLATFORM, "EMAIL", email.strip(), subject, body)
        return len(found)
