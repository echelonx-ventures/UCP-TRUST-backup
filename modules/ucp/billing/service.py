"""Billing for the platform's own customers: what a tenant pays for using the platform.

Nothing commercial is in the code. Providers, plans, prices, trials, grace periods, limits and what an unpaid account may still
do are the operator's settings; while they are not switched on, nobody is billed and nothing is limited.

- The provider is the record of who pays. A webhook only says which subscription changed; its state is then fetched from the
  provider, so late, repeated, reordered or replayed messages cannot produce a wrong state. A daily check catches lost ones.
- An unpaid account goes FULL (grace) → RESTRICTED (the routes the operator lists, meant for growth, are refused) → CUT_OFF, if
  the operator sets one. Signing in, paying, and a person's own pages always work, and nothing is ever deleted."""
from __future__ import annotations

import json
import logging
import os
import re
import time

from ucp_contracts import ContractError, Ctx

from ..core.errors import AlreadyExists, ConflictVersion, DomainError, GuardFailed, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, Repository, system_call
from ..core.util import DAY, HOUR
from ..ops.platform_settings import PLATFORM
from . import engine

log = logging.getLogger("ucp.billing")
HERE = os.path.dirname(os.path.abspath(__file__))
CODE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
AMOUNT_RE = re.compile(r"^\d{1,9}(\.\d{1,3})?$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
TRIALS = ("NONE", "NO_CARD", "WITH_CARD")
ALWAYS = ("/v1/auth/", "/v1/billing", "/v1/me")           # never refused for non-payment
ACCESS_CACHE_NS = 15_000_000_000
PAYING = ("ACTIVE", "PAST_DUE")


class PaymentRequired(DomainError):
    code, status = "PAYMENT_REQUIRED", 402


class ProviderError(DomainError):
    code, status = "PAYMENT_PROVIDER", 502


def _load(name: str):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return json.load(f)


def _whole(x, what: str, low: int = 0, none: bool = False):
    if none and x is None:
        return None
    if isinstance(x, bool) or not isinstance(x, int) or not low <= x <= 100_000:
        raise InvalidRequest(f"{what} must be a whole number from {low}")
    return x


class BillingService:
    def __init__(self, store, clock, settings, identity, notifications, tenancy, call_out, origin: str):
        self.clock, self.settings, self.identity, self.notifications, self.tenancy = clock, settings, identity, notifications, tenancy
        self.call_out, self.origin = call_out, origin.rstrip("/")
        self.plans = Repository(store, "billing_plan", clock)
        self.accounts = Repository(store, "billing_account", clock)
        self._access: dict = {}                      # tenant -> (access, read at)
        settings.checks["PAYMENT"] = lambda d, _values: engine.check(d)
        settings.hosts["PAYMENT"] = engine.hosts
        settings.in_use.append(self._why_needed)
        settings.on_change.append(self._access.clear)

    @staticmethod
    def templates() -> dict:
        return {"providers": _load("presets.json"), "rules": _load("rules_template.json"), "states": list(engine.STATES)}

    def _sys(self) -> Call:
        return system_call(PLATFORM, "billing")

    def _why_needed(self, uid: str) -> str | None:
        if (self.rules() or {}).get("provider") == uid and self.rules()["enabled"]:
            return "billing uses this provider; choose another one in the billing rules first"
        if any(self.accounts.get(self._sys(), t)[0]["state"] in PAYING for t in self.accounts.find(self._sys(), "provider", uid)):
            return "customers still pay through this provider"
        return None

    # ---- plans and rules (operator) ---------------------------------------------------------------------------------
    def save_plan(self, call: Call, d: dict) -> dict:
        code, name, items = d.get("code"), d.get("name"), d.get("items")
        if not isinstance(code, str) or not CODE_RE.match(code):
            raise InvalidRequest("the plan's code must be lower-case letters, digits, '-' or '_'")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
            raise InvalidRequest("the plan needs a name")
        free = d.get("free") is True
        if not isinstance(items, list) or free == bool(items) or len(items) > 20:
            raise InvalidRequest("a paid plan needs at least one price, a free plan none")
        out = []
        for it in items:
            if not isinstance(it, dict) or not isinstance(it.get("price_ref"), str) or not it["price_ref"].strip() or not AMOUNT_RE.match(str(it.get("amount", ""))) \
                    or not isinstance(it.get("label"), str) or not it["label"].strip():
                raise InvalidRequest("each price needs a label, an amount such as 9.00, and the provider's price reference")
            out.append({"label": it["label"].strip()[:80], "amount": str(it["amount"]), "price_ref": it["price_ref"].strip(), "per_user": it.get("per_user") is True})
        if sum(i["per_user"] for i in out) > 1:
            raise InvalidRequest("only one price can be per person")
        if out and (not CURRENCY_RE.match(str(d.get("currency", ""))) or not str(d.get("interval", "")).strip()):
            raise InvalidRequest("prices need a currency such as EUR, and how often they are charged, such as month")
        doc = {"code": code, "name": name.strip(), "description": str(d.get("description") or "")[:500], "free": free, "items": out, "currency": d.get("currency") if out else None,
               "interval": str(d.get("interval")).strip()[:40] if out else None, "max_people": _whole(d.get("max_people"), "the limit on people", 1, none=True),
               "public": d.get("public") is True, "state": "ACTIVE"}
        self._fits(doc, (self.rules() or {}).get("provider"))
        try:
            _, v = self.plans.get(call, code)
            self.plans.update(call, code, v, doc, "billing.plan.changed", {"plan": code}, evidence={"evidence_class": "GOVERNANCE"})
        except NotFound:
            self.plans.create(call, code, doc, "billing.plan.changed", {"plan": code}, evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def _fits(self, plan: dict, provider: str | None) -> None:
        if provider and plan["public"]:
            limit = self.settings.raw(provider)["definition"].get("max_items")
            if limit and len(plan["items"]) > limit:
                raise GuardFailed(f"the provider in use accepts {limit} price(s) per plan; {plan['name']} has {len(plan['items'])}")

    def plan(self, code: str | None) -> dict | None:
        try:
            return self.plans.get(self._sys(), code)[0] if code else None
        except NotFound:
            return None

    def list_plans(self) -> list[dict]:
        return sorted((self.plans.get(self._sys(), u)[0] for u in self.plans.find(self._sys(), "state", "ACTIVE")), key=lambda p: (not p["free"], p["name"]))

    def rules(self) -> dict | None:
        return self.settings.get("billing-rules")

    def save_rules(self, call: Call, d: dict) -> dict:
        if d.get("trial") not in TRIALS:
            raise InvalidRequest(f"trial must be one of {TRIALS}")
        rules = {"enabled": d.get("enabled") is True, "provider": d.get("provider") or None, "trial": d["trial"],
                 "trial_days": _whole(d.get("trial_days"), "the trial's days", 1) if d["trial"] != "NONE" else None, "grace_days": _whole(d.get("grace_days"), "the days of grace"),
                 "cut_off_days": _whole(d.get("cut_off_days"), "the days until cut-off", 0, none=True), "start_plan": d.get("start_plan") or None,
                 "seat_sync": d.get("seat_sync") is True, "check_every_hours": _whole(d.get("check_every_hours"), "the hours between checks", 1),
                 "reminder_days": sorted({_whole(x, "a reminder day", 0) for x in d.get("reminder_days") or []}, reverse=True), "restricted_routes": d.get("restricted_routes")}
        rr = rules["restricted_routes"]
        if not isinstance(rr, list) or not all(isinstance(x, str) and re.match(r"^(POST|PUT|DELETE) /v1/\S*$", x) for x in rr):
            raise InvalidRequest("restricted routes look like: POST /v1/people")
        start = self.plan(rules["start_plan"])
        if rules["start_plan"] and start is None:
            raise InvalidRequest("the starting plan does not exist")
        if rules["enabled"]:
            offered = [p for p in self.list_plans() if p["public"]]
            if not offered:
                raise GuardFailed("offer at least one plan before switching billing on")
            if any(not p["free"] for p in offered):
                if not rules["provider"] or self.settings.raw(rules["provider"])["state"] != "ENABLED" or self.settings.raw(rules["provider"])["kind"] != "PAYMENT":
                    raise GuardFailed("choose a payment provider that is turned on")
                for p in offered:
                    self._fits(p, rules["provider"])
            if rules["trial"] == "NONE" and not (start and start["free"]) and not any(not p["free"] for p in offered):
                raise GuardFailed("new companies would have nothing to choose")
        return self.settings.put(call, "billing-rules", rules)

    # ---- accounts ---------------------------------------------------------------------------------------------------
    def account(self, tenant: str) -> dict | None:
        try:
            return self.accounts.get(self._sys(), tenant)[0]
        except NotFound:
            return None

    def _change(self, tenant: str, event: str, fn, call: Call | None = None) -> dict:
        call = call or self._sys()
        for _ in range(10):
            acc, v = self.accounts.get(call, tenant)
            before = dict(acc)
            fn(acc)
            if acc == before:
                return acc
            try:
                self.accounts.update(call, tenant, v, acc, event, {"tenant_ref": tenant, "state": acc["state"], "plan": acc["plan"]}, evidence={"evidence_class": "GOVERNANCE"})
                self._access.pop(tenant, None)
                return acc
            except ConflictVersion:
                continue
        raise ConflictVersion("the billing account is changing too fast")

    def _open(self, ctx: Ctx, call: Call, **fields) -> dict:
        doc = {"tenant": ctx.tenant, "sovereign": ctx.sovereign, "state": "AWAITING_PAYMENT", "plan": None, "trial_ends_at": None, "unpaid_since": None, "provider": None,
               "subscription_id": None, "customer_id": None, "item_id": None, "period_end": None, "quantity": None, "cancel_requested": False, "had_subscription": False,
               "reminders": [], "checked_at": 0, "problem": None, "opened_at": self.clock.now(), **fields}
        try:
            self.accounts.create(call, ctx.tenant, doc, "billing.account.opened", {"tenant_ref": ctx.tenant, "state": doc["state"]}, evidence={"evidence_class": "GOVERNANCE"})
        except AlreadyExists:
            return self.account(ctx.tenant)
        self._access.pop(ctx.tenant, None)
        return doc

    def welcome(self, ctx: Ctx) -> None:
        """A company has just signed itself up."""
        r = self.rules()
        if not r or not r["enabled"]:
            return
        start = self.plan(r["start_plan"])
        if start and start["free"]:
            self._open(ctx, self._sys(), state="FREE", plan=start["code"])
        elif r["trial"] == "NO_CARD":
            self._open(ctx, self._sys(), state="TRIAL", plan=r["start_plan"], trial_ends_at=self.clock.now() + r["trial_days"] * DAY)
        else:
            self._open(ctx, self._sys())

    def operator_set(self, call: Call, ctx: Ctx, action: str, plan: str | None, days: int | None) -> dict:
        """MANUAL: billed outside the platform, never limited. TRIAL: a trial of so many days from now."""
        if action not in ("MANUAL", "TRIAL"):
            raise InvalidRequest("action must be MANUAL or TRIAL")
        if plan and self.plan(plan) is None:
            raise InvalidRequest("no such plan")
        ends = self.clock.now() + _whole(days, "the trial's days", 1) * DAY if action == "TRIAL" else None
        acc = self._open(ctx, call)
        if acc["state"] in PAYING and acc["subscription_id"]:
            raise GuardFailed("this company has a running subscription; it must be cancelled first")
        return self._change(ctx.tenant, "billing.account.set", lambda a: a.update(state=action, plan=plan or a["plan"], trial_ends_at=ends, unpaid_since=None, reminders=[]), call)

    # ---- access -----------------------------------------------------------------------------------------------------
    def access(self, tenant: str) -> str:
        hit, now = self._access.get(tenant), self.clock.now()
        if hit and 0 <= now - hit[1] < ACCESS_CACHE_NS:
            return hit[0]
        got = self._work_out(self.rules(), self.account(tenant), now)
        self._access[tenant] = (got, now)
        return got

    @staticmethod
    def _work_out(r: dict | None, acc: dict | None, now: int) -> str:
        if not r or not r["enabled"] or acc is None or acc["state"] in ("MANUAL", "FREE", "ACTIVE"):
            return "FULL"
        if acc["state"] == "AWAITING_PAYMENT":
            return "RESTRICTED"
        since = (acc["trial_ends_at"] if acc["state"] == "TRIAL" else acc["unpaid_since"]) + r["grace_days"] * DAY
        if now < since:
            return "FULL"
        return "CUT_OFF" if r["cut_off_days"] is not None and now >= since + r["cut_off_days"] * DAY else "RESTRICTED"

    def gate(self, tenant: str, method: str, path: str) -> None:
        if path.startswith(ALWAYS):
            return
        access = self.access(tenant)
        if access == "CUT_OFF":
            raise PaymentRequired("this organization's subscription has ended; an administrator can renew it under Billing")
        if access == "RESTRICTED" and any(f"{method} {path}".startswith(x) for x in self.rules()["restricted_routes"]
                                          if not re.search(r"/(remove|revoke|reject|suspend|kill|retire)$", path)):       # taking access away always works
            raise PaymentRequired("this needs a paid subscription; an administrator can choose a plan under Billing")

    def people(self, ctx: Ctx) -> int:
        call = system_call(ctx, "billing")
        return sum(self.identity.get(call, u)["principal_type"].startswith("PRN.HUM.WRK.") for u in self.identity.principals_in_state(call, "ACTIVE"))

    def seat_guard(self, ctx: Ctx) -> None:
        """Before a person joins, however they arrive."""
        r, acc = self.rules(), self.account(ctx.tenant)
        if not r or not r["enabled"] or acc is None or acc["state"] == "MANUAL":
            return
        if self.access(ctx.tenant) != "FULL":
            raise PaymentRequired("adding people needs a paid subscription; an administrator can choose a plan under Billing")
        p = self.plan(acc["plan"])
        if p and p["max_people"] is not None and self.people(ctx) >= p["max_people"]:
            raise PaymentRequired(f"the {p['name']} plan includes up to {p['max_people']} people; choose a larger plan under Billing")

    def overview(self, ctx: Ctx) -> dict:
        r, acc = self.rules(), self.account(ctx.tenant)
        if not r or not r["enabled"]:
            return {"enabled": False}
        show = lambda p: {**{k: p[k] for k in ("code", "name", "description", "free", "currency", "interval", "max_people")},                     # noqa: E731
                          "items": [{k: i[k] for k in ("label", "amount", "per_user")} for i in p["items"]]}
        p = self.plan((acc or {}).get("plan"))
        reqs = self.settings.raw(acc["provider"])["definition"]["requests"] if acc and acc["provider"] else {}
        paying = bool(acc) and acc["state"] in PAYING and bool(acc["subscription_id"])
        return {"enabled": True, "access": self.access(ctx.tenant), "people": self.people(ctx), "plan": show(p) if p else None,
                "account": {k: acc[k] for k in ("state", "trial_ends_at", "period_end", "unpaid_since", "cancel_requested")} if acc else None, "trial": r["trial"], "trial_days": r["trial_days"],
                "plans": [show(x) for x in self.list_plans() if x["public"]], "can_choose": not paying, "can_cancel": paying and "cancel" in reqs and not acc["cancel_requested"],
                "can_manage": bool(acc and acc["customer_id"] and "portal" in reqs)}

    # ---- the provider -----------------------------------------------------------------------------------------------------
    def provider(self, uid: str) -> engine.Provider:
        doc, values = self.settings.opened(uid)
        return engine.Provider(doc["definition"], values, self.call_out)

    def _ask(self, uid: str, name: str, v: dict | None = None):
        try:
            status, answer = self.provider(uid).request(name, v)
        except ContractError as e:
            log.warning("payment provider %s: %s", uid, e)
            raise ProviderError("the payment provider cannot be reached right now; try again in a few minutes") from None
        if not 200 <= status < 300:
            log.warning("payment provider %s refused %s: %d %s", uid, name, status, json.dumps(answer)[:300])
            raise ProviderError(f"the payment provider refused the request ({status})", provider_status=status)
        return answer

    def test(self, uid: str) -> dict:
        try:
            self._ask(uid, "test")
            return {"ok": True, "message": "The provider accepted the credentials."}
        except (ProviderError, InvalidRequest) as e:
            return {"ok": False, "message": e.message}

    def _variables(self, ctx: Ctx, plan: dict, people: int) -> dict:
        items = [{**i, "quantity": people if i["per_user"] else 1} for i in plan["items"]]
        seat = next((i for i in items if i["per_user"]), None)
        back = f"{self.origin}/ui/#billing"
        return {"tenant": ctx.tenant, "company": self.tenancy.tenant(ctx.sovereign, ctx.tenant)["name"], "plan": plan["code"], "people": people, "items": items,
                "quantity": seat["quantity"] if seat else 1, "first_price": items[0]["price_ref"], "seat_price": seat["price_ref"] if seat else "", "success_url": back, "cancel_url": back,
                "trial_days": 0, "trial_end": 0}

    def _page(self, uid: str, name: str, v: dict) -> str:
        """A page the provider hosts; anything but an https address is refused."""
        url = engine.find(self._ask(uid, name, v), self.settings.raw(uid)["definition"]["requests"][name]["url"])
        if not isinstance(url, str) or not url.startswith("https://"):
            log.error("payment provider %s: no https address at the configured place in the answer to %s", uid, name)
            raise ProviderError("the payment provider did not return a payment page")
        return url

    def choose(self, call: Call, plan_code: str, email: str) -> dict:
        r, plan = self.rules(), self.plan(plan_code)
        if not r or not r["enabled"]:
            raise GuardFailed("billing is not switched on")
        if plan is None or not plan["public"]:
            raise InvalidRequest("this plan is not on offer")
        acc = self.account(call.ctx.tenant) or self._open(call.ctx, self._sys(), state="MANUAL")
        if acc["state"] in PAYING and acc["subscription_id"]:
            raise GuardFailed("there is a running subscription already; cancel it before choosing another plan")
        people = max(1, self.people(call.ctx))
        if plan["max_people"] is not None and people > plan["max_people"]:
            raise GuardFailed(f"{plan['name']} includes up to {plan['max_people']} people and you have {people}")
        if plan["free"]:
            self._change(call.ctx.tenant, "billing.plan.chosen", lambda a: a.update(state="FREE", plan=plan["code"], trial_ends_at=None, unpaid_since=None))
            return {"url": None, "state": "FREE"}
        v = {**self._variables(call.ctx, plan, people), "email": email}
        if r["trial"] == "WITH_CARD" and not acc["had_subscription"]:
            v.update(trial_days=r["trial_days"], trial_end=(self.clock.now() + r["trial_days"] * DAY) // 1_000_000_000)
        return {"url": self._page(r["provider"], "checkout", v), "state": acc["state"]}

    def _running(self, tenant: str) -> dict:
        acc = self.account(tenant)
        if not acc or not acc["subscription_id"]:
            raise GuardFailed("there is no subscription")
        return acc

    def manage(self, call: Call) -> dict:
        acc = self._running(call.ctx.tenant)
        back = f"{self.origin}/ui/#billing"
        return {"url": self._page(acc["provider"], "portal", {"customer_id": acc["customer_id"], "subscription_id": acc["subscription_id"], "success_url": back, "cancel_url": back})}

    def cancel(self, call: Call) -> dict:
        acc = self._running(call.ctx.tenant)
        if acc["state"] not in PAYING or acc["cancel_requested"]:
            raise GuardFailed("the subscription is already ending")
        self._ask(acc["provider"], "cancel", {"subscription_id": acc["subscription_id"]})
        self._change(call.ctx.tenant, "billing.cancel.requested", lambda a: a.update(cancel_requested=True))
        self.refresh(acc["provider"], acc["subscription_id"])
        return self.overview(call.ctx)

    # ---- what the provider says ----------------------------------------------------------------------------------------------
    def webhook(self, uid: str, headers: dict, body: bytes, event) -> dict:
        try:
            p = self.provider(uid) if self.settings.raw(uid)["kind"] == "PAYMENT" else None
        except NotFound:
            p = None
        if p is None or not p.authentic(headers, body, time.time_ns() // 1_000_000_000):
            raise Unauthenticated("the message's signature is not valid")
        sub = p.about(event)
        if sub:
            self.refresh(uid, sub)
        return {"received": True}

    def refresh(self, uid: str, subscription_id: str) -> None:
        """Asks the provider for the subscription and takes over its state. Fails loudly, so the provider sends the message again."""
        d = self.settings.raw(uid)["definition"]
        answer = self._ask(uid, "fetch", {"subscription_id": subscription_id})
        tenant, code = (engine.find(answer, d["subscription"][k]) for k in ("tenant", "plan"))
        acc, plan = self.account(str(tenant)) if tenant else None, self.plan(str(code)) if code else None
        if acc is None:
            log.warning("payment provider %s: subscription without one of our companies; ignored", uid)
            return
        seat = next((i["price_ref"] for i in (plan or {"items": []})["items"] if i["per_user"]), "")
        got = self.provider(uid).subscription(answer, {"seat_price": seat})
        if got["id"] != subscription_id:
            raise ProviderError("the payment provider answered about another subscription")
        now = self.clock.now()

        def take(a):
            a["checked_at"] = now
            if got["state"] is None:
                a["problem"] = f"unknown status from the payment provider: {str(got['status'])[:60]}"
                return
            mine = a["subscription_id"] == got["id"] and a["provider"] == uid
            if not mine and a["subscription_id"] and a["state"] in PAYING:
                if got["state"] in PAYING:                       # paid twice: keep the first, tell the operator
                    a["problem"] = f"a second subscription is running at the payment provider: {got['id'][:80]}"
                return
            if got["state"] == "PENDING" or (got["state"] == "ENDED" and not mine):
                return
            a.update(provider=uid, subscription_id=got["id"], customer_id=got["customer_id"], item_id=got["item_id"], period_end=got["period_end"], state=got["state"],
                     problem=None, had_subscription=True, plan=plan["code"] if plan else a["plan"], trial_ends_at=None)
            a["unpaid_since"] = None if got["state"] == "ACTIVE" else a["unpaid_since"] or now
            if got["state"] == "ENDED":
                a["cancel_requested"] = False
        before = acc["state"]
        after = self._change(acc["tenant"], "billing.account.synced", take)
        if after.get("problem"):
            log.error("billing of tenant %s: %s", acc["tenant"], after["problem"])
        if after["state"] == "PAST_DUE" and before != "PAST_DUE":
            self._tell(after, "billing_problem", {})

    def _tell(self, acc: dict, template: str, params: dict) -> None:
        ctx = Ctx(acc["tenant"], acc["sovereign"])
        t, sc = self.tenancy.tenant(ctx.sovereign, ctx.tenant), system_call(ctx, "billing")
        for uid in t.get("root_admins", []):
            if self.identity.get(sc, uid)["state"] == "ACTIVE":
                self.notifications.notify(sc, uid, template, {"company": t["name"], "link": f"{self.origin}/ui/#login?tenant={ctx.tenant}", **params})

    def daily(self) -> int:
        """Scheduled: reminders before a trial ends, the number of people for per-person prices, and a look at the provider."""
        r, n, failed = self.rules(), 0, []
        if not r or not r["enabled"]:
            return 0
        for state in ("TRIAL", *PAYING):
            for tenant in self.accounts.find(self._sys(), "state", state):
                acc, now = self.account(tenant), self.clock.now()
                try:
                    if state == "TRIAL":
                        left = (acc["trial_ends_at"] - now) / DAY
                        due = [d for d in r["reminder_days"] if left <= d and d not in acc["reminders"]]
                        if due and left > 0:
                            self._change(tenant, "billing.trial.reminded", lambda a, due=due: a.update(reminders=sorted(set(a["reminders"]) | set(due))))
                            self._tell(acc, "trial_ending", {"date": time.strftime("%Y-%m-%d", time.gmtime(acc["trial_ends_at"] // 10**9))})
                            n += 1
                    elif acc["subscription_id"] and now - acc["checked_at"] >= r["check_every_hours"] * HOUR:
                        if state == "ACTIVE" and r["seat_sync"]:
                            self._sync_people(acc)
                        self.refresh(acc["provider"], acc["subscription_id"])
                        n += 1
                except (DomainError, ContractError) as e:
                    failed.append(tenant)
                    log.warning("billing check of tenant %s failed: %s", tenant, e)
        if failed:
            raise ProviderError(f"billing checks failed for {len(failed)} tenant(s)")
        return n

    def _sync_people(self, acc: dict) -> None:
        plan, ctx = self.plan(acc["plan"]), Ctx(acc["tenant"], acc["sovereign"])
        if not plan or not any(i["per_user"] for i in plan["items"]) or "quantity" not in self.settings.raw(acc["provider"])["definition"]["requests"]:
            return
        people = max(1, self.people(ctx))
        if people != acc["quantity"]:
            self._ask(acc["provider"], "quantity", {**self._variables(ctx, plan, people), "subscription_id": acc["subscription_id"], "item_id": acc["item_id"]})
            self._change(acc["tenant"], "billing.people.synced", lambda a: a.update(quantity=people))
