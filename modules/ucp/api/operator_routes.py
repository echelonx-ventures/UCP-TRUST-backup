"""HTTP/JSON routes of the platform operator's console, the tenant's billing page and payment-provider webhooks. Operator
routes need the platform key, and changes also the operator's name (X-Operator), which goes into the evidence."""
from __future__ import annotations

import json
import os
import time
from urllib.parse import urlencode

from ucp_contracts import ContractError

from ..core.errors import DomainError, Forbidden, GuardFailed, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, system_call
from ..localization.service import canonical_locale
from ..notifications.service import TEMPLATES
from ..ops import offsite, platform_texts
from ..ops.platform_settings import PLATFORM
from ..ops.retention import check_retention
from ..tenancy.signup import clean_email, clean_name


def presets() -> list[dict]:
    with open(os.path.join(os.path.dirname(platform_texts.__file__), "provider_presets.json"), encoding="utf-8") as f:
        return json.load(f)


class OperatorRoutes:
    def _operator_routes(self, r):
        r("GET", r"/v1/platform/console", self.op_console, auth="platform")
        r("POST", r"/v1/platform/integrations", self.op_integration, auth="platform")
        r("POST", r"/v1/platform/integrations/(?P<uid>[0-9a-f]+)/(?P<op>enable|disable|remove|test)", self.op_integration_do, auth="platform")
        r("PUT", r"/v1/platform/plans", self.op_plan, auth="platform")
        r("PUT", r"/v1/platform/billing-rules", self.op_rules, auth="platform")
        r("PUT", r"/v1/platform/signup", self.op_signup, auth="platform")
        r("POST", r"/v1/platform/tenants/(?P<tenant>[^/]+)/billing", self.op_tenant_billing, auth="platform")
        r("PUT", r"/v1/platform/(?P<name>brand|texts|rate-limits|retention|web-origins)", self.op_setting, auth="platform")
        # the people who run the platform
        r("GET", r"/v1/auth/operator/options", self.opr_options, auth=None)
        r("POST", r"/v1/auth/operator/login", self.opr_login, auth=None)
        r("POST", r"/v1/auth/operator/enroll", self.opr_enroll, auth=None)
        r("GET", r"/v1/platform/session", self.opr_me, auth="platform")
        r("POST", r"/v1/auth/operator/logout", self.opr_logout, auth=None)
        r("POST", r"/v1/platform/operators", self.opr_invite, auth="platform")
        r("POST", r"/v1/platform/operators/(?P<uid>[^/]+)/(?P<op>reset|role|remove)", self.opr_change, auth="platform")
        r("PUT", r"/v1/platform/key-access", self.opr_key, auth="platform")
        r("GET", r"/v1/branding", self.branding, auth=None)
        # signing in with another service
        r("GET", r"/v1/auth/options", self.ext_options, auth="tenant")
        r("GET", r"/v1/auth/external/start", self.ext_start, auth=None)
        r("GET", r"/v1/auth/external/callback", self.ext_callback, auth=None)
        r("POST", r"/v1/auth/external/finish", self.ext_finish, auth="tenant")
        r("POST", r"/v1/auth/external/link", self.ext_link, auth="session")
        r("POST", r"/v1/me/external/(?P<uid>[^/]+)/remove", self.ext_unlink, auth="session")
        r("GET", r"/v1/sign-in-options", self.ext_allowed, auth="session")
        r("PUT", r"/v1/sign-in-options", self.ext_allow, auth="session")
        # identity checks on a service's page
        r("GET", r"/v1/me/identity-check", self.idc_get, auth="session")
        r("POST", r"/v1/me/identity-check", self.idc_start, auth="session")
        r("POST", r"/v1/identity/webhooks/(?P<uid>[0-9a-f]+)", self.idc_webhook, auth=None)
        r("GET", r"/v1/billing", self.bill_get, auth="session")
        r("POST", r"/v1/billing/checkout", self.bill_checkout, auth="session")
        r("POST", r"/v1/billing/(?P<op>portal|cancel)", self.bill_do, auth="session")
        r("POST", r"/v1/billing/webhooks/(?P<uid>[0-9a-f]+)", self.bill_webhook, auth=None)

    def _op(self, req):
        req.ctx = PLATFORM
        return self.c.tenancy.operator_call(PLATFORM, req.headers.get("x-operator", ""))

    # ---- operator accounts ------------------------------------------------------------------------------------------------
    def opr_options(self, req):
        return 200, {"accounts": bool(self.c.operators.list()), "key": self.c.operators.key_allowed()}

    def opr_login(self, req):
        email, password, totp = req.text("email", "password", "totp")
        req.ctx = PLATFORM
        return 200, self.c.operators.login(email, password, totp, req.client_ip, req.headers.get("x-device-id"))

    def opr_enroll(self, req):
        code, password = req.text("code", "password")
        req.ctx = PLATFORM
        return 201, self.c.operators.enroll(code, password)

    def opr_me(self, req):
        if not req.operator:
            raise Unauthenticated("this is the platform key, not an operator account")
        return 200, req.operator

    def opr_logout(self, req):
        """Not a platform route: someone who may only look must be able to leave, too."""
        auth = req.headers.get("authorization", "")
        if auth.startswith("Operator "):
            self.c.operators.logout(self.c.operators.authenticate(auth[9:].strip()))
            req.ctx = PLATFORM
        return 200, {"signed_out": True}

    def _owner(self, req):
        if req.operator and req.operator["role"] != "OWNER":
            raise Forbidden("only an owner can manage operators")
        return self._op(req)

    def opr_invite(self, req):
        name, email, role = req.text("name", "email", "role")
        return 201, self.c.operators.invite(self._owner(req), clean_name(name, "the name"), clean_email(email, "the email"), role)

    def opr_change(self, req):
        call, op, uid, ops = self._owner(req), req.params["op"], req.params["uid"], self.c.operators
        if op == "role":
            (role,) = req.text("role")
            return 200, ops.set_role(call, req.operator, uid, role)
        return 200, getattr(ops, op)(call, req.operator, uid)

    def opr_key(self, req):
        if not isinstance(req.json.get("allowed"), bool):
            raise InvalidRequest("allowed must be true or false")
        return 200, self.c.operators.set_key_allowed(self._owner(req), req.operator, req.json["allowed"])

    def _hook(self, d: dict) -> dict:
        o = self.c.recovery.origin
        if d["kind"] in ("PAYMENT", "IDENTITY"):
            return {**d, "webhook_url": f"{o}/v1/{'billing' if d['kind'] == 'PAYMENT' else 'identity'}/webhooks/{d['uid']}"}
        return {**d, "return_url": self.c.external.return_url} if d["kind"] == "SIGN_IN" else d

    def op_console(self, req):
        b = self.c.billing
        tenants = self.c.tenancy.overview()
        for t in tenants:
            acc = b.account(t["tenant"])
            t["billing"] = {**{k: acc[k] for k in ("state", "plan", "trial_ends_at", "period_end", "problem")}, "access": b.access(t["tenant"])} if acc else None
        templates = b.templates()
        templates["providers"] = [{"kind": "PAYMENT", **p} for p in templates["providers"]] + presets()
        c = self.c
        return 200, {"operators": c.operators.list(), "key_access": c.operators.key_allowed(), "me": req.operator,
                     "retention": c.retention.settings(), "web_origins": (c.settings.get("web-origins") or {"origins": []})["origins"], "brand": c.brand(), "texts": c.settings.get("texts") or {}, "limits": {k: dict(zip(("per_minute", "at_once"), (round(c.limit(k)[0] * 60, 4), c.limit(k)[1]))) for k in c.rate_limits},
                     "messages": {k: {"secret": t["secret"], "may": platform_texts.placeholders(t)[0], "variants": {x: list(v) for x, v in t["variants"].items()}} for k, t in TEMPLATES.items()},
                     "return_url": c.external.return_url, "templates": templates, "integrations": [self._hook(d) for d in self.c.settings.list()], "plans": b.list_plans(), "rules": b.rules(),
                     "signup": self.c.signups.settings(), "email_ready": self.c.mail.ready, "backups": offsite.status(c), "tenants": tenants}

    def op_integration(self, req):
        kind, name = req.text("kind", "name")
        call, j = self._op(req), req.json
        return 200, self._hook(self.c.settings.save(call, req.opt_text("uid"), kind, name, j.get("definition"), j.get("values") or {}))

    def op_integration_do(self, req):
        uid, op, s = req.params["uid"], req.params["op"], self.c.settings
        if op == "test":
            kind = s.raw(uid)["kind"]
            if kind != "EMAIL":
                return 200, {"PAYMENT": self.c.billing.test, "SIGN_IN": self.c.external.test, "MONITORING": self.c.test_monitoring,
                             "BOT_CHECK": self.c.bot_check.test, "LEAKED_PASSWORDS": self.c.leaked_passwords.test, "BACKUP": self.c.test_backup_storage}.get(kind, self.c.test_checks)(uid)
            (to,) = req.text("to")
            return 200, self.c.test_email(uid, to)
        call = self._op(req)
        if op == "remove":
            s.remove(call, uid)
            return 200, {"removed": uid}
        return 200, self._hook(s.set_state(call, uid, op == "enable"))

    def op_plan(self, req):
        return 200, self.c.billing.save_plan(self._op(req), req.json)

    def op_rules(self, req):
        return 200, self.c.billing.save_rules(self._op(req), req.json)

    def op_setting(self, req):
        name, call = req.params["name"], self._op(req)
        value = {"brand": lambda: platform_texts.check_brand(req.json), "rate-limits": lambda: platform_texts.check_limits(req.json, self.c.rate_limits),
                 "retention": lambda: check_retention(req.json), "web-origins": lambda: platform_texts.check_origins(req.json),
                 "texts": lambda: platform_texts.check_texts(req.json, TEMPLATES, canonical_locale)}[name]()
        return 200, self.c.settings.put(call, name, value)

    def branding(self, req):
        w = self.c.bot_check.widget()
        return 200, {**self.c.brand(), "bot_check": {k: x for k, x in w.items() if k != "sources"} if w else None}

    # ---- another service's sign-in -------------------------------------------------------------------------------------
    @staticmethod
    def _cookie(req) -> str:
        for part in req.headers.get("cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ucp_external":
                return v
        return ""

    def _set_cookie(self, value: str) -> dict:
        secure = "; Secure" if self.c.recovery.origin.startswith("https://") else ""
        return {"Set-Cookie": f"ucp_external={value}; Path=/v1/auth/external; HttpOnly; SameSite=Lax; Max-Age=900{secure}"}

    def _anon(self, req, tenant: str):
        req.ctx = self.c.ctx_for(tenant)
        return Call(ctx=req.ctx, actor="anonymous")

    def ext_options(self, req):
        return 200, {"external": self.c.external.available(req.call)}

    def ext_start(self, req):
        try:
            url, cookie = self.c.external.start(self._anon(req, req.query.get("tenant", "")), req.query.get("provider", ""))
        except DomainError as e:
            return self._back({"tenant": req.query.get("tenant", ""), "problem": e.message})
        return 302, {"redirect": url}, {"Location": url, **self._set_cookie(cookie)}

    @staticmethod
    def _back(q: dict):
        to = "/ui/#external?" + urlencode(q)
        return 302, {"redirect": to}, {"Location": to}

    def ext_callback(self, req):
        tenant, _, secret = req.query.get("state", "").partition(".")
        try:
            call = self._anon(req, tenant)
            if req.query.get("error") or not req.query.get("code"):
                raise GuardFailed("the sign-in was cancelled")
            return self._back({"tenant": tenant, **self.c.external.callback(call, secret, req.query["code"], self._cookie(req))})
        except DomainError as e:
            return self._back({"tenant": tenant if req.ctx else "", "problem": e.message})

    def ext_finish(self, req):
        (code,) = req.text("code")
        return 200, self.c.external.finish(req.call, code, self._cookie(req), req.headers.get("x-device-id"), req.client_ip)

    def ext_link(self, req):
        (uid,) = req.text("provider")
        url, cookie = self.c.external.link(req.call, req.token, uid)
        return 200, {"url": url}, self._set_cookie(cookie)

    def ext_unlink(self, req):
        self.c.external.disconnect(req.call, req.token, req.params["uid"])
        return 200, {"removed": req.params["uid"]}

    def ext_allowed(self, req):
        self._authz(req, "ucp:authenticator.policy")
        return 200, {"services": self.c.external.available(), "allowed": self.c.external.allowed(req.call)}

    def ext_allow(self, req):
        (uids,) = req.need("allowed") if req.json.get("allowed") != [] else ([],)
        self._authz(req, "ucp:authenticator.policy")
        return 200, {"allowed": self.c.external.allow(req.call, uids)}

    # ---- identity checks ------------------------------------------------------------------------------------------------
    def _my_case(self, req) -> dict | None:
        p = self.c.proofing
        cases = [p.get(req.call, u) for u in p.cases.find(req.call, "principal", req.call.actor)]
        return max((d for d in cases if d.get("hosted")), key=lambda d: d["uid"], default=None)

    def idc_get(self, req):
        self._authz(req, "ucp:self.read")
        case, url = self._my_case(req), None
        if case and case["state"] == "COLLECTING":
            got = self.c.proofing.refresh_hosted(req.call, case["uid"])
            case, url = self.c.proofing.get(req.call, case["uid"]), got["url"]
            self.c.flush(req.ctx)
        return 200, {"available": self.c.proofing.hosted.ready, "state": case["state"] if case else None, "valid_until": case["valid_until"] if case else None, "url": url}

    def idc_start(self, req):
        self._authz(req, "ucp:self.manage")
        return 201, self.c.proofing.start_hosted(req.call, f"{self.c.recovery.origin}/ui/#home")

    def idc_webhook(self, req):
        """A signed message only says which check to look at; the outcome is fetched from the service."""
        try:
            session = self.c.proofing.hosted.session_of(req.params["uid"], req.headers, req.raw, req.json, time.time_ns() // 1_000_000_000)
        except (PermissionError, NotFound):
            raise Unauthenticated("the message's signature is not valid") from None
        mine = self.c.proofing.hosted.case_of(req.params["uid"], session) if session else None
        if mine:
            req.ctx = mine[0]
            self.c.proofing.refresh_hosted(system_call(mine[0], "proofing"), mine[1])
        return 200, {"received": True}

    def op_signup(self, req):
        call, on, terms = self._op(req), req.json.get("enabled") is True, (req.opt_text("terms_url") or "").strip()
        if on and not terms.startswith("https://"):
            raise InvalidRequest("sign-up needs the https address of the terms people accept")
        if on and not self.c.mail.ready:
            raise GuardFailed("set up email first: sign-up starts with a confirmation link")
        self.c.settings.put(call, "signup", {"enabled": on, "terms_url": terms})
        return 200, self.c.signups.settings()

    def op_tenant_billing(self, req):
        (action,) = req.text("action")
        call = self._op(req)
        return 200, self.c.billing.operator_set(call, self.c.ctx_for(req.params["tenant"], even_suspended=True), action, req.opt_text("plan"), req.json.get("days"))

    # ---- the tenant's side ----------------------------------------------------------------------------------------------
    def bill_get(self, req):
        self._authz(req, "ucp:billing.manage")
        return 200, self.c.billing.overview(req.ctx)

    def bill_checkout(self, req):
        (plan,) = req.text("plan")
        self._authz(req, "ucp:billing.manage")
        me = self.c.identity.get(req.call, req.call.actor)
        return 200, self.c.billing.choose(req.call, plan, next((i["value"] for i in me["identifiers"] if i["namespace"] == "EMAIL"), ""))

    def bill_do(self, req):
        self._authz(req, "ucp:billing.manage")
        return 200, (self.c.billing.manage if req.params["op"] == "portal" else self.c.billing.cancel)(req.call)

    def bill_webhook(self, req):
        out = self.c.billing.webhook(req.params["uid"], req.headers, req.raw, req.json)
        req.ctx = PLATFORM
        return 200, out


def test_email(settings, build, uid: str, to: str) -> dict:
    from ..tenancy.signup import clean_email
    try:
        build(settings.opened(uid)[1]).send(PLATFORM, "EMAIL", clean_email(to, "the address"), "Test message", "Email is working: this server can send sign-up and security codes.")
        return {"ok": True, "message": f"The mail server accepted a message to {to}. Check the inbox and the spam folder."}
    except ContractError as e:
        return {"ok": False, "message": str(e)}
