"""Notifications (architecture §05.40 NTF): templates, channel endpoints, preferences, and delivery records.

- NotificationTemplate: per-locale subject and body, a category (SECURITY, LEGAL, TRANSACTIONAL, MARKETING) and
  the parameters that are secret (one-time codes). Locale negotiation follows L10N; non-legal templates fall back
  to English, legal ones are rendered from the legal-text registry and never fall back across jurisdictions.
- ChannelEndpoint: a principal's verified address on a channel. The address is stored encrypted with the tenant
  data key and found by digest; it is verified by a code before use; a hard bounce suspends it.
- Preferences: opt-outs per category (SECURITY and LEGAL cannot be opted out of), quiet hours (security
  messages ignore them), and a preferred locale.
- NotificationRequest → one DeliveryRecord per endpoint: QUEUED → SENT → DELIVERED | BOUNCED | FAILED, with
  retries and back-off when the channel is unavailable. Rendering parameters needed for a later attempt are
  sealed in a separate payload document that is hard-deleted once the delivery settles, so codes do not linger
  in version history. Bodies never enter events or evidence.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import secrets

from ucp_contracts import ContractError
from ucp_contracts import NotFound as StoreNotFound

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import MINUTE, digest, new_uid
from ..localization.service import canonical_locale, negotiate

log = logging.getLogger("ucp.notifications")
CATEGORIES = ("SECURITY", "LEGAL", "TRANSACTIONAL", "MARKETING")
MANDATORY = ("SECURITY", "LEGAL")
CHANNELS = ("EMAIL", "SMS", "PUSH")
MAX_ATTEMPTS = 4
BACKOFF = (1 * MINUTE, 5 * MINUTE, 30 * MINUTE)
DELIVERY_SM = StateMachine("DeliveryRecord", {
    ("QUEUED", "send"): "SENT", ("QUEUED", "retry"): "QUEUED", ("QUEUED", "fail"): "FAILED", ("QUEUED", "suppress"): "SUPPRESSED",
    ("SENT", "deliver"): "DELIVERED", ("SENT", "bounce"): "BOUNCED", ("SENT", "fail"): "FAILED", ("DELIVERED", "complain"): "DELIVERED"})
ENDPOINT_SM = StateMachine("ChannelEndpoint", {("UNVERIFIED", "verify"): "VERIFIED", ("VERIFIED", "suspend"): "SUSPENDED",
                                               ("SUSPENDED", "verify"): "VERIFIED", ("UNVERIFIED", "remove"): "REMOVED",
                                               ("VERIFIED", "remove"): "REMOVED", ("SUSPENDED", "remove"): "REMOVED"})

# key -> {category, secret params, variants {locale: (subject, body)}}
TEMPLATES = {
    "verify_email": {"category": "SECURITY", "secret": ("code",), "variants": {
        "en": ("Your verification code", "Your code is {code}. It expires in 10 minutes. If you did not ask for it, ignore this message."),
        "de": ("Ihr Bestätigungscode", "Ihr Code lautet {code}. Er läuft in 10 Minuten ab. Wenn Sie ihn nicht angefordert haben, ignorieren Sie diese Nachricht."),
        "fr": ("Votre code de vérification", "Votre code est {code}. Il expire dans 10 minutes. Si vous ne l'avez pas demandé, ignorez ce message."),
        "hi": ("आपका सत्यापन कोड", "आपका कोड {code} है। यह 10 मिनट में समाप्त हो जाएगा। यदि आपने इसका अनुरोध नहीं किया है, तो इस संदेश को अनदेखा करें।")}},
    "verify_endpoint": {"category": "SECURITY", "secret": ("code",), "variants": {
        "en": ("Confirm this address", "Your code to confirm this address is {code}."),
        "de": ("Adresse bestätigen", "Ihr Code zur Bestätigung dieser Adresse lautet {code}.")}},
    "add_second_factor": {"category": "SECURITY", "secret": ("code",), "variants": {
        "en": ("Code to add a sign-in method", "Your code to add a sign-in method is {code}. It expires in 10 minutes. If you did not ask for it, "
               "someone may know your password: do not share this code, and contact support."),
        "de": ("Code zum Hinzufügen einer Anmeldemethode", "Ihr Code zum Hinzufügen einer Anmeldemethode lautet {code}. Er läuft in 10 Minuten ab. "
               "Wenn Sie ihn nicht angefordert haben, kennt möglicherweise jemand Ihr Passwort: Geben Sie den Code nicht weiter und wenden Sie sich an den Support.")}},
    "signup_confirm": {"category": "SECURITY", "secret": ("link",), "variants": {
        "en": ("Confirm your email address", "Someone, hopefully you, asked to create an organization account with this address.\n\nOpen this link within 24 hours to "
               "confirm and continue:\n\n{link}\n\nIf it was not you, ignore this message; nothing is created without the link.")}},
    "external_connected": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("You can now sign in with {service}", "Your account was connected to {service}: you can sign in with it from now on. If this was not you, remove the connection on your "
               "Account page and contact support."),
        "de": ("Sie können sich jetzt mit {service} anmelden", "Ihr Konto wurde mit {service} verbunden; Sie können sich ab sofort damit anmelden. Wenn Sie das nicht waren, entfernen "
               "Sie die Verbindung auf der Kontoseite und wenden Sie sich an den Support.")}},
    "tenant_ready": {"category": "SECURITY", "secret": ("link",), "variants": {
        "en": ("{company} is ready", "Your organization {company} is ready.\n\nSet up your sign-in here, within 7 days:\n\n{link}\n\nAfterwards, sign in here:\n\n"
               "{sign_in}\n\nYour organization ID is {tenant}. Keep this message: you and your colleagues need the ID to sign in.")}},
    "admin_invite": {"category": "SECURITY", "secret": ("link",), "variants": {
        "en": ("You are an administrator of {company}", "{inviter} created the organization {company} and named you as its second administrator.\n\nSet up your "
               "sign-in here, within 7 days:\n\n{link}\n\nAfterwards, sign in here:\n\n{sign_in}\n\nThe organization ID is {tenant}. If you do not know "
               "{inviter}, ignore this message.")}},
    "person_invite": {"category": "SECURITY", "secret": ("link",), "variants": {
        "en": ("Your account at {company}", "{inviter} invited you to {company}.\n\nSet up your sign-in here, within 7 days:\n\n{link}\n\nAfterwards, sign in "
               "here:\n\n{sign_in}\n\nThe organization ID is {tenant}. If you did not expect this, ignore this message.")}},
    "trial_ending": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("The trial of {company} ends on {date}", "The free trial of {company} ends on {date}. Choose a plan under Billing to keep everything working:\n\n{link}")}},
    "billing_problem": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("A payment for {company} did not go through", "The last payment for {company} did not go through. Please check the payment method under Billing:\n\n{link}")}},
    "password_reset": {"category": "SECURITY", "secret": ("link",), "variants": {
        "en": ("Reset your password", "Open this link within 30 minutes to choose a new password:\n\n{link}\n\nIf you did not ask for it, ignore this "
               "message; your password stays as it is."),
        "de": ("Passwort zurücksetzen", "Öffnen Sie diesen Link innerhalb von 30 Minuten, um ein neues Passwort zu wählen:\n\n{link}\n\nWenn Sie das nicht "
               "angefordert haben, ignorieren Sie diese Nachricht; Ihr Passwort bleibt unverändert.")}},
    "email_change_code": {"category": "SECURITY", "secret": ("code",), "variants": {
        "en": ("Confirm your new email address", "Your code is {code}. It expires in 10 minutes. If you did not ask to use this address, ignore this message."),
        "de": ("Bestätigen Sie Ihre neue E-Mail-Adresse", "Ihr Code lautet {code}. Er läuft in 10 Minuten ab. Wenn Sie diese Adresse nicht verwenden wollten, "
               "ignorieren Sie diese Nachricht.")}},
    "email_changed": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("Your email address was changed", "Your account now uses another email address. Messages will no longer come here. If it was not you, contact support at once."),
        "de": ("Ihre E-Mail-Adresse wurde geändert", "Ihr Konto verwendet jetzt eine andere E-Mail-Adresse. Hier kommen keine Nachrichten mehr an. Wenn Sie das nicht "
               "waren, wenden Sie sich umgehend an den Support.")}},
    "find_organization": {"category": "SECURITY", "secret": ("organizations",), "variants": {
        "en": ("Where to sign in", "Your address has an account here:\n\n{organizations}\n\nIf you did not ask for this, ignore this message.")}},
    "operator_invite": {"category": "SECURITY", "secret": ("link",), "variants": {
        "en": ("Your operator account", "Hello {name},\n\nyou can now help run this platform. Set up your sign-in within 24 hours; you need an authenticator app:\n\n"
               "{link}\n\nIf you did not expect this, ignore this message.")}},
    "password_changed": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("Your password was changed", "The password of your account was just changed and you were signed out everywhere. If it was not you, "
               "contact support at once."),
        "de": ("Ihr Passwort wurde geändert", "Das Passwort Ihres Kontos wurde soeben geändert und Sie wurden überall abgemeldet. Wenn Sie das nicht waren, "
               "wenden Sie sich umgehend an den Support.")}},
    "sign_in_reset": {"category": "SECURITY", "secret": ("code", "link"), "variants": {
        "en": ("Set up your sign-in again", "An administrator reset how you sign in. Your old password, authenticators and sessions no longer work.\n\n"
               "Open this link within 24 hours to set up your sign-in again:\n\n{link}\n\nOr enter this enrollment code yourself: {code}\n\nDo not share "
               "it. If you did not expect this, contact your administrator."),
        "de": ("Richten Sie Ihre Anmeldung neu ein", "Ein Administrator hat Ihre Anmeldung zurückgesetzt. Ihr altes Passwort, Ihre Authentifikatoren und "
               "Sitzungen funktionieren nicht mehr.\n\nÖffnen Sie diesen Link innerhalb von 24 Stunden, um Ihre Anmeldung neu einzurichten:\n\n{link}\n\nOder "
               "geben Sie diesen Registrierungscode selbst ein: {code}\n\nGeben Sie ihn nicht weiter. Wenn Sie das nicht erwartet haben, wenden Sie sich an Ihren "
               "Administrator.")}},
    "account_exists": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("Sign-in help", "Someone tried to register with this address, which already has an account. If it was you, sign in or reset your password."),
        "de": ("Hilfe bei der Anmeldung", "Jemand hat versucht, sich mit dieser Adresse zu registrieren, für die bereits ein Konto besteht. Falls Sie das waren, melden Sie sich an oder setzen Sie Ihr Passwort zurück.")}},
    "guardian_consent": {"category": "LEGAL", "secret": ("code",), "variants": {
        "en": ("Consent needed for {name}", "{name} wants to create an account and needs your consent as parent or guardian. Your code is {code}.")}},
    "dsr_received": {"category": "LEGAL", "secret": (), "variants": {
        "en": ("We received your privacy request", "Your {right} request {ref} was received. We will respond by {deadline}."),
        "de": ("Wir haben Ihre Datenschutzanfrage erhalten", "Ihre Anfrage ({right}) {ref} ist eingegangen. Wir antworten bis zum {deadline}.")}},
    "dsr_completed": {"category": "LEGAL", "secret": (), "variants": {
        "en": ("Your privacy request is complete", "Your {right} request {ref} is {outcome}.")}},
    "life_event_claim": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("Someone reported a life event on your account", "A {kind} report was filed for your account on {date}. If you are able to read this, "
               "sign in before {deadline} and the report will be rejected automatically."),
        "de": ("Für Ihr Konto wurde ein Lebensereignis gemeldet", "Am {date} wurde für Ihr Konto ein Ereignis ({kind}) gemeldet. Wenn Sie dies lesen, "
               "melden Sie sich vor dem {deadline} an; die Meldung wird dann automatisch zurückgewiesen.")}},
    "succession_update": {"category": "LEGAL", "secret": (), "variants": {
        "en": ("Succession update for {name}", "The account of {name} is now {status}. Reference {ref}.")}},
    "continuity_gap": {"category": "TRANSACTIONAL", "secret": (), "variants": {
        "en": ("Continuity coverage gap", "Plan {plan}: role {role} has {have} of {need} required holders.")}},
    "break_glass_opened": {"category": "SECURITY", "secret": (), "variants": {
        "en": ("Break-glass access opened", "Emergency profile {profile} was opened for {who} (incident {incident}). Review it once it closes.")}},
    "breach_subject": {"category": "LEGAL", "secret": (), "variants": {
        "en": ("Important: a personal data incident affecting your account",
               "We are writing about a personal data incident (reference {incident}) that affected your account. {summary}. "
               "Please contact us if you have questions. This notice is sent to you because the law requires it when a "
               "breach is likely to result in a high risk to your rights and freedoms."),
        "de": ("Wichtig: Vorfall mit personenbezogenen Daten zu Ihrem Konto",
               "Wir informieren Sie über einen Vorfall mit personenbezogenen Daten (Referenz {incident}), der Ihr Konto "
               "betroffen hat. {summary}. Bei Fragen wenden Sie sich bitte an uns."),
        "fr": ("Important : incident concernant vos données personnelles",
               "Nous vous informons d'un incident concernant vos données personnelles (référence {incident}). {summary}. "
               "N'hésitez pas à nous contacter pour toute question."),
        "hi": ("महत्वपूर्ण: आपके खाते के व्यक्तिगत डेटा से जुड़ी घटना",
               "हम आपको आपके खाते को प्रभावित करने वाली एक व्यक्तिगत डेटा घटना (संदर्भ {incident}) के बारे में लिख रहे हैं। {summary}। "
               "यदि आपके प्रश्न हों तो कृपया हमसे संपर्क करें।")}},
    "product_news": {"category": "MARKETING", "secret": (), "variants": {
        "en": ("What's new", "{headline}")}},
}


def _hash_code(code: str, salt: str) -> str:
    return hashlib.sha256((salt + code).encode()).hexdigest()


class NotificationService:
    def __init__(self, store, channel, clock, kms=None, tenant_keys=None, identity=None):
        self.channel, self.clock, self.kms, self.tenant_keys, self.identity = channel, clock, kms, tenant_keys, identity
        self.store = store
        self.overrides = lambda: {}              # fn() -> {message: {language: [subject, body]}} the operator wrote
        self.delivery_observers: list = []       # fn(channel, template, "SENT"|"RETRY"|"FAILED"): metrics
        self.templates = Repository(store, "notification_template", clock)
        self.requests = Repository(store, "notification", clock)
        self.deliveries = Repository(store, "delivery", clock)
        self.payloads = Repository(store, "delivery_payload", clock)
        self.endpoints = Repository(store, "channel_endpoint", clock)
        self.prefs = Repository(store, "notification_pref", clock)

    # ---- templates ----------------------------------------------------------------------------------------------
    def define_template(self, call: Call, key: str, category: str, variants: dict, secret_params: list[str] | None = None) -> dict:
        """variants: {locale: {subject, body}}. Tenant templates may not shadow built-in ones."""
        if key in TEMPLATES:
            raise GuardFailed("built-in templates cannot be replaced")
        if category not in CATEGORIES or category == "LEGAL":
            raise InvalidRequest("tenant templates are SECURITY, TRANSACTIONAL or MARKETING (legal texts go through the legal-text registry)")
        if "en" not in {canonical_locale(k) for k in variants}:
            raise InvalidRequest("an English variant is required as the fallback")
        vs = {canonical_locale(k): (v["subject"], v["body"]) for k, v in variants.items()}
        for subject, body in vs.values():
            subject.format_map(_Probe()), body.format_map(_Probe())          # placeholders must be well-formed
        try:
            doc, v = self.templates.get(call, key)
            doc.update(category=category, variants=vs, secret=list(secret_params or []), revision=doc["revision"] + 1)
            self.templates.update(call, key, v, doc, "notification.template.changed", {"template": key, "revision": doc["revision"]})
        except NotFound:
            doc = {"uid": key, "category": category, "variants": vs, "secret": list(secret_params or []), "revision": 1, "state": "ACTIVE"}
            self.templates.create(call, key, doc, "notification.template.changed", {"template": key, "revision": 1})
        return doc

    def _template(self, call: Call, key: str) -> dict:
        if key in TEMPLATES:
            mine = (self.overrides() or {}).get(key)
            return {**TEMPLATES[key], "variants": {**TEMPLATES[key]["variants"], **{k: tuple(v) for k, v in mine.items()}}} if mine else TEMPLATES[key]
        return self.templates.get(call, key)[0]

    def render(self, call: Call, key: str, params: dict, locales) -> tuple[str, str, str]:
        t = self._template(call, key)
        loc = negotiate(locales, t["variants"]) or "en"
        subject, body = t["variants"][loc]
        try:
            return loc, subject.format(**params), body.format(**params)
        except KeyError as e:
            raise InvalidRequest(f"template {key} needs parameter {e}") from None

    # ---- endpoints and preferences ----------------------------------------------------------------------------------
    def _seal(self, call: Call, plaintext: bytes, aad: str) -> str:
        return self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], plaintext, aad.encode()).hex()

    def _open(self, call: Call, sealed: str, aad: str) -> bytes:
        return self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], bytes.fromhex(sealed), aad.encode())

    def add_endpoint(self, call: Call, principal: str, channel: str, address: str, locale: str | None = None) -> dict:
        if channel not in CHANNELS:
            raise InvalidRequest(f"channel must be one of {CHANNELS}")
        if call.actor != principal:
            raise GuardFailed("people add their own contact addresses")
        address = address.strip()
        if channel == "EMAIL" and ("@" not in address or any(c in address for c in "\r\n ")):
            raise InvalidRequest("invalid email address")
        if channel == "SMS" and not (address.startswith("+") and address[1:].isdigit() and 8 <= len(address) <= 16):
            raise InvalidRequest("SMS addresses are E.164 numbers such as +4915112345678")
        adig = digest(address.lower())
        for u in self.endpoints.find(call, "principal", principal):
            e = self.endpoints.get(call, u)[0]
            if e["address_digest"] == adig and e["channel"] == channel and e["state"] != "REMOVED":
                raise GuardFailed("this address is already registered")
        uid = new_uid("endpoint", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        code, salt = f"{secrets.randbelow(10 ** 6):06d}", secrets.token_hex(8)
        doc = {"uid": uid, "principal": principal, "channel": channel, "address_sealed": self._seal(call, address.encode(), uid),
               "address_digest": adig, "locale": canonical_locale(locale) if locale else None, "state": "UNVERIFIED",
               "code_hash": _hash_code(code, salt), "code_salt": salt, "code_expires": self.clock.now() + 10 * MINUTE, "attempts": 0}
        self.endpoints.create(call, uid, doc, "notification.endpoint.added", {"endpoint_ref": uid, "channel": channel})
        self._dispatch_direct(call, "verify_endpoint", channel, address, {"code": code}, [locale or "en"], principal, endpoint=uid)
        return {k: v for k, v in doc.items() if not k.startswith("code_")}

    def verify_endpoint(self, call: Call, uid: str, code: str) -> dict:
        d, v = self.endpoints.get(call, uid)
        if call.actor != d["principal"]:
            raise GuardFailed("only the owner verifies an address")
        if d["attempts"] >= 5 or self.clock.now() > d["code_expires"]:
            raise GuardFailed("the code has expired; add the address again")
        if not hmac.compare_digest(_hash_code(code, d["code_salt"]), d["code_hash"]):
            d["attempts"] += 1
            self.endpoints.update(call, uid, v, d, "notification.endpoint.verification_failed", {"endpoint_ref": uid})
            raise GuardFailed("wrong code")
        return self.endpoints.transition(call, uid, ENDPOINT_SM, "verify", "notification.endpoint.verified",
                                         mutate=lambda x: [x.pop(k, None) for k in ("code_hash", "code_salt", "code_expires")],
                                         payload={"endpoint_ref": uid})

    def remove_endpoint(self, call: Call, uid: str) -> dict:
        d, _ = self.endpoints.get(call, uid)
        if call.actor != d["principal"] and not call.actor.startswith("urn:ucp:system:"):
            raise GuardFailed("only the owner removes an address")
        return self.endpoints.transition(call, uid, ENDPOINT_SM, "remove", "notification.endpoint.removed", payload={"endpoint_ref": uid})

    def endpoints_of(self, call: Call, principal: str) -> list[dict]:
        out = []
        for u in self.endpoints.find(call, "principal", principal):
            e = self.endpoints.get(call, u)[0]
            if e["state"] != "REMOVED":
                out.append({k: e[k] for k in ("uid", "channel", "state", "locale")})
        return out

    def erase_principal(self, call: Call, principal: str) -> int:
        """Erasure: endpoints and preferences go with their version history."""
        n = 0
        for u in self.endpoints.find(call, "principal", principal):
            _, v = self.endpoints.get(call, u)
            self.store.delete(call.ctx, "channel_endpoint", u, v, "HARD")
            n += 1
        try:
            _, v = self.prefs.get(call, principal)
            self.store.delete(call.ctx, "notification_pref", principal, v, "HARD")
        except NotFound:
            pass
        return n

    def preferences(self, call: Call, principal: str) -> dict:
        try:
            return self.prefs.get(call, principal)[0]
        except NotFound:
            return {"uid": principal, "opt_out": [], "quiet_hours": None, "locale": None, "timezone_offset_min": 0}

    def set_preferences(self, call: Call, principal: str, opt_out: list[str] | None = None, quiet_hours: list[int] | None = None,
                        locale: str | None = None, timezone_offset_min: int = 0) -> dict:
        if call.actor != principal:
            raise GuardFailed("people set their own notification preferences")
        bad = set(opt_out or []) - set(CATEGORIES)
        if bad:
            raise InvalidRequest(f"unknown categories {sorted(bad)}")
        if set(opt_out or []) & set(MANDATORY):
            raise GuardFailed("security and legal notices cannot be switched off")
        if quiet_hours is not None and (len(quiet_hours) != 2 or not all(0 <= h <= 23 for h in quiet_hours)):
            raise InvalidRequest("quiet_hours is [start_hour, end_hour] in local time")
        if not -14 * 60 <= timezone_offset_min <= 14 * 60:
            raise InvalidRequest("timezone offset out of range")
        doc = {"uid": principal, "opt_out": sorted(set(opt_out or [])), "quiet_hours": quiet_hours,
               "locale": canonical_locale(locale) if locale else None, "timezone_offset_min": timezone_offset_min, "state": "ACTIVE"}
        try:
            _, v = self.prefs.get(call, principal)
            self.prefs.update(call, principal, v, doc, "notification.preferences.changed", {"opt_out": doc["opt_out"]})
        except NotFound:
            self.prefs.create(call, principal, doc, "notification.preferences.changed", {"opt_out": doc["opt_out"]})
        return doc

    def _quiet_until(self, prefs: dict, now: int) -> int | None:
        qh = prefs.get("quiet_hours")
        if not qh:
            return None
        start, end = qh
        local = dt.datetime.fromtimestamp(now / 1e9, dt.timezone.utc) + dt.timedelta(minutes=prefs.get("timezone_offset_min", 0))
        h = local.hour
        inside = (start <= h < end) if start < end else (h >= start or h < end)
        if not inside:
            return None
        resume = local.replace(hour=end, minute=0, second=0, microsecond=0)
        if resume <= local:
            resume += dt.timedelta(days=1)
        return now + int((resume - local).total_seconds() * 1e9)

    # ---- sending -----------------------------------------------------------------------------------------------
    def send(self, call: Call, template: str, address: str, params: dict, locale: str = "en", channel: str = "EMAIL",
             recipient: str | None = None) -> str:
        """Direct send to an address (before an account exists, or to its identifier address)."""
        return self._dispatch_direct(call, template, channel, address, params, [locale or "en"], recipient)

    def notify(self, call: Call, principal: str, template: str, params: dict, idempotency_key: str | None = None) -> dict:
        """Send to a principal's verified endpoints, honoring preferences. Without one, everything but marketing falls back to
        the principal's email identifier; marketing goes only to addresses the person registered and verified."""
        t = self._template(call, template)
        if idempotency_key:
            for u in self.requests.find(call, "idempotency_key", f"{principal}:{idempotency_key}"):
                return self.requests.get(call, u)[0]
        prefs = self.preferences(call, principal)
        now = self.clock.now()
        uid = new_uid("notification", call.ctx.sovereign, call.ctx.tenant, now)
        targets = []
        for u in self.endpoints.find(call, "principal", principal):
            e = self.endpoints.get(call, u)[0]
            if e["state"] == "VERIFIED":
                targets.append((e["channel"], self._open(call, e["address_sealed"], u).decode(), e["uid"], e.get("locale")))
        if not targets and t["category"] != "MARKETING" and self.identity is not None:
            p = self.identity.get(call, principal)
            email = next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL"), None)
            if email:
                targets.append(("EMAIL", email, None, None))
        locales = [x for x in (prefs.get("locale"), self._principal_locale(call, principal), "en") if x]
        suppressed = t["category"] in prefs.get("opt_out", []) and t["category"] not in MANDATORY
        not_before = None if t["category"] == "SECURITY" else self._quiet_until(prefs, now)
        doc = {"uid": uid, "template": template, "category": t["category"], "recipient": principal, "deliveries": [],
               "idempotency_key": f"{principal}:{idempotency_key}" if idempotency_key else None,
               "state": "SUPPRESSED" if suppressed else "NO_ENDPOINT" if not targets else "ACCEPTED"}
        self.requests.create(call, uid, doc, "notification.requested", {"template": template, "category": t["category"], "recipient_ref": principal,
                                                                        "outcome": doc["state"]})
        if suppressed or not targets:
            return doc
        for channel, address, endpoint, eloc in targets:
            doc["deliveries"].append(self._deliver(call, uid, template, channel, address, params, [eloc, *locales] if eloc else locales,
                                                   principal, endpoint, not_before))
        _, v = self.requests.get(call, uid)
        self.requests.update(call, uid, v, doc, "notification.fanned_out", {"deliveries": len(doc["deliveries"])})
        return doc

    def _principal_locale(self, call: Call, principal: str) -> str | None:
        if self.identity is None:
            return None
        try:
            return self.identity.attr(self.identity.get(call, principal), "locale")
        except NotFound:
            return None

    def _dispatch_direct(self, call, template, channel, address, params, locales, recipient, endpoint=None) -> str:
        uid = new_uid("notification", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        t = self._template(call, template)
        self.requests.create(call, uid, {"uid": uid, "template": template, "category": t["category"], "recipient": recipient,
                                         "deliveries": [], "state": "ACCEPTED", "idempotency_key": None},
                             "notification.requested", {"template": template, "category": t["category"], "recipient_ref": recipient,
                                                        "outcome": "ACCEPTED"})
        d = self._deliver(call, uid, template, channel, address, params, locales, recipient, endpoint, None)
        doc, v = self.requests.get(call, uid)
        doc["deliveries"] = [d]
        self.requests.update(call, uid, v, doc, "notification.fanned_out", {"deliveries": 1})
        return uid

    def _deliver(self, call, request, template, channel, address, params, locales, recipient, endpoint, not_before) -> str:
        now = self.clock.now()
        uid = new_uid("delivery", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "request": request, "template": template, "channel": channel, "address_digest": digest(address.lower()),
               "endpoint": endpoint, "recipient": recipient, "locales": [x for x in locales if x], "attempts": 0,
               "next_attempt_at": not_before or now, "provider_id": None, "state": "QUEUED", "last_error": None}
        self.deliveries.create(call, uid, doc, "notification.queued", {"delivery_ref": uid, "template": template, "channel": channel,
                                                                       "deferred": bool(not_before)})
        self.render(call, template, params, doc["locales"])       # fail fast on missing parameters
        sealed = self._seal(call, json.dumps({"address": address, "params": params}).encode(), uid) if self.kms else None
        self.payloads.create(call, uid, {"uid": uid, "sealed": sealed, "plain": None if sealed else {"address": address, "params": params},
                                         "state": "HELD"}, "notification.payload_held", {"delivery_ref": uid})
        if not not_before:
            self._attempt(call, uid)
        return uid

    def _payload(self, call: Call, uid: str) -> dict:
        p = self.payloads.get(call, uid)[0]
        return json.loads(self._open(call, p["sealed"], uid)) if p["sealed"] else p["plain"]

    def _drop_payload(self, call: Call, uid: str) -> None:
        try:
            _, v = self.payloads.get(call, uid)
            self.store.delete(call.ctx, "delivery_payload", uid, v, "HARD")
        except (NotFound, StoreNotFound):
            pass

    def _attempt(self, call: Call, uid: str) -> dict:
        d, _ = self.deliveries.get(call, uid)
        if d["endpoint"]:
            e = self.endpoints.get(call, d["endpoint"])[0]
            if e["state"] in ("SUSPENDED", "REMOVED") and d["template"] != "verify_endpoint":
                self._drop_payload(call, uid)
                return self.deliveries.transition(call, uid, DELIVERY_SM, "suppress", "notification.suppressed",
                                                  payload={"delivery_ref": uid, "reason": f"ENDPOINT_{e['state']}"})
        pl = self._payload(call, uid)
        _, subject, body = self.render(call, d["template"], pl["params"], d["locales"])
        try:
            mid = self.channel.send(call.ctx, d["channel"], pl["address"], subject, body)
        except ContractError as e:
            transient = getattr(e, "code", "") == "UNAVAILABLE"
            attempts = d["attempts"] + 1
            again = transient and attempts < MAX_ATTEMPTS
            self._observed(d, "RETRY" if again else "FAILED")
            # The reason is the relay's or the configuration's; an address is never logged.
            log.warning("message %s (%s) not sent, attempt %d, %s: %s", uid.rsplit(":", 1)[-1], d["template"], attempts,
                        "will retry" if again else "giving up", e)
            if again:
                return self.deliveries.transition(call, uid, DELIVERY_SM, "retry", "notification.retry_scheduled",
                                                  mutate=lambda x: x.update(attempts=attempts, last_error=e.code,
                                                                            next_attempt_at=self.clock.now() + BACKOFF[attempts - 1]),
                                                  payload={"delivery_ref": uid, "attempt": attempts})
            self._drop_payload(call, uid)
            return self.deliveries.transition(call, uid, DELIVERY_SM, "fail", "notification.failed",
                                              mutate=lambda x: x.update(attempts=attempts, last_error=e.code), payload={"delivery_ref": uid,
                                                                                                                         "error": e.code})
        self._drop_payload(call, uid)
        self._observed(d, "SENT")
        return self.deliveries.transition(call, uid, DELIVERY_SM, "send", "notification.sent",
                                          mutate=lambda x: x.update(attempts=x["attempts"] + 1, provider_id=mid, sent_at=self.clock.now()),
                                          payload={"delivery_ref": uid, "template": d["template"], "channel": d["channel"],
                                                   "recipient_ref": d["recipient"]})

    def handed_over(self, call: Call, request: str) -> bool:
        """True if every delivery of a request reached the message channel. Otherwise what is still queued is cancelled: for
        messages that must not arrive later, because the caller is about to undo what they announce."""
        ok = True
        for uid in self.request(call, request)["deliveries"]:
            state = self.delivery(call, uid)["state"]
            ok = ok and state in ("SENT", "DELIVERED")
            if state == "QUEUED":
                self._drop_payload(call, uid)
                self.deliveries.transition(call, uid, DELIVERY_SM, "suppress", "notification.suppressed", payload={"delivery_ref": uid, "reason": "CANCELLED"})
        return ok

    def _observed(self, d: dict, result: str) -> None:
        for fn in self.delivery_observers:
            fn(d["channel"], d["template"] if d["template"] in TEMPLATES else "tenant", result)      # bounded label values

    def dispatch_due(self, call: Call) -> int:
        """Sends deliveries whose quiet hours or back-off have passed (run by a scheduler)."""
        n, now = 0, self.clock.now()
        for u in self.deliveries.find(call, "state", "QUEUED"):
            if self.deliveries.get(call, u)[0]["next_attempt_at"] <= now:
                self._attempt(call, u)
                n += 1
        return n

    def provider_status(self, call: Call, provider_id: str, status: str) -> dict:
        """Delivery callbacks (DSN, provider webhook): DELIVERED, BOUNCED_HARD, BOUNCED_SOFT, COMPLAINT."""
        hits = self.deliveries.find(call, "provider_id", provider_id)
        if not hits:
            raise NotFound("unknown provider message id")
        uid = hits[0]
        d = self.deliveries.get(call, uid)[0]
        if status == "DELIVERED":
            return self.deliveries.transition(call, uid, DELIVERY_SM, "deliver", "notification.delivered", payload={"delivery_ref": uid})
        if status in ("BOUNCED_HARD", "BOUNCED_SOFT"):
            out = self.deliveries.transition(call, uid, DELIVERY_SM, "bounce", "notification.bounced",
                                             mutate=lambda x: x.update(bounce=status), payload={"delivery_ref": uid, "bounce": status})
            if status == "BOUNCED_HARD" and d["endpoint"]:
                e = self.endpoints.get(call, d["endpoint"])[0]
                if e["state"] == "VERIFIED":
                    self.endpoints.transition(call, d["endpoint"], ENDPOINT_SM, "suspend", "notification.endpoint.suspended",
                                              payload={"endpoint_ref": d["endpoint"], "reason": "HARD_BOUNCE"})
            return out
        if status == "COMPLAINT":
            out = self.deliveries.transition(call, uid, DELIVERY_SM, "complain", "notification.complaint", payload={"delivery_ref": uid})
            if d["recipient"]:
                prefs = self.preferences(call, d["recipient"])
                prefs["opt_out"] = sorted(set(prefs["opt_out"]) | {"MARKETING"})
                try:
                    _, v = self.prefs.get(call, d["recipient"])
                    self.prefs.update(call, d["recipient"], v, prefs, "notification.preferences.changed", {"opt_out": prefs["opt_out"],
                                                                                                          "reason": "COMPLAINT"})
                except NotFound:
                    prefs["state"] = "ACTIVE"
                    self.prefs.create(call, d["recipient"], prefs, "notification.preferences.changed", {"opt_out": prefs["opt_out"],
                                                                                                       "reason": "COMPLAINT"})
            return out
        raise InvalidRequest("status must be DELIVERED, BOUNCED_HARD, BOUNCED_SOFT or COMPLAINT")

    def delivery(self, call: Call, uid: str) -> dict:
        return self.deliveries.get(call, uid)[0]

    def request(self, call: Call, uid: str) -> dict:
        return self.requests.get(call, uid)[0]


class _Probe(dict):
    def __missing__(self, key):
        return ""
