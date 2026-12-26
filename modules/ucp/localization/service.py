"""Localization (architecture §05.17 L10N): locale negotiation, formatting, and the legal-text registry.

- Locales are BCP 47 tags. Negotiation picks an exact match, then the same language, never a guess.
- Dates and numbers are formatted per locale (a small CLDR-derived table; a production deployment loads CLDR).
- Legal texts (terms, privacy notices, consent notices, succession notices) are LegalTextVariants: one text per
  document kind, jurisdiction, locale and version, approved by someone other than its author, immutable once
  approved, and identified by the digest of its exact text. There is no fallback across jurisdictions: a German
  notice is never served because a French one is missing. Within a jurisdiction, a missing locale falls back
  only to the jurisdiction's own required notice locale.
"""
from __future__ import annotations

import datetime as dt
import hashlib

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine

# date pattern, decimal separator, grouping separator, text direction (CLDR "medium" date forms, simplified)
LOCALES = {
    "en": ("{d:%d} {mon} {d:%Y}", ".", ",", "ltr", ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")),
    "en-US": ("{mon} {d.day}, {d:%Y}", ".", ",", "ltr", ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")),
    "de": ("{d.day}. {mon} {d:%Y}", ",", ".", "ltr", ("Jan.", "Feb.", "März", "Apr.", "Mai", "Juni", "Juli", "Aug.", "Sept.", "Okt.", "Nov.", "Dez.")),
    "fr": ("{d.day} {mon} {d:%Y}", ",", " ", "ltr", ("janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc.")),
    "hi": ("{d.day} {mon} {d:%Y}", ".", ",", "ltr", ("जन॰", "फ़र॰", "मार्च", "अप्रैल", "मई", "जून", "जुल॰", "अग॰", "सित॰", "अक्तू॰", "नव॰", "दिस॰")),
    "ar": ("{d.day} {mon} {d:%Y}", "٫", "٬", "rtl", ("يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر")),
}
DOCUMENT_KINDS = ("TERMS", "PRIVACY_NOTICE", "CONSENT_NOTICE", "SUCCESSION_NOTICE", "COOKIE_NOTICE", "AI_DISCLOSURE")
TEXT_SM = StateMachine("LegalTextVariant", {("DRAFT", "approve"): "APPROVED", ("DRAFT", "withdraw"): "WITHDRAWN",
                                            ("APPROVED", "supersede"): "SUPERSEDED", ("APPROVED", "retire"): "RETIRED"})


def canonical_locale(tag: str) -> str:
    parts = tag.replace("_", "-").split("-")
    if not parts[0].isalpha() or not 2 <= len(parts[0]) <= 3:
        raise InvalidRequest(f"not a BCP 47 language tag: {tag!r}")
    out = [parts[0].lower()]
    for p in parts[1:]:
        out.append(p.upper() if len(p) == 2 else p.title() if len(p) == 4 else p.lower())
    return "-".join(out)


def negotiate(requested: list[str] | str | None, available) -> str | None:
    """First requested tag that matches exactly, else one whose language matches (en-GB → en, en → en-US)."""
    if isinstance(requested, str):                          # an Accept-Language header
        requested = [p.split(";")[0].strip() for p in requested.split(",") if p.strip() and p.strip() != "*"]
    avail = {canonical_locale(a): a for a in available}
    for tag in requested or []:
        try:
            t = canonical_locale(tag)
        except InvalidRequest:
            continue
        if t in avail:
            return avail[t]
        lang = t.split("-")[0]
        if lang in avail:
            return avail[lang]
        same = sorted(a for a in avail if a.split("-")[0] == lang)
        if same:
            return avail[same[0]]
    return None


def _fmt(locale: str):
    return LOCALES.get(locale) or LOCALES.get(locale.split("-")[0]) or LOCALES["en"]


def format_date(ns: int, locale: str) -> str:
    pattern, *_, months = _fmt(locale)
    d = dt.datetime.fromtimestamp(ns / 1e9, dt.timezone.utc).date()
    return pattern.format(d=d, mon=months[d.month - 1])


def format_number(value, locale: str, decimals: int = 0) -> str:
    _, dec, group, *_ = _fmt(locale)
    s = f"{value:,.{decimals}f}"
    return s.replace(",", "\x00").replace(".", dec).replace("\x00", group)


def direction(locale: str) -> str:
    return _fmt(locale)[3]


class LocalizationService:
    def __init__(self, store, jurisdiction, clock):
        self.jurisdiction = jurisdiction
        self.clock = clock
        self.texts = Repository(store, "legal_text", clock)

    @staticmethod
    def _key(kind: str, jurisdiction: str, locale: str, version: str) -> str:
        return f"{kind}:{jurisdiction}:{locale}:{version}"

    def draft(self, call: Call, kind: str, jurisdiction: str, locale: str, version: str, text: str) -> dict:
        if kind not in DOCUMENT_KINDS:
            raise InvalidRequest(f"document kind must be one of {DOCUMENT_KINDS}")
        self.jurisdiction.jurisdiction(jurisdiction)
        locale = canonical_locale(locale)
        if not text.strip():
            raise InvalidRequest("text is required")
        uid = self._key(kind, jurisdiction, locale, version)
        doc = {"uid": uid, "document_kind": kind, "jurisdiction_ref": jurisdiction, "locale": locale, "version": version, "text": text,
               "text_digest": "sha256:" + hashlib.sha256(text.encode()).hexdigest(), "direction": direction(locale),
               "author": call.actor, "approved_by": None, "state": "DRAFT", "slot": f"{kind}:{jurisdiction}:{locale}"}
        self.texts.create(call, uid, doc, "l10n.legal_text.drafted", {"document_kind": kind, "jurisdiction": jurisdiction, "locale": locale,
                                                                     "version": version, "text_digest": doc["text_digest"]})
        return doc

    def approve(self, call: Call, uid: str) -> dict:
        d, _ = self.texts.get(call, uid)
        if call.actor == d["author"]:
            raise GuardFailed("a legal text is approved by someone other than its author")
        for u in self.texts.find(call, "slot", d["slot"]):
            if u != uid and self.texts.get(call, u)[0]["state"] == "APPROVED":
                self.texts.transition(call, u, TEXT_SM, "supersede", "l10n.legal_text.superseded", payload={"by": d["version"]})
        return self.texts.transition(call, uid, TEXT_SM, "approve", "l10n.legal_text.approved",
                                     mutate=lambda x: x.update(approved_by=call.actor, approved_at=self.clock.now()),
                                     payload={"document_kind": d["document_kind"], "jurisdiction": d["jurisdiction_ref"], "locale": d["locale"],
                                              "version": d["version"], "text_digest": d["text_digest"]},
                                     evidence={"evidence_class": "COMPLIANCE", "subject_refs": [uid]})

    def _approved(self, call: Call, kind: str, jurisdiction: str) -> dict:
        out = {}
        for u in self.texts.find(call, "state", "APPROVED"):
            d = self.texts.get(call, u)[0]
            if d["document_kind"] == kind and d["jurisdiction_ref"] == jurisdiction:
                out[d["locale"]] = d
        return out

    def resolve(self, call: Call, kind: str, jurisdiction: str, requested_locales) -> dict:
        """The approved text to show. Fails closed rather than borrowing another jurisdiction's text."""
        variants = self._approved(call, kind, jurisdiction)
        loc = negotiate(requested_locales, variants)
        if loc is None:
            j = self.jurisdiction.jurisdiction(jurisdiction)
            for fallback in j.get("notice_locales", ()):
                if fallback in variants:
                    loc = fallback
                    break
        if loc is None:
            raise NotFound(f"no approved {kind} for {jurisdiction} (texts are never borrowed from another jurisdiction)")
        d = variants[loc]
        return {k: d[k] for k in ("uid", "document_kind", "jurisdiction_ref", "locale", "version", "text", "text_digest", "direction")}

    def gaps(self, call: Call, kind: str, jurisdictions: list[str]) -> dict:
        """Required notice locales with no approved text, per jurisdiction (the deployment checklist)."""
        out = {}
        for j in jurisdictions:
            have = set(self._approved(call, kind, j))
            missing = sorted(set(self.jurisdiction.jurisdiction(j).get("notice_locales", ("en",))) - have)
            if missing:
                out[j] = missing
        return out
