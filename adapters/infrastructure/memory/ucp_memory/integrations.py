"""Reference adapters for the integration contracts: message channel, identity verification, screening lists.

The document check is real: it parses ICAO 9303 machine-readable zones (TD3 passports) and verifies every
check digit, the composite digit and expiry, so mistyped or altered documents fail. Liveness and face match
are simulated (a real vendor scores a selfie or video); the capture carries the scores the vendor would
return. The screening list is a small fictional list for tests; production loads official lists through a
provider adapter.
"""
from __future__ import annotations

import math
import threading
import uuid

from ucp_contracts import IdentityVerificationProvider, Invalid, MessageChannel, ScreeningListProvider, SpanExporter, Unavailable

from .search_graph import normalize_tokens


class MemoryMessageChannel(MessageChannel):
    """Keeps every message in memory (tests read `sent`); stands in for SMTP, SMS or push gateways."""

    def __init__(self):
        self.sent: list[dict] = []
        self._lock = threading.Lock()

    def send(self, ctx, channel, address, subject, body):
        mid = f"msg-{uuid.uuid4()}"
        with self._lock:
            self.sent.append({"id": mid, "tenant": ctx.tenant, "channel": channel, "to": address, "subject": subject, "body": body})
        return mid

    def last_to(self, address: str) -> dict | None:
        return next((m for m in reversed(self.sent) if m["to"] == address), None)


class NoMessageChannel(MessageChannel):
    """A server without email settings: every send fails visibly (delivery record, metric, log), never silently."""

    def send(self, ctx, channel, address, subject, body):
        raise Unavailable("no message channel is configured (set UCP_SMTP_HOST)")


MRZ_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<")


# ---- ICAO 9303 MRZ -------------------------------------------------------------------------------------------
def mrz_check_digit(field: str) -> str:
    total = 0
    for i, ch in enumerate(field):
        if ch.isdigit():
            v = int(ch)
        elif "A" <= ch <= "Z":
            v = ord(ch) - 55
        elif ch == "<":
            v = 0
        else:
            raise Invalid(f"character {ch!r} is not allowed in an MRZ")
        total += v * (7, 3, 1)[i % 3]
    return str(total % 10)


def _yymmdd(s: str, future: bool) -> str:
    """Two-digit years: expiry dates are in this century; birth years above 30 are taken as 19xx."""
    if len(s) != 6 or not all(ch in "0123456789" for ch in s):
        raise Invalid("an MRZ date is six digits (YYMMDD)")
    yy = int(s[:2])
    century = 2000 if future or yy <= 30 else 1900
    return f"{century + yy:04d}-{s[2:4]}-{s[4:6]}"


def parse_td3(lines: list[str]) -> dict:
    if len(lines) != 2 or any(len(line) != 44 for line in lines):
        raise Invalid("a TD3 machine-readable zone has two lines of 44 characters")
    if any(ch not in MRZ_CHARS for line in lines for ch in line):
        raise Invalid("an MRZ holds only A–Z, 0–9 and <")
    l1, l2 = lines
    if l1[0] != "P":
        raise Invalid("not a passport (TD3) MRZ")
    names = l1[5:].split("<<", 1)
    surname = names[0].replace("<", " ").strip()
    given = names[1].replace("<", " ").strip() if len(names) > 1 else ""
    composite = l2[0:10] + l2[13:20] + l2[21:43]
    checks = [
        ("document_number_check_digit", mrz_check_digit(l2[0:9]) == l2[9]),
        ("birth_date_check_digit", mrz_check_digit(l2[13:19]) == l2[19]),
        ("expiry_date_check_digit", mrz_check_digit(l2[21:27]) == l2[27]),
        ("personal_number_check_digit", l2[42] in ("<", mrz_check_digit(l2[28:42])) if set(l2[28:42]) == {"<"} else mrz_check_digit(l2[28:42]) == l2[42]),
        ("composite_check_digit", mrz_check_digit(composite) == l2[43]),
    ]
    return {"issuer": l1[2:5].replace("<", ""), "surname": surname, "given_names": " ".join(given.split()),
            "document_number": l2[0:9].replace("<", ""), "nationality": l2[10:13].replace("<", ""),
            "birth_date": _yymmdd(l2[13:19], future=False), "sex": l2[20], "expiry_date": _yymmdd(l2[21:27], future=True),
            "_checks": checks}


class ReferenceIdentityVerifier(IdentityVerificationProvider):
    def verify_document(self, ctx, document, as_of):
        if document.get("type") != "PASSPORT":
            return {"checks": [{"name": "supported_document_type", "result": "FAIL"}], "confidence": 0.0, "attributes": {}}
        try:
            parsed = parse_td3([str(x).upper() for x in document.get("mrz", [])])
        except Invalid as ex:
            return {"checks": [{"name": "mrz_format", "result": "FAIL", "detail": str(ex)}], "confidence": 0.0, "attributes": {}}
        checks = [{"name": n, "result": "PASS" if ok else "FAIL"} for n, ok in parsed.pop("_checks")]
        checks.append({"name": "not_expired", "result": "PASS" if parsed["expiry_date"] >= as_of else "FAIL"})
        ok = all(c["result"] == "PASS" for c in checks)
        return {"checks": checks, "confidence": 0.97 if ok else 0.0, "attributes": parsed if ok else {}}

    def verify_liveness(self, ctx, capture, document_attributes):
        live, match = float(capture.get("liveness_score", 0)), float(capture.get("face_match_score", 0))
        checks = [{"name": "liveness", "result": "PASS" if live >= 0.75 else "FAIL"},
                  {"name": "face_match", "result": "PASS" if match >= 0.75 else "FAIL"}]
        return {"checks": checks, "confidence": round(min(live, match), 4)}


FICTIONAL_LIST = [  # (hit_ref, list, list_type, name, birth_date)
    ("SAN-0001", "REFERENCE-SANCTIONS", "SANCTIONS", "Viktor Example Petrov", "1961-02-14"),
    ("SAN-0002", "REFERENCE-SANCTIONS", "SANCTIONS", "Mara Testova", None),
    ("PEP-0001", "REFERENCE-PEP", "PEP", "Anna Maria Eriksson", "1974-08-12"),
]


class ReferenceScreeningList(ScreeningListProvider):
    """Name screening with two safeguards against unequal false positives (measured in tests/test_fairness.py):

    - Tokens are weighted by rarity across the list (inverse document frequency), so sharing a very common family
      name (Kim, Wang, García) counts for less than sharing a rare one.
    - Birth dates are evidence: an exact match raises the score; within a year (day/month swaps, rounding) it is
      neutral-ish; a clear mismatch lowers it strongly, so a namesake with a different birth date is not flagged.
    - Without a birth date on both sides, one name must contain the other (dropped middle names and reordering still
      match); a partial overlap of common tokens is not enough to flag a person.
    """
    THRESHOLD = 0.5

    def __init__(self, entries=None, version: str = "2026-10-01"):
        self.entries, self.version = entries or FICTIONAL_LIST, version
        self._tokens = [set(normalize_tokens(e[3])) for e in self.entries]
        df: dict = {}
        for t in self._tokens:
            for tok in t:
                df[tok] = df.get(tok, 0) + 1
        n = len(self.entries)
        self._idf = {tok: math.log(1 + n / c) for tok, c in df.items()}
        self._idf_unknown = math.log(1 + n)

    def lists(self):
        return [{"list": l, "version": self.version} for l in sorted({e[1] for e in self.entries})]

    def _w(self, tok):
        return self._idf.get(tok, self._idf_unknown)

    @staticmethod
    def _dob_factor(a: str, b: str) -> float:
        if a == b:
            return None
        try:
            ya, yb = int(a[:4]), int(b[:4])
        except ValueError:
            return 0.4
        swapped = a[:4] == b[:4] and a[5:7] == b[8:10] and a[8:10] == b[5:7]
        return 0.85 if swapped or abs(ya - yb) <= 1 and a[5:] == b[5:] else 0.4

    def search(self, ctx, name, birth_date=None):
        q = set(normalize_tokens(name))
        hits = []
        for (ref, lst, typ, n, dob), t in zip(self.entries, self._tokens):
            if not q or not t:
                continue
            union = sum(self._w(x) for x in q | t)
            score = sum(self._w(x) for x in q & t) / union if union else 0.0      # rarity-weighted Jaccard
            if dob and birth_date:
                f = self._dob_factor(dob, birth_date)
                score = min(1.0, score + 0.15) if f is None else score * f
            elif not (q <= t or t <= q):
                score = min(score, self.THRESHOLD - 0.01)   # no birth date to corroborate: a partial name overlap alone is not a hit
            if score >= self.THRESHOLD:
                hits.append({"hit_ref": ref, "list": lst, "list_type": typ, "name": n, "match_score": round(score, 4)})
        return sorted(hits, key=lambda h: -h["match_score"])


class MemorySpanExporter(SpanExporter):
    """Keeps exported spans (tests read `spans`)."""

    def __init__(self):
        self.spans: list[dict] = []
        self._lock = threading.Lock()

    def export(self, spans):
        with self._lock:
            self.spans.extend(spans)
