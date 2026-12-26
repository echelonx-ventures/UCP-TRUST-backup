"""Forensics (architecture §05.35): investigations with legal hold, chain of custody and a verifiable export.

Investigation: OPENED → COLLECTING → ANALYZING → (REFERRED) → CLOSED.
- Opening places a legal hold on every subject at once, so nothing in scope can be erased while it runs; closing
  releases it. The lead and every member are people other than the subjects.
- Captures copy what is in scope (evidence records, an aggregate's state now or as of a past time, a subject's
  sessions, or an uploaded external artifact). Selectors must name a subject of the investigation. The content is
  sealed with the tenant data key and stored in the ledger; the capture records its SHA-256 digest and size.
- Chain of custody: every capture, access, custody transfer and export appends an entry hashed over the previous
  one, so a removed or edited entry breaks the chain. Viewing a capture re-checks its digest.
- Referral to an outside party (regulator, law enforcement) needs a second person's approval.
- The export is a bundle of capture contents, the custody chain and a manifest signed with the tenant evidence key;
  `verify_bundle` checks it with nothing but the public key.
"""
from __future__ import annotations

import base64
import hashlib
import json

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import canonical_json, new_uid

INV_SM = StateMachine("Investigation", {
    ("OPENED", "collect"): "COLLECTING", ("COLLECTING", "collect"): "COLLECTING", ("ANALYZING", "collect"): "COLLECTING",
    ("COLLECTING", "analyze"): "ANALYZING", ("ANALYZING", "refer"): "REFERRED", ("ANALYZING", "close"): "CLOSED",
    ("REFERRED", "close"): "CLOSED", ("OPENED", "close"): "CLOSED"})
SOURCES = ("EVIDENCE", "AGGREGATE", "SESSIONS", "EXTERNAL")
READABLE_KINDS = ("principal", "session", "authenticator", "consent_record", "dsr", "registration_session", "device", "digital_key",
                  "agent_instance", "mandate", "life_event_claim", "fraud_case")
MAX_EXTERNAL = 5 * 1024 * 1024


def _entry_hash(e: dict) -> str:
    return hashlib.sha256(canonical_json({k: v for k, v in e.items() if k != "hash"}).encode()).hexdigest()


def verify_chain(chain: list[dict]) -> bool:
    prev = "0" * 64
    for i, e in enumerate(chain):
        if e["seq"] != i or e["prev"] != prev or _entry_hash(e) != e["hash"]:
            return False
        prev = e["hash"]
    return True


class ForensicsService:
    def __init__(self, store, identity, privacy, evidence, ledger, kms, clock, tenant_keys):
        self.store, self.identity, self.privacy, self.evidence, self.ledger, self.kms = store, identity, privacy, evidence, ledger, kms
        self.clock, self.tenant_keys = clock, tenant_keys
        self.cases = Repository(store, "investigation", clock)

    # ---- lifecycle --------------------------------------------------------------------------------------------
    def open(self, call: Call, title: str, subjects: list[str], lead: str, basis: str, classification: str = "RESTRICTED") -> dict:
        if not subjects or not basis or not title:
            raise InvalidRequest("an investigation needs a title, subjects and a basis")
        for s in subjects:
            self.identity.get(call, s)
        if lead in subjects or call.actor in subjects:
            raise GuardFailed("a subject cannot open or lead an investigation into themselves")
        self.identity.get(call, lead)
        now = self.clock.now()
        uid = new_uid("investigation", call.ctx.sovereign, call.ctx.tenant, now)
        hold = self.privacy.place_hold(system_call(call.ctx, "forensics"), subjects, f"investigation {uid}: {basis}", review_days=90)
        doc = {"uid": uid, "title": title, "subjects": sorted(set(subjects)), "lead": lead, "members": [lead], "opened_by": call.actor,
               "basis": basis, "classification": classification, "legal_hold": hold["uid"], "captures": [], "custody": [], "custodian": lead,
               "referral": None, "findings": None, "opened_at": now, "state": "OPENED"}
        self.cases.create(call, uid, doc, "forensics.investigation.opened", {"investigation_ref": uid, "subjects": len(doc["subjects"]),
                                                                             "hold_ref": hold["uid"]},
                          evidence={"evidence_class": "SECURITY", "subject_refs": [uid, *doc["subjects"]]})
        return doc

    def get(self, call: Call, uid: str) -> dict:
        d = self.cases.get(call, uid)[0]
        self._member(call, d)
        return {k: v for k, v in d.items()}

    def _member(self, call: Call, d: dict) -> None:
        if call.actor not in d["members"]:
            raise GuardFailed("only members of the investigation team")

    def _lead(self, call: Call, d: dict) -> None:
        if call.actor != d["lead"]:
            raise GuardFailed("only the lead")

    def add_member(self, call: Call, uid: str, member: str) -> dict:
        d, v = self.cases.get(call, uid)
        self._lead(call, d)
        if member in d["subjects"]:
            raise GuardFailed("a subject cannot join the investigation team")
        self.identity.get(call, member)
        if member not in d["members"]:
            d["members"].append(member)
            self.cases.update(call, uid, v, d, "forensics.member_added", {"investigation_ref": uid, "member_ref": member})
        return d

    def _custody(self, call: Call, d: dict, action: str, capture: str | None, note: str = "") -> dict:
        prev = d["custody"][-1]["hash"] if d["custody"] else "0" * 64
        e = {"seq": len(d["custody"]), "action": action, "capture": capture, "by": call.actor, "at": self.clock.now(), "note": note, "prev": prev}
        e["hash"] = _entry_hash(e)
        d["custody"].append(e)
        return e

    # ---- captures ---------------------------------------------------------------------------------------------
    def capture(self, call: Call, uid: str, source: str, selector: dict, note: str = "") -> dict:
        d, _ = self.cases.get(call, uid)
        self._member(call, d)
        if d["state"] in ("REFERRED", "CLOSED"):
            raise GuardFailed(f"the investigation is {d['state']}")
        if source not in SOURCES:
            raise InvalidRequest(f"source is one of {SOURCES}")
        subj = selector.get("subject")
        if subj not in d["subjects"]:
            raise GuardFailed("captures are limited to the investigation's subjects")
        content = self._collect(call, source, selector, subj)
        raw = canonical_json(content).encode()
        cid = f"cap-{len(d['captures']) + 1:04d}"
        aad = f"{uid}/{cid}".encode()
        ref = self.ledger.put_payload(call.ctx, self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], raw, aad))
        cap = {"id": cid, "source": source, "selector": selector, "digest": "sha256:" + hashlib.sha256(raw).hexdigest(), "size": len(raw),
               "payload_ref": ref, "captured_by": call.actor, "at": self.clock.now(), "note": note}

        def apply(x):
            x["captures"].append(cap)
            self._custody(call, x, "CAPTURED", cid, note)
        self.cases.transition(call, uid, INV_SM, "collect", "forensics.captured",
                              mutate=apply, payload={"investigation_ref": uid, "capture": cid, "source": source, "digest": cap["digest"]},
                              evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        return cap

    def _collect(self, call: Call, source: str, sel: dict, subj: str):
        if source == "EVIDENCE":
            return {"records": self.evidence.query(call.ctx, subject=subj, action_prefix=sel.get("action_prefix"))}
        if source == "SESSIONS":
            return {"sessions": [self.store.load(call.ctx, "session", u)[0] for u in self.store.query(call.ctx, "session", "principal", subj)]}
        if source == "AGGREGATE":
            kind, auid = sel.get("kind"), sel.get("uid", subj)
            if kind not in READABLE_KINDS:
                raise InvalidRequest(f"kind is one of {READABLE_KINDS}")
            doc = self.store.load_as_of(call.ctx, kind, auid, sel["as_of"]) if sel.get("as_of") else self.store.load(call.ctx, kind, auid)[0]
            owner = auid if kind == "principal" else doc.get("principal") or doc.get("subject") or doc.get("holder")
            if owner != subj:
                raise GuardFailed("the aggregate does not belong to the named subject")
            return {"kind": kind, "uid": auid, "as_of": sel.get("as_of"), "document": doc}
        data = base64.b64decode(sel.get("content_b64", ""), validate=True)
        if not data or len(data) > MAX_EXTERNAL:
            raise InvalidRequest("external artifacts are 1 byte to 5 MiB, base64-encoded")
        return {"filename": sel.get("filename", "artifact.bin"), "media_type": sel.get("media_type", "application/octet-stream"),
                "content_b64": base64.b64encode(data).decode(), "source_description": sel.get("description", "")}

    def _read(self, call: Call, d: dict, cap: dict) -> dict:
        sealed = self.ledger.get_payload(call.ctx, cap["payload_ref"])
        if sealed is None:
            raise NotFound("capture content is missing")
        raw = self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], sealed, f"{d['uid']}/{cap['id']}".encode())
        if "sha256:" + hashlib.sha256(raw).hexdigest() != cap["digest"]:
            raise GuardFailed("capture content does not match its recorded digest")
        return json.loads(raw)

    def view(self, call: Call, uid: str, capture: str) -> dict:
        d, v = self.cases.get(call, uid)
        self._member(call, d)
        cap = next((c for c in d["captures"] if c["id"] == capture), None)
        if cap is None:
            raise NotFound("no such capture")
        content = self._read(call, d, cap)
        self._custody(call, d, "ACCESSED", capture)
        self.cases.update(call, uid, v, d, "forensics.accessed", {"investigation_ref": uid, "capture": capture})
        return {"capture": cap, "content": content}

    def transfer_custody(self, call: Call, uid: str, to: str, note: str) -> dict:
        d, v = self.cases.get(call, uid)
        if call.actor != d["custodian"]:
            raise GuardFailed("only the current custodian hands over custody")
        if to not in d["members"]:
            raise GuardFailed("custody passes to a member of the team")
        d["custodian"] = to
        self._custody(call, d, "TRANSFERRED", None, f"to {to}: {note}")
        self.cases.update(call, uid, v, d, "forensics.custody_transferred", {"investigation_ref": uid, "to_ref": to})
        return d

    def verify_custody(self, call: Call, uid: str) -> dict:
        d = self.cases.get(call, uid)[0]
        self._member(call, d)
        ok = verify_chain(d["custody"])
        captured = {e["capture"] for e in d["custody"] if e["action"] == "CAPTURED"}
        return {"chain_valid": ok, "entries": len(d["custody"]), "all_captures_logged": captured == {c["id"] for c in d["captures"]}}

    # ---- analysis, referral, export, close ----------------------------------------------------------------------
    def analyze(self, call: Call, uid: str, findings: str) -> dict:
        d, _ = self.cases.get(call, uid)
        self._lead(call, d)
        return self.cases.transition(call, uid, INV_SM, "analyze", "forensics.analyzing", mutate=lambda x: x.update(findings=findings),
                                     payload={"investigation_ref": uid})

    def request_referral(self, call: Call, uid: str, to: str, legal_basis: str) -> dict:
        d, v = self.cases.get(call, uid)
        self._lead(call, d)
        if d["state"] != "ANALYZING":
            raise GuardFailed("referral follows analysis")
        if not to or not legal_basis:
            raise InvalidRequest("name the recipient and the legal basis")
        d["referral"] = {"to": to, "legal_basis": legal_basis, "requested_by": call.actor, "approved_by": None}
        self.cases.update(call, uid, v, d, "forensics.referral_requested", {"investigation_ref": uid, "to": to})
        return d

    def approve_referral(self, call: Call, uid: str) -> dict:
        d, _ = self.cases.get(call, uid)
        if not d["referral"]:
            raise GuardFailed("no referral requested")
        if call.actor in (d["referral"]["requested_by"], *d["subjects"]):
            raise GuardFailed("a referral is approved by a second person who is not a subject")
        return self.cases.transition(call, uid, INV_SM, "refer", "forensics.referred",
                                     mutate=lambda x: x["referral"].update(approved_by=call.actor, approved_at=self.clock.now()),
                                     payload={"investigation_ref": uid, "to": d["referral"]["to"]},
                                     evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})

    def export(self, call: Call, uid: str) -> dict:
        d, v = self.cases.get(call, uid)
        self._member(call, d)
        if d["state"] not in ("ANALYZING", "REFERRED", "CLOSED"):
            raise GuardFailed("export follows collection")
        items = [{"id": c["id"], "source": c["source"], "digest": c["digest"], "size": c["size"], "content": self._read(call, d, c)}
                 for c in d["captures"]]
        self._custody(call, d, "EXPORTED", None, d["referral"]["to"] if d["referral"] else "internal")
        manifest = {"format": "ucp-forensic-bundle/1", "investigation": uid, "title": d["title"], "basis": d["basis"],
                    "captures": [{k: i[k] for k in ("id", "source", "digest", "size")} for i in items],
                    "custody_head": d["custody"][-1]["hash"], "custody_length": len(d["custody"]),
                    "exported_by": call.actor, "exported_at": self.clock.now(), "referral": d["referral"]}
        key = self.tenant_keys(call.ctx)["evidence"]
        sig = self.kms.sign(call.ctx, key, canonical_json(manifest).encode())
        self.cases.update(call, uid, v, d, "forensics.exported", {"investigation_ref": uid, "captures": len(items)},
                          evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        return {"manifest": manifest, "signature": base64.b64encode(sig).decode(), "public_key": self.kms.get_public(call.ctx, key).hex(),
                "custody": d["custody"], "items": items}

    def close(self, call: Call, uid: str, outcome: str) -> dict:
        d, _ = self.cases.get(call, uid)
        self._lead(call, d)
        if outcome not in ("SUBSTANTIATED", "UNSUBSTANTIATED", "NO_MERIT", "REFERRED_OUT"):
            raise InvalidRequest("outcome is SUBSTANTIATED, UNSUBSTANTIATED, NO_MERIT or REFERRED_OUT")
        out = self.cases.transition(call, uid, INV_SM, "close", "forensics.closed",
                                    mutate=lambda x: x.update(outcome=outcome, closed_at=self.clock.now()),
                                    payload={"investigation_ref": uid, "outcome": outcome},
                                    evidence={"evidence_class": "SECURITY", "subject_refs": [uid, *d["subjects"]]})
        self.privacy.release_hold(system_call(call.ctx, "forensics"), d["legal_hold"])
        return out


def verify_bundle(bundle: dict, verify_ed25519) -> dict:
    """Independent check of an exported bundle. verify_ed25519(public_key_bytes, data, signature) -> bool."""
    m = bundle["manifest"]
    sig_ok = verify_ed25519(bytes.fromhex(bundle["public_key"]), canonical_json(m).encode(), base64.b64decode(bundle["signature"]))
    contents_ok = len(bundle["items"]) == len(m["captures"]) and all(
        "sha256:" + hashlib.sha256(canonical_json(i["content"]).encode()).hexdigest() == c["digest"] and i["id"] == c["id"]
        for i, c in zip(bundle["items"], m["captures"]))
    chain = bundle["custody"]
    chain_ok = verify_chain(chain) and len(chain) == m["custody_length"] and chain[-1]["hash"] == m["custody_head"]
    return {"signature": sig_ok, "contents": contents_ok, "custody": chain_ok, "valid": sig_ok and contents_ok and chain_ok}
