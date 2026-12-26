"""Verifiable credentials, wallets and trust frameworks (architecture §05.4, §06.9.3, §09.4.2–09.4.4).

Issuer (this tenant): credential types (vct, claim schema, validity, selective disclosure); OpenID4VCI-style
pre-authorized offers redeemed by a wallet that proves its key; SD-JWT VCs bound to that key, with a pairwise
subject identifier (never the platform UID) and a Token Status List entry; revocation flips the bit and
re-signs the list. The issuer stores which principal holds which credential index, never the claim values.

Trust registry: frameworks (operator key, accepted credential types, assurance mapping) admitted by two people;
trust lists signed by the framework operator (anti-rollback sequence) populate the issuer registry with
accredited credential types and assurance ceilings; issuers can also be accredited directly.

Verifier: presentation requests (requested types and claims, purpose, audience, nonce) answered by wallets;
verification checks issuer accreditation for the type, signature, validity, revocation status, disclosures and
key binding; the relying party receives only the claims it asked for (LAW 15).
"""
from __future__ import annotations

import hashlib
import json
import os

from ucp_kernel.crypto import ed25519

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, MINUTE, SECOND, digest, new_uid
from ..federation import jose
from . import sdjwt

VC_SM = StateMachine("VerifiableCredential", {("VALID", "revoke"): "REVOKED"})
FW_SM = StateMachine("TrustFramework", {("PENDING", "approve"): "ACTIVE", ("ACTIVE", "suspend"): "SUSPENDED", ("ACTIVE", "update"): "ACTIVE"})
ASSURANCE = ("LOW", "SUBSTANTIAL", "HIGH")
STATUS_LIST_SIZE = 8 * 1024 * 16              # 131072 entries per list (privacy: large anonymity set)
OFFER_TTL, TOKEN_TTL, REQUEST_TTL = 10 * MINUTE, 5 * MINUTE, 10 * MINUTE


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


class CredentialService:
    def __init__(self, store, identity, kms, clock, tenant_keys, base_url: str, status_resolver=None):
        self.identity, self.kms, self.clock, self.tenant_keys = identity, kms, clock, tenant_keys
        self.base_url = base_url.rstrip("/")
        self.status_resolver = status_resolver          # fn(uri) -> status list JWT, for issuers on other platforms
        self.types = Repository(store, "credential_type", clock)
        self.offers = Repository(store, "credential_offer", clock)
        self.issued = Repository(store, "issued_credential", clock)
        self.lists = Repository(store, "status_list", clock)
        self.frameworks = Repository(store, "trust_framework", clock)
        self.issuers = Repository(store, "trusted_issuer", clock)
        self.requests = Repository(store, "presentation_request", clock)

    # ---- issuer identity ------------------------------------------------------------------------------------------
    def issuer_id(self, call: Call) -> str:
        return f"{self.base_url}/credentials/{call.ctx.tenant}"

    def _key(self, call: Call) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get("credentials") or keys["authority"]

    def public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call))

    def _sign(self, call: Call):
        return lambda b: self.kms.sign(call.ctx, self._key(call), b)

    def metadata(self, call: Call) -> dict:
        iss = self.issuer_id(call)
        types = [self.types.get(call, u)[0] for u in self.types.find(call, "state", "ACTIVE")]
        return {"credential_issuer": iss, "token_endpoint": f"{iss}/token", "credential_endpoint": f"{iss}/credential", "jwks_uri": f"{iss}/jwks",
                "credential_configurations_supported": {t["vct"]: {"format": "dc+sd-jwt", "vct": t["vct"], "claims": t["claims"],
                                                                   "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["EdDSA"]}}}
                                                        for t in types}}

    # ---- credential types and offers ---------------------------------------------------------------------------------
    def define_type(self, call: Call, vct: str, name: str, claims: dict, validity_days: int, assurance: str = "SUBSTANTIAL") -> dict:
        if not vct or not claims or assurance not in ASSURANCE:
            raise InvalidRequest(f"a type needs a vct, a claim schema and an assurance level in {ASSURANCE}")
        if not 1 <= validity_days <= 3650:
            raise InvalidRequest("validity_days must be between 1 and 3650")
        doc = {"uid": vct, "vct": vct, "name": name, "claims": claims, "validity_days": validity_days, "assurance": assurance, "state": "ACTIVE"}
        self.types.create(call, vct, doc, "vc.type.defined", {"vct": vct})
        return doc

    def offer(self, call: Call, subject: str, vct: str, claims: dict) -> dict:
        t = self.types.get(call, vct)[0]
        types = {"string": str, "integer": int, "boolean": bool, "array": list}
        for k, v in claims.items():
            if k not in t["claims"] or not isinstance(v, types.get(t["claims"][k], object)):
                raise InvalidRequest(f"claim {k} is not in the schema or has the wrong type")
        missing = set(t["claims"]) - set(claims)
        if missing:
            raise InvalidRequest(f"missing claims: {sorted(missing)}")
        if self.identity.get(call, subject)["state"] != "ACTIVE":
            raise GuardFailed("the subject is not active")
        code = jose.b64u(os.urandom(24))
        uid = new_uid("vc_offer", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        sealed = self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], json.dumps(claims).encode(), uid.encode())
        self.offers.create(call, _h(code), {"uid": uid, "subject": subject, "vct": vct, "claims_sealed": sealed.hex(),
                                            "expires_at": self.clock.now() + OFFER_TTL,
                                            "state": "OFFERED", "access_token": None, "c_nonce": None},
                           "vc.offer.created", {"offer_ref": uid, "vct": vct, "subject_ref": subject})
        return {"credential_issuer": self.issuer_id(call), "credential_configuration_ids": [vct],
                "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {"pre-authorized_code": code}}}

    def token(self, call: Call, pre_authorized_code: str) -> dict:
        try:
            o, v = self.offers.get(call, _h(pre_authorized_code or ""))
        except NotFound:
            raise GuardFailed("unknown or used pre-authorized code") from None
        if o["state"] != "OFFERED" or self.clock.now() > o["expires_at"]:
            raise GuardFailed("the offer has expired or was already redeemed")
        at, nonce = jose.b64u(os.urandom(24)), jose.b64u(os.urandom(16))
        o.update(state="TOKEN_ISSUED", access_token=_h(at), c_nonce=nonce, token_expires_at=self.clock.now() + TOKEN_TTL)
        self.offers.update(call, _h(pre_authorized_code), v, o, "vc.offer.redeemed", {"offer_ref": o["uid"]})
        return {"access_token": at, "token_type": "Bearer", "expires_in": TOKEN_TTL // SECOND, "c_nonce": nonce}

    def credential(self, call: Call, access_token: str, proof: str) -> dict:
        found = [u for u in self.offers.find(call, "access_token", _h(access_token or ""))]
        if not found:
            raise GuardFailed("invalid access token")
        key = found[0]
        o, v = self.offers.get(call, key)
        now = self.clock.now()
        if o["state"] != "TOKEN_ISSUED" or now > o["token_expires_at"]:
            raise GuardFailed("the access token has expired or was used")
        try:
            unverified = json.loads(jose.b64u_decode(proof.split(".")[1]))
            holder_jwk = unverified["jwk"]
            holder = jose.b64u_decode(holder_jwk["x"])
            p = jose.decode(proof, lambda kid, data, sig: ed25519.verify(holder, data, sig), typ="openid4vci-proof+jwt")
        except (ValueError, KeyError, IndexError):
            raise GuardFailed("the key proof is not a valid openid4vci-proof+jwt") from None
        if p.get("aud") != self.issuer_id(call) or p.get("nonce") != o["c_nonce"] or abs(now // SECOND - int(p.get("iat", 0))) > 300:
            raise GuardFailed("the key proof is for another issuer, another nonce, or stale")
        t = self.types.get(call, o["vct"])[0]
        idx, uri = self._allocate_status(call)
        cid = new_uid("vc", call.ctx.sovereign, call.ctx.tenant, now)
        sub = "urn:pairwise:" + _h(f"{self.issuer_id(call)}|{o['subject']}|{holder_jwk['x']}")[:40]
        plain = {"iss": self.issuer_id(call), "iat": now // SECOND, "exp": (now + t["validity_days"] * DAY) // SECOND, "vct": o["vct"],
                 "sub": sub, "cnf": {"jwk": holder_jwk}, "status": {"status_list": {"idx": idx, "uri": uri}}}
        claims = json.loads(self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], bytes.fromhex(o["claims_sealed"]), o["uid"].encode()))
        cred = sdjwt.issue(plain, claims, jose.kid_for(self.public_key(call)), self._sign(call))
        # the issuer keeps who holds which credential, not the claim values: the offer goes, history included
        self.offers.store.delete(call.ctx, "credential_offer", key, v, "HARD")
        self.issued.create(call, cid, {"uid": cid, "subject": o["subject"], "vct": o["vct"], "status_idx": idx, "status_uri": uri,
                                       "holder_thumbprint": sdjwt.thumbprint(holder_jwk), "exp": plain["exp"], "state": "VALID"},
                           "vc.issued", {"credential_ref": cid, "vct": o["vct"], "subject_ref": o["subject"]},
                           evidence={"evidence_class": "CREDENTIAL", "subject_refs": [o["subject"], cid]})
        return {"format": "dc+sd-jwt", "credential": cred}

    def purge_expired_offers(self, call: Call) -> int:
        """Offers that were never completed are removed once expired (their claims were only ever stored encrypted)."""
        n, now = 0, self.clock.now()
        for state in ("OFFERED", "TOKEN_ISSUED"):
            for u in self.offers.find(call, "state", state):
                o, v = self.offers.get(call, u)
                if now > o["expires_at"]:
                    self.offers.store.delete(call.ctx, "credential_offer", u, v, "HARD")
                    n += 1
        return n

    # ---- status lists ---------------------------------------------------------------------------------------------------
    def _list_uri(self, call: Call, n: int) -> str:
        return f"{self.issuer_id(call)}/status/{n}"

    def _allocate_status(self, call: Call) -> tuple[int, str]:
        sc = system_call(call.ctx, "credentials")
        try:
            d, v = self.lists.get(sc, "current")
        except NotFound:
            d, v = {"uid": "current", "list": 1, "next": 0, "state": "ACTIVE"}, 0
        if d["next"] >= STATUS_LIST_SIZE:
            d["list"], d["next"] = d["list"] + 1, 0
        idx = d["next"]
        d["next"] += 1
        if v:
            self.lists.update(sc, "current", v, d, "vc.status.allocated", {"list": d["list"]})
        else:
            self.lists.create(sc, "current", d, "vc.status.allocated", {"list": d["list"]})
        return idx, self._list_uri(call, d["list"])

    def _bits(self, call: Call, n: int) -> tuple[bytearray, int]:
        try:
            d, v = self.lists.get(call, f"list-{n}")
            return bytearray(bytes.fromhex(d["bits"])), v
        except NotFound:
            return bytearray(STATUS_LIST_SIZE // 8), 0

    def revoke(self, call: Call, cid: str, reason: str) -> dict:
        c = self.issued.get(call, cid)[0]
        n = int(c["status_uri"].rsplit("/", 1)[1])
        bits, v = self._bits(call, n)
        bits[c["status_idx"] // 8] |= 1 << (c["status_idx"] % 8)
        doc = {"uid": f"list-{n}", "bits": bytes(bits).hex(), "state": "ACTIVE"}
        if v:
            self.lists.update(call, f"list-{n}", v, doc, "vc.status.updated", {"list": n})
        else:
            self.lists.create(call, f"list-{n}", doc, "vc.status.updated", {"list": n})
        return self.issued.transition(call, cid, VC_SM, "revoke", "vc.revoked",
                                      payload={"credential_ref": cid, "reason": reason}, evidence={"evidence_class": "CREDENTIAL", "subject_refs": [cid]})

    def status_list_jwt(self, call: Call, n: int) -> str:
        bits, _ = self._bits(call, n)
        now = self.clock.now() // SECOND
        return jose.encode({"iss": self.issuer_id(call), "sub": self._list_uri(call, n), "iat": now, "exp": now + 3600, "ttl": 300,
                            "status_list": {"bits": 1, "lst": sdjwt.encode_status(bits)}}, jose.kid_for(self.public_key(call)), self._sign(call),
                           typ="statuslist+jwt")

    # ---- trust frameworks and the issuer registry ----------------------------------------------------------------------
    def register_framework(self, call: Call, fid: str, operator_public_key: str, accepted_vcts: list[str], assurance_map: dict) -> dict:
        if len(bytes.fromhex(operator_public_key)) != 32:
            raise InvalidRequest("operator_public_key must be a 32-byte Ed25519 key in hex")
        doc = {"uid": fid, "operator_key": operator_public_key, "accepted_vcts": accepted_vcts, "assurance_map": assurance_map, "seq": 0,
               "requested_by": call.actor, "state": "PENDING"}
        self.frameworks.create(call, fid, doc, "trust.framework.registered", {"framework": fid})
        return doc

    def approve_framework(self, call: Call, fid: str) -> dict:
        d = self.frameworks.get(call, fid)[0]
        if call.actor == d["requested_by"]:
            raise GuardFailed("joining a trust framework needs a second person")
        return self.frameworks.transition(call, fid, FW_SM, "approve", "trust.framework.joined", payload={"framework": fid})

    def import_trust_list(self, call: Call, fid: str, trust_list_jwt: str) -> dict:
        fw = self.frameworks.get(call, fid)[0]
        if fw["state"] != "ACTIVE":
            raise GuardFailed("the framework is not active")
        try:
            tl = jose.decode(trust_list_jwt, lambda kid, data, sig: ed25519.verify(bytes.fromhex(fw["operator_key"]), data, sig), typ="trustlist+jwt")
        except ValueError:
            raise GuardFailed("the trust list is not signed by the framework operator") from None
        if int(tl.get("seq", 0)) <= fw["seq"]:
            raise GuardFailed("this trust list is older than the one already imported (rollback)")
        listed = set()
        for e in tl.get("issuers", []):
            vcts = [v for v in e["vcts"] if v in fw["accepted_vcts"]]
            self._upsert_issuer(call, e["iss"], e["jwks"], vcts, e.get("assurance", "LOW"), fid)
            listed.add(e["iss"])
        for u in self.issuers.find(call, "source", fid):                 # dropped from the list: no longer trusted
            if u not in listed:
                d, v = self.issuers.get(call, u)
                d["state"] = "SUSPENDED"
                self.issuers.update(call, u, v, d, "trust.issuer.suspended", {"issuer": u, "framework": fid})
        self.frameworks.transition(call, fid, FW_SM, "update", "trust.framework.list_imported",
                                   mutate=lambda d: d.update(seq=int(tl["seq"])), payload={"framework": fid, "seq": tl["seq"]})
        return {"framework": fid, "issuers": sorted(listed), "seq": tl["seq"]}

    def accredit_issuer(self, call: Call, iss: str, jwks: list[dict], vcts: list[str], assurance: str) -> dict:
        return self._upsert_issuer(call, iss, jwks, vcts, assurance, "LOCAL")

    def _upsert_issuer(self, call, iss, jwks, vcts, assurance, source):
        if assurance not in ASSURANCE:
            raise InvalidRequest(f"assurance in {ASSURANCE}")
        doc = {"uid": iss, "iss": iss, "jwks": jwks, "vcts": sorted(vcts), "assurance": assurance, "source": source, "state": "ACTIVE"}
        try:
            _, v = self.issuers.get(call, iss)
            self.issuers.update(call, iss, v, doc, "trust.issuer.updated", {"issuer": iss, "source": source})
        except NotFound:
            self.issuers.create(call, iss, doc, "trust.issuer.accredited", {"issuer": iss, "source": source})
        return doc

    def _issuer_key(self, call: Call, vct: str):
        def key_for(iss, kid):
            if iss == self.issuer_id(call):
                own = self.public_key(call)
                return own if self.types.find(call, "vct", vct) and jose.kid_for(own) == kid else None
            try:
                d = self.issuers.get(call, iss or "")[0]
            except NotFound:
                return None
            if d["state"] != "ACTIVE" or vct not in d["vcts"]:
                return None                                     # not accredited for this type
            k = next((k for k in d["jwks"] if k.get("kid") == kid), None)
            return jose.b64u_decode(k["x"]) if k else None
        return key_for

    def _assurance(self, call: Call, iss: str, vct: str) -> str:
        if iss == self.issuer_id(call):
            return self.types.get(call, vct)[0]["assurance"]
        return self.issuers.get(call, iss)[0]["assurance"]

    def _status_jwt(self, call: Call, uri: str) -> str | None:
        prefix = f"{self.issuer_id(call)}/status/"
        if uri.startswith(prefix):
            return self.status_list_jwt(call, int(uri[len(prefix):]))
        return self.status_resolver(uri) if self.status_resolver else None

    # ---- verifier -------------------------------------------------------------------------------------------------------
    def presentation_request(self, call: Call, vct: str, claims: list[str], purpose: str, verifier: str | None = None) -> dict:
        if not purpose:
            raise InvalidRequest("say why the claims are needed (purpose)")
        rid = new_uid("vp_request", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        req = {"uid": rid, "requested": [{"vct": vct, "claims": sorted(claims)}], "purpose": purpose, "nonce": jose.b64u(os.urandom(16)),
               "aud": verifier or f"{self.base_url}/verify/{call.ctx.tenant}", "requested_by": call.actor,
               "expires_at": self.clock.now() + REQUEST_TTL, "result": None, "state": "PENDING"}
        self.requests.create(call, rid, req, "vc.presentation.requested", {"request_ref": rid, "vct": vct, "claims": sorted(claims), "purpose": purpose})
        return {k: req[k] for k in ("uid", "requested", "purpose", "nonce", "aud", "expires_at")}

    def verify_presentation(self, call: Call, rid: str, vp_token: str, presenter: str | None = None) -> dict:
        """presenter: the signed-in person who submitted it from their wallet, when known (binds the result to them)."""
        req, v = self.requests.get(call, rid)
        if req["state"] != "PENDING" or self.clock.now() > req["expires_at"]:
            raise GuardFailed("the presentation request is no longer open")
        want = req["requested"][0]
        now_s = self.clock.now() // SECOND
        try:
            out = sdjwt.verify(vp_token, self._issuer_key(call, want["vct"]), now_s, req["aud"], req["nonce"])
            p = out["payload"]
            if p.get("vct") != want["vct"]:
                raise sdjwt.InvalidPresentation("a different credential type was presented")
            st = p.get("status", {}).get("status_list")
            if st:
                lst = self._status_jwt(call, st["uri"])
                if lst is None:
                    raise sdjwt.InvalidPresentation("the credential's status cannot be checked")
                key = self._issuer_key(call, want["vct"])(p["iss"], json.loads(jose.b64u_decode(lst.split(".")[0])).get("kid"))
                if key is None:
                    raise sdjwt.InvalidPresentation("the status list is not from the issuer")
                sl = jose.decode(lst, lambda kid, data, sig: ed25519.verify(key, data, sig), typ="statuslist+jwt")
                if sl.get("sub") != st["uri"] or sdjwt.status_bit(sl["status_list"]["lst"], st["idx"]):
                    raise sdjwt.InvalidPresentation("the credential has been revoked")
            missing = [c for c in want["claims"] if c not in out["claims"]]
            if missing:
                raise sdjwt.InvalidPresentation(f"requested claims not disclosed: {missing}")
        except sdjwt.InvalidPresentation as ex:
            req.update(state="REJECTED", result={"verified": False, "reason": str(ex)})
            self.requests.update(call, rid, v, req, "vc.presentation.rejected", {"request_ref": rid, "reason": str(ex)})
            return req["result"]
        claims = {c: out["claims"][c] for c in want["claims"]}            # only what was asked for (LAW 15)
        result = {"verified": True, "issuer": p["iss"], "vct": p["vct"], "subject": p.get("sub"), "assurance": self._assurance(call, p["iss"], p["vct"]),
                  "holder_thumbprint": sdjwt.thumbprint(out["cnf"]), "claims": claims,
                  "over_disclosed": sorted(set(out["disclosed"]) - set(want["claims"])), "presenter": presenter}
        req.update(state="VERIFIED", result=result)
        self.requests.update(call, rid, v, req, "vc.presentation.verified",
                             {"request_ref": rid, "issuer": p["iss"], "vct": p["vct"], "claims_digest": digest(claims)},
                             evidence={"evidence_class": "CREDENTIAL", "subject_refs": [rid]})
        return result

    def verified_for(self, call: Call, rid: str, presenter: str, vct: str, min_assurance: str = "SUBSTANTIAL") -> dict:
        """A verified presentation of `vct`, made by `presenter` themselves, at or above an assurance level."""
        r = self.result(call, rid)
        if not r.get("verified"):
            raise GuardFailed(f"the presentation was not verified: {r.get('reason')}")
        if r["vct"] != vct:
            raise GuardFailed(f"a {vct} credential is required")
        if r.get("presenter") != presenter:
            raise GuardFailed("the credential must be presented by that person, signed in")
        if ASSURANCE.index(r["assurance"]) < ASSURANCE.index(min_assurance):
            raise GuardFailed(f"the issuer's assurance ({r['assurance']}) is below {min_assurance}")
        return r

    def result(self, call: Call, rid: str) -> dict:
        req = self.requests.get(call, rid)[0]
        if req["state"] == "PENDING":
            raise GuardFailed("no presentation yet")
        return req["result"]
