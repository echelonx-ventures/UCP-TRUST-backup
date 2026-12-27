"""WebAuthn / passkeys (W3C WebAuthn Level 2, NIST SP 800-63B-4; architecture §06.2, §19.3).

Registration (ceremony "webauthn.create"): the server issues single-use options; the response is checked for client data
type, challenge, origin and cross-origin use; the authenticator data for the RP ID hash, user presence and verification,
and the attested credential (AAGUID, credential ID, COSE key: EdDSA, ES256 or RS256 ≥ 2048 bits); and the attestation
statement:
- "none": accepted only when the tenant's policy allows unattested authenticators (typical for consumer passkeys);
- "packed": self attestation (signed by the new credential) or a certificate chain (x5c) that must chain to a root the
  tenant trusts for that AAGUID, with the FIDO AAGUID extension matching and the leaf not a CA;
- "fido-u2f": an x5c P-256 certificate over the U2F registration data, likewise chained to a trusted root.
A credential ID can belong to one account only.

Authentication ("webauthn.get"): challenge, origin, RP ID hash, user presence and verification, the signature over
authenticator data ‖ SHA-256(client data), the user handle, and the signature counter. A counter that fails to increase
(when either side is non-zero) means a cloned authenticator: the credential is suspended and the attempt refused.

Assurance (800-63B-4): a passkey with user verification is phishing-resistant AAL2. AAL3 needs a device-bound credential
(not backup-eligible) whose attestation chains to a root the tenant marks as hardware-protected.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

from ucp_kernel import cbor, der, x509
from ucp_kernel.crypto import ed25519, p256, rsa

from ..core.errors import GuardFailed, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, Repository, StateMachine
from ..core.util import MINUTE, new_uid
from .service import AUTHENTICATOR_SM

ALGS = {-8: "EdDSA", -7: "ES256", -257: "RS256"}
FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
CHALLENGE_TTL = 5 * MINUTE
POLICIES = ("NONE_ALLOWED", "TRUSTED_ONLY")
LEVELS = ("SOFTWARE", "HARDWARE")
TXN_SM = StateMachine("WebAuthnCeremony", {("ISSUED", "use"): "USED"})
USE_SM = StateMachine("Authenticator", {("ACTIVE", "use"): "ACTIVE"})


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_decode(s) -> bytes:
    if not isinstance(s, str):
        raise InvalidRequest("expected base64url text")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        raise InvalidRequest("invalid base64url") from None


class CeremonyError(Unauthenticated):
    """A WebAuthn response that fails verification (the reason is logged in evidence, the client sees 401)."""


def parse_auth_data(ad: bytes, attested: bool) -> dict:
    if len(ad) < 37:
        raise CeremonyError("authenticator data too short")
    out = {"rp_id_hash": ad[:32], "flags": ad[32], "sign_count": int.from_bytes(ad[33:37], "big")}
    rest = ad[37:]
    if out["flags"] & FLAG_AT:
        if len(rest) < 18:
            raise CeremonyError("attested credential data truncated")
        out["aaguid"] = rest[:16]
        n = int.from_bytes(rest[16:18], "big")
        if n > 1023 or len(rest) < 18 + n:
            raise CeremonyError("bad credential ID length")
        out["credential_id"] = rest[18:18 + n]
        try:
            key, rest = cbor.decode_prefix(rest[18 + n:])
        except cbor.CborError as e:
            raise CeremonyError(f"credential public key: {e}") from None
        out["cose_key"] = key
    elif attested:
        raise CeremonyError("no attested credential data")
    if out["flags"] & FLAG_ED:
        try:
            out["extensions"], rest = cbor.decode_prefix(rest)
        except cbor.CborError as e:
            raise CeremonyError(f"extensions: {e}") from None
    if rest:
        raise CeremonyError("trailing bytes in authenticator data")
    return out


def cose_to_key(k) -> dict:
    """COSE_Key → {alg, ...} with the key checked (on-curve points, RSA ≥ 2048 bits)."""
    if not isinstance(k, dict):
        raise CeremonyError("COSE key is not a map")
    kty, alg = k.get(1), k.get(3)
    if alg == -8 and kty == 1 and k.get(-1) == 6 and isinstance(k.get(-2), bytes) and len(k[-2]) == 32:
        return {"alg": -8, "x": k[-2].hex()}
    if alg == -7 and kty == 2 and k.get(-1) == 1 and isinstance(k.get(-2), bytes) and isinstance(k.get(-3), bytes):
        try:
            p256.point_from_bytes(k[-2] + k[-3])
        except ValueError as e:
            raise CeremonyError(str(e)) from None
        return {"alg": -7, "x": k[-2].hex(), "y": k[-3].hex()}
    if alg == -257 and kty == 3 and isinstance(k.get(-1), bytes) and isinstance(k.get(-2), bytes):
        n = int.from_bytes(k[-1], "big")
        if n.bit_length() < 2048:
            raise CeremonyError("RSA keys must be at least 2048 bits")
        return {"alg": -257, "n": k[-1].hex(), "e": k[-2].hex()}
    raise CeremonyError("unsupported credential key (EdDSA, ES256 or RS256)")


def key_verify(key: dict, data: bytes, sig: bytes) -> bool:
    if key["alg"] == -8:
        return ed25519.verify(bytes.fromhex(key["x"]), data, sig)
    if key["alg"] == -7:
        return p256.verify(bytes.fromhex(key["x"] + key["y"]), data, sig)
    if key["alg"] == -257:
        return rsa.verify(int(key["n"], 16), int(key["e"], 16), data, sig)
    return False


class WebAuthnService:
    def __init__(self, store, authn, identity, clock, rp_origin: str):
        self.authn, self.identity, self.clock = authn, identity, clock
        self.origin = rp_origin.rstrip("/")
        self.product = lambda: "UCP-TRUST"        # the operator's product name (set by the container)
        self.rp_id = self.origin.split("://", 1)[-1].split(":")[0].split("/")[0]
        self.ceremonies = Repository(store, "webauthn_ceremony", clock)
        self.anchors = Repository(store, "webauthn_anchor", clock)
        self.settings = Repository(store, "webauthn_policy", clock)
        self.credential_index = Repository(store, "webauthn_credential", clock)

    # ---- tenant policy and trust store --------------------------------------------------------------------------------
    def policy(self, call: Call) -> dict:
        try:
            return self.settings.get(call, "policy")[0]
        except NotFound:
            return {"uid": "policy", "attestation": "NONE_ALLOWED", "require_uv": True}

    def set_policy(self, call: Call, attestation: str) -> dict:
        if attestation not in POLICIES:
            raise InvalidRequest(f"attestation policy is one of {POLICIES}")
        doc = {"uid": "policy", "attestation": attestation, "require_uv": True, "state": "ACTIVE"}
        try:
            _, v = self.settings.get(call, "policy")
            self.settings.update(call, "policy", v, doc, "webauthn.policy.changed", {"attestation": attestation})
        except NotFound:
            self.settings.create(call, "policy", doc, "webauthn.policy.changed", {"attestation": attestation})
        return doc

    def add_anchor(self, call: Call, aaguid: str, description: str, roots_pem: list[str], level: str) -> dict:
        """A FIDO metadata-style entry: which roots vouch for authenticators of this AAGUID, and how they protect keys."""
        if level not in LEVELS:
            raise InvalidRequest(f"level is one of {LEVELS}")
        try:
            ag = bytes.fromhex(aaguid.replace("-", ""))
        except ValueError:
            raise InvalidRequest("aaguid must be a UUID") from None
        if len(ag) != 16 or not roots_pem:
            raise InvalidRequest("aaguid must be a UUID and at least one root is required")
        roots = []
        for pem in roots_pem:
            body = "".join(ln for ln in pem.strip().splitlines() if "-----" not in ln)
            try:
                c = x509.parse(base64.b64decode(body))
            except (ValueError, x509.CertificateError) as e:
                raise InvalidRequest(f"root certificate: {e}") from None
            roots.append(c["der"].hex())
        uid = ag.hex()
        doc = {"uid": uid, "aaguid": uid, "description": description, "roots": roots, "level": level, "state": "ACTIVE"}
        try:
            _, v = self.anchors.get(call, uid)
            self.anchors.update(call, uid, v, doc, "webauthn.anchor.changed", {"aaguid": uid, "level": level})
        except NotFound:
            self.anchors.create(call, uid, doc, "webauthn.anchor.changed", {"aaguid": uid, "level": level})
        return doc

    # ---- ceremonies ------------------------------------------------------------------------------------------------------
    def _issue(self, call: Call, kind: str, principal: str | None, extra: dict) -> dict:
        challenge = os.urandom(32)
        uid = new_uid("webauthn", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.ceremonies.create(call, uid, {"uid": uid, "kind": kind, "principal": principal, "challenge": b64u(challenge),
                                           "expires_at": self.clock.now() + CHALLENGE_TTL, "state": "ISSUED", **extra},
                               "webauthn.ceremony.issued", {"kind": kind})
        return {"ceremony": uid, "challenge": b64u(challenge)}

    def _consume(self, call: Call, uid: str, kind: str) -> dict:
        try:
            c, _ = self.ceremonies.get(call, uid)
        except NotFound:
            raise CeremonyError("unknown ceremony") from None
        if c["kind"] != kind or c["state"] != "ISSUED" or self.clock.now() > c["expires_at"]:
            raise CeremonyError("ceremony expired or already used")
        self.ceremonies.transition(call, uid, TXN_SM, "use", "webauthn.ceremony.used", payload={"kind": kind})
        return c

    def _client_data(self, raw_b64: str, kind: str, challenge: str) -> tuple[dict, bytes]:
        raw = b64u_decode(raw_b64)
        try:
            cd = json.loads(raw)
        except ValueError:
            raise CeremonyError("client data is not JSON") from None
        if not isinstance(cd, dict) or cd.get("type") != kind:
            raise CeremonyError(f"client data type must be {kind}")
        if not hmac.compare_digest(str(cd.get("challenge", "")), challenge):
            raise CeremonyError("challenge mismatch")
        if cd.get("origin") != self.origin:
            raise CeremonyError("origin mismatch (phishing-resistant: credentials only work on the real site)")
        if cd.get("crossOrigin") is True:
            raise CeremonyError("cross-origin ceremonies are not accepted")
        return cd, raw

    def registration_options(self, call: Call, principal: str) -> dict:
        p = self.identity.get(call, principal)
        handle = self._user_handle(call, principal)
        existing = [{"type": "public-key", "id": a["material"]["credential_id"]} for a in self.authn._active(call, principal, "PASSKEY")]
        att = self.policy(call)["attestation"]
        binding = b64u(os.urandom(24))                    # only the caller who asked for these options can finish the ceremony
        c = self._issue(call, "webauthn.create", principal, {"binding": hashlib.sha256(binding.encode()).hexdigest()})
        name = next((i["value"] for i in p["identifiers"] if i["namespace"] in ("EMAIL", "USERNAME")), principal)
        return {"ceremony": c["ceremony"], "binding": binding, "publicKey": {
            "rp": {"id": self.rp_id, "name": self.product()}, "user": {"id": handle, "name": name, "displayName": p["display_name"]},
            "challenge": c["challenge"], "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in (-8, -7, -257)],
            "timeout": CHALLENGE_TTL // 1_000_000, "excludeCredentials": existing,
            "authenticatorSelection": {"residentKey": "required", "userVerification": "required"},
            "attestation": "direct" if att == "TRUSTED_ONLY" else "none"}}

    def _user_handle(self, call: Call, principal: str) -> str:
        """An opaque, stable handle (never the principal UID): HMAC of the UID under a per-deployment secret."""
        return b64u(hmac.new(self._handle_secret(call), principal.encode(), hashlib.sha256).digest()[:16])

    def _handle_secret(self, call: Call) -> bytes:
        try:
            return bytes.fromhex(self.settings.get(call, "handle-secret")[0]["secret"])
        except NotFound:
            s = os.urandom(32)
            try:
                self.settings.create(call, "handle-secret", {"uid": "handle-secret", "secret": s.hex(), "state": "ACTIVE"},
                                     "webauthn.handle_secret.created", {})
            except Exception:  # noqa: BLE001 — another process created it first
                pass
            return bytes.fromhex(self.settings.get(call, "handle-secret")[0]["secret"])

    def register(self, call: Call, ceremony: str, binding: str, credential: dict, label: str = "passkey") -> dict:
        try:
            pending = self.ceremonies.get(call, ceremony)[0]
        except NotFound:
            raise CeremonyError("unknown ceremony") from None
        if not isinstance(binding, str) or not hmac.compare_digest(hashlib.sha256(binding.encode()).hexdigest(), pending.get("binding", "")):
            raise CeremonyError("this ceremony belongs to another request")
        c = self._consume(call, ceremony, "webauthn.create")
        principal = c["principal"]
        resp = credential.get("response") if isinstance(credential, dict) else None
        if not isinstance(resp, dict):
            raise InvalidRequest("credential.response is required")
        cd, cd_raw = self._client_data(resp.get("clientDataJSON"), "webauthn.create", c["challenge"])
        try:
            att = cbor.decode(b64u_decode(resp.get("attestationObject")))
        except cbor.CborError as e:
            raise CeremonyError(f"attestation object: {e}") from None
        if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes) or not isinstance(att.get("fmt"), str) \
                or not isinstance(att.get("attStmt"), dict):
            raise CeremonyError("attestation object must hold fmt, attStmt and authData")
        ad = parse_auth_data(att["authData"], attested=True)
        if not hmac.compare_digest(ad["rp_id_hash"], hashlib.sha256(self.rp_id.encode()).digest()):
            raise CeremonyError("RP ID hash mismatch")
        if not ad["flags"] & FLAG_UP:
            raise CeremonyError("user presence is required")
        if not ad["flags"] & FLAG_UV:
            raise CeremonyError("user verification is required")
        if credential.get("rawId") is not None and b64u_decode(credential["rawId"]) != ad["credential_id"]:
            raise CeremonyError("rawId does not match the attested credential")
        key = cose_to_key(ad["cose_key"])
        cdh = hashlib.sha256(cd_raw).digest()
        trust = self._attestation(call, att["fmt"], att["attStmt"], att["authData"], cdh, ad, key)
        cred_id = b64u(ad["credential_id"])
        if self.credential_index.find(call, "credential_id", cred_id) or self._index_get(call, cred_id):
            raise GuardFailed("this credential is already registered")
        be = bool(ad["flags"] & FLAG_BE)
        level = "AAL3" if trust["trust"] == "TRUSTED" and trust.get("level") == "HARDWARE" and not be else "AAL2"
        material = {"credential_id": cred_id, "key": key, "sign_count": ad["sign_count"], "aaguid": ad["aaguid"].hex(),
                    "attestation": trust, "backup_eligible": be, "backed_up": bool(ad["flags"] & FLAG_BS), "max_aal": level,
                    "user_handle": self._user_handle(call, principal), "label": str(label)[:64],
                    "transports": [t for t in resp.get("transports", []) if isinstance(t, str)][:8] if isinstance(resp.get("transports"), list) else []}
        uid = self.authn._add(call, principal, "PASSKEY", "PHISHING_RESISTANT", material)
        self.credential_index.create(call, cred_id, {"uid": cred_id, "credential_id": cred_id, "authenticator": uid, "principal": principal,
                                                     "state": "ACTIVE"}, "webauthn.credential.registered",
                                     {"authenticator_ref": uid, "fmt": att["fmt"], "trust": trust["trust"], "max_aal": level},
                                     evidence={"evidence_class": "AUTHENTICATION", "subject_refs": [principal, uid]})
        return {"authenticator": uid, "credential_id": cred_id, "attestation": trust, "max_aal": level, "backup_eligible": be}

    def _index_get(self, call: Call, cred_id: str):
        try:
            return self.credential_index.get(call, cred_id)[0]
        except NotFound:
            return None

    def _attestation(self, call: Call, fmt: str, stmt: dict, auth_data: bytes, cdh: bytes, ad: dict, key: dict) -> dict:
        policy = self.policy(call)["attestation"]
        signed = auth_data + cdh
        if fmt == "none":
            if stmt:
                raise CeremonyError("a none attestation has an empty statement")
            if policy == "TRUSTED_ONLY":
                raise CeremonyError("this tenant accepts attested authenticators only")
            return {"fmt": "none", "trust": "NONE"}
        if fmt == "packed":
            alg, sig = stmt.get("alg"), stmt.get("sig")
            if alg not in ALGS or not isinstance(sig, bytes):
                raise CeremonyError("packed statement needs alg and sig")
            if "x5c" not in stmt:
                if alg != key["alg"] or not key_verify(key, signed, sig):
                    raise CeremonyError("self attestation signature invalid")
                if policy == "TRUSTED_ONLY":
                    raise CeremonyError("self attestation does not identify the authenticator model")
                return {"fmt": "packed", "trust": "SELF"}
            chain = self._chain(stmt.get("x5c"))
            leaf = chain[0]
            if leaf["version"] != 3 or leaf["is_ca"]:
                raise CeremonyError("attestation certificate must be a v3 end-entity certificate")
            if not x509.public_key_verify(leaf, ALGS[alg], signed, sig):
                raise CeremonyError("attestation signature invalid")
            ext = leaf["extensions"].get(x509.OID_FIDO_AAGUID)
            if ext is not None:
                if ext[0]:
                    raise CeremonyError("the AAGUID extension must not be critical")
                _, inner, _ = der.read(ext[1])
                if inner != ad["aaguid"]:
                    raise CeremonyError("AAGUID in the certificate does not match the authenticator")
            return self._anchor(call, ad["aaguid"], chain, "packed", policy)
        if fmt == "fido-u2f":
            chain = self._chain(stmt.get("x5c"))
            sig = stmt.get("sig")
            if len(chain) != 1 or chain[0]["curve"] != x509.OID_P256 or not isinstance(sig, bytes) or key["alg"] != -7:
                raise CeremonyError("fido-u2f needs one P-256 certificate and an ES256 credential")
            data = b"\x00" + ad["rp_id_hash"] + cdh + ad["credential_id"] + b"\x04" + bytes.fromhex(key["x"] + key["y"])
            if not x509.public_key_verify(chain[0], "ES256", data, sig):
                raise CeremonyError("U2F attestation signature invalid")
            return self._anchor(call, ad["aaguid"], chain, "fido-u2f", policy)
        raise CeremonyError(f"unsupported attestation format {fmt!r}")

    def _chain(self, x5c) -> list[dict]:
        if not isinstance(x5c, list) or not x5c or len(x5c) > 5 or not all(isinstance(c, bytes) for c in x5c):
            raise CeremonyError("x5c must be a list of certificates")
        try:
            return [x509.parse(c) for c in x5c]
        except x509.CertificateError as e:
            raise CeremonyError(str(e)) from None

    def _anchor(self, call: Call, aaguid: bytes, chain: list[dict], fmt: str, policy: str) -> dict:
        anchor = None
        try:
            anchor = self.anchors.get(call, aaguid.hex())[0]
        except NotFound:
            pass
        if anchor is None:
            if aaguid == bytes(16):                                       # U2F devices have no AAGUID: any listed root may vouch
                for u in self.anchors.find(call, "state", "ACTIVE"):
                    a = self.anchors.get(call, u)[0]
                    if self._chains(chain, a):
                        anchor = a
                        break
        if anchor is not None and self._chains(chain, anchor):
            return {"fmt": fmt, "trust": "TRUSTED", "level": anchor["level"], "aaguid": aaguid.hex(), "model": anchor["description"],
                    "leaf_subject": chain[0]["subject"]}
        if policy == "TRUSTED_ONLY":
            raise CeremonyError("the attestation does not chain to a root this tenant trusts for this authenticator")
        return {"fmt": fmt, "trust": "UNTRUSTED", "aaguid": aaguid.hex()}

    def _chains(self, chain: list[dict], anchor: dict) -> bool:
        roots = [x509.parse(bytes.fromhex(r)) for r in anchor["roots"]]
        try:
            x509.verify_chain(chain, roots, self.clock.now())
            return True
        except x509.CertificateError:
            return False

    # ---- authentication --------------------------------------------------------------------------------------------------
    def authentication_options(self, call: Call, username: str | None = None, session: dict | None = None) -> dict:
        allow = []
        principal = session["principal"] if session else None
        if principal is None and username:
            p = self.authn._principal_for_login(call, username)
            principal = p["uid"] if p else None
        if principal:
            allow = [{"type": "public-key", "id": a["material"]["credential_id"]} for a in self.authn._active(call, principal, "PASSKEY")]
        c = self._issue(call, "webauthn.get", session["principal"] if session else None, {"session": session["uid"] if session else None})
        return {"ceremony": c["ceremony"], "publicKey": {"challenge": c["challenge"], "rpId": self.rp_id, "allowCredentials": allow,
                                                         "userVerification": "required", "timeout": CHALLENGE_TTL // 1_000_000}}

    def authenticate(self, call: Call, ceremony: str, credential: dict) -> tuple[str, dict, str]:
        """Verifies an assertion. Returns (principal, authenticator, achieved AAL)."""
        c = self._consume(call, ceremony, "webauthn.get")
        resp = credential.get("response") if isinstance(credential, dict) else None
        if not isinstance(resp, dict) or not isinstance(credential.get("id"), str):
            raise InvalidRequest("credential.id and credential.response are required")
        idx = self._index_get(call, credential["id"])
        if idx is None or idx["state"] != "ACTIVE":
            raise CeremonyError("unknown credential")
        a, _ = self.authn.authenticators.get(call, idx["authenticator"])
        if a["state"] != "ACTIVE":
            raise CeremonyError("credential is not active")
        if c.get("principal") and c["principal"] != a["principal"]:
            raise CeremonyError("step-up must use the session holder's credential")
        cd, cd_raw = self._client_data(resp.get("clientDataJSON"), "webauthn.get", c["challenge"])
        ad_raw = b64u_decode(resp.get("authenticatorData"))
        ad = parse_auth_data(ad_raw, attested=False)
        if not hmac.compare_digest(ad["rp_id_hash"], hashlib.sha256(self.rp_id.encode()).digest()):
            raise CeremonyError("RP ID hash mismatch")
        if not ad["flags"] & FLAG_UP or not ad["flags"] & FLAG_UV:
            raise CeremonyError("user presence and verification are required")
        m = a["material"]
        if resp.get("userHandle") and resp["userHandle"] != m["user_handle"]:
            raise CeremonyError("user handle does not match the credential")
        if not key_verify(m["key"], ad_raw + hashlib.sha256(cd_raw).digest(), b64u_decode(resp.get("signature"))):
            raise CeremonyError("assertion signature invalid")
        if (ad["sign_count"] or m["sign_count"]) and ad["sign_count"] <= m["sign_count"]:
            self.authn.authenticators.transition(call, a["uid"], AUTHENTICATOR_SM, "suspend", "authn.authenticator.clone_suspected",
                                                 payload={"authenticator_ref": a["uid"], "stored": m["sign_count"], "presented": ad["sign_count"]},
                                                 evidence={"evidence_class": "SECURITY", "subject_refs": [a["principal"], a["uid"]]})
            raise CeremonyError("signature counter did not increase: possible cloned authenticator; the passkey is suspended")

        def touch(d):
            d["material"]["sign_count"] = ad["sign_count"]
            d["material"]["backed_up"] = bool(ad["flags"] & FLAG_BS)
            d["last_used_at"] = self.clock.now()
        self.authn.authenticators.transition(call, a["uid"], USE_SM, "use", "authn.authenticator.used", mutate=touch,
                                             payload={"method": "PASSKEY"})
        aal = m["max_aal"] if not (ad["flags"] & FLAG_BE) else "AAL2"
        return a["principal"], a, aal

    def login(self, call: Call, ceremony: str, credential: dict, device_id: str | None, ip: str | None) -> dict:
        try:
            principal, a, aal = self.authenticate(call, ceremony, credential)
        except CeremonyError:
            raise Unauthenticated("passkey sign-in failed") from None
        p = self.authn._check_state(call, self.identity.get(call, principal))
        self.authn._record_success(call, p["uid"], device_id, ip, "PASSKEY", aal)
        return self.authn._new_session(call, p["uid"], aal, ["hwk", "user"], True, device_id, ip)

    def step_up(self, call: Call, token: str, ceremony: str, credential: dict) -> dict:
        s = self.authn.validate(call, token)
        c = self.ceremonies.get(call, ceremony)[0] if ceremony else None
        if c is None or c.get("session") != s["uid"]:
            raise Unauthenticated("this ceremony was not issued for this session")
        try:
            principal, a, aal = self.authenticate(call, ceremony, credential)
        except CeremonyError:
            raise Unauthenticated("passkey step-up failed") from None
        if principal != s["principal"]:
            raise Unauthenticated("step-up must be performed by the session's principal")
        return self.authn._raise_session(call, s, aal, "hwk", True)
