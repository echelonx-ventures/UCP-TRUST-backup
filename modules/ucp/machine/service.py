"""Machine and workload identity (architecture §05.5, §06 ServiceIdentity/Secret, §19.1.4, §25.2, CAP-MID-01).

Workload assurance levels (ASR.WAL): WAL0 static secret (legacy, restricted tier) · WAL1 signed assertion ·
WAL2 key-bound client (private key never leaves the workload) · WAL3 attested runtime.

- Services are principals (PRN.MCH.SERVICE) in a trust domain, with an owner (LAW 6), an attestation policy
  (allowed compute platforms, artifact digests, placements in the sovereign domain) and a credential TTL ≤ 24 h.
- A workload gets a credential only after its compute platform attests it against that policy: the evidence is
  signed by a registered platform attestation key, answers a single-use nonce, names an allowed artifact and an
  allowed placement. The workload's own key is bound by a proof-of-possession signature over the attestation.
  Credentials are short-lived; renewal means attesting again.
- Workloads sign their API requests (`Workload <uid> <ts> <sig>`); revocation and expiry apply at once.
- Key-bound API clients (WAL2) replace static secrets for new integrations; secret-based clients stay WAL0 and
  are flagged restricted tier.
- Transaction tokens (§19.1.4): a workload acting for a person obtains a signed, short-lived token carrying the
  original subject, purpose and audience; sensitive operations require one whose audience is the calling service,
  so a compromised service cannot act outside the calling transaction (confused-deputy prevention).
- Federation: another trust domain's issuer key and a service mapping, approved by two people; its credentials
  are exchanged for local ones that never outlive the foreign credential or assert more assurance than it had.
- Secrets: envelope-encrypted under the tenant data key; readable only by attested workloads of allowed
  services; every read and rotation is evidence; values never enter events or evidence.
"""
from __future__ import annotations

import base64
import hashlib
import os

from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519

from ..core import signed_request
from ..core.errors import GuardFailed, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, MINUTE, canonical_json, new_uid

SERVICE_SM = StateMachine("ServiceIdentity", {("ACTIVE", "retire"): "RETIRED", ("ACTIVE", "update"): "ACTIVE"})
WORKLOAD_SM = StateMachine("WorkloadIdentity", {("ACTIVE", "renew"): "ACTIVE", ("ACTIVE", "revoke"): "REVOKED", ("ACTIVE", "update"): "ACTIVE"})
FED_SM = StateMachine("TrustDomainFederation", {("PENDING", "approve"): "ACTIVE", ("ACTIVE", "suspend"): "SUSPENDED"})
WAL_RANK = {"WAL0": 0, "WAL1": 1, "WAL2": 2, "WAL3": 3}
NONCE_TTL, TXN_TTL, MAX_TTL = 5 * MINUTE, 5 * MINUTE, 24 * HOUR


class MachineIdentityService:
    def __init__(self, store, identity, kms, decisions, evidence, clock, tenant_keys, system):
        self.identity, self.kms, self.decisions, self.evidence = identity, kms, decisions, evidence
        self.clock, self.tenant_keys, self.system = clock, tenant_keys, system
        self.platforms = Repository(store, "compute_platform", clock)
        self.services = Repository(store, "service_identity", clock)
        self.workloads = Repository(store, "workload_identity", clock)
        self.nonces = Repository(store, "workload_nonce", clock)
        self.key_clients = Repository(store, "key_client", clock)
        self.federations = Repository(store, "trust_federation", clock)
        self.secrets = Repository(store, "secret", clock)

    def _key(self, call: Call) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get("machine") or keys["authority"]

    def issuer_public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call))

    def _sign(self, call: Call, obj: dict) -> dict:
        return {**obj, "signature": base64.b64encode(self.kms.sign(call.ctx, self._key(call), canonical_json(obj).encode())).decode()}

    def _verify_own(self, call: Call, signed: dict) -> bool:
        body = {k: v for k, v in signed.items() if k != "signature"}
        try:
            return ed25519.verify(self.issuer_public_key(call), canonical_json(body).encode(), base64.b64decode(signed.get("signature", "")))
        except (ValueError, TypeError):
            return False

    def trust_domain(self, call: Call) -> str:
        return f"{call.ctx.tenant}.{call.ctx.sovereign}.ucp"

    # ---- platforms and services ------------------------------------------------------------------------------------
    def register_platform(self, call: Call, name: str, attestation_public_key: str, placements: list[str]) -> dict:
        if len(bytes.fromhex(attestation_public_key)) != 32:
            raise InvalidRequest("attestation_public_key must be a 32-byte Ed25519 key in hex")
        doc = {"uid": name, "name": name, "attestation_key": attestation_public_key, "placements": placements, "state": "ACTIVE"}
        self.platforms.create(call, name, doc, "machine.platform.registered", {"platform": name})
        return doc

    def register_service(self, call: Call, name: str, owner: str, attestation_policy: dict, credential_ttl_s: int = 3600) -> dict:
        if credential_ttl_s * 1_000_000_000 > MAX_TTL or credential_ttl_s < 60:
            raise InvalidRequest("credential_ttl must be between 1 minute and 24 hours")
        pol = {"platforms": attestation_policy.get("platforms") or [], "artifact_digests": attestation_policy.get("artifact_digests") or [],
               "placements": attestation_policy.get("placements") or []}
        if not pol["platforms"] or not pol["artifact_digests"]:
            raise InvalidRequest("an attestation policy names at least one platform and one artifact digest")
        for p in pol["platforms"]:
            plat = self.platforms.get(call, p)[0]
            if pol["placements"] and not set(pol["placements"]) <= set(plat["placements"]):
                raise InvalidRequest("policy placements must be placements the platform offers")
        sc = system_call(call.ctx, "machine")
        uid = self.identity.create_principal(sc, "PRN.MCH.SERVICE", name, [{"namespace": "USERNAME", "value": f"svc-{name}-{call.ctx.tenant}"}],
                                             verified_by="SERVICE_REGISTRATION", accountable=[owner])
        self.identity.activate(sc, uid)
        doc = {"uid": uid, "name": name, "trust_domain": self.trust_domain(call), "spiffe_id": f"ucp://{self.trust_domain(call)}/{name}", "owner": owner,
               "attestation_policy": pol, "credential_ttl": credential_ttl_s * 1_000_000_000, "state": "ACTIVE"}
        self.services.create(call, uid, doc, "machine.service.registered", {"service_ref": uid, "trust_domain": doc["trust_domain"], "owner_ref": owner})
        return doc

    def service(self, call: Call, uid: str) -> dict:
        return self.services.get(call, uid)[0]

    def service_by_name(self, call: Call, name: str) -> dict:
        found = [self.service(call, u) for u in self.services.find(call, "name", name)]
        if not found:
            raise NotFound(f"no service {name}")
        return found[0]

    def retire_service(self, call: Call, uid: str) -> dict:
        for w in self.workloads.find(call, "service", uid):
            if self.workloads.get(call, w)[0]["state"] == "ACTIVE":
                self.revoke_workload(call, w, "SERVICE_RETIRED")
        return self.services.transition(call, uid, SERVICE_SM, "retire", "machine.service.retired", payload={"service_ref": uid})

    # ---- attested workload credentials (WAL3) -------------------------------------------------------------------------------
    def challenge(self, call: Call, service: str) -> str:
        self.service(call, service)
        nonce = os.urandom(32).hex()
        self.nonces.create(system_call(call.ctx, "machine"), nonce, {"service": service, "expires_at": self.clock.now() + NONCE_TTL, "state": "ISSUED"},
                           "machine.nonce.issued", {"service_ref": service})
        return nonce

    def issue_credential(self, call: Call, service: str, platform: str, evidence: dict, workload_public_key: str, proof: str,
                         deployment_ref: str | None = None) -> dict:
        """evidence: {evidence: b64 UCB map {1 artifact digest, 2 nonce, 3 placement, 4 deployment}, signature: b64} from the
        compute platform; proof: the workload key's signature over the evidence bytes (proof of possession)."""
        svc = self.service(call, service)
        if svc["state"] != "ACTIVE":
            raise GuardFailed("the service is retired")
        pol = svc["attestation_policy"]
        if platform not in pol["platforms"]:
            raise GuardFailed("this compute platform is not allowed by the service's attestation policy")
        plat = self.platforms.get(call, platform)[0]
        try:
            ev_bytes, sig = base64.b64decode(evidence["evidence"]), base64.b64decode(evidence["signature"])
            ev = ucb.decode(ev_bytes)
            digest, nonce, placement, dep = ev[1].data.hex(), ev[2].hex(), ev[3], ev[4]
        except (KeyError, ValueError, TypeError, AttributeError, ucb.NonCanonical):
            raise InvalidRequest("malformed attestation evidence") from None
        if not ed25519.verify(bytes.fromhex(plat["attestation_key"]), ev_bytes, sig):
            raise GuardFailed("the evidence is not signed by the platform's attestation key")
        sc = system_call(call.ctx, "machine")
        try:
            n, nv = self.nonces.get(sc, nonce)
        except NotFound:
            raise GuardFailed("unknown attestation nonce") from None
        if n["service"] != service or n["state"] != "ISSUED" or self.clock.now() > n["expires_at"]:
            raise GuardFailed("the attestation nonce is stale or was already used")
        n["state"] = "USED"
        self.nonces.update(sc, nonce, nv, n, "machine.nonce.used", {"service_ref": service})
        if digest not in pol["artifact_digests"]:
            raise GuardFailed("the workload runs an artifact the policy does not allow")
        if pol["placements"] and placement not in pol["placements"]:
            raise GuardFailed("the workload runs outside the allowed placements")
        try:
            pub = bytes.fromhex(workload_public_key)
            pop = ed25519.verify(pub, ev_bytes, base64.b64decode(proof))
        except (ValueError, TypeError):
            pop = False
        if not pop:
            raise GuardFailed("the workload key did not sign the attestation (no proof of possession)")
        now = self.clock.now()
        dep_ref = deployment_ref or dep
        existing = [w for w in (self.workloads.get(call, u)[0] for u in self.workloads.find(call, "deployment", dep_ref))
                    if w["service"] == service and w["state"] == "ACTIVE"]
        cred = self._sign(call, {"sub": svc["spiffe_id"], "service": service, "workload": None, "public_key": workload_public_key,
                                 "wal": "WAL3", "iat": now, "not_after": now + svc["credential_ttl"], "trust_domain": svc["trust_domain"]})
        if existing:
            w = existing[0]
            cred = self._sign(call, {**{k: v for k, v in cred.items() if k != "signature"}, "workload": w["uid"]})
            self.workloads.transition(call, w["uid"], WORKLOAD_SM, "renew", "machine.workload.credential_issued",
                                      mutate=lambda d: d.update(public_key=workload_public_key, credential=cred, artifact_digest=digest),
                                      payload={"workload_ref": w["uid"], "ttl": svc["credential_ttl"]})
            return cred
        uid = new_uid("workload", call.ctx.sovereign, call.ctx.tenant, now)
        cred = self._sign(call, {**{k: v for k, v in cred.items() if k != "signature"}, "workload": uid})
        self.workloads.create(call, uid, {"uid": uid, "service": service, "deployment": dep_ref, "platform": platform, "artifact_digest": digest,
                                          "placement": placement, "public_key": workload_public_key, "credential": cred, "wal": "WAL3",
                                          "last_request_ts": 0, "federated_from": None, "state": "ACTIVE"},
                              "machine.workload.attested", {"workload_ref": uid, "service_ref": service, "platform": platform},
                              evidence={"evidence_class": "MACHINE", "subject_refs": [service, uid]})
        return cred

    def revoke_workload(self, call: Call, uid: str, reason: str) -> dict:
        return self.workloads.transition(call, uid, WORKLOAD_SM, "revoke", "machine.workload.revoked", mutate=lambda d: d.update(revoked_reason=reason),
                                         payload={"workload_ref": uid, "reason": reason}, evidence={"evidence_class": "MACHINE", "subject_refs": [uid]})

    def authenticate_workload(self, ctx, header: str, method: str, target: str, body: bytes) -> tuple[str, dict]:
        sc = system_call(ctx, "machine")
        uid, ts, sig = signed_request.parse(header)
        try:
            w = self.workloads.get(sc, uid)[0]
        except NotFound:
            raise Unauthenticated("unknown workload") from None
        cred = w["credential"]
        if w["state"] != "ACTIVE" or self.clock.now() >= cred["not_after"]:
            raise Unauthenticated("the workload credential is revoked or expired; attest again")
        if self.service(sc, w["service"])["state"] != "ACTIVE":
            raise Unauthenticated("the service is retired")
        signed_request.verify(w["public_key"], method, target, body, ts, sig, self.clock.now(), w["last_request_ts"])
        self.workloads.transition(sc, uid, WORKLOAD_SM, "update", "machine.workload.request", mutate=lambda d: d.update(last_request_ts=ts))
        return w["service"], w

    # ---- key-bound API clients (WAL2) ---------------------------------------------------------------------------------------
    def register_key_client(self, call: Call, principal: str, public_key: str) -> dict:
        if len(bytes.fromhex(public_key)) != 32:
            raise InvalidRequest("public_key must be a 32-byte Ed25519 key in hex")
        cid = "kc_" + os.urandom(8).hex()
        doc = {"uid": cid, "principal": principal, "keys": [public_key], "wal": "WAL2", "last_request_ts": 0, "state": "ACTIVE"}
        self.key_clients.create(call, cid, doc, "machine.client.registered", {"client_ref": cid, "auth_method": "SIGNED_REQUEST"})
        return doc

    def rotate_client_key(self, call: Call, cid: str, new_public_key: str, keep_old: bool = False) -> dict:
        d, v = self.key_clients.get(call, cid)
        d["keys"] = ([*d["keys"], new_public_key] if keep_old else [new_public_key])[-2:]
        self.key_clients.update(call, cid, v, d, "machine.client.key_rotated", {"client_ref": cid, "key_ids": [k[:16] for k in d["keys"]]})
        return d

    def authenticate_key_client(self, ctx, header: str, method: str, target: str, body: bytes) -> str:
        sc = system_call(ctx, "machine")
        cid, ts, sig = signed_request.parse(header)
        try:
            d = self.key_clients.get(sc, cid)[0]
        except NotFound:
            raise Unauthenticated("unknown client") from None
        if d["state"] != "ACTIVE":
            raise Unauthenticated("client disabled")
        last = None
        for k in d["keys"]:
            try:
                signed_request.verify(k, method, target, body, ts, sig, self.clock.now(), d["last_request_ts"])
                break
            except Unauthenticated as ex:
                last = ex
        else:
            raise last or Unauthenticated("invalid client signature")
        dd, v = self.key_clients.get(sc, cid)
        dd["last_request_ts"] = ts
        self.key_clients.update(sc, cid, v, dd, "machine.client.request", {"client_ref": cid})
        if self.identity.get(sc, d["principal"])["state"] != "ACTIVE":
            raise Unauthenticated("client principal is not active")
        return d["principal"]

    # ---- transaction tokens (confused-deputy prevention) -----------------------------------------------------------------
    def transaction_token(self, call: Call, caller_service: str, audience: str, purpose: str, subject_session: dict | None = None,
                          upstream: dict | None = None) -> dict:
        """The caller must prove the subject's involvement: a live session of the subject, or an upstream transaction
        token addressed to the caller. The new token can only narrow (same subject, same purpose)."""
        aud = self.service_by_name(call, audience)
        if upstream is not None:
            if not self._verify_own(call, upstream) or upstream.get("aud") != self.service(call, caller_service)["spiffe_id"] \
                    or self.clock.now() >= upstream.get("not_after", 0):
                raise GuardFailed("the upstream transaction token is not valid for this service")
            if upstream["purpose"] != purpose:
                raise GuardFailed("a downstream token keeps the original purpose")
            subject, chain = upstream["sub"], upstream["chain"] + [self.service(call, caller_service)["spiffe_id"]]
        elif subject_session is not None:
            subject, chain = subject_session["principal"], [self.service(call, caller_service)["spiffe_id"]]
        else:
            raise GuardFailed("a transaction token needs the subject's session or an upstream transaction token")
        now = self.clock.now()
        tok = self._sign(call, {"txn": new_uid("txn", call.ctx.sovereign, call.ctx.tenant, now), "sub": subject, "purpose": purpose,
                                "aud": aud["spiffe_id"], "act": self.service(call, caller_service)["spiffe_id"], "chain": chain,
                                "iat": now, "not_after": now + TXN_TTL})
        self.evidence.append(call.ctx, {"evidence_class": "MACHINE", "action": "machine.transaction_token.issued", "actor_ref": caller_service,
                                        "on_behalf_of_ref": subject, "subject_refs": [subject, caller_service], "outcome": "ISSUED",
                                        "occurred_at": now, "correlation_id": call.correlation_id,
                                        "details": {"txn": tok["txn"], "aud": tok["aud"], "purpose": purpose, "chain": chain}})
        return tok

    def require_transaction(self, call: Call, service: str, token: dict | None, subject: str, purpose: str) -> dict:
        """Sensitive operations on a subject's data: the calling service must hold a token for that subject, addressed to it."""
        if not token or not self._verify_own(call, token):
            raise GuardFailed("this operation needs a transaction token (the calling transaction's authority)")
        if token["aud"] != self.service(call, service)["spiffe_id"] or token["sub"] != subject or token["purpose"] != purpose \
                or self.clock.now() >= token["not_after"]:
            raise GuardFailed("the transaction token is for another service, subject or purpose, or has expired")
        return token

    # ---- federation with another trust domain ---------------------------------------------------------------------------
    def federate(self, call: Call, domain: str, issuer_public_key: str, mapping: dict, max_wal: str = "WAL2") -> dict:
        if max_wal not in WAL_RANK:
            raise InvalidRequest("max_wal must be WAL0..WAL3")
        for local in mapping.values():
            self.service_by_name(call, local)
        doc = {"uid": domain, "domain": domain, "issuer_key": issuer_public_key, "mapping": mapping, "max_wal": max_wal,
               "requested_by": call.actor, "state": "PENDING"}
        self.federations.create(call, domain, doc, "machine.trust_domain.federation_requested",
                                {"trust_domain_a": self.trust_domain(call), "trust_domain_b": domain})
        return doc

    def approve_federation(self, call: Call, domain: str) -> dict:
        d = self.federations.get(call, domain)[0]
        if call.actor == d["requested_by"]:
            raise GuardFailed("federating a trust domain needs a second person")
        return self.federations.transition(call, domain, FED_SM, "approve", "machine.trust_domain.federated",
                                           payload={"trust_domain_a": self.trust_domain(call), "trust_domain_b": domain})

    def federated_exchange(self, call: Call, foreign: dict, proof: str) -> dict:
        """Exchanges a credential from a federated domain for a local one (same key, attenuated lifetime and WAL)."""
        domain = foreign.get("trust_domain", "")
        try:
            fed = self.federations.get(call, domain)[0]
        except NotFound:
            raise GuardFailed("that trust domain is not federated") from None
        if fed["state"] != "ACTIVE":
            raise GuardFailed("the federation is not active")
        body = {k: v for k, v in foreign.items() if k != "signature"}
        try:
            ok = ed25519.verify(bytes.fromhex(fed["issuer_key"]), canonical_json(body).encode(), base64.b64decode(foreign.get("signature", "")))
        except (ValueError, TypeError):
            ok = False
        if not ok:
            raise GuardFailed("the foreign credential is not signed by the federated issuer")
        now = self.clock.now()
        if now >= foreign.get("not_after", 0):
            raise GuardFailed("the foreign credential has expired")
        remote_service = foreign.get("sub", "").rsplit("/", 1)[-1]
        local_name = fed["mapping"].get(remote_service)
        if not local_name:
            raise GuardFailed("no local service is mapped for that foreign service")
        try:
            pop = ed25519.verify(bytes.fromhex(foreign["public_key"]), canonical_json(body).encode(), base64.b64decode(proof))
        except (KeyError, ValueError, TypeError):
            pop = False
        if not pop:
            raise GuardFailed("the presenter does not hold the credential's key")
        svc = self.service_by_name(call, local_name)
        wal = min(foreign.get("wal", "WAL0"), fed["max_wal"], key=WAL_RANK.get)
        uid = new_uid("workload", call.ctx.sovereign, call.ctx.tenant, now)
        cred = self._sign(call, {"sub": svc["spiffe_id"], "service": svc["uid"], "workload": uid, "public_key": foreign["public_key"], "wal": wal,
                                 "iat": now, "not_after": min(foreign["not_after"], now + svc["credential_ttl"]), "trust_domain": svc["trust_domain"],
                                 "federated_from": foreign["sub"]})
        self.workloads.create(call, uid, {"uid": uid, "service": svc["uid"], "deployment": None, "platform": f"federated:{domain}",
                                          "artifact_digest": None, "placement": None, "public_key": foreign["public_key"], "credential": cred,
                                          "wal": wal, "last_request_ts": 0, "federated_from": foreign["sub"], "state": "ACTIVE"},
                              "machine.workload.credential_issued", {"workload_ref": uid, "federated_from": foreign["sub"], "wal": wal},
                              evidence={"evidence_class": "MACHINE", "subject_refs": [svc["uid"], uid]})
        return cred

    # ---- secrets ----------------------------------------------------------------------------------------------------------------
    def put_secret(self, call: Call, path: str, value: str, allowed_services: list[str], rotation_days: int = 90, min_wal: str = "WAL3") -> dict:
        for s in allowed_services:
            self.service(call, s)
        if not path or len(path) > 512 or not allowed_services:
            raise InvalidRequest("a secret needs a path (≤ 512) and at least one allowed service")
        sealed = self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], value.encode(), path.encode())
        now = self.clock.now()
        doc = {"uid": path, "path": path, "secret_type": "STATIC", "owner": call.actor, "allowed_services": sorted(allowed_services),
               "min_wal": min_wal, "rotation_days": rotation_days, "last_rotated_at": now, "sealed": base64.b64encode(sealed).decode(), "version": 1,
               "state": "ACTIVE"}
        try:
            old, v = self.secrets.get(call, path)
            doc["version"] = old["version"] + 1
            self.secrets.update(call, path, v, doc, "ckm.secret.rotated", {"path": path, "version": doc["version"]})
        except NotFound:
            self.secrets.create(call, path, doc, "ckm.secret.created", {"path": path})
        return {k: v for k, v in doc.items() if k != "sealed"}

    def read_secret(self, call: Call, service: str, workload: dict, path: str) -> dict:
        try:
            d = self.secrets.get(call, path)[0]
        except NotFound:
            raise GuardFailed("no such secret, or not allowed") from None
        allowed = service in d["allowed_services"] and WAL_RANK[workload["wal"]] >= WAL_RANK[d["min_wal"]]
        self.evidence.append(call.ctx, {"evidence_class": "MACHINE", "action": "ckm.secret.read", "actor_ref": service, "on_behalf_of_ref": None,
                                        "subject_refs": [service, workload["uid"]], "outcome": "PERMIT" if allowed else "DENY",
                                        "occurred_at": self.clock.now(), "correlation_id": call.correlation_id,
                                        "details": {"path_digest": hashlib.sha256(path.encode()).hexdigest(), "version": d["version"],
                                                    "wal": workload["wal"]}})
        if not allowed:
            raise GuardFailed("no such secret, or not allowed")
        value = self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], base64.b64decode(d["sealed"]), path.encode()).decode()
        return {"path": path, "value": value, "version": d["version"], "lease_until": min(self.clock.now() + HOUR, workload["credential"]["not_after"])}
