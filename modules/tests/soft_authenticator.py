"""A software WebAuthn authenticator for tests: produces the JSON a browser would send (navigator.credentials.create/get),
with ES256, EdDSA or RS256 credentials and none, packed (self or x5c) or fido-u2f attestation. Anything can be bent to
build hostile responses."""
import base64
import datetime as dt
import hashlib
import json
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

from ucp_kernel import cbor
from ucp_kernel.crypto import ed25519


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class AttestationCA:
    """A vendor root and an attestation certificate for one AAGUID (FIDO-style: OU 'Authenticator Attestation')."""

    def __init__(self, aaguid: bytes, name="Test Vendor", aaguid_ext=True, leaf_is_ca=False, root_of=None):
        now = dt.datetime.now(dt.timezone.utc)
        rn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} Attestation Root")])
        if root_of is not None:                       # another batch certificate under an existing vendor root
            self.root_key, self.root = root_of.root_key, root_of.root
            rn = self.root.subject
        else:
            self.root_key = ec.generate_private_key(ec.SECP256R1())
            self.root = (x509.CertificateBuilder().subject_name(rn).issuer_name(rn).public_key(self.root_key.public_key()).serial_number(1)
                         .not_valid_before(now - dt.timedelta(days=365)).not_valid_after(now + dt.timedelta(days=3650))
                         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(self.root_key, hashes.SHA256()))
        self.key = ec.generate_private_key(ec.SECP256R1())
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                                                                x509.NameAttribute(NameOID.ORGANIZATION_NAME, name),
                                                                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
                                                                x509.NameAttribute(NameOID.COMMON_NAME, f"{name} Batch 1")]))
             .issuer_name(rn).public_key(self.key.public_key()).serial_number(2)
             .not_valid_before(now - dt.timedelta(days=365)).not_valid_after(now + dt.timedelta(days=3650))
             .add_extension(x509.BasicConstraints(ca=leaf_is_ca, path_length=None), critical=True))
        if aaguid_ext:
            b = b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"), b"\x04\x10" + aaguid), critical=False)
        self.cert = b.sign(self.root_key, hashes.SHA256())

    def root_pem(self):
        return self.root.public_bytes(serialization.Encoding.PEM).decode()

    def cert_der(self):
        return self.cert.public_bytes(serialization.Encoding.DER)


class SoftAuthenticator:
    def __init__(self, origin, rp_id, alg="ES256", attestation="none", ca: AttestationCA | None = None, aaguid=None,
                 backup_eligible=False, uv=True, up=True, counter_step=1):
        self.origin, self.rp_id, self.alg, self.attestation, self.ca = origin, rp_id, alg, attestation, ca
        self.aaguid = aaguid if aaguid is not None else os.urandom(16)
        self.be, self.uv, self.up, self.step = backup_eligible, uv, up, counter_step
        self.creds = {}                       # credential id -> (private key, user handle)
        self.counter = 0

    def _new_key(self):
        if self.alg == "ES256":
            k = ec.generate_private_key(ec.SECP256R1())
            n = k.public_key().public_numbers()
            return k, {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
        if self.alg == "RS256":
            k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            n = k.public_key().public_numbers()
            return k, {1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")}
        sk = os.urandom(32)
        return sk, {1: 1, 3: -8, -1: 6, -2: ed25519.public_key(sk)}

    @staticmethod
    def sign(key, data):
        if isinstance(key, bytes):
            return ed25519.sign(key, data)
        if isinstance(key, rsa.RSAPrivateKey):
            return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return key.sign(data, ec.ECDSA(hashes.SHA256()))

    def flags(self, attested=False):
        return (0x01 if self.up else 0) | (0x04 if self.uv else 0) | (0x08 if self.be else 0) | (0x40 if attested else 0)

    def client_data(self, kind, ch, origin=None, **extra):
        d = {"type": kind, "challenge": ch, "origin": origin or self.origin, "crossOrigin": False}
        d.update(extra)
        return json.dumps(d).encode()

    def create(self, options, origin=None, rp_id=None, tamper=None, fmt=None, cd_extra=None):
        pk = options["publicKey"]
        key, cose = self._new_key()
        cred_id = os.urandom(32)
        self.creds[cred_id] = (key, pk["user"]["id"])
        cd = self.client_data("webauthn.create", pk["challenge"], origin, **(cd_extra or {}))
        cdh = hashlib.sha256(cd).digest()
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        ad = rp_hash + bytes([self.flags(True)]) + self.counter.to_bytes(4, "big") + self.aaguid + len(cred_id).to_bytes(2, "big") + \
            cred_id + cbor.encode(cose)
        fmt = fmt or self.attestation
        if fmt == "none":
            att = {"fmt": "none", "attStmt": {}, "authData": ad}
        elif fmt == "packed-self":
            att = {"fmt": "packed", "attStmt": {"alg": cose[3], "sig": self.sign(key, ad + cdh)}, "authData": ad}
        elif fmt == "packed":
            att = {"fmt": "packed", "attStmt": {"alg": -7, "sig": self.sign(self.ca.key, ad + cdh), "x5c": [self.ca.cert_der()]}, "authData": ad}
        elif fmt == "fido-u2f":
            pub = b"\x04" + cose[-2] + cose[-3]
            sig = self.sign(self.ca.key, b"\x00" + rp_hash + cdh + cred_id + pub)
            att = {"fmt": "fido-u2f", "attStmt": {"sig": sig, "x5c": [self.ca.cert_der()]}, "authData": ad}
        else:
            raise ValueError(fmt)
        if tamper:
            tamper(att)
        return {"id": b64u(cred_id), "rawId": b64u(cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(cbor.encode(att)), "transports": ["internal"]}}

    def get(self, options, cred_id=None, origin=None, rp_id=None, counter=None, user_handle=True, sign_with=None, cd_extra=None):
        pk = options["publicKey"]
        cred_id = cred_id or (b64d(pk["allowCredentials"][0]["id"]) if pk["allowCredentials"] else next(iter(self.creds)))
        key, handle = self.creds[cred_id]
        self.counter = counter if counter is not None else self.counter + self.step
        cd = self.client_data("webauthn.get", pk["challenge"], origin, **(cd_extra or {}))
        ad = hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([self.flags()]) + self.counter.to_bytes(4, "big")
        sig = self.sign(sign_with or key, ad + hashlib.sha256(cd).digest())
        resp = {"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig)}
        if user_handle:
            resp["userHandle"] = handle if user_handle is True else user_handle
        return {"id": b64u(cred_id), "rawId": b64u(cred_id), "type": "public-key", "response": resp}
