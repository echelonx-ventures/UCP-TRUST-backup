"""X.509 certificate parsing and chain checks for WebAuthn attestation (RFC 5280 subset).

Reads what attestation needs: TBS bytes, signature algorithm and value, version, serial, issuer and subject (raw DER and
attribute map), validity, the subject public key (EC P-256, RSA, Ed25519), and extensions (basic constraints, the FIDO
AAGUID extension). Signatures: ecdsa-with-SHA256, sha256WithRSAEncryption, Ed25519. Anything malformed raises
CertificateError; nothing here trusts its input.
"""
from __future__ import annotations

import calendar
import time

from . import der
from .crypto import ed25519, p256, rsa

OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_P256 = "1.2.840.10045.3.1.7"
OID_RSA = "1.2.840.113549.1.1.1"
OID_ED25519 = "1.3.101.112"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_RSA_SHA256 = "1.2.840.113549.1.1.11"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_FIDO_AAGUID = "1.3.6.1.4.1.45724.1.1.4"
NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.10": "O", "2.5.4.11": "OU"}


class CertificateError(ValueError):
    pass


def oid_str(body: bytes) -> str:
    if not body:
        raise CertificateError("empty OID")
    parts = [body[0] // 40, body[0] % 40] if body[0] < 80 else [2, body[0] - 80]
    v = 0
    for b in body[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _time(tag: int, body: bytes) -> int:
    s = body.decode("ascii")
    if not s.endswith("Z"):
        raise CertificateError("times must be UTC")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return calendar.timegm(time.strptime(s, fmt)) * 1_000_000_000


def _name(body: bytes) -> dict:
    out = {}
    for _, rdn in der.children(body):
        for _, atv in der.children(rdn):
            (t1, o), (t2, val) = der.children(atv)[:2]
            out[NAMES.get(oid_str(o), oid_str(o))] = val.decode("utf-8", "replace")
    return out


def parse(cert_der: bytes) -> dict:
    try:
        tag, body, end = der.read(cert_der)
        if tag != 0x30 or end != len(cert_der):
            raise CertificateError("not a certificate")
        (t_tbs, tbs_body), (t_alg, alg_body), (t_sig, sig_body) = der.children(body)
        tbs_raw = der.tlv(0x30, tbs_body)          # strict DER: re-encoding yields the signed bytes
        fields = der.children(tbs_body)
        i = 0
        version = 1
        if fields[0][0] == 0xA0:
            version = int.from_bytes(der.children(fields[0][1])[0][1], "big") + 1
            i = 1
        serial = int.from_bytes(fields[i][1], "big")
        sig_alg_inner = oid_str(der.children(fields[i + 1][1])[0][1])
        issuer_raw, subject_raw = der.tlv(0x30, fields[i + 2][1]), der.tlv(0x30, fields[i + 4][1])
        (tb, nb), (ta, na) = der.children(fields[i + 3][1])
        spki_body = fields[i + 5][1]
        alg_seq, key_bits = der.children(spki_body)
        alg_items = der.children(alg_seq[1])
        key_alg = oid_str(alg_items[0][1])
        curve = oid_str(alg_items[1][1]) if len(alg_items) > 1 and alg_items[1][0] == 0x06 else None
        key = key_bits[1][1:]
        exts = {}
        for t, v in fields[i + 6:]:
            if t == 0xA3:
                for _, ext in der.children(der.children(v)[0][1]):
                    items = der.children(ext)
                    oid = oid_str(items[0][1])
                    critical = len(items) == 3 and items[1][1] == b"\xff"
                    if oid in exts:
                        raise CertificateError("duplicate extension")
                    exts[oid] = (critical, items[-1][1])
        outer_alg = oid_str(der.children(alg_body)[0][1])
        if outer_alg != sig_alg_inner:
            raise CertificateError("signature algorithm mismatch")
        basic_ca = False
        if OID_BASIC_CONSTRAINTS in exts:
            bc = der.children(der.read(exts[OID_BASIC_CONSTRAINTS][1])[1])
            basic_ca = bool(bc) and bc[0][0] == 0x01 and bc[0][1] == b"\xff"
        return {"der": cert_der, "tbs": tbs_raw, "sig_alg": outer_alg, "signature": sig_body[1:], "version": version, "serial": serial,
                "issuer_raw": issuer_raw, "subject_raw": subject_raw, "issuer": _name(fields[i + 2][1]), "subject": _name(fields[i + 4][1]),
                "not_before": _time(tb, nb), "not_after": _time(ta, na), "key_alg": key_alg, "curve": curve, "public_key": key,
                "extensions": exts, "is_ca": basic_ca}
    except CertificateError:
        raise
    except (ValueError, IndexError, KeyError, TypeError, UnicodeDecodeError) as e:
        raise CertificateError(f"malformed certificate: {type(e).__name__}") from None


def public_key_verify(cert: dict, sig_alg: str, data: bytes, signature: bytes) -> bool:
    """Verify `signature` over `data` with the certificate's subject public key."""
    if cert["key_alg"] == OID_EC_PUBLIC_KEY and cert["curve"] == OID_P256 and sig_alg in (OID_ECDSA_SHA256, "ES256"):
        return p256.verify(cert["public_key"], data, signature)
    if cert["key_alg"] == OID_RSA and sig_alg in (OID_RSA_SHA256, "RS256"):
        n, e = der.rsa_public_from_spki(der.seq(der.seq(der.oid(OID_RSA), der.null()), der.bit_string(cert["public_key"])))
        return n.bit_length() >= 2048 and rsa.verify(n, e, data, signature)
    if cert["key_alg"] == OID_ED25519 and sig_alg in (OID_ED25519, "EdDSA"):
        return ed25519.verify(cert["public_key"], data, signature)
    return False


def signed_by(cert: dict, issuer: dict) -> bool:
    return cert["issuer_raw"] == issuer["subject_raw"] and public_key_verify(issuer, cert["sig_alg"], cert["tbs"], cert["signature"])


def verify_chain(chain: list[dict], roots: list[dict], now_ns: int) -> dict:
    """chain[0] is the leaf; intermediates follow. Returns the root it chains to, or raises CertificateError."""
    if not chain:
        raise CertificateError("empty chain")
    for c in chain:
        if not c["not_before"] <= now_ns <= c["not_after"]:
            raise CertificateError("certificate outside its validity period")
    for child, parent in zip(chain, chain[1:]):
        if not parent["is_ca"] or not signed_by(child, parent):
            raise CertificateError("broken chain")
    top = chain[-1]
    for r in roots:
        if top["der"] == r["der"] or (r["is_ca"] and signed_by(top, r)):
            if not r["not_before"] <= now_ns <= r["not_after"]:
                raise CertificateError("trust anchor outside its validity period")
            return r
    raise CertificateError("not issued by a trusted attestation root")
