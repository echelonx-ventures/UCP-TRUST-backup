"""Encrypted, integrity-protected backup archives (architecture §26.6 backup and recovery).

An archive is a directory: one `<name>.enc` per captured file and a `manifest.json`. Files are encrypted with
ChaCha20-Poly1305 in 1 MiB chunks; each chunk's nonce is the file's random prefix plus the chunk counter, and the
associated data binds the file name, the chunk index and a final-chunk flag, so chunks cannot be reordered, swapped
between files, or truncated. The manifest lists every file with the SHA-256 and size of its plaintext and is
authenticated with HMAC-SHA256 under a key derived from the backup key. Restore checks the manifest MAC, then
decrypts and re-hashes every file before anything is written in place.

The backup key (UCP_BACKUP_KEY, 32 bytes) is separate from the master key that seals keys at rest; both are escrowed
apart from the backups themselves.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct

from ucp_kernel.crypto import chacha20poly1305 as _kernel_aead

CHUNK = 1 << 20
FORMAT = "ucp-backup/1"

try:                                           # same algorithm, native speed when the library is present
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _Native
except ImportError:                            # pragma: no cover
    _Native = None


class BackupError(Exception):
    pass


def _seal(key, nonce, data, aad):
    return _Native(key).encrypt(nonce, data, aad) if _Native else _kernel_aead.seal(key, nonce, data, aad)


def _open(key, nonce, data, aad):
    try:
        return _Native(key).decrypt(nonce, data, aad) if _Native else _kernel_aead.open_(key, nonce, data, aad)
    except Exception as e:  # noqa: BLE001 — InvalidTag or ValueError, depending on the implementation
        raise BackupError("authentication failed: the file was altered, truncated or encrypted under another key") from e


def _subkey(key: bytes, label: str) -> bytes:
    return hmac.new(key, f"ucp-backup/{label}".encode(), hashlib.sha256).digest()


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise BackupError("the backup key is 32 bytes (UCP_BACKUP_KEY: 64 hex characters)")


def encrypt_file(key: bytes, src: str, dst: str, name: str) -> dict:
    _check_key(key)
    prefix, h, size, idx = os.urandom(4), hashlib.sha256(), 0, 0
    fkey = _subkey(key, "files")
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fo.write(prefix)
        chunk = fi.read(CHUNK)
        while True:
            nxt = fi.read(CHUNK)
            last = not nxt
            h.update(chunk)
            size += len(chunk)
            aad = f"{name}\x00{idx}\x00{int(last)}".encode()
            ct = _seal(fkey, prefix + struct.pack(">Q", idx), chunk, aad)
            fo.write(struct.pack(">I", len(ct)) + ct)
            if last:
                break
            chunk, idx = nxt, idx + 1
    return {"name": name, "sha256": h.hexdigest(), "size": size}


def decrypt_file(key: bytes, src: str, dst: str, entry: dict) -> None:
    _check_key(key)
    fkey, h, size, idx = _subkey(key, "files"), hashlib.sha256(), 0, 0
    tmp = dst + ".partial"
    with open(src, "rb") as fi, open(tmp, "wb") as fo:
        prefix = fi.read(4)
        while True:
            hdr = fi.read(4)
            if len(hdr) != 4:
                raise BackupError(f"{entry['name']}: truncated (no final chunk)")
            ct = fi.read(struct.unpack(">I", hdr)[0])
            last = fi.peek(1) == b"" if hasattr(fi, "peek") else None
            if last is None:
                pos = fi.tell()
                last = fi.read(1) == b""
                fi.seek(pos)
            data = _open(fkey, prefix + struct.pack(">Q", idx), ct, f"{entry['name']}\x00{idx}\x00{int(last)}".encode())
            h.update(data)
            size += len(data)
            fo.write(data)
            if last:
                break
            idx += 1
    if h.hexdigest() != entry["sha256"] or size != entry["size"]:
        os.remove(tmp)
        raise BackupError(f"{entry['name']}: content does not match the manifest")
    os.replace(tmp, dst)


def write_manifest(key: bytes, out_dir: str, manifest: dict) -> dict:
    body = {"format": FORMAT, **manifest}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    signed = {"manifest": body, "mac": hmac.new(_subkey(key, "manifest"), raw, hashlib.sha256).hexdigest()}
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(signed, f, indent=1, sort_keys=True)
    return body


def read_manifest(key: bytes, in_dir: str) -> dict:
    _check_key(key)
    try:
        with open(os.path.join(in_dir, "manifest.json")) as f:
            signed = json.load(f)
    except (OSError, ValueError) as e:
        raise BackupError(f"no readable manifest: {e}") from None
    raw = json.dumps(signed.get("manifest"), sort_keys=True, separators=(",", ":")).encode()
    if not hmac.compare_digest(hmac.new(_subkey(key, "manifest"), raw, hashlib.sha256).hexdigest(), signed.get("mac", "")):
        raise BackupError("manifest authentication failed (altered, or another key)")
    if signed["manifest"].get("format") != FORMAT:
        raise BackupError("unknown backup format")
    return signed["manifest"]


def verify(key: bytes, in_dir: str, scratch: str) -> dict:
    """Decrypts every file into `scratch` and checks it against the manifest; returns the manifest."""
    m = read_manifest(key, in_dir)
    os.makedirs(scratch, exist_ok=True)
    for e in m["files"]:
        decrypt_file(key, os.path.join(in_dir, e["name"] + ".enc"), os.path.join(scratch, e["name"]), e)
    return m
