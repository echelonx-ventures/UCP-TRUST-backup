"""Prints the current 6-digit authenticator code for a demo TOTP secret: python3 scripts/totp.py <base32 secret>"""
import base64
import hashlib
import hmac
import struct
import sys
import time

secret = sys.argv[1].strip().upper()
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = mac[-1] & 15
print(f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}  (valid for {30 - int(time.time()) % 30} s)")
