"""Signs review decisions offline, with a key that only the reviewer holds.

  python3 review/sign.py keygen --out counsel.key                      # once: prints the public key to register
  python3 review/sign.py decide --key counsel.key --package <package uid> --tree <tree_sha256> --reviewer <principal uid> \\
      --item "CR-01" --decision APPROVE_WITH_CONDITIONS --conditions "..." --notes "..."

`decide` prints the JSON body for POST /v1/reviews/packages/{package}/decisions. The reviewer submits it while signed in
as themselves; the platform verifies the signature against the key registered for them. The key file is 32 random bytes
in hex, created with mode 0600; keep it off shared machines.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "modules"))

import ucp  # noqa: E402,F401
from ucp.assurance.signoff import DECISIONS, decision_message  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", required=True)
    d = sub.add_parser("decide")
    for a in ("--key", "--package", "--tree", "--reviewer", "--item"):
        d.add_argument(a, required=True)
    d.add_argument("--decision", required=True, choices=DECISIONS)
    d.add_argument("--conditions", default="")
    d.add_argument("--notes", default="")
    args = ap.parse_args()
    if args.cmd == "keygen":
        sk = secrets.token_bytes(32)
        with open(os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(sk.hex() + "\n")
        print(json.dumps({"public_key": ed25519.public_key(sk).hex()}))
        return
    with open(args.key) as f:
        sk = bytes.fromhex(f.read().strip())
    signed_at = time.time_ns()
    msg = decision_message(args.package, args.tree, args.item, args.decision, args.conditions, args.notes, args.reviewer, signed_at)
    print(json.dumps({"tree_sha256": args.tree, "item": args.item, "decision": args.decision, "conditions": args.conditions,
                      "notes": args.notes, "signed_at": signed_at, "signature": ed25519.sign(sk, msg).hex()}, indent=2))


if __name__ == "__main__":
    main()
