"""Independent review sign-off (architecture §20.12 counsel review register; §29.4.3). Records the decisions of outside
counsel and security assessors as signed governance evidence, bound to the exact version they reviewed.

- A reviewer is registered with their organization, professional credential and an Ed25519 public key they hold
  themselves, and is activated by a second administrator (LAW 10). The platform never holds a reviewer's private key.
- A review package is opened for one tree digest (`review/out/manifest.json` tree_sha256) and lists the items that need a
  decision (regimes and CR questions for counsel; findings for assessors).
- A decision is signed by the reviewer over {package, tree digest, item, decision, conditions, notes, reviewer, signed_at}
  (canonical JSON; `review/sign.py` produces it offline). The platform verifies the signature, refuses a decision for a
  different tree digest, keeps every decision (a later one supersedes, never erases) and records each as GOVERNANCE
  evidence. Nobody else can record a decision on a reviewer's behalf.
- `status` shows outstanding items; `sheet` renders the sign-off sheet from the recorded decisions.

Engineering cannot produce these decisions; this service only makes them verifiable once qualified reviewers give them.
"""
from __future__ import annotations

import re

from ucp_kernel.crypto import ed25519

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import canonical_json, iso, new_uid

REVIEWER_SM = StateMachine("ExternalReviewer", {("PENDING", "approve"): "ACTIVE", ("ACTIVE", "retire"): "RETIRED"})
DECISIONS = ("APPROVE", "APPROVE_WITH_CONDITIONS", "REJECT")
KINDS = {"LEGAL": "COUNSEL", "SECURITY": "ASSESSOR"}
ITEM_RE = re.compile(r"^[A-Za-z0-9 ._()/:-]{1,80}$")


def decision_message(package: str, tree_sha256: str, item: str, decision: str, conditions: str, notes: str, reviewer: str,
                     signed_at: int) -> bytes:
    """The exact bytes a reviewer signs."""
    return canonical_json({"package": package, "tree_sha256": tree_sha256, "item": item, "decision": decision,
                           "conditions": conditions, "notes": notes, "reviewer": reviewer, "signed_at": signed_at}).encode()


class ReviewSignoffService:
    def __init__(self, store, identity, clock):
        self.identity, self.clock = identity, clock
        self.reviewers = Repository(store, "external_reviewer", clock)
        self.packages = Repository(store, "review_package", clock)
        self.security_observers: list = []     # fn({ctx, action, severity, outcome, …}): the SIEM exporter subscribes

    def _security(self, call: Call, action: str, severity: str, outcome: str, **details) -> None:
        for fn in self.security_observers:
            fn({"ctx": call.ctx, "action": action, "severity": severity, "outcome": outcome, **details})

    # ---- reviewers -----------------------------------------------------------------------------------------------
    def register_reviewer(self, call: Call, principal: str, kind: str, name: str, organization: str, credential: str,
                          public_key_hex: str) -> dict:
        if kind not in ("COUNSEL", "ASSESSOR"):
            raise InvalidRequest("kind must be COUNSEL or ASSESSOR")
        if self.identity.get(call, principal)["state"] != "ACTIVE":
            raise GuardFailed("the reviewer must be an active principal")
        if principal == call.actor:
            raise GuardFailed("reviewers do not register themselves")
        try:
            pk = bytes.fromhex(public_key_hex)
        except (TypeError, ValueError):
            pk = b""
        if len(pk) != 32:
            raise InvalidRequest("public_key must be 64 hex characters (Ed25519)")
        if not (name and organization and credential):
            raise InvalidRequest("name, organization and credential (for example a bar or certification number) are required")
        doc = {"uid": principal, "principal": principal, "kind": kind, "name": name, "organization": organization,
               "credential": credential, "public_key": pk.hex(), "registered_by": call.actor, "approved_by": None, "state": "PENDING"}
        self.reviewers.create(call, principal, doc, "review.reviewer.registered", {"reviewer_ref": principal, "kind": kind,
                                                                                  "organization": organization},
                              evidence={"evidence_class": "GOVERNANCE", "subject_refs": [principal]})
        return doc

    def approve_reviewer(self, call: Call, principal: str) -> dict:
        doc = self.reviewers.get(call, principal)[0]
        if call.actor in (doc["registered_by"], principal):
            raise GuardFailed("a reviewer is activated by someone other than whoever registered them (LAW 10)")
        return self.reviewers.transition(call, principal, REVIEWER_SM, "approve", "review.reviewer.activated",
                                         mutate=lambda d: d.update(approved_by=call.actor), payload={"reviewer_ref": principal},
                                         evidence={"evidence_class": "GOVERNANCE", "subject_refs": [principal]})

    # ---- packages and decisions ----------------------------------------------------------------------------------------
    def open_package(self, call: Call, kind: str, tree_sha256: str, items: list[str]) -> dict:
        if kind not in KINDS:
            raise InvalidRequest("kind must be LEGAL or SECURITY")
        if not re.fullmatch(r"[0-9a-f]{64}", tree_sha256 or ""):
            raise InvalidRequest("tree_sha256 is the 64-hex tree digest from review/out/manifest.json")
        if not isinstance(items, list) or not items or len(items) > 500 or not all(isinstance(i, str) and ITEM_RE.match(i) for i in items):
            raise InvalidRequest("items must list 1–500 item identifiers")
        uid = new_uid("review_package", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "kind": kind, "tree_sha256": tree_sha256, "items": list(dict.fromkeys(items)), "decisions": [],
               "opened_by": call.actor, "state": "OPEN"}
        self.packages.create(call, uid, doc, "review.package.opened", {"package_ref": uid, "kind": kind, "tree_sha256": tree_sha256},
                             evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        return doc

    def record_decision(self, call: Call, package: str, tree_sha256: str, item: str, decision: str, conditions: str, notes: str,
                        signed_at: int, signature_hex: str) -> dict:
        try:
            rev = self.reviewers.get(call, call.actor)[0]
        except NotFound:
            raise GuardFailed("only a registered reviewer can record a review decision") from None
        if rev["state"] != "ACTIVE":
            raise GuardFailed(f"reviewer is {rev['state']}")
        pkg, v = self.packages.get(call, package)
        if KINDS[pkg["kind"]] != rev["kind"]:
            raise GuardFailed(f"a {rev['kind'].lower()} does not sign {pkg['kind'].lower()} packages")
        if tree_sha256 != pkg["tree_sha256"]:
            raise GuardFailed("the decision was made on a different version than this package; review the current package")
        if item not in pkg["items"]:
            raise NotFound(f"{item} is not an item of this package")
        if decision not in DECISIONS:
            raise InvalidRequest(f"decision must be one of {DECISIONS}")
        if decision == "APPROVE_WITH_CONDITIONS" and not conditions:
            raise InvalidRequest("approval with conditions needs the conditions")
        if not isinstance(signed_at, int) or abs(self.clock.now() - signed_at) > 7 * 86_400_000_000_000:
            raise InvalidRequest("signed_at must be a nanosecond timestamp within a week of now")
        msg = decision_message(package, tree_sha256, item, decision, conditions or "", notes or "", call.actor, signed_at)
        try:
            ok = ed25519.verify(bytes.fromhex(rev["public_key"]), msg, bytes.fromhex(signature_hex))
        except (TypeError, ValueError):
            ok = False
        if not ok:
            raise GuardFailed("the signature does not verify with the reviewer's registered key")
        entry = {"item": item, "decision": decision, "conditions": conditions or "", "notes": notes or "", "reviewer": call.actor,
                 "reviewer_name": rev["name"], "organization": rev["organization"], "signed_at": signed_at, "signature": signature_hex.lower(),
                 "recorded_at": self.clock.now()}
        pkg["decisions"].append(entry)
        if all(any(d["item"] == i for d in pkg["decisions"]) for i in pkg["items"]):
            pkg["state"] = "DECIDED"
        self.packages.update(call, package, v, pkg, "review.decision.recorded",
                             {"package_ref": package, "item": item, "decision": decision, "reviewer_ref": call.actor},
                             evidence={"evidence_class": "GOVERNANCE", "subject_refs": [package, call.actor]})
        self._security(call, "review.decision.recorded", "HIGH", "SIGNED" if decision.startswith("APPROVE") else "REJECTED",
                       kind=pkg["kind"], item=item, decision=decision, reviewer=rev["name"], organization=rev["organization"])
        return entry

    def status(self, call: Call, package: str) -> dict:
        pkg = self.packages.get(call, package)[0]
        latest = {}
        for d in pkg["decisions"]:
            latest[d["item"]] = d
        return {"package": package, "kind": pkg["kind"], "tree_sha256": pkg["tree_sha256"], "state": pkg["state"],
                "decided": {i: {k: latest[i][k] for k in ("decision", "reviewer_name", "organization", "signed_at")} for i in pkg["items"] if i in latest},
                "outstanding": [i for i in pkg["items"] if i not in latest]}

    def verify(self, call: Call, package: str) -> dict:
        """Re-verifies every recorded decision against the reviewer keys on file."""
        pkg = self.packages.get(call, package)[0]
        bad = []
        for d in pkg["decisions"]:
            rev = self.reviewers.get(call, d["reviewer"])[0]
            msg = decision_message(package, pkg["tree_sha256"], d["item"], d["decision"], d["conditions"], d["notes"], d["reviewer"], d["signed_at"])
            if not ed25519.verify(bytes.fromhex(rev["public_key"]), msg, bytes.fromhex(d["signature"])):
                bad.append(d["item"])
        return {"ok": not bad, "invalid": bad, "decisions": len(pkg["decisions"])}

    def sheet(self, call: Call, package: str) -> str:
        st, pkg = self.status(call, package), self.packages.get(call, package)[0]
        latest = {}
        for d in pkg["decisions"]:
            latest[d["item"]] = d
        lines = [f"# Sign-off — {pkg['kind'].lower()} package {pkg['tree_sha256'][:16]}", "",
                 f"{len(st['decided'])} of {len(pkg['items'])} items decided. Each row is a decision signed by the reviewer and "
                 "verified by the platform.", "", "| Item | Reviewer | Decision | Date | Conditions / notes |", "|---|---|---|---|---|"]
        for i in pkg["items"]:
            d = latest.get(i)
            if d is None:
                lines.append(f"| {i} |  | outstanding |  |  |")
            else:
                text = "; ".join(x for x in (d["conditions"], d["notes"]) if x).replace("|", "\\|")
                lines.append(f"| {i} | {d['reviewer_name']} ({d['organization']}) | {d['decision'].replace('_', ' ').lower()} | "
                             f"{iso(d['signed_at'])[:10]} | {text} |")
        return "\n".join(lines) + "\n"
