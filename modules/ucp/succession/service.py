"""Succession and inheritance (architecture §05.39): what happens to an account when its holder dies or loses capacity.

SuccessionPlan (made by the holder, signed): nominees with roles (EXECUTOR, BENEFICIARY, STEWARD), the life
events that activate it, a waiting period no shorter than the jurisdiction's minimum, and DispositionInstructions
per asset: TRANSFER, DELETE, MEMORIALIZE, ARCHIVE, DELIVER_COPY. A new plan supersedes the old one.

LifeEventClaim: SUBMITTED → VERIFYING → WAITING_PERIOD → CONFIRMED → EXECUTING_SUCCESSION → COMPLETED, or REJECTED
or CONTESTED (→ adjudicated back into a fresh waiting period, or rejected). Evidence must be authoritative (a
verified death or incapacity credential from an accredited issuer that matches the holder) or multi-party (two
attesters, not the claimant, each with a recorded relationship to the holder). During the waiting period the holder
is told on every channel; a two-factor sign-in by the holder rejects the claim at once (proof of life), and a
weaker sign-in pauses it for review. Nobody can claim about themselves, and only one claim per holder is open.

Execution: DEATH memorializes or erases the account and ends every session, authenticator and grant; INCAPACITY
suspends it (reversible) and gives the executor a recorded ATTORNEY_FOR relationship. Each disposition is executed
and recorded; deletions respect legal holds. Without a plan the account is memorialized and nothing is transferred.
"""
from __future__ import annotations

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, canonical_json, new_uid
from ..localization.service import format_date

EVENTS = ("DEATH", "INCAPACITY")
NOMINEE_ROLES = ("EXECUTOR", "BENEFICIARY", "STEWARD")
ACTIONS = ("TRANSFER", "DELETE", "MEMORIALIZE", "ARCHIVE", "DELIVER_COPY")
ASSETS = ("account", "personal_data", "activity_history", "relationships")
DEATH_VCT = "urn:ucp:vct:death-record"
INCAPACITY_VCT = "urn:ucp:vct:incapacity-order"
PLAN_SM = StateMachine("SuccessionPlan", {("ACTIVE", "supersede"): "SUPERSEDED", ("ACTIVE", "revoke"): "REVOKED",
                                          ("ACTIVE", "execute"): "EXECUTED"})
CLAIM_SM = StateMachine("LifeEventClaim", {
    ("SUBMITTED", "evidence"): "VERIFYING", ("VERIFYING", "evidence"): "VERIFYING", ("VERIFYING", "sufficient"): "WAITING_PERIOD",
    ("WAITING_PERIOD", "evidence"): "WAITING_PERIOD", ("WAITING_PERIOD", "pause"): "WAITING_PERIOD",
    ("WAITING_PERIOD", "confirm"): "CONFIRMED", ("CONFIRMED", "execute"): "EXECUTING_SUCCESSION",
    ("EXECUTING_SUCCESSION", "complete"): "COMPLETED", ("COMPLETED", "reverse"): "REVERSED",
    ("SUBMITTED", "reject"): "REJECTED", ("VERIFYING", "reject"): "REJECTED", ("WAITING_PERIOD", "reject"): "REJECTED",
    ("CONTESTED", "reject"): "REJECTED",
    ("VERIFYING", "contest"): "CONTESTED", ("WAITING_PERIOD", "contest"): "CONTESTED", ("CONTESTED", "uphold"): "WAITING_PERIOD"})
OPEN = ("SUBMITTED", "VERIFYING", "WAITING_PERIOD", "CONTESTED", "CONFIRMED", "EXECUTING_SUCCESSION")


class SuccessionService:
    def __init__(self, store, identity, authn, authority, relationships, privacy, credentials, jurisdiction, notifications, kms, ledger,
                 clock, tenant_keys, system):
        self.identity, self.authn, self.authority, self.relationships = identity, authn, authority, relationships
        self.privacy, self.credentials, self.jurisdiction, self.notifications = privacy, credentials, jurisdiction, notifications
        self.kms, self.ledger, self.clock, self.tenant_keys, self.system = kms, ledger, clock, tenant_keys, system
        self.plans = Repository(store, "succession_plan", clock)
        self.claims = Repository(store, "life_event_claim", clock)

    def _jur(self, call: Call, subject: str) -> str:
        return self.identity.attr(self.identity.get(call, subject), "jurisdiction") or self.jurisdiction.default_for(call.ctx.sovereign)

    def _min_wait(self, call: Call, subject: str) -> int:
        return self.jurisdiction.parameter(self._jur(call, subject), "succession_waiting_days", call=call)

    # ---- plans ------------------------------------------------------------------------------------------------
    def create_plan(self, call: Call, subject: str, nominees: list[dict], dispositions: list[dict], activation: list[str] | None = None,
                    waiting_days: int | None = None, session: dict | None = None) -> dict:
        if call.actor != subject:
            raise GuardFailed("people make their own succession plan")
        _strong(session, subject)
        activation = activation or list(EVENTS)
        if not set(activation) <= set(EVENTS) or not activation:
            raise InvalidRequest(f"activation events are {EVENTS}")
        roles = {}
        for n in nominees:
            if n["principal"] == subject:
                raise InvalidRequest("you cannot nominate yourself")
            self.identity.get(call, n["principal"])
            if not n.get("roles") or not set(n["roles"]) <= set(NOMINEE_ROLES):
                raise InvalidRequest(f"nominee roles are {NOMINEE_ROLES}")
            roles[n["principal"]] = sorted(set(n["roles"]))
        if not any("EXECUTOR" in r for r in roles.values()):
            raise InvalidRequest("a plan names at least one EXECUTOR")
        seen = set()
        for d in dispositions:
            if d.get("asset") not in ASSETS or d.get("action") not in ACTIONS:
                raise InvalidRequest(f"dispositions are {{asset in {ASSETS}, action in {ACTIONS}}}")
            if d["asset"] in seen:
                raise InvalidRequest(f"{d['asset']} has more than one instruction")
            seen.add(d["asset"])
            if d["action"] in ("TRANSFER", "DELIVER_COPY"):
                if roles.get(d.get("to")) is None or not {"EXECUTOR", "BENEFICIARY"} & set(roles[d["to"]]):
                    raise InvalidRequest(f"{d['action']} of {d['asset']} goes to a nominated executor or beneficiary")
            if d["action"] == "MEMORIALIZE" and d["asset"] != "account":
                raise InvalidRequest("only the account is memorialized")
            if d["action"] == "TRANSFER" and d["asset"] not in ("account", "relationships"):
                raise InvalidRequest("personal data is delivered as a copy, not transferred")
        acts = {d["asset"]: d["action"] for d in dispositions}
        if acts.get("account") == "DELETE" and any(a == "MEMORIALIZE" for a in acts.values()):
            raise InvalidRequest("an account cannot be both deleted and memorialized")
        floor = self._min_wait(call, subject)
        waiting_days = floor if waiting_days is None else waiting_days
        if waiting_days < floor:
            raise InvalidRequest(f"the waiting period is at least {floor} days in {self._jur(call, subject)}")
        now = self.clock.now()
        uid = new_uid("succession_plan", call.ctx.sovereign, call.ctx.tenant, now)
        body = {"plan": uid, "subject": subject, "nominees": [{"principal": p, "roles": r} for p, r in sorted(roles.items())],
                "dispositions": dispositions, "activation": sorted(activation), "waiting_days": waiting_days, "made_at": now}
        key = self.tenant_keys(call.ctx)["evidence"]
        sig = self.kms.sign(call.ctx, key, canonical_json(body).encode()).hex()
        for u in self.plans.find(call, "subject", subject):
            if self.plans.get(call, u)[0]["state"] == "ACTIVE":
                self.plans.transition(call, u, PLAN_SM, "supersede", "succession.plan.superseded", payload={"plan_ref": u, "by": uid})
        doc = {"uid": uid, **body, "receipt": {"body": body, "signature": sig}, "state": "ACTIVE"}
        self.plans.create(call, uid, doc, "succession.plan.created", {"plan_ref": uid, "nominees": len(roles), "waiting_days": waiting_days},
                          evidence={"evidence_class": "PRIVACY", "subject_refs": [subject, uid]})
        return doc

    def verify_receipt(self, call: Call, receipt: dict) -> bool:
        try:
            pub = self.kms.get_public(call.ctx, self.tenant_keys(call.ctx)["evidence"])
            return self.kms.verify(call.ctx, "ED25519", pub, canonical_json(receipt["body"]).encode(), bytes.fromhex(receipt["signature"]))
        except (KeyError, ValueError, TypeError):
            return False

    def revoke_plan(self, call: Call, uid: str, session: dict | None = None) -> dict:
        d, _ = self.plans.get(call, uid)
        if call.actor != d["subject"]:
            raise GuardFailed("only the holder revokes their plan")
        _strong(session, d["subject"])
        if self._open_claim(call, d["subject"]):
            raise GuardFailed("a plan cannot change while a life-event claim is open")
        return self.plans.transition(call, uid, PLAN_SM, "revoke", "succession.plan.revoked", payload={"plan_ref": uid})

    def active_plan(self, call: Call, subject: str) -> dict | None:
        for u in self.plans.find(call, "subject", subject):
            d = self.plans.get(call, u)[0]
            if d["state"] == "ACTIVE":
                return d
        return None

    def plan_for_holder(self, call: Call, subject: str) -> dict | None:
        if call.actor != subject:
            raise GuardFailed("only the holder reads their plan")
        return self.active_plan(call, subject)

    # ---- claims ---------------------------------------------------------------------------------------------------
    def _open_claim(self, call: Call, subject: str) -> dict | None:
        for u in self.claims.find(call, "subject", subject):
            c = self.claims.get(call, u)[0]
            if c["state"] in OPEN:
                return c
        return None

    def submit_claim(self, call: Call, subject: str, kind: str, statement: str = "") -> dict:
        if kind not in EVENTS:
            raise InvalidRequest(f"kind is one of {EVENTS}")
        if call.actor == subject:
            raise GuardFailed("a life-event claim is made by someone else")
        p = self.identity.get(call, subject)
        if p["state"] not in ("ACTIVE", "SUSPENDED", "LOCKED") or "ERASED" in p["flags"]:
            raise GuardFailed("the account is not in a state that accepts claims")
        if self._open_claim(call, subject):
            raise GuardFailed("a claim for this person is already open")
        plan = self.active_plan(call, subject)
        if plan and kind not in plan["activation"]:
            raise GuardFailed(f"the holder's plan does not activate on {kind}")
        now = self.clock.now()
        uid = new_uid("life_event_claim", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "subject": subject, "kind": kind, "claimant": call.actor, "statement": statement, "submitted_at": now,
               "plan": plan["uid"] if plan else None, "waiting_days": plan["waiting_days"] if plan else self._min_wait(call, subject),
               "authoritative": None, "attestations": [], "waiting_until": None, "contests": [], "activity": [], "results": [],
               "state": "SUBMITTED"}
        self.claims.create(call, uid, doc, "succession.claim.submitted", {"claim_ref": uid, "kind": kind, "subject_ref": subject},
                           evidence={"evidence_class": "PRIVACY", "subject_refs": [subject, uid]})
        return doc

    def get_claim(self, call: Call, uid: str) -> dict:
        return self.claims.get(call, uid)[0]

    def _related(self, call: Call, a: str, b: str) -> bool:
        return any({e["from"], e["to"]} == {a, b} for e in self.relationships.edges_for(call, [a, b]))

    def attest(self, call: Call, uid: str, statement: str) -> dict:
        c, _ = self.claims.get(call, uid)
        if call.actor in (c["claimant"], c["subject"]):
            raise GuardFailed("attesters are independent of the claimant and the holder")
        if any(a["attester"] == call.actor for a in c["attestations"]):
            raise GuardFailed("each person attests once")
        if not self._related(call, call.actor, c["subject"]):
            raise GuardFailed("an attester needs a recorded relationship to the holder")
        att = {"attester": call.actor, "statement": statement, "at": self.clock.now()}
        out = self.claims.transition(call, uid, CLAIM_SM, "evidence", "succession.claim.attested",
                                     mutate=lambda x: x["attestations"].append(att), payload={"claim_ref": uid, "attester_ref": call.actor})
        return self._maybe_wait(call, uid) if out["state"] == "VERIFYING" else out

    def present_record(self, call: Call, uid: str, request: str) -> dict:
        """Authoritative evidence: the claimant presented a death record or incapacity order from an accredited issuer."""
        c, _ = self.claims.get(call, uid)
        if call.actor != c["claimant"]:
            raise GuardFailed("the claimant presents the record")
        vct = DEATH_VCT if c["kind"] == "DEATH" else INCAPACITY_VCT
        r = self.credentials.verified_for(call, request, call.actor, vct, min_assurance="HIGH")
        p = self.identity.get(call, c["subject"])
        claims = r["claims"]
        want = {"family_name": self.identity.attr(p, "family_name"), "given_name": self.identity.attr(p, "given_name"),
                "birth_date": self.identity.attr(p, "birth_date")}
        known = {k: v for k, v in want.items() if v}
        if len(known) < 2 or any(str(claims.get(k, "")).casefold() != str(v).casefold() for k, v in known.items()):
            raise GuardFailed("the record does not match the holder's verified attributes")
        rec = {"request": request, "issuer": r["issuer"], "vct": vct, "event_date": claims.get("event_date"), "at": self.clock.now()}
        self.claims.transition(call, uid, CLAIM_SM, "evidence", "succession.claim.record_presented",
                               mutate=lambda x: x.update(authoritative=rec), payload={"claim_ref": uid, "issuer": r["issuer"]})
        return self._maybe_wait(call, uid)

    def _maybe_wait(self, call: Call, uid: str) -> dict:
        c, _ = self.claims.get(call, uid)
        if c["state"] != "VERIFYING" or not (c["authoritative"] or len(c["attestations"]) >= 2):
            return c
        until = self.clock.now() + c["waiting_days"] * DAY
        out = self.claims.transition(call, uid, CLAIM_SM, "sufficient", "succession.claim.waiting",
                                     mutate=lambda x: x.update(waiting_until=until),
                                     payload={"claim_ref": uid, "waiting_until": until,
                                              "basis": "AUTHORITATIVE" if c["authoritative"] else "MULTI_PARTY"})
        self._tell_holder(call, out)
        return out

    def _tell_holder(self, call: Call, c: dict) -> None:
        locale = self.identity.attr(self.identity.get(call, c["subject"]), "locale") or "en"
        self.notifications.notify(system_call(call.ctx, "succession"), c["subject"], "life_event_claim",
                                  {"kind": c["kind"].lower(), "date": format_date(c["submitted_at"], locale),
                                   "deadline": format_date(c["waiting_until"], locale)}, idempotency_key=f"{c['uid']}:{c['waiting_until']}")

    def observe_sign_in(self, call: Call, principal: str, aal: str) -> None:
        """Proof of life: the holder signing in answers an open claim about them."""
        c = self._open_claim(call, principal)
        if c is None or c["state"] not in ("SUBMITTED", "VERIFYING", "WAITING_PERIOD"):
            return
        sc = system_call(call.ctx, "succession")
        if aal in ("AAL2", "AAL3"):
            self.claims.transition(sc, c["uid"], CLAIM_SM, "reject", "succession.claim.rejected",
                                   mutate=lambda x: x.update(rejection="HOLDER_SIGNED_IN"),
                                   payload={"claim_ref": c["uid"], "reason": "HOLDER_SIGNED_IN"},
                                   evidence={"evidence_class": "PRIVACY", "subject_refs": [principal, c["uid"]]})
        elif c["state"] == "WAITING_PERIOD":
            self.claims.transition(sc, c["uid"], CLAIM_SM, "pause", "succession.claim.activity_observed",
                                   mutate=lambda x: x.update(paused=True, activity=x["activity"] + [{"aal": aal, "at": self.clock.now()}]),
                                   payload={"claim_ref": c["uid"], "aal": aal})

    def contest(self, call: Call, uid: str, grounds: str) -> dict:
        c, _ = self.claims.get(call, uid)
        if not grounds:
            raise InvalidRequest("grounds are required")
        if call.actor == c["claimant"]:
            raise GuardFailed("the claimant cannot contest their own claim")
        plan = self.plans.get(call, c["plan"])[0] if c["plan"] else None
        standing = call.actor == c["subject"] or (plan and any(n["principal"] == call.actor for n in plan["nominees"])) or \
            self._related(call, call.actor, c["subject"])
        if not standing:
            raise GuardFailed("only the holder, a nominee or someone related to the holder can contest")
        return self.claims.transition(call, uid, CLAIM_SM, "contest", "succession.claim.contested",
                                      mutate=lambda x: x["contests"].append({"by": call.actor, "grounds": grounds, "at": self.clock.now()}),
                                      payload={"claim_ref": uid, "by_ref": call.actor})

    def adjudicate(self, call: Call, uid: str, decision: str, reason: str) -> dict:
        """A trust-and-safety reviewer decides a contested or paused claim: UPHOLD restarts the waiting period, REJECT ends it."""
        c, _ = self.claims.get(call, uid)
        if decision not in ("UPHOLD", "REJECT") or not reason:
            raise InvalidRequest("decision is UPHOLD or REJECT, with a reason")
        involved = {c["claimant"], c["subject"], *(x["by"] for x in c["contests"]), *(a["attester"] for a in c["attestations"])}
        if call.actor in involved:
            raise GuardFailed("the reviewer is not a party to the claim")
        if c["state"] == "WAITING_PERIOD" and c.get("paused"):
            if decision == "REJECT":
                return self.claims.transition(call, uid, CLAIM_SM, "reject", "succession.claim.rejected",
                                              mutate=lambda x: x.update(rejection=reason, adjudicated_by=call.actor), payload={"claim_ref": uid})
            until = self.clock.now() + c["waiting_days"] * DAY
            return self.claims.transition(call, uid, CLAIM_SM, "pause", "succession.claim.adjudicated",
                                          mutate=lambda x: x.update(paused=False, waiting_until=until, adjudicated_by=call.actor),
                                          payload={"claim_ref": uid, "decision": decision})
        if c["state"] != "CONTESTED":
            raise IllegalTransition(f"claim is {c['state']}")
        if decision == "REJECT":
            return self.claims.transition(call, uid, CLAIM_SM, "reject", "succession.claim.rejected",
                                          mutate=lambda x: x.update(rejection=reason, adjudicated_by=call.actor), payload={"claim_ref": uid})
        until = self.clock.now() + c["waiting_days"] * DAY
        out = self.claims.transition(call, uid, CLAIM_SM, "uphold", "succession.claim.adjudicated",
                                     mutate=lambda x: x.update(waiting_until=until, adjudicated_by=call.actor),
                                     payload={"claim_ref": uid, "decision": decision})
        self._tell_holder(call, out)
        return out

    def confirm_due(self, call: Call) -> list[str]:
        """Scheduler: claims whose waiting period has passed without a sign-in, pause or contest are confirmed and executed."""
        done, now = [], self.clock.now()
        for u in self.claims.find(call, "state", "WAITING_PERIOD"):
            c = self.claims.get(call, u)[0]
            if c["waiting_until"] <= now and not c.get("paused"):
                self.claims.transition(call, u, CLAIM_SM, "confirm", "succession.claim.confirmed", payload={"claim_ref": u, "kind": c["kind"]},
                                       evidence={"evidence_class": "PRIVACY", "subject_refs": [c["subject"], u]})
                self._execute(call, u)
                done.append(u)
        return done

    # ---- execution --------------------------------------------------------------------------------------------------
    def _execute(self, call: Call, uid: str) -> dict:
        c = self.claims.transition(call, uid, CLAIM_SM, "execute", "succession.executing", payload={"claim_ref": uid})
        subject = c["subject"]
        sc = system_call(call.ctx, "succession")
        plan = self.plans.get(call, c["plan"])[0] if c["plan"] else None
        dispositions = plan["dispositions"] if plan else [{"asset": "account", "action": "MEMORIALIZE"}]
        if not any(d["asset"] == "account" for d in dispositions):
            dispositions = [*dispositions, {"asset": "account", "action": "MEMORIALIZE"}]
        executors = [n["principal"] for n in (plan["nominees"] if plan else []) if "EXECUTOR" in n["roles"]]
        results = []
        self.authn.revoke_all_sessions(sc, subject, f"LIFE_EVENT_{c['kind']}")
        held = bool(self.privacy.holds_for(sc, subject))
        # copies and transfers first, while the data still exists; deletion last
        order = {"DELIVER_COPY": 0, "ARCHIVE": 1, "TRANSFER": 2, "MEMORIALIZE": 3, "DELETE": 4}
        for d in sorted(dispositions, key=lambda x: order[x["action"]]):
            results.append(self._dispose(call, sc, c, d, executors, held))
        if c["kind"] == "INCAPACITY":
            for e in executors[:1]:
                rel = self.relationships.add(sc, "ATTORNEY_FOR", e, subject, verified_by=f"claim:{uid}")
                results.append({"asset": "authority", "action": "ATTORNEY_FOR", "to": e, "status": "DONE", "ref": rel})
        if plan:
            self.plans.transition(call, plan["uid"], PLAN_SM, "execute", "succession.plan.executed", payload={"plan_ref": plan["uid"]})
        out = self.claims.transition(call, uid, CLAIM_SM, "complete", "succession.completed",
                                     mutate=lambda x: x.update(results=results, completed_at=self.clock.now()),
                                     payload={"claim_ref": uid, "results": [{"asset": r["asset"], "action": r["action"], "status": r["status"]}
                                                                           for r in results]},
                                     evidence={"evidence_class": "PRIVACY", "subject_refs": [subject, uid]})
        for n in (plan["nominees"] if plan else []):
            self.notifications.notify(sc, n["principal"], "succession_update",
                                      {"name": "the account holder", "status": "settled", "ref": uid.rsplit(":", 1)[-1]},
                                      idempotency_key=f"{uid}:done")
        return out

    def _dispose(self, call: Call, sc: Call, c: dict, d: dict, executors: list[str], held: bool) -> dict:
        subject, action, asset = c["subject"], d["action"], d["asset"]
        r = {"asset": asset, "action": action, "to": d.get("to"), "status": "DONE"}
        if action == "DELIVER_COPY" or action == "ARCHIVE":
            ref = self.privacy.export_ref(sc, subject, portable=True)
            r["ref"] = ref
            if action == "ARCHIVE":
                r["retained_by"] = "tenant"
        elif action == "TRANSFER":
            if asset == "account":
                r["ref"] = self.relationships.add(sc, "STEWARD_OF", d["to"], subject, verified_by=f"claim:{c['uid']}")
            else:
                r["ref"] = self.relationships.add(sc, "SUCCESSOR_OF", d["to"], subject, verified_by=f"claim:{c['uid']}")
        elif action == "MEMORIALIZE":
            self.authn.revoke_all_authenticators(sc, subject, "MEMORIALIZED")
            iga = Call(ctx=call.ctx, actor=self.system(call.ctx)["iga_principal"])
            self.authority.revoke_all_for(iga, subject, "MEMORIALIZED")
            if c["kind"] == "DEATH":
                self.identity.add_flag(sc, subject, "MEMORIALIZED")
                if self.identity.get(sc, subject)["state"] != "DEACTIVATED":
                    self.identity.deactivate(sc, subject, "MEMORIALIZED")
            else:
                if self.identity.get(sc, subject)["state"] == "ACTIVE":
                    self.identity.suspend(sc, subject, "INCAPACITY")
                r["action"] = "SUSPEND"
        elif action == "DELETE":
            if held:
                r["status"], r["reason"] = "EXEMPT", "LEGAL_HOLD"
            elif c["kind"] == "INCAPACITY":
                r["status"], r["reason"] = "DEFERRED", "INCAPACITY_IS_REVERSIBLE"
            else:
                self.privacy.erase_subject(sc, subject, scope=asset)
        return r

    def copy_for(self, call: Call, uid: str) -> dict:
        """The nominee downloads the copy delivered to them."""
        c = self.get_claim(call, uid)
        hit = next((r for r in c["results"] if r["action"] == "DELIVER_COPY" and r.get("to") == call.actor and r["status"] == "DONE"), None)
        if hit is None:
            raise GuardFailed("no copy was delivered to you")
        return self.privacy.open_export(call, hit["ref"], c["subject"])

    def reverse(self, call: Call, uid: str, reason: str) -> dict:
        """Capacity restored: the account is reactivated and the attorney relationship ended (two people: not the claimant)."""
        c, _ = self.claims.get(call, uid)
        if c["kind"] != "INCAPACITY":
            raise GuardFailed("only an incapacity succession is reversible")
        if call.actor in (c["claimant"], c["subject"]):
            raise GuardFailed("a reviewer who is not the claimant or the holder reverses it")
        sc = system_call(call.ctx, "succession")
        for r in c["results"]:
            if r["action"] in ("ATTORNEY_FOR",) or (r["action"] == "TRANSFER" and r.get("ref")):
                try:
                    self.relationships.end(sc, r["ref"])
                except NotFound:
                    pass
        if self.identity.get(sc, c["subject"])["state"] == "SUSPENDED":
            self.identity.reactivate(sc, c["subject"], "CAPACITY_RESTORED")
        return self.claims.transition(call, uid, CLAIM_SM, "reverse", "succession.reversed", mutate=lambda x: x.update(reversed_reason=reason),
                                      payload={"claim_ref": uid}, evidence={"evidence_class": "PRIVACY", "subject_refs": [c["subject"], uid]})


def _strong(session: dict | None, subject: str) -> None:
    """Making or revoking a plan decides what happens to an account: a two-factor session of the holder."""
    if not session or session.get("principal") != subject or session.get("aal") not in ("AAL2", "AAL3"):
        raise GuardFailed("a two-factor sign-in (AAL2) is required")
