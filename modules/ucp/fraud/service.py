"""Fraud (architecture §05.32, §06.5.4, §07.16): signals → rules → alerts → cases → labels.

Rules here are deterministic velocity and reputation rules over sliding windows:
- R-REG-VEL     many registrations from one network address
- R-REG-DISP    registration with a disposable email domain
- R-ATO-STUFF   failed sign-ins for many different accounts from one address (credential stuffing)
Signals about addresses are stored under a digest of the address, never the address itself.

Alerts are deduplicated per rule and subject while open. Cases group alerts; the analyst may not be a
subject. Confirming a case suspends the principals involved and ends their sessions, and closing it records
an immutable label. Open alerts become risk factors (§12) for the decision engine.
"""
from __future__ import annotations

from ..core.errors import AlreadyExists, ConflictVersion, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, MINUTE, digest, new_uid

ALERT_SM = StateMachine("FraudAlert", {("NEW", "triage"): "TRIAGED", ("NEW", "escalate"): "ESCALATED", ("TRIAGED", "escalate"): "ESCALATED",
                                       ("NEW", "dismiss"): "DISMISSED", ("TRIAGED", "dismiss"): "DISMISSED",
                                       ("NEW", "merge"): "MERGED", ("TRIAGED", "merge"): "MERGED"})
CASE_SM = StateMachine("FraudCase", {("INVESTIGATING", "confirm"): "CONFIRMED", ("INVESTIGATING", "dismiss"): "DISMISSED",
                                     ("INVESTIGATING", "inconclusive"): "INCONCLUSIVE", ("CONFIRMED", "close"): "CLOSED",
                                     ("DISMISSED", "close"): "CLOSED", ("INCONCLUSIVE", "close"): "CLOSED"})
OPEN = ("NEW", "TRIAGED", "ESCALATED")
DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.dev", "yopmail.com", "trashmail.com",
              "sharklasers.com", "throwawaymail.com", "dispostable.com", "getnada.com"}
RULES = {
    "R-REG-VEL": {"typology": "FAKE_ACCOUNT", "window": HOUR, "alert_at": 5, "block_at": 10},
    "R-REG-DISP": {"typology": "FAKE_ACCOUNT", "score": 0.5},
    "R-ATO-STUFF": {"typology": "CREDENTIAL_STUFFING", "window": 10 * MINUTE, "alert_at": 10},
}
DISMISS_REASONS = ("FALSE_POSITIVE", "DUPLICATE", "KNOWN_GOOD", "TEST_TRAFFIC")


def ip_ref(ip: str | None) -> str | None:
    return "net:" + digest(ip)[8:24] if ip else None


class FraudService:
    def __init__(self, store, identity, clock, system):
        self.identity = identity
        self.clock = clock
        self.system = system
        self.authn = None                     # set by the container (sessions are revoked on confirmed fraud)
        self.counters = Repository(store, "fraud_counter", clock)
        self.alerts = Repository(store, "fraud_alert", clock)
        self.cases = Repository(store, "fraud_case", clock)
        self.labels = Repository(store, "fraud_label", clock)

    # ---- sliding-window counters -------------------------------------------------------------------------
    def _bump(self, call: Call, key: str, window: int, member: str | None = None) -> int:
        """Adds an observation and returns the count (or distinct members) inside the window."""
        now = self.clock.now()
        for _ in range(20):
            try:
                doc, v = self.counters.get(call, key)
            except NotFound:
                doc, v = {"key": key, "obs": [], "state": "ACTIVE"}, 0
            doc["obs"] = [o for o in doc["obs"] if o[0] > now - window][-500:] + [[now, member]]
            try:
                if v:
                    self.counters.update(call, key, v, doc, "fraud.signal.raised", {"key": key})
                else:
                    self.counters.create(call, key, doc, "fraud.signal.raised", {"key": key})
                break
            except (ConflictVersion, AlreadyExists):          # another request counted at the same moment
                continue
        return len({o[1] for o in doc["obs"]}) if member is not None else len(doc["obs"])

    # ---- rules ---------------------------------------------------------------------------------------------
    def assess_registration(self, call: Call, email: str, ip: str | None, device_id: str | None) -> dict:
        reasons, score = [], 0.0
        sc = system_call(call.ctx, "fraud")
        domain = email.rsplit("@", 1)[-1].lower()
        if domain in DISPOSABLE:
            score = max(score, RULES["R-REG-DISP"]["score"])
            reasons.append("disposable email domain")
            self.raise_alert(sc, "R-REG-DISP", [f"domain:{domain}"], RULES["R-REG-DISP"]["score"], {"domain": domain})
        net = ip_ref(ip)
        if net:
            n = self._bump(sc, f"reg|{net}", RULES["R-REG-VEL"]["window"])
            if n >= RULES["R-REG-VEL"]["alert_at"]:
                s = min(1.0, n / RULES["R-REG-VEL"]["block_at"])
                score = max(score, s)
                reasons.append(f"{n} registrations from this network in the last hour")
                self.raise_alert(sc, "R-REG-VEL", [net], s, {"count": n})
        action = "BLOCK" if score >= 1.0 else "REVIEW" if score >= 0.5 else "ALLOW"
        return {"score": round(score, 4), "reasons": reasons, "action": action}

    def observe_login_failure(self, ctx, ip: str | None, username: str) -> None:
        net = ip_ref(ip)
        if not net:
            return
        sc = system_call(ctx, "fraud")
        distinct = self._bump(sc, f"fail|{net}", RULES["R-ATO-STUFF"]["window"], member=digest(username.lower()))
        if distinct >= RULES["R-ATO-STUFF"]["alert_at"]:
            self.raise_alert(sc, "R-ATO-STUFF", [net], min(1.0, distinct / 20), {"distinct_accounts": distinct})

    # ---- alerts -------------------------------------------------------------------------------------------------
    def raise_alert(self, call: Call, rule: str, subjects: list[str], score: float, features: dict) -> str:
        for u in self.alerts.find(call, "dedupe", f"{rule}|{subjects[0]}"):
            a, v = self.alerts.get(call, u)
            if a["state"] in OPEN:
                if score > a["score"]:
                    a["score"] = round(score, 4)
                    try:
                        self.alerts.update(call, u, v, a, "fraud.alert.updated", {"alert_ref": u, "score": a["score"]})
                    except ConflictVersion:
                        pass
                return u
        uid = new_uid("fraud_alert", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.alerts.create(call, uid, {"uid": uid, "rule": rule, "typology": RULES[rule]["typology"], "subjects": subjects,
                                       "dedupe": f"{rule}|{subjects[0]}", "score": round(score, 4), "features_digest": digest(features),
                                       "queue": "DEFAULT", "state": "NEW", "raised_at": self.clock.now()},
                           "fraud.alert.created", {"alert_ref": uid, "rule": rule, "subjects": subjects, "score": round(score, 4)},
                           evidence={"evidence_class": "FRAUD", "subject_refs": [uid, *subjects]})
        return uid

    def list_alerts(self, call: Call, state: str | None = None) -> list[dict]:
        states = [state] if state else list(OPEN)
        return [self.alerts.get(call, u)[0] for s in states for u in self.alerts.find(call, "state", s)]

    def alert_op(self, call: Call, uid: str, op: str, reason: str | None = None) -> dict:
        if op == "dismiss" and reason not in DISMISS_REASONS:
            raise InvalidRequest(f"dismissal needs a reason code: {DISMISS_REASONS}")
        past = {"triage": "triaged", "escalate": "escalated", "dismiss": "dismissed", "merge": "merged"}[op]
        return self.alerts.transition(call, uid, ALERT_SM, op, f"fraud.alert.{past}",
                                      mutate=lambda d: d.update(dismissal_reason=reason, handled_by=call.actor),
                                      payload={"alert_ref": uid, "reason": reason})

    def open_alerts_for(self, call: Call, subject: str) -> list[dict]:
        return [a for a in self.list_alerts(call) if subject in a["subjects"]]

    def risk_factors(self, call: Call, subject: str | None, ip: str | None) -> list[dict]:
        """Open alerts as §12 risk factors: on the subject (F-FRD-01) and on the network (F-FRD-02)."""
        out = []
        if subject:
            mine = self.open_alerts_for(call, subject)
            if mine:
                out.append({"code": "F-FRD-01", "group": "History", "x": max(a["score"] for a in mine), "reason": "open fraud alert on this subject"})
        net = ip_ref(ip)
        if net:
            theirs = self.open_alerts_for(call, net)
            if theirs:
                out.append({"code": "F-FRD-02", "group": "Context", "x": max(a["score"] for a in theirs),
                            "reason": "network involved in an open fraud alert (e.g. credential stuffing)"})
        return out

    # ---- cases and labels ------------------------------------------------------------------------------------
    def open_case(self, call: Call, alert_uids: list[str], assignee: str, linked_principals: list[str] | None = None) -> dict:
        """linked_principals: accounts the analyst ties to the alerts (for example those signed in from a flagged network)."""
        alerts = [self.alerts.get(call, u)[0] for u in alert_uids]
        if not alerts:
            raise InvalidRequest("a case needs at least one alert")
        for p in linked_principals or []:
            self.identity.get(call, p)
        subjects = sorted({s for a in alerts for s in a["subjects"]} | set(linked_principals or []))
        if assignee in subjects:
            raise GuardFailed("the analyst may not be a subject of the case")
        self.identity.get(call, assignee)
        uid = new_uid("fraud_case", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        for a in alerts:
            if a["state"] in ("NEW", "TRIAGED"):
                self.alerts.transition(call, a["uid"], ALERT_SM, "escalate", "fraud.alert.escalated",
                                       mutate=lambda d: d.update(case_ref=uid), payload={"alert_ref": a["uid"], "case_ref": uid})
        doc = {"uid": uid, "alerts": alert_uids, "typology": alerts[0]["typology"], "subjects": subjects, "assignee": assignee,
               "state": "INVESTIGATING", "disposition": None, "actions_taken": [], "opened_by": call.actor}
        self.cases.create(call, uid, doc, "fraud.case.opened", {"case_ref": uid, "subjects": subjects},
                          evidence={"evidence_class": "FRAUD", "subject_refs": [uid, *subjects]})
        return doc

    def decide_case(self, call: Call, uid: str, outcome: str, loss_amount: str | None = None) -> dict:
        case = self.cases.get(call, uid)[0]
        if call.actor in case["subjects"]:
            raise GuardFailed("a subject of the case cannot decide it")
        op = {"CONFIRMED": "confirm", "DISMISSED": "dismiss", "INCONCLUSIVE": "inconclusive"}.get(outcome)
        if not op:
            raise InvalidRequest("outcome must be CONFIRMED, DISMISSED or INCONCLUSIVE")
        actions = []
        if outcome == "CONFIRMED":                   # consumed by IDN, TRS, RSK: suspend, end sessions, flag
            sc = system_call(call.ctx, "fraud")
            for s in case["subjects"]:
                if not s.startswith("urn:ucp:principal:"):
                    continue
                p = self.identity.get(sc, s)
                if p["state"] == "ACTIVE":
                    self.identity.suspend(sc, s, "FRAUD_CONFIRMED")
                    actions.append({"action": "SUSPEND", "subject": s, "at": self.clock.now()})
                if self.authn:
                    n = self.authn.revoke_all_sessions(sc, s, "FRAUD_CONFIRMED")
                    actions.append({"action": "REVOKE_SESSIONS", "subject": s, "count": n, "at": self.clock.now()})
        return self.cases.transition(call, uid, CASE_SM, op, f"fraud.case.{outcome.lower()}",
                                     mutate=lambda d: d.update(disposition=outcome, loss_amount=loss_amount, decided_by=call.actor,
                                                               actions_taken=d["actions_taken"] + actions),
                                     payload={"case_ref": uid, "disposition": outcome, "actions": [a["action"] for a in actions]},
                                     evidence={"evidence_class": "FRAUD", "subject_refs": [uid, *case["subjects"]]})

    def close_case(self, call: Call, uid: str, label: str, confidence: float, usable_for_training: bool = False,
                   training_basis: str | None = None) -> dict:
        case = self.cases.get(call, uid)[0]
        if usable_for_training and not training_basis:
            raise GuardFailed("labels may be used for training only with a recorded lawful basis and approval")
        if not 0 <= confidence <= 1:
            raise InvalidRequest("confidence must be between 0 and 1")
        for s in case["subjects"]:
            lid = new_uid("fraud_label", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
            self.labels.create(call, lid, {"uid": lid, "subject": s, "label": label, "confidence": confidence, "source_case": uid,
                                           "usable_for_training": usable_for_training, "training_basis": training_basis,
                                           "labelled_at": self.clock.now(), "state": "FINAL"},
                               "fraud.label.recorded", {"label_ref": lid, "case_ref": uid, "label": label})
        return self.cases.transition(call, uid, CASE_SM, "close", "fraud.case.closed", payload={"case_ref": uid, "label": label})
