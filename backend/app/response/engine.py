"""Action lifecycle: propose, gate, approve or reject, execute in the sandbox, verify, roll back.

Status flow:
    proposed -> pending_approval | blocked
    pending_approval -> approved | rejected
    blocked -> approved (only with a recorded override, and only if the gate allows overrides)
    approved -> executed        (the gate is checked again at execution time)
    executed -> verified | partly_verified | verification_failed
    executed / verified / ... -> rolled_back
Every step writes an audit event.
"""
import hashlib
import json
import sqlite3

from .. import audit
from ..db import now_iso
from ..reasoning import engine as reasoning
from ..reasoning.context import ALLOWED, load_ctx
from . import policy, sandbox, verifier
from .details import describe
from .templates import SCOPE, TEMPLATES

VERIFIABLE = ("executed", "verified", "partly_verified", "verification_failed", "unverified", "verification_blocked")
LIVE = ("pending_approval", "approved") + VERIFIABLE


class ActionError(Exception):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("gate", "approval", "execution", "verification", "rollback"):
        d[k] = json.loads(d[k]) if d[k] else None
    d["template_name"] = TEMPLATES[d["template"]]["name"]
    d["risk"] = TEMPLATES[d["template"]]["risk"]
    return d


def _decorate(conn, incident_id: str, rows: list[dict]) -> list[dict]:
    if rows:
        ctx = load_ctx(conn, incident_id)
        for d in rows:
            d["details"] = describe(ctx, d["template"], d["target"])
    return rows


def get(conn, incident_id: str, action_id: str) -> dict:
    r = conn.execute("SELECT * FROM actions WHERE incident_id = ? AND id = ?", (incident_id, action_id)).fetchone()
    if not r:
        raise ActionError(f"No action {action_id} in this incident.", 404)
    return _decorate(conn, incident_id, [_row(r)])[0]


def list_actions(conn, incident_id: str) -> list[dict]:
    return _decorate(conn, incident_id, [_row(r) for r in conn.execute(
        "SELECT * FROM actions WHERE incident_id = ? ORDER BY rowid", (incident_id,))])


def _update(conn, incident_id, action_id, **fields):
    cols = ", ".join(f"{k} = ?" for k in fields)
    vals = [json.dumps(v) if isinstance(v, (dict, list)) else v for v in fields.values()]
    conn.execute(f"UPDATE actions SET {cols} WHERE incident_id = ? AND id = ?", (*vals, incident_id, action_id))  # nosec B608 - column names are fixed in code; values are bound parameters


def _gate(conn, incident_id: str, template: str, target: str, exclude: str | None = None) -> tuple[dict, int | None]:
    ctx = load_ctx(conn, incident_id)
    run = reasoning.latest(conn, incident_id)
    active = [(a["template"], a["target"]) for a in list_actions(conn, incident_id)
              if a["status"] in LIVE and a["id"] != exclude]
    gate = policy.evaluate(template, target, ctx, run["payload"] if run else None,
                           bool(run and run["stale"]), active)
    return gate, (run["version"] if run else None)


def templates_for(conn, incident_id: str) -> list[dict]:
    """Templates plus targets recorded in this incident's evidence, so the UI can offer real choices."""
    from ..reasoning.context import load_ctx as _l
    ctx = _l(conn, incident_id)
    known = policy.known_targets(ctx)
    run = reasoning.latest(conn, incident_id)
    known["gap"] = {g["id"] for g in run["payload"]["evidence_debt"]} if run else set()
    out = []
    for k, v in TEMPLATES.items():
        out.append({"id": k, "name": v["name"], "target_label": v["target_label"], "target_kind": v["target_kind"],
                    "risk": v["risk"], "reversible": v["reversible"], "effect": v["effect"],
                    "rollback": v["rollback"], "scope": SCOPE.get(v["sandbox_kind"], ""),
                    "targets": sorted(known[v["target_kind"]])})
    return out


def _requester(proposed_by: str) -> str | None:
    """The person behind a proposal. With sign-in on, that is whoever is signed in for this request, also when the
    proposal comes from the agent or the service run they started. With sign-in off, only a typed proposer name
    exists; agent proposals then have no known requester."""
    from ..security.context import current_user
    u = current_user()
    if u:
        return u["username"]
    from ..agent.runner import AGENT_ACTORS
    return None if proposed_by in AGENT_ACTORS else proposed_by


def propose(conn, incident_id: str, template: str, target: str, rationale: str, proposed_by: str) -> dict:
    if template not in TEMPLATES:
        raise ActionError(f"Unknown action template '{template}'.", 422)
    target = target.strip()
    gate, version = _gate(conn, incident_id, template, target)
    n = conn.execute("SELECT COUNT(*) AS n FROM actions WHERE incident_id = ?", (incident_id,)).fetchone()["n"]
    aid = f"ACT-{n + 1:03d}"
    status = "pending_approval" if gate["decision"] == "needs_approval" else "blocked"
    requested_by = _requester(proposed_by)
    conn.execute("INSERT INTO actions (id, incident_id, template, target, rationale, proposed_by, requested_by, status, gate, "
                 "reasoning_version, proposed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (aid, incident_id, template, target, rationale, proposed_by, requested_by, status, json.dumps(gate), version,
                  now_iso()))
    audit.record(conn, incident_id, proposed_by, "action_proposed",
                 {"action_id": aid, "template": template, "target": target, "reasoning_version": version,
                  "gate": gate["decision"], "failed_rules": gate["failed"], "rationale": rationale,
                  "requested_by": requested_by})
    return get(conn, incident_id, aid)


def approve(conn, incident_id: str, action_id: str, approver: str, note: str, override_reason: str = "",
            system: bool = False) -> dict:
    a = get(conn, incident_id, action_id)
    approver = approver.strip()
    if approver.lower().startswith("policy:") and not system:
        raise ActionError("Names that start with 'policy:' are reserved for automatic approvals. Use your own name.", 422)
    if approver.lower() == a["proposed_by"].lower():
        raise ActionError("The approver must be a different person than the proposer.", 422)
    if not system and a.get("requested_by") and approver.lower() == a["requested_by"].lower():
        raise ActionError(f"You started the run that proposed this action ({a['proposed_by']} proposed it for you), so you "
                          "count as its proposer. A different person must approve it.", 422)
    overridden: list[str] = []
    if a["status"] == "blocked":
        if not a["gate"]["override_allowed"]:
            raise ActionError("The gate blocked this action and does not allow an override.", 409)
        if len(override_reason.strip()) < 20:
            raise ActionError("An override needs a written reason of at least 20 characters.", 422)
        overridden = a["gate"]["failed"]
    elif a["status"] != "pending_approval":
        raise ActionError(f"An action that is '{a['status']}' cannot be approved.", 409)
    approval = {"approver": approver, "note": note, "at": now_iso(), "override_reason": override_reason.strip(),
                "overridden_rules": overridden}
    _update(conn, incident_id, action_id, status="approved", approval=approval)
    audit.record(conn, incident_id, approver, "action_approved",
                 {"action_id": action_id, "note": note, "overridden_rules": overridden,
                  "override_reason": override_reason.strip(), "reasoning_version": a["reasoning_version"]})
    return get(conn, incident_id, action_id)


def reject(conn, incident_id: str, action_id: str, approver: str, note: str) -> dict:
    a = get(conn, incident_id, action_id)
    if a["status"] not in ("pending_approval", "blocked", "approved"):
        raise ActionError(f"An action that is '{a['status']}' cannot be rejected.", 409)
    _update(conn, incident_id, action_id, status="rejected",
            approval={"approver": approver.strip(), "note": note, "at": now_iso(), "rejected": True,
                      "override_reason": "", "overridden_rules": []})
    audit.record(conn, incident_id, approver.strip(), "action_rejected", {"action_id": action_id, "note": note})
    return get(conn, incident_id, action_id)


def execute(conn, incident_id: str, action_id: str, actor: str = "executor") -> dict:
    a = get(conn, incident_id, action_id)
    if a["status"] != "approved":
        raise ActionError(f"Only an approved action can run. This one is '{a['status']}'.", 409)
    gate, version = _gate(conn, incident_id, a["template"], a["target"], exclude=action_id)
    new_failures = [r for r in gate["failed"] if r not in a["approval"]["overridden_rules"]]
    if new_failures:
        audit.record(conn, incident_id, actor, "action_execution_refused",
                     {"action_id": action_id, "failed_rules": new_failures, "reasoning_version": version})
        raise ActionError("The gate no longer allows this action: " + gate["summary"], 409)
    kind = TEMPLATES[a["template"]]["sandbox_kind"]
    sandbox.apply(conn, incident_id, action_id, kind, a["target"])
    execution = {"at": now_iso(), "sandbox_kind": kind, "simulated": True,
                 "note": "Changed the sandbox state only. No real system was touched.",
                 "reasoning_version": version}
    _update(conn, incident_id, action_id, status="executed", execution=execution)
    audit.record(conn, incident_id, actor, "action_executed",
                 {"action_id": action_id, "template": a["template"], "target": a["target"], "sandbox_kind": kind,
                  "simulated": True, "reasoning_version": version})
    return get(conn, incident_id, action_id)


# ---------------- verification ----------------

def verify(conn, incident_id: str, action_id: str, actor: str = "verifier") -> dict:
    a = get(conn, incident_id, action_id)
    if a["status"] not in VERIFIABLE:
        raise ActionError(f"Only an executed action can be verified. This one is '{a['status']}'.", 409)
    verification = verifier.run(conn, incident_id, a, actor)
    status = verifier.STATUS[verification["outcome"]]
    _update(conn, incident_id, action_id, status=status, verification=verification)
    audit.record(conn, incident_id, actor, "action_verified",
                 {"action_id": action_id, "outcome": verification["outcome"],
                  "checks": {c["check"]: c["result"] for c in verification["checks"]}})
    return get(conn, incident_id, action_id)


def rollback(conn, incident_id: str, action_id: str, actor: str, reason: str) -> dict:
    a = get(conn, incident_id, action_id)
    if a["status"] not in VERIFIABLE:
        raise ActionError(f"Only an executed action can be rolled back. This one is '{a['status']}'.", 409)
    removed = sandbox.remove(conn, incident_id, action_id)
    _update(conn, incident_id, action_id, status="rolled_back",
            rollback={"at": now_iso(), "by": actor, "reason": reason, "sandbox_entries_removed": removed})
    audit.record(conn, incident_id, actor, "action_rolled_back",
                 {"action_id": action_id, "reason": reason, "sandbox_entries_removed": removed})
    return get(conn, incident_id, action_id)


def proof(conn, incident_id: str, action_id: str) -> dict:
    """Proof-of-Response: everything that justified, authorised, ran and checked one action,
    tied to ledger sequence numbers and hashes, with a digest over the whole bundle."""
    a = get(conn, incident_id, action_id)
    events = [e for e in audit.list_events(conn, incident_id) if e["detail"].get("action_id") == action_id]
    run = None
    if a["reasoning_version"]:
        r = conn.execute("SELECT created_at, input_digest, payload FROM reasoning_runs WHERE incident_id = ? "
                         "AND version = ?", (incident_id, a["reasoning_version"])).fetchone()
        if r:
            p = json.loads(r["payload"])
            run = {"version": a["reasoning_version"], "created_at": r["created_at"], "input_digest": r["input_digest"],
                   "hypotheses": {h["id"]: h["status"] for h in p["hypotheses"]},
                   "blocking_challenges": p["review"]["blocking"],
                   "critical_gaps": [g["gap"] for g in p["evidence_debt"] if g["impact"] == "Critical"]}
    chain = audit.verify_chain(conn, incident_id)
    bundle = {
        "action": {k: a[k] for k in ("id", "template", "template_name", "target", "rationale", "risk", "status")},
        "why": {"rationale": a["rationale"], "proposed_by": a["proposed_by"], "proposed_at": a["proposed_at"],
                "reasoning": run},
        "gate": a["gate"], "approval": a["approval"], "execution": a["execution"],
        "verification": a["verification"], "rollback": a["rollback"],
        "ledger": {"valid": chain["valid"], "events": [{"seq": e["seq"], "event": e["event_type"],
                                                         "actor": e["actor"], "hash": e["hash"]} for e in events]},
        "scope": "Sandbox only. No real system was changed.",
    }
    digest = hashlib.sha256(json.dumps(bundle, sort_keys=True).encode()).hexdigest()
    return {"proof": bundle, "digest": digest,
            "note": "The digest covers this bundle. It shows the bundle was not edited after export; it does not "
                    "make the ledger independently immutable."}
