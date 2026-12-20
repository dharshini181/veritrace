"""Classify, draft, approve, record submission, report clocks and build the evidence pack."""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone

from .. import audit
from ..db import now_iso
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from . import drafts as drafts_mod
from . import rules

KINDS = ("cert_in", "dpdp_board", "dpdp_principals")
CLOCK_FOR = {"cert_in": rules.CERT_IN_HOURS, "dpdp_board": rules.DPDP_BOARD_HOURS, "dpdp_principals": rules.DPDP_BOARD_HOURS}
MIN_NOTICED = datetime(2000, 1, 1, tzinfo=timezone.utc)
INPUT_KEYS = ("personal_data", "noticed_at", "org_name", "contact_name", "contact_email", "contact_phone", "extent", "impact")


class RegError(Exception):
    def __init__(self, msg: str, status: int = 409):
        super().__init__(msg)
        self.status = status


def _exposed(conn, incident_id: str) -> list:
    """The stolen-data register for this case, as (type, fingerprint) pairs: a change makes the drafts out of date."""
    return sorted((r["data_type"], r["fingerprint"]) for r in conn.execute(
        "SELECT data_type, fingerprint FROM exposures WHERE incident_id = ?", (incident_id,)))


PERSONAL_TYPES = ("email", "phone", "government_id", "card", "password", "username", "other")


def _digest(ctx, inputs: dict, noticed_at: str, leading: str | None, exposed: list | None = None) -> str:
    basis = {"leading": leading, "findings": sorted((f["id"], f["rule_id"], f["severity"]) for f in ctx.findings),
             "evidence": sorted((e["id"], e["sha256"]) for e in ctx.evidence), "inputs": inputs, "noticed_at": noticed_at,
             "category": ctx.incident["category"]}
    if exposed:
        basis["exposed"] = exposed
    return hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest()


def _leading(conn, incident_id: str) -> str | None:
    run = reasoning.latest(conn, incident_id)
    if not run or run["stale"]:
        return None
    return next((h["status"] for h in run["payload"]["hypotheses"] if h["id"] == "H-A"), None)


def _row(conn, incident_id: str):
    return conn.execute("SELECT * FROM regulatory_cases WHERE incident_id = ?", (incident_id,)).fetchone()


def classify(conn: sqlite3.Connection, incident_id: str, inputs: dict, actor: str) -> dict:
    ctx = load_ctx(conn, incident_id)
    if not ctx.obs:
        raise RegError("Run analysis first: there are no findings to classify.")
    old = _row(conn, incident_id)
    if old and any(f.get("status") == "submitted" for f in json.loads(old["filings"]).values()):
        raise RegError("A filing was already recorded as submitted, so the case can no longer be re-classified.")
    prev = json.loads(old["inputs"]) if old else {}
    inputs = {k: (inputs.get(k) if k in inputs and inputs[k] is not None else prev.get(k)) for k in INPUT_KEYS}
    for k in INPUT_KEYS:
        if k not in ("personal_data", "noticed_at") and inputs.get(k) is not None:
            inputs[k] = drafts_mod.clean(inputs[k]) or None     # whitespace-only counts as not given
    inputs["personal_data"] = inputs.get("personal_data") or "unknown"
    if inputs["personal_data"] not in ("yes", "no", "unknown"):
        raise RegError("personal_data must be yes, no or unknown.", 422)
    noticed = inputs.get("noticed_at") or ctx.incident["created_at"]
    try:
        t = rules.parse(noticed)
    except ValueError:
        raise RegError("noticed_at must look like 2026-11-28T09:30:00Z (UTC).", 422)
    if t > datetime.now(timezone.utc):
        raise RegError("noticed_at cannot be in the future.", 422)
    if t < MIN_NOTICED:
        raise RegError("noticed_at is before 2000, which is almost certainly a typing mistake.", 422)
    inputs["noticed_at"] = noticed
    exposed = _exposed(conn, incident_id)
    personal = inputs["personal_data"]
    from_register = personal == "unknown" and any(t in PERSONAL_TYPES for t, _ in exposed)
    cls = rules.classify(ctx.incident, ctx.findings, _leading(conn, incident_id), "yes" if from_register else personal)
    if from_register and cls["dpdp"]["applies"] != "not_established":
        cls["dpdp"]["reason"] = ("Access is flagged and the stolen-data register records personal data for this case "
                                 "(the organisation has not answered the personal-data question yet).")
    docs = drafts_mod.build(conn, ctx.incident, ctx, cls, inputs, noticed)
    digest = _digest(ctx, inputs, noticed, _leading(conn, incident_id), exposed)
    filings = {k: {"status": "draft"} for k in docs}
    conn.execute("INSERT INTO regulatory_cases (incident_id, inputs, classification, drafts, digest, status, classified_by, classified_at, filings) "
                 "VALUES (?, ?, ?, ?, ?, 'proposed', ?, ?, ?) ON CONFLICT(incident_id) DO UPDATE SET inputs = excluded.inputs, "
                 "classification = excluded.classification, drafts = excluded.drafts, digest = excluded.digest, status = 'proposed', "
                 "classified_by = excluded.classified_by, classified_at = excluded.classified_at, approved_by = NULL, approved_at = NULL, "
                 "approval_note = NULL, filings = excluded.filings",
                 (incident_id, json.dumps(inputs), json.dumps(cls), json.dumps(docs), digest, actor, now_iso(), json.dumps(filings)))
    audit.record(conn, incident_id, actor, "regulatory_classified",
                 {"cert_in": cls["cert_in"]["applies"], "dpdp": cls["dpdp"]["applies"], "personal_data": inputs["personal_data"],
                  "noticed_at": noticed, "drafts": sorted(docs), "digest": digest[:16]})
    return get(conn, incident_id)


def approve(conn, incident_id: str, approver: str, note: str, file_kinds: list[str]) -> dict:
    row = _row(conn, incident_id)
    if not row:
        raise RegError("Classify the case first.")
    if row["status"] == "approved":
        raise RegError("This decision is already approved. To change it, classify the case again, which clears the approval.")
    if row["classified_by"] == approver:
        raise RegError("The person who classified the case cannot approve it. Ask a different approver.", 403)
    if _stale(conn, incident_id, row):
        raise RegError("The case changed after it was classified. Classify again so the drafts match the current records.")
    docs, filings = json.loads(row["drafts"]), json.loads(row["filings"])
    bad = [k for k in file_kinds if k not in docs]
    if bad:
        raise RegError(f"No draft exists for: {', '.join(bad)}.", 422)
    failed = [k for k in file_kinds if not docs[k]["verification"]["passed"]]
    if failed:
        raise RegError(f"A draft failed the text check ({docs[failed[0]]['verification']['reason']}). It cannot be approved.")
    for k in docs:
        filings[k] = {"status": "approved"} if k in file_kinds else {"status": "not_required", "decided_by": approver}
    conn.execute("UPDATE regulatory_cases SET status = 'approved', approved_by = ?, approved_at = ?, approval_note = ?, filings = ? "
                 "WHERE incident_id = ?", (approver, now_iso(), note, json.dumps(filings), incident_id))
    audit.record(conn, incident_id, approver, "regulatory_approved",
                 {"file": sorted(file_kinds), "not_filed": sorted(set(docs) - set(file_kinds)), "note": note, "digest": row["digest"][:16]})
    return get(conn, incident_id)


def submit(conn, incident_id: str, kind: str, actor: str, reference: str, note: str, ack_open: bool) -> dict:
    row = _row(conn, incident_id)
    if not row:
        raise RegError("Classify the case first.")
    filings = json.loads(row["filings"])
    f = filings.get(kind)
    if not f or f["status"] not in ("approved",):
        raise RegError("Only an approved filing can be recorded as submitted.")
    docs = json.loads(row["drafts"])
    if docs[kind]["open_fields"] and not ack_open:
        raise RegError("The draft still has open fields: " + "; ".join(docs[kind]["open_fields"]) +
                       ". Complete them off-system, then confirm with acknowledge_open_fields.")
    if _stale(conn, incident_id, row):
        raise RegError("The case changed after approval. Classify and approve again.")
    ts = now_iso()
    filings[kind] = {"status": "submitted", "reference": reference, "submitted_by": actor, "submitted_at": ts, "note": note}
    conn.execute("UPDATE regulatory_cases SET filings = ? WHERE incident_id = ?", (json.dumps(filings), incident_id))
    if kind in drafts_mod.REGULATORS and "dpdp_principals" in docs and filings.get("dpdp_principals", {}).get("status") != "submitted":
        # The notice to affected people may now say the authorities were told, with the recorded date and reference.
        ctx = load_ctx(conn, incident_id)
        inputs = json.loads(row["inputs"])
        new = drafts_mod.build(conn, ctx.incident, ctx, json.loads(row["classification"]), inputs, inputs["noticed_at"],
                               filings, only=("dpdp_principals",))
        if "dpdp_principals" in new:
            docs["dpdp_principals"] = new["dpdp_principals"]
            conn.execute("UPDATE regulatory_cases SET drafts = ? WHERE incident_id = ?", (json.dumps(docs), incident_id))
            audit.record(conn, incident_id, actor, "regulatory_notice_updated",
                         {"kind": "dpdp_principals", "reason": f"{kind} recorded as submitted",
                          "draft_sha256": hashlib.sha256(new["dpdp_principals"]["body"].encode()).hexdigest()})
    start = json.loads(row["inputs"])["noticed_at"]
    c = rules.clock(start, CLOCK_FOR[kind], ts)
    audit.record(conn, incident_id, actor, "regulatory_submitted",
                 {"kind": kind, "reference": reference, "clock": c["state"], "due_at": c["due_at"],
                  "draft_sha256": hashlib.sha256(docs[kind]["body"].encode()).hexdigest()})
    return get(conn, incident_id)


def _stale(conn, incident_id: str, row) -> bool:
    ctx = load_ctx(conn, incident_id)
    inputs = json.loads(row["inputs"])
    return _digest(ctx, inputs, inputs["noticed_at"], _leading(conn, incident_id), _exposed(conn, incident_id)) != row["digest"]


def clocks(inputs: dict, filings: dict, cls: dict) -> list[dict]:
    out = []
    names = {"cert_in": "CERT-In report (6 hours)", "dpdp_board": "Data Protection Board report (72 hours)",
             "dpdp_principals": "Notice to affected people (72 hours)"}
    for k, f in filings.items():
        if f["status"] == "not_required":
            continue
        c = rules.clock(inputs["noticed_at"], CLOCK_FOR[k], f.get("submitted_at"))
        c.update({"kind": k, "name": names[k], "filing_status": f["status"]})
        if k != "cert_in":
            c["legally_in_force"] = cls["dpdp"]["in_force"]
            if not c["legally_in_force"]:
                c["note"] = "The DPDP breach duty starts on 13 May 2027. This clock shows readiness, not a current legal deadline."
        out.append(c)
    return out


def get(conn, incident_id: str) -> dict:
    row = _row(conn, incident_id)
    if not row:
        return {"exists": False}
    inputs, cls, docs, filings = (json.loads(row[k]) for k in ("inputs", "classification", "drafts", "filings"))
    return {"exists": True, "status": row["status"], "inputs": inputs, "classification": cls, "drafts": docs, "filings": filings,
            "clocks": clocks(inputs, filings, cls), "stale": _stale(conn, incident_id, row),
            "classified_by": row["classified_by"], "classified_at": row["classified_at"],
            "approved_by": row["approved_by"], "approved_at": row["approved_at"], "approval_note": row["approval_note"],
            "notice": "VERITRACE does not send anything to a regulator. These are drafts for a named person to check, "
                      "complete and file. They are not legal advice."}


def firm_clocks(conn) -> list[dict]:
    out = []
    for r in conn.execute("SELECT r.incident_id, i.title FROM regulatory_cases r JOIN incidents i ON i.id = r.incident_id "
                          "ORDER BY r.incident_id"):
        g = get(conn, r["incident_id"])
        for c in g["clocks"]:
            if c["state"] in ("met",) or c["filing_status"] == "submitted":
                continue
            out.append({"incident_id": r["incident_id"], "title": r["title"], **c})
    return sorted(out, key=lambda c: c["remaining_s"])


def pack(conn, incident_id: str) -> dict:
    g = get(conn, incident_id)
    if not g["exists"]:
        raise RegError("Classify the case first.")
    ctx = load_ctx(conn, incident_id)
    chain = audit.verify_chain(conn, incident_id)
    body = {"incident": {k: ctx.incident[k] for k in ("id", "title", "category", "severity", "created_at")},
            "classification": g["classification"], "inputs": g["inputs"],
            "approval": {"by": g["approved_by"], "at": g["approved_at"], "note": g["approval_note"]},
            "filings": g["filings"], "drafts": {k: d["body"] for k, d in g["drafts"].items()},
            "evidence": [{"id": e["id"], "file": e["filename"], "sha256": e["sha256"], "received_at": e["received_at"]} for e in ctx.evidence],
            "findings": [{"id": f["id"], "rule": f["rule_id"], "severity": f["severity"], "title": f["title"]} for f in ctx.findings],
            "audit_chain": {"valid": chain["valid"], "events": chain["events"]},
            "audit_events": [{"seq": e["seq"], "ts": e["ts"], "actor": e["actor"], "event": e["event_type"], "hash": e["hash"]}
                             for e in audit.list_events(conn, incident_id)]}
    body["pack_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return body
