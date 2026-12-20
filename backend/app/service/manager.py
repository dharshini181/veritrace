"""AI Service Manager: a controlled orchestration state machine.

The manager walks a fixed task plan with explicit transitions (the response-planning task hands the thinking to the case agent, see app/agent):

  received -> accepted -> contract and plan created
  tasks run in dependency order; a task that fails is retried within a bounded limit, then moved to its
  fallback, then recorded as failed. Unaffected tasks continue.
  missing required evidence      -> awaiting_evidence (pauses until evidence arrives or a written waiver)
  QA returns the report          -> bounded revise-and-review rounds, then blocked with the reason
  actions need a decision        -> awaiting_approval (pauses for a named human)
  completion assessment          -> completed | completed_with_unresolved_risks | partially_completed | failed

Every transition is written to the service event log and to the incident's audit chain. No step calls a
shell or network of its own; only the case agent may call a model. Nothing here hides a failure: a failed or fallback task stays visible
and is carried into the limitations.
"""
import json
import sqlite3

from .. import audit, lifecycle, notify
from ..agent import runner as agent_runner
from ..analysis.pipeline import run_analysis
from ..db import now_iso
from ..qa import gate
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from ..response import engine as response, sandbox
from ..intake import record_integrity
from . import catalogue, completion, history, report as report_mod, contract as contract_mod

MAX_STEPS = 60          # hard bound on one advance call
QA_ROUNDS = 3           # revise-and-review rounds before the manager stops and says why
TERMINAL = {"completed", "completed_with_unresolved_risks", "partially_completed", "failed"}
PAUSED = {"awaiting_evidence", "awaiting_approval", "blocked"}
FINISHED = {"completed", "degraded", "not_applicable", "failed", "deferred"}
OK = {"completed", "degraded", "not_applicable"}
SOFT_DEPS = {"T-06": {"T-02", "T-03", "T-04", "T-05"}}  # must be finished, but may have failed
ANALYSIS_TASKS = {"T-02": "email_analyzer", "T-03": "url_analyzer", "T-04": "file_analyzer", "T-05": "log_analyzer"}
SIGNIN_ANALYSIS = {"T-02": "signin_analyzer", "T-03": "ioc_analyzer"}
SPECIALISTS = frozenset({"email_analyzer", "log_analyzer", "signin_analyzer"})
CATEGORY = {"phishing": "phishing", "signin": "account", "file_triage": "malware"}
FILE_ANALYSIS = {"T-02": "file_analyzer", "T-03": "url_analyzer"}


class ServiceError(Exception):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


class ToolTimeout(Exception):
    pass


# ------------------------------------------------------------------ storage helpers
def _event(conn, sid: str, incident_id: str, event: str, task_id: str | None = None, **detail) -> None:
    seq = conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 AS n FROM service_events WHERE service_id = ?",
                       (sid,)).fetchone()["n"]
    conn.execute("INSERT INTO service_events (service_id, seq, ts, event, task_id, detail) VALUES (?, ?, ?, ?, ?, ?)",
                 (sid, seq, now_iso(), event, task_id, json.dumps(detail)))
    audit.record(conn, incident_id, "service_manager", f"service_{event}",
                 {"service_id": sid, "task_id": task_id, **detail})


def _svc(conn, sid: str) -> dict:
    r = conn.execute("SELECT * FROM services WHERE id = ?", (sid,)).fetchone()
    if not r:
        raise ServiceError(f"Service {sid} not found.", 404)
    d = dict(r)
    for k in ("contract", "pause", "fault", "limitations", "waiver", "outcome"):
        d[k] = json.loads(d[k]) if d[k] else ([] if k == "limitations" else None)
    return d


def _tasks(conn, sid: str) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM service_tasks WHERE service_id = ? ORDER BY id", (sid,)).fetchall():
        d = dict(r)
        for k in ("deps", "input", "output"):
            d[k] = json.loads(d[k])
        out.append(d)
    return out


def _set_status(conn, svc: dict, status: str, reason: str, pause: dict | None = None) -> None:
    changed = svc["status"] != status
    previous = svc["status"]
    conn.execute("UPDATE services SET status = ?, pause = ?, updated_at = ? WHERE id = ?",
                 (status, json.dumps(pause) if pause else None, now_iso(), svc["id"]))
    svc["status"], svc["pause"] = status, pause
    if status == "awaiting_approval":
        lifecycle.auto(conn, svc["incident_id"], "awaiting_approval", "The service is waiting for an approval.")
    elif status in ("in_progress", "awaiting_evidence", "blocked"):
        lifecycle.auto(conn, svc["incident_id"], "investigating", "The service is investigating.")
    if changed:
        _event(conn, svc["id"], svc["incident_id"], "status_changed", from_status=previous, to_status=status,
               reason=reason)
        history.record(conn, svc, "status", f"Status: {status.replace('_', ' ')}. {reason}")
        notify.send(svc["id"], str(svc.get("customer", "")), status, reason)


def _task_set(conn, sid: str, tid: str, **f) -> None:
    for k in ("input", "output"):
        if k in f:
            f[k] = json.dumps(f[k])
    cols = ", ".join(f"{k} = ?" for k in f)
    conn.execute(f"UPDATE service_tasks SET {cols} WHERE service_id = ? AND id = ?", (*f.values(), sid, tid))  # nosec B608 - column names are fixed in code


def _limit(conn, svc: dict, source: str, text: str) -> None:
    if any(l["text"] == text for l in svc["limitations"]):
        return
    svc["limitations"].append({"source": source, "text": text, "at": now_iso()})
    conn.execute("UPDATE services SET limitations = ? WHERE id = ?", (json.dumps(svc["limitations"]), svc["id"]))
    _event(conn, svc["id"], svc["incident_id"], "limitation_recorded", source=source, text=text)


# ------------------------------------------------------------------ creation
def create(conn, service_type: str, customer: str, request: str, incident_id: str | None = None,
           title: str | None = None, fault: dict | None = None, intake: dict | None = None) -> dict:
    intake = {k: (v or "").strip() for k, v in (intake or {}).items()}
    entry = catalogue.get(service_type)
    if not entry:
        raise ServiceError(f"Unknown service '{service_type}'.", 422)
    if entry["status"] != "available":
        raise ServiceError(f"{entry['name']} is not available yet.", 409)
    if fault:
        if fault.get("kind") not in ("tool_timeout", "analyzer_failure", "sandbox_drift"):
            raise ServiceError("Unknown simulated failure.", 422)
        if fault["kind"] == "analyzer_failure" and fault.get("analyzer") not in SPECIALISTS | {"file_analyzer"}:
            raise ServiceError("Simulated analyzer failure needs analyzer email_analyzer, log_analyzer or file_analyzer.", 422)
    ts = now_iso()
    n = conn.execute("SELECT COUNT(*) AS n FROM services").fetchone()["n"]
    sid = f"SVC-{n + 1:03d}"
    if incident_id is None:
        k = conn.execute("SELECT COUNT(*) AS n FROM incidents").fetchone()["n"]
        incident_id = f"INC-{k + 1:03d}"
        conn.execute("INSERT INTO incidents (id, title, description, category, severity, incident_date, affected, "
                     "status, created_at, updated_at) VALUES (?, ?, ?, ?, 'medium', ?, ?, 'new', ?, ?)",
                     (incident_id, (title or request)[:200], request[:5000], CATEGORY.get(service_type, "phishing"), intake.get("incident_date") or None,
                      intake.get("affected_asset", "")[:200], ts, ts))
        audit.record(conn, incident_id, "service_manager", "incident_created",
                     {"title": (title or request)[:200], "category": CATEGORY.get(service_type, "phishing"), "severity": "medium",
                      "created_by_service": sid})
    elif not conn.execute("SELECT 1 FROM incidents WHERE id = ?", (incident_id,)).fetchone():
        raise ServiceError(f"Incident {incident_id} not found.", 404)

    want = CATEGORY.get(service_type, "phishing")
    have = conn.execute("SELECT category FROM incidents WHERE id = ?", (incident_id,)).fetchone()["category"]
    if have != want:
        conn.execute("UPDATE incidents SET category = ?, updated_at = ? WHERE id = ?", (want, ts, incident_id))
        audit.record(conn, incident_id, "service_manager", "category_changed",
                     {"from": have, "to": want, "reason": f"The {service_type} service handles {want} incidents."})
    evidence = [dict(r) for r in conn.execute("SELECT * FROM evidence WHERE incident_id = ?", (incident_id,))]
    con = contract_mod.build(sid, request, customer, evidence, service_type)
    con["customer_input"] = {k: intake.get(k, "") for k in ("incident_date", "affected_asset", "context", "business_impact")}
    conn.execute("INSERT INTO services (id, incident_id, service_type, customer, request, status, contract, fault, "
                 "created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'received', ?, ?, ?, ?)",
                 (sid, incident_id, service_type, customer, request, json.dumps(con),
                  json.dumps(fault) if fault else None, ts, ts))
    svc = _svc(conn, sid)
    _event(conn, sid, incident_id, "request_received", customer=customer, service_type=service_type)
    _set_status(conn, svc, "accepted", "Service is available and the request matches it.")
    _event(conn, sid, incident_id, "contract_created", required_tasks=len(con["required_tasks"]))
    plan = contract_mod.PLANS[service_type]
    for t in plan:
        conn.execute("INSERT INTO service_tasks (service_id, id, name, description, component, fallback, deps, required, "
                     "criteria) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (sid, t[0], t[1], t[2], t[3], t[4], json.dumps(t[5]), t[6], t[7]))
    _event(conn, sid, incident_id, "tasks_planned", tasks=[t[0] for t in plan],
           simulated_failure=fault or None)
    _ground(conn, sid, incident_id, service_type, request, plan)
    return get(conn, sid)


def _ground(conn, sid: str, incident_id: str, service_type: str, request: str, plan) -> None:
    """Link every planned step to its workflow template section and the procedure sections that guide it (RAG).
    Reference material only: it never changes the plan. If retrieval is unavailable the service still runs."""
    try:
        from ..knowledge import rag
        _event(conn, sid, incident_id, "plan_grounded", **rag.ground_plan(conn, service_type, request, plan))
    except Exception as exc:  # noqa: BLE001 - grounding is advisory; its absence is recorded, never fatal
        _event(conn, sid, incident_id, "plan_grounding_unavailable", reason=f"{type(exc).__name__}: {exc}"[:200])


def _advise(conn, svc: dict, task: dict, error: str) -> None:
    """On a step's first failure, record a handling suggestion from the failure playbook and similar past cases."""
    try:
        from ..knowledge import rag
        adv = rag.failure_advice(conn, svc["service_type"], task, error)
        adv.pop("task_id", None)
        _event(conn, svc["id"], svc["incident_id"], "failure_advice", task["id"], **adv)
    except Exception as exc:  # noqa: BLE001
        _event(conn, svc["id"], svc["incident_id"], "failure_advice_unavailable", task["id"],
               reason=f"{type(exc).__name__}: {exc}"[:200])


def get(conn, sid: str) -> dict:
    svc = _svc(conn, sid)
    svc["tasks"] = _tasks(conn, sid)
    svc["events"] = [{"seq": e["seq"], "ts": e["ts"], "event": e["event"], "task_id": e["task_id"],
                      "detail": json.loads(e["detail"])}
                     for e in conn.execute("SELECT * FROM service_events WHERE service_id = ? ORDER BY seq", (sid,))]
    svc["actions"] = response.list_actions(conn, svc["incident_id"])
    return svc


def list_all(conn) -> list[dict]:
    out = []
    for r in conn.execute("SELECT id FROM services ORDER BY id DESC").fetchall():
        s = _svc(conn, r["id"])
        ts = _tasks(conn, r["id"])
        out.append({"id": s["id"], "incident_id": s["incident_id"], "service_name": s["contract"]["service_name"],
                    "customer": s["customer"], "request": s["request"], "status": s["status"],
                    "created_at": s["created_at"], "updated_at": s["updated_at"],
                    "tasks_done": sum(1 for t in ts if t["status"] in FINISHED), "tasks_total": len(ts)})
    return out


# ------------------------------------------------------------------ task execution with bounded recovery
def _attempt(conn, svc: dict, task: dict, tool, fallback=None):
    """Run a tool with bounded retries, then the fallback. Returns (result, status). Never hides a failure."""
    sid, iid, tid = svc["id"], svc["incident_id"], task["id"]
    fault = svc["fault"] if svc["fault"] and svc["fault"]["kind"] == "tool_timeout" and svc["fault"].get("task") == tid else None
    last = None
    for attempt in range(1, task["max_attempts"] + 1):
        _task_set(conn, sid, tid, attempt=attempt, status="running", started_at=task["started_at"] or now_iso())
        task["attempt"] = attempt
        try:
            if fault and attempt <= int(fault.get("times", 1)):
                raise ToolTimeout(f"{task['component']} timed out (simulated).")
            result = tool()
            if attempt > 1:
                _event(conn, sid, iid, "task_recovered", tid, attempt=attempt, how="retry succeeded")
            return result, "completed"
        except Exception as exc:  # noqa: BLE001 - failure is recorded, never swallowed
            last = f"{type(exc).__name__}: {exc}"[:240]
            _task_set(conn, sid, tid, error=last)
            _event(conn, sid, iid, "task_attempt_failed", tid, attempt=attempt, max_attempts=task["max_attempts"],
                   error=last)
            if attempt == 1:
                _advise(conn, svc, task, last)
    if fallback:
        _event(conn, sid, iid, "fallback_started", tid, fallback=task["fallback"],
               reason=f"{task['max_attempts']} attempt(s) failed")
        try:
            result = fallback()
            return result, "degraded"
        except Exception as exc:  # noqa: BLE001
            last = f"fallback {type(exc).__name__}: {exc}"[:240]
            _event(conn, sid, iid, "fallback_failed", tid, error=last)
    _task_set(conn, sid, tid, error=last)
    return last, "failed"


def _finish(conn, svc, tid: str, status: str, output: dict, error: str | None = None) -> None:
    _task_set(conn, svc["id"], tid, status=status, output=output, finished_at=now_iso(),
              **({"error": error} if error is not None else {}))
    _event(conn, svc["id"], svc["incident_id"], "task_finished", tid, status=status,
           summary={k: v for k, v in output.items() if not isinstance(v, (list, dict))})


def _tasks_attempt(conn, sid: str, tid: str) -> int:
    return conn.execute("SELECT attempt FROM service_tasks WHERE service_id = ? AND id = ?", (sid, tid)).fetchone()["attempt"]


def _h_validate(conn, svc, task):
    iid = svc["incident_id"]
    rows = conn.execute("SELECT * FROM evidence WHERE incident_id = ? ORDER BY id", (iid,)).fetchall()
    if svc["service_type"] == "signin":
        have = any(r["source_type"] == "log" for r in rows)
        if not have:
            return {"pause": "awaiting_evidence", "reason": "No sign-in log has been supplied.",
                    "pause_detail": {"type": "evidence_request",
                                     "message": "Upload the sign-in (authentication) log as a .csv or .json file with at least "
                                                "a timestamp, a user and an outcome. The service cannot start without it.",
                                     "items": ["Sign-in log (.csv or .json)"]}}
    elif svc["service_type"] == "file_triage":
        if not any(r["source_type"] == "file" for r in rows):
            return {"pause": "awaiting_evidence", "reason": "No suspicious file has been supplied.",
                    "pause_detail": {"type": "evidence_request",
                                     "message": "Upload the suspicious script as a .ps1, .js, .vbs, .bat, .cmd, .hta, .sh or .py file. "
                                                "It is read as text and never run. Compiled programs are not accepted.",
                                     "items": ["Suspicious script file"]}}
    elif not any(r["source_type"] == "email" or r["filename"].startswith("submitted-indicator") for r in rows):
        return {"pause": "awaiting_evidence", "reason": "No suspicious email or indicator has been supplied.",
                "pause_detail": {"type": "evidence_request",
                                 "message": "Upload the suspicious email as an .eml file, or submit a suspicious URL, "
                                            "domain or address. The service cannot start without one of them.",
                                 "items": ["Suspicious email (.eml) or submitted indicator"]}}
    bad = []
    for r in rows:
        res = record_integrity(conn, iid, r)
        if res["status"] != "match":
            bad.append(f"{r['id']} ({res['status']})")
    snapshot = sorted((r["id"], r["sha256"]) for r in rows)
    out = {"files_checked": len(rows), "failed": bad, "evidence": snapshot}
    if len(bad) == len(rows):
        return {"status": "failed", "output": out,
                "error": "Every stored file failed its integrity check, so nothing can be analysed."}
    if bad:
        _limit(conn, svc, "integrity", f"Evidence excluded from analysis because it failed its integrity check: "
                                       f"{', '.join(bad)}.")
        return {"status": "degraded", "output": out}
    return {"status": "completed", "output": out}


def _h_analysis(conn, svc, task):
    iid = svc["incident_id"]
    fault = svc["fault"]
    fail = frozenset({fault["analyzer"]}) if fault and fault["kind"] == "analyzer_failure" else frozenset()
    res, status = _attempt(
        conn, svc, task,
        lambda: run_analysis(conn, iid, "service_manager", fail_analyzers=fail),
        lambda: run_analysis(conn, iid, "service_manager", fail_analyzers=SPECIALISTS))
    if status == "failed":
        return {"status": "failed", "output": {}, "error": res, "group": True}
    if status == "degraded":
        _limit(conn, svc, "analysis", "The analysis tool failed twice and ran on the offline text-extractor "
                                      "fallback. Header, field and log checks did not run, so missing findings "
                                      "are not evidence of safety.")
    runs = conn.execute("SELECT * FROM analysis_runs WHERE incident_id = ?", (iid,)).fetchall()
    if svc["service_type"] == "signin":
        group = {}
        for tid, analyzer in SIGNIN_ANALYSIS.items():
            mine = [r for r in runs if r["analyzer"] == analyzer]
            failed = [r for r in mine if r["status"] == "failed"]
            out = {"runs": [r["id"] for r in mine], "observations": sum(r["observations"] for r in mine)}
            if tid == "T-03" and not conn.execute("SELECT 1 FROM observations WHERE incident_id = ? AND kind = 'ip'", (iid,)).fetchone():
                group[tid] = ("not_applicable", {"reason": "No source addresses were found in the records."}, None)
            elif failed or (status == "degraded" and analyzer in SPECIALISTS):
                _limit(conn, svc, "analysis", f"{analyzer} did not run; the offline text extractor was used instead, so "
                                              "sign-in checks did not run and missing findings are not evidence of safety.")
                out["fallback"] = "text_extractor"
                group[tid] = ("degraded", out, None)
            elif tid == "T-02" and not mine:
                group[tid] = ("failed", out, "No sign-in analyzer run was recorded.")
            else:
                group[tid] = ("completed", out, None)
        return {"group_results": group, "summary": res}
    if svc["service_type"] == "file_triage":
        group = {}
        for tid, analyzer in FILE_ANALYSIS.items():
            mine = [r for r in runs if r["analyzer"] == analyzer]
            failed = [r for r in mine if r["status"] == "failed"]
            out = {"runs": [r["id"] for r in mine], "observations": sum(r["observations"] for r in mine)}
            if tid == "T-03" and not conn.execute("SELECT 1 FROM observations WHERE incident_id = ? AND kind = 'url'", (iid,)).fetchone():
                group[tid] = ("not_applicable", {"reason": "No URLs were found in the file."}, None)
            elif failed:
                _limit(conn, svc, "analysis", f"{analyzer} did not run, so those checks are missing and absent findings are not evidence of safety.")
                group[tid] = ("failed", out, failed[0]["errors"])
            elif tid == "T-02" and not mine:
                group[tid] = ("failed", out, "No file analyzer run was recorded.")
            else:
                group[tid] = ("completed", out, None)
        return {"group_results": group, "summary": res}
    obs_kinds = {r["kind"] for r in conn.execute("SELECT DISTINCT kind FROM observations WHERE incident_id = ?", (iid,))}
    have_log = conn.execute("SELECT 1 FROM evidence WHERE incident_id = ? AND source_type = 'log'", (iid,)).fetchone()
    group = {}
    for tid, analyzer in ANALYSIS_TASKS.items():
        mine = [r for r in runs if r["analyzer"] == analyzer]
        failed = [r for r in mine if r["status"] == "failed"]
        out = {"runs": [r["id"] for r in mine], "observations": sum(r["observations"] for r in mine)}
        if tid == "T-04" and not ({"attachment", "file_hash"} & obs_kinds):
            group[tid] = ("not_applicable", {"reason": "No file or attachment was supplied."}, None)
        elif tid == "T-05" and not have_log:
            group[tid] = ("not_applicable", {"reason": "No logs were supplied."}, None)
        elif tid == "T-03" and not mine:
            group[tid] = ("not_applicable", {"reason": "No URLs were found."}, None)
        elif failed and analyzer == "file_analyzer":
            _limit(conn, svc, "analysis", "Static file checks did not run (file analyzer failed twice).")
            group[tid] = ("failed", out, failed[0]["errors"])
        elif failed or (status == "degraded" and analyzer in SPECIALISTS):
            _limit(conn, svc, "analysis", f"{analyzer} did not run; the offline text extractor was used instead.")
            out["fallback"] = "text_extractor"
            group[tid] = ("degraded", out, None)
        else:
            group[tid] = ("completed", out, None)
    return {"group_results": group, "summary": res}


def _h_correlate(conn, svc, task):
    n = conn.execute("SELECT COUNT(*) AS n FROM correlations WHERE incident_id = ?", (svc["incident_id"],)).fetchone()["n"]
    return {"status": "completed", "output": {"correlations": n}}


def _h_hypotheses(conn, svc, task):
    res, status = _attempt(conn, svc, task, lambda: reasoning.run_reasoning(conn, svc["incident_id"], "service_manager"))
    if status == "failed":
        return {"status": "failed", "output": {}, "error": res}
    return {"status": "completed", "output": {"version": res["version"], "hypotheses": res["hypotheses"],
                                                  "contradictions": res["contradictions"]}}


def _h_gaps(conn, svc, task):
    run = reasoning.latest(conn, svc["incident_id"])
    debt = run["payload"]["evidence_debt"]
    blocking = [g for g in debt if g["blocks_completion"]]
    out = {"gaps": len(debt), "blocking": len(blocking),
           "items": [{"id": g["id"], "gap": g["gap"], "priority": g["priority"],
                      "recommended_evidence": g["recommended_evidence"]} for g in debt]}
    if blocking and not svc["waiver"]:
        return {"pause": "awaiting_evidence", "output": out,
                "reason": f"{len(blocking)} blocking evidence gap(s) need customer input.",
                "pause_detail": {"type": "evidence_request",
                                 "message": "These records are missing and they limit what can be concluded. "
                                            "Upload them, or continue without them with a written reason. "
                                            "The report will then state the limitation.",
                                 "items": [f"{g['gap']} Recommended: {g['recommended_evidence']}" for g in blocking]}}
    for g in blocking:
        _limit(conn, svc, "customer waiver", f"Customer chose to continue without: {g['gap']} "
               f"(reason: {svc['waiver']['reason']}).")
    return {"status": "completed", "output": out}


def _h_qa(conn, svc, task):
    iid, sid = svc["incident_id"], svc["id"]
    last = None
    while svc["qa_rounds"] < QA_ROUNDS:
        svc["qa_rounds"] += 1
        conn.execute("UPDATE services SET qa_rounds = ? WHERE id = ?", (svc["qa_rounds"], sid))
        try:
            last = gate.run_review(conn, iid, "service_manager")
        except gate.QAError:
            reasoning.run_reasoning(conn, iid, "service_manager")
            last = gate.run_review(conn, iid, "service_manager")
        _event(conn, sid, iid, "qa_round", "T-09", round=svc["qa_rounds"], verdict=last["verdict"],
               blocking=sum(1 for i in last["issues"] if i["level"] == "blocking"))
        if last["verdict"] == "Report ready":
            for l in last["limitations"]:
                if l["source"] == "disclosed limitation" and not (svc["waiver"] and svc["waiver"]["reason"] in l["text"]):
                    _limit(conn, svc, "disclosed limitation", l["text"])
            return {"status": "completed", "output": {"verdict": last["verdict"], "review": last["run"],
                                                         "rounds": svc["qa_rounds"]}}
        stuck, changed = [], False
        for i in [x for x in last["issues"] if x["level"] == "blocking"]:
            if i["fix"] == "revise_claim":
                reasoning.revise_claim(conn, iid, i["target"], None, "service_manager")
                _event(conn, sid, iid, "claim_revised", "T-09", claim=i["target"], via="suggested wording")
                changed = True
            elif i["fix"] == "acknowledge" and i["kind"] == "missing_evidence" and svc["waiver"]:
                gate.acknowledge(conn, iid, i["target"], i["kind"],
                                 f"{svc['waiver']['reason']} (customer waiver by {svc['waiver']['actor']})",
                                 svc["waiver"]["actor"])
                _event(conn, sid, iid, "limitation_disclosed", "T-09", target=i["target"], kind=i["kind"],
                       actor=svc["waiver"]["actor"])
                changed = True
            else:
                stuck.append(i)
        if stuck:
            break
        if changed:
            reasoning.run_reasoning(conn, iid, "service_manager")
    blocking = [i for i in (last["issues"] if last else []) if i["level"] == "blocking"]
    detail = [f"{i['id']} {i['check'].replace('_', ' ')} ({i['target']}): {i['text']}" for i in blocking]
    return {"pause": "blocked", "output": {"verdict": last["verdict"] if last else "not run", "issues": detail},
            "reason": "Quality review returned the report and the manager cannot clear the issues itself.",
            "pause_detail": {"type": "escalation",
                             "message": "An analyst must decide these. Revise the claim or disclose a limitation "
                                        "with a written reason on the Quality gate tab, then resume the service.",
                             "items": detail}}


def _h_plan(conn, svc, task):
    """The case agent plans the response. With a model configured it chooses the tool calls; otherwise the rule planner
    runs the same tools. Either way the verifier checks every proposal, the policy gate runs on it, and nothing runs
    without a named approver."""
    iid = svc["incident_id"]
    existing = len([a for a in response.list_actions(conn, iid) if a["status"] not in ("rejected", "rolled_back")])
    run = agent_runner.run(conn, iid, service_type=svc["service_type"], service_id=svc["id"])
    proposed, blocked, refused = [], [], []
    for s in run["steps"]:
        if s["kind"] != "tool" or s["tool"] != "propose_action":
            continue
        if s["verdict"] == "accepted":
            item = {"id": s["output"]["action_id"], "template": s["input"].get("template"), "target": s["input"].get("target"),
                    "gate_failed": s["output"]["failed_rules"], "auto_approved": bool(s["output"].get("auto_approved"))}
            (proposed if s["output"]["status"] in ("pending_approval", "approved") else blocked).append(item)
        else:
            refused.append({"template": s["input"].get("template"), "target": s["input"].get("target"), "reason": s["reason"]})
    if refused:
        _event(conn, svc["id"], iid, "agent_proposals_refused", task["id"], count=len(refused), run=run["id"])
    return {"status": "completed", "output": {"proposed": proposed, "blocked_by_gate": blocked, "already_present": existing,
                                                "agent_run": run["id"], "agent_mode": run["mode"],
                                                "refused_by_verifier": refused}}


def _h_approval(conn, svc, task):
    acts = response.list_actions(conn, svc["incident_id"])
    pending = [a for a in acts if a["status"] == "pending_approval"]
    if pending:
        return {"pause": "awaiting_approval", "reason": f"{len(pending)} action(s) wait for a named approver.",
                "pause_detail": {"type": "approval", "message": "Approve or reject each action on the Response page. "
                                 "The approver must be someone other than the proposer.",
                                 "items": [f"{a['id']} {a['template']} {a['target']}" for a in pending]}}
    decided = [a for a in acts if a["proposed_by"] in agent_runner.AGENT_ACTORS]
    if not decided:
        return {"status": "not_applicable", "output": {"reason": "No action needed approval."}}
    return {"status": "completed", "output": {"approved": [a["id"] for a in decided if a["status"] not in ("rejected", "blocked")],
                                                  "rejected": [a["id"] for a in decided if a["status"] == "rejected"]}}


def _h_execute(conn, svc, task):
    iid = svc["incident_id"]
    approved = [a for a in response.list_actions(conn, iid) if a["status"] == "approved"]
    if not approved:
        return {"status": "not_applicable", "output": {"reason": "No approved action to execute."}}
    ok, refused = [], []
    for a in approved:
        try:
            response.execute(conn, iid, a["id"], "service_manager")
            ok.append(a["id"])
        except response.ActionError as e:
            refused.append({"id": a["id"], "reason": str(e)})
            _limit(conn, svc, "execution", f"{a['id']} was approved but not executed: {e}")
    fault = svc["fault"]
    if fault and fault["kind"] == "sandbox_drift" and ok:
        # Demonstration only: the sandbox entry of the first executed action disappears after execution, as if
        # the change never took hold. Verification must catch it, and the service must not claim success.
        sandbox.remove(conn, iid, ok[0])
        _event(conn, svc["id"], iid, "simulated_drift", "T-12", action=ok[0],
               note="Simulated failure: the sandbox entry was removed after execution.")
    out = {"executed": ok, "refused": refused}
    if refused:
        return {"status": "degraded", "output": out}
    return {"status": "completed", "output": out}


def _h_verify(conn, svc, task):
    iid = svc["incident_id"]
    executed = [a for a in response.list_actions(conn, iid) if a["status"] == "executed"]
    if not executed:
        return {"status": "not_applicable", "output": {"reason": "No executed action to verify."}}
    outcomes = {}
    for a in executed:
        v = response.verify(conn, iid, a["id"], "service_manager")
        outcomes[a["id"]] = v["verification"]["outcome"]
        if outcomes[a["id"]] != "Verified":
            _limit(conn, svc, "verification", f"{a['id']} ({a['template']} {a['target']}) is {outcomes[a['id']]}: "
                                              "its effect is not fully shown by the recorded evidence.")
    return {"status": "completed", "output": {"outcomes": outcomes}}


def _store_outcome(conn, svc, outcome: dict) -> None:
    conn.execute("UPDATE services SET outcome = ? WHERE id = ?", (json.dumps(outcome), svc["id"]))
    con = dict(svc["contract"])
    con["completion_status"] = outcome["status"]
    con["limitations"] = svc["limitations"]
    svc["contract"] = con
    conn.execute("UPDATE services SET contract = ? WHERE id = ?", (json.dumps(con), svc["id"]))


def _h_complete(conn, svc, task):
    """Provisional assessment: every dimension except the report."""
    out = completion.assess(conn, svc, _tasks(conn, svc["id"]), final=False)
    _store_outcome(conn, svc, out)
    return {"status": "completed", "output": {"provisional_status": out["status"], "reasons": out["reasons"]}}


def _h_report(conn, svc, task):
    """Generate the report, then make the final assessment. The report is a requirement, never the proof."""
    outcome = completion.assess(conn, svc, _tasks(conn, svc["id"]), final=False)
    res, status = _attempt(conn, svc, task, lambda: report_mod.generate(conn, get(conn, svc["id"]), outcome))
    final = completion.assess(conn, svc, _tasks(conn, svc["id"]), final=True)
    _store_outcome(conn, svc, final)
    if status == "failed":
        _limit(conn, svc, "report", "The report could not be generated after retries.")
        return {"status": "failed", "output": {"final_status": final["status"]}, "error": str(res)}
    _event(conn, svc["id"], svc["incident_id"], "report_generated", "T-15", version=res["version"],
           digest=res["digest"][:16], final_status=final["status"])
    history.record(conn, svc, "report", f"Report version {res['version']} generated.")
    return {"status": "completed", "output": {"report_version": res["version"], "digest": res["digest"][:16],
                                                "final_status": final["status"]}}


HANDLERS = {"T-01": _h_validate, "T-02": _h_analysis, "T-06": _h_correlate, "T-07": _h_hypotheses,
            "T-08": _h_gaps, "T-09": _h_qa, "T-10": _h_plan, "T-11": _h_approval, "T-12": _h_execute,
            "T-13": _h_verify, "T-14": _h_complete, "T-15": _h_report}


# ------------------------------------------------------------------ the state machine
def _replan(conn, svc: dict, why: str) -> None:
    conn.execute("UPDATE service_tasks SET status = 'pending', attempt = 0, error = NULL, output = '{}', "
                 "started_at = NULL, finished_at = NULL WHERE service_id = ?", (svc["id"],))
    svc["qa_rounds"] = 0
    conn.execute("UPDATE services SET qa_rounds = 0, waiver = NULL, outcome = NULL WHERE id = ?", (svc["id"],))
    svc["waiver"] = None
    _event(conn, svc["id"], svc["incident_id"], "replanned", reason=why)
    history.record(conn, svc, "replan", why)


def advance(conn, sid: str) -> dict:
    svc = _svc(conn, sid)
    iid = svc["incident_id"]
    tasks = _tasks(conn, sid)
    t1 = next(t for t in tasks if t["id"] == "T-01")
    if t1["status"] in FINISHED:
        now = sorted((r["id"], r["sha256"]) for r in conn.execute(
            "SELECT id, sha256 FROM evidence WHERE incident_id = ?", (iid,)))
        was = [tuple(x) for x in t1["output"].get("evidence", [])]
        if now != was:
            _replan(conn, svc, "Evidence changed since the last run; analysis and reasoning must run again.")
    if svc["status"] in TERMINAL and not conn.execute(
            "SELECT 1 FROM service_tasks WHERE service_id = ? AND status = 'pending'", (sid,)).fetchone():
        return get(conn, sid)
    _set_status(conn, svc, "in_progress", "Manager is running the task plan.")

    for _ in range(MAX_STEPS):
        tasks = {t["id"]: t for t in _tasks(conn, sid)}
        nxt = None
        for t in tasks.values():
            if t["status"] != "pending":
                continue
            soft = SOFT_DEPS.get(t["id"], set())
            if all((tasks[d]["status"] in FINISHED) if d in soft else (tasks[d]["status"] in OK | {"deferred"})
                   for d in t["deps"]):
                nxt = t
                break
            if any(tasks[d]["status"] in ("failed", "skipped") and d not in soft for d in t["deps"]):
                _task_set(conn, sid, t["id"], status="skipped",
                          error="A task it depends on failed, so it did not run.")
                _event(conn, sid, iid, "task_skipped", t["id"],
                       reason="dependency failed; unaffected tasks continue")
                nxt = "again"
                break
        if nxt is None:
            break
        if nxt == "again":
            continue
        tid = nxt["id"]
        if tid not in HANDLERS:  # set by the analysis step; still pending means that step failed
            _task_set(conn, sid, tid, status="skipped", error="The analysis step failed, so this task did not run.")
            _event(conn, sid, iid, "task_skipped", tid, reason="analysis step failed")
            continue
        _task_set(conn, sid, tid, status="running", started_at=now_iso())
        nxt["started_at"] = now_iso()
        _event(conn, sid, iid, "task_started", tid, component=nxt["component"])
        res = HANDLERS[tid](conn, svc, nxt)
        if "group_results" in res:
            for gid, (st, out, err) in res["group_results"].items():
                _finish(conn, svc, gid, st, out, json.dumps(err) if err else None)
                if st in ("degraded", "failed") and gid in tasks and not conn.execute(
                        "SELECT 1 FROM service_events WHERE service_id = ? AND task_id = ? AND event = 'failure_advice'",
                        (sid, gid)).fetchone():
                    why = err if isinstance(err, str) else (f"{tasks[gid]['component']} failed; fallback {out.get('fallback')} used"
                                                            if out.get("fallback") else f"{tasks[gid]['component']} failed")
                    _advise(conn, svc, tasks[gid], why)
            continue
        if "pause" in res:
            _task_set(conn, sid, tid, status="pending", output=res.get("output", {}))
            _event(conn, sid, iid, "paused", tid, status=res["pause"], reason=res["reason"])
            _set_status(conn, svc, res["pause"], res["reason"], {"task_id": tid, **res.get("pause_detail", {})})
            return get(conn, sid)
        if res["status"] in ("completed", "degraded") and not _tasks_attempt(conn, sid, tid):
            _task_set(conn, sid, tid, attempt=1)
        _finish(conn, svc, tid, res["status"], res.get("output", {}), res.get("error"))

    tasks = _tasks(conn, sid)
    final = (json.loads(conn.execute("SELECT outcome FROM services WHERE id = ?", (sid,)).fetchone()["outcome"] or "{}")
             .get("status"))
    if final:
        _set_status(conn, svc, final, "Completion assessment finished.")
    elif any(t["status"] == "failed" for t in tasks) and not any(t["status"] == "pending" for t in tasks):
        _set_status(conn, svc, "failed", "A required task failed and nothing further could run.")
    return get(conn, sid)


def continue_without(conn, sid: str, actor: str, reason: str) -> dict:
    svc = _svc(conn, sid)
    if svc["status"] != "awaiting_evidence":
        raise ServiceError("This service is not waiting for evidence.")
    w = {"actor": actor, "reason": reason.strip(), "at": now_iso()}
    conn.execute("UPDATE services SET waiver = ? WHERE id = ?", (json.dumps(w), sid))
    _event(conn, sid, svc["incident_id"], "evidence_waived", actor=actor, reason=reason.strip())
    svc["waiver"] = w
    history.record(conn, svc, "waiver", f"{actor} continued without the requested evidence.")
    return advance(conn, sid)
