"""Service report: HTML, PDF and JSON from one data structure.

Every section is built from stored records. Nothing is generated freely, so the report cannot say more
than the records behind it. Text is escaped; the HTML has no scripts and loads nothing from the network.
"""
import hashlib
import html
import io
import json

from .. import audit
from ..db import now_iso
from ..agent import runner as agent_runner
from ..qa import gate
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from ..response import engine as response

RANK = {"Strongly supported": 4, "Supported": 3, "Unresolved": 2, "Contradicted": 1, "Rejected": 0}
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}
INK, BLUE, SKY, MIST, CLAY, PAPER, LINE = "#14303F", "#2A6F97", "#89C2D9", "#D0E2E8", "#C17C5A", "#FAF3E0", "#B7CDD6"


# ------------------------------------------------------------------ data
def build(conn, svc: dict, outcome: dict, version: int) -> dict:
    iid = svc["incident_id"]
    ctx = load_ctx(conn, iid)
    run = reasoning.latest(conn, iid)
    payload = run["payload"] if run else {"hypotheses": [], "evidence_debt": [], "contradictions": [], "story": [],
                                          "review": {"challenges": []}}
    acts = response.list_actions(conn, iid)
    qa = gate.latest(conn, iid).get("latest")
    events = audit.list_events(conn, iid)
    chain = audit.verify_chain(conn, iid)
    by_obs = ctx.obs_by_id()
    integ = {r["id"]: r["integrity_status"] for r in conn.execute(
        "SELECT id, integrity_status FROM evidence WHERE incident_id = ?", (iid,))}

    findings = [{"id": f["id"], "title": f["title"], "severity": f["severity"], "classification": f["classification"],
                 "rule": f["rule_id"], "description": f["description"], "evidence_ids": f["evidence_ids"]}
                for f in ctx.findings]
    indicators = []
    for f in ctx.findings:
        if f["rule_id"] == "R-IOC-001":
            for oid in f["observation_ids"]:
                o = by_obs.get(oid)
                if o:
                    indicators.append({"kind": o["kind"], "value": o["value"], "finding": f["id"],
                                       "evidence_id": o["evidence_id"]})
    top = max((f["severity"] for f in ctx.findings), default="info", key=lambda s: SEV[s])
    hyps = payload["hypotheses"]
    best = max((RANK[h["status"]] for h in hyps), default=-1)
    leading = [h for h in hyps if RANK[h["status"]] == best] if hyps else []
    gaps = payload["evidence_debt"]
    blocking_gaps = [g for g in gaps if g.get("blocks_completion", g.get("blocks_action"))]
    summary = (
        f"Service {svc['id']} ({svc['contract']['service_name']}) for {svc['customer']} finished as "
        f"{outcome['status'].replace('_', ' ')}. "
        + (f"Of five hypotheses, {', '.join(repr(h['title']) for h in leading)} "
           f"{'is' if len(leading) == 1 else 'are'} rated {leading[0]['status']}. " if leading else "")
        + f"{len(findings)} finding(s) were recorded, the highest rule severity is {top}. "
        f"{len(gaps)} evidence gap(s) remain, {len(blocking_gaps)} of them blocking. "
        f"Quality review: {qa['verdict'] if qa else 'not run'}. "
        f"{len(acts)} action(s) proposed, {sum(1 for a in acts if a['approval'] and not a['approval'].get('rejected'))} "
        f"approved, {sum(1 for a in acts if a['execution'])} run in the sandbox, "
        f"{sum(1 for a in acts if a['status'] == 'verified')} verified. "
        f"{len(outcome['limitations'])} limitation(s) and {len(outcome['unresolved_risks'])} unresolved risk(s) are "
        "stated below. Conclusions are rule-based and qualitative; none is a probability, and none is confirmed "
        "beyond the evidence listed."
    )
    run = agent_runner.latest_for_service(conn, svc["id"], iid)
    agent = None
    if run:
        st = run["stats"]
        agent = {"run_id": run["id"], "mode": run["mode"], "model": run["model"], "status": run["status"], "note": run["note"],
                 "headline": run["result"].get("headline", ""),
                 "claims": [{"text": c["text"], "cites": c["cites"]} for c in run["result"].get("claims", []) if c["verdict"] == "verified"],
                 "claims_rejected": st.get("claims_rejected", 0), "proposals_accepted": st.get("proposals_accepted", 0),
                 "proposals_rejected": st.get("proposals_rejected", 0), "tool_calls": st.get("tool_calls", 0),
                 "trace_sha256": st.get("trace_sha256", ""),
                 "rejections": [{"tool": x["tool"] or x["kind"], "reason": x["reason"]} for x in run["steps"]
                                if x["verdict"] == "rejected" and x["kind"] != "finish"][:8]}
    data = {
        "report_version": version,
        "agent": agent,
        "service": {"id": svc["id"], "type": svc["service_type"], "name": svc["contract"]["service_name"],
                    "customer": svc["customer"], "incident_id": iid, "status": outcome["status"]},
        "executive_summary": summary,
        "customer_request": svc["request"],
        "scope": svc["contract"]["scope"],
        "customer_input": svc["contract"].get("customer_input", {}),
        "contract": {k: svc["contract"][k] for k in ("required_deliverables", "acceptance_criteria",
                                                      "approval_requirements", "verification_requirements")},
        "completion": {"status": outcome["status"], "reasons": outcome["reasons"],
                       "dimensions": [{**x, "result": "pass", "detail": f"This document is report version {version}."}
                                      if x["dimension"] == "Report" else x for x in outcome["dimensions"]]},
        "tasks": [{"id": t["id"], "name": t["name"], "component": t["component"], "status": t["status"],
                   "attempts": t["attempt"], "error": t["error"]} for t in svc["tasks"]],
        "evidence": [{"id": e["id"], "file": e["filename"], "type": e["source_type"], "sha256": e["sha256"],
                      "provenance": e["provenance"], "trust": e["trust_status"], "integrity": integ.get(e["id"], "pending"),
                      "received_at": e["received_at"]} for e in ctx.evidence],
        "integrity": {"audit_chain_valid": chain["valid"], "audit_events": chain["events"],
                      "note": "A matching hash shows the stored bytes are unchanged. It does not show the data is genuine."},
        "findings": findings,
        "indicators": indicators,
        "timeline": [{"time": e["ts"], "event": e["event"], "label": e.get("certainty", ""), "statement": e["statement"],
                      "evidence_ids": e.get("evidence_ids", [])} for e in payload["story"]],
        "hypotheses": [{"id": h["id"], "title": h["title"], "status": h["status"], "note": h["status_note"]} for h in hyps],
        "contradictions": [{"id": c["id"], "claim": c["claim"], "conflict": c["conflict"], "resolution": c["resolution"]}
                           for c in payload["contradictions"]],
        "evidence_gaps": [{"id": g["id"], "gap": g["gap"], "priority": g.get("priority", g.get("impact")),
                           "recommended_evidence": g.get("recommended_evidence", g.get("next_step")),
                           "blocking": bool(g.get("blocks_completion", g.get("blocks_action")))} for g in gaps],
        "severity": {"incident_rating": ctx.incident["severity"], "highest_finding_severity": top,
                     "basis": "Highest severity among rule findings. It describes the signals found, not confirmed impact."},
        "remediation": [{"id": a["id"], "action": a["template_name"], "target": a["target"], "risk": a["risk"],
                         "status": a["status"], "gate": a["gate"]["decision"], "failed_rules": a["gate"]["failed"],
                         "scope": a["details"]["scope"], "expected_outcome": a["details"]["expected_outcome"],
                         "related_findings": [f["id"] for f in a["details"]["related_findings"]]} for a in acts],
        "approvals": [{"action": a["id"], "approver": a["approval"]["approver"], "decision":
                       "rejected" if a["approval"].get("rejected") else "approved", "note": a["approval"]["note"],
                       "at": a["approval"]["at"], "proposed_by": a["proposed_by"]} for a in acts if a["approval"]],
        "executions": [{"action": a["id"], "at": a["execution"]["at"], "sandbox_kind": a["execution"]["sandbox_kind"],
                        "simulated": a["execution"]["simulated"]} for a in acts if a["execution"]],
        "verifications": [{"action": a["id"], "outcome": a["verification"]["outcome"],
                           "checks": [{"check": c["check"], "result": c["result"], "detail": c["detail"]}
                                      for c in a["verification"]["checks"]]} for a in acts if a["verification"]],
        "qa": {"verdict": qa["verdict"] if qa else "not run", "review": qa["run"] if qa else None,
               "checks": [{"id": c["id"], "name": c["name"], "result": c["result"], "detail": c["detail"]}
                          for c in (qa["checks"] if qa else [])],
               "issues": [{"id": i["id"], "level": i["level"], "target": i["target"], "text": i["text"]}
                          for i in (qa["issues"] if qa else [])]},
        "data_exposure": _exposure(conn, ctx.incident["id"]),
        "limitations": [l["text"] for l in outcome["limitations"]],
        "unresolved_risks": outcome["unresolved_risks"],
        "audit_history": [{"seq": e["seq"], "time": e["ts"], "actor": e["actor"], "event": e["event_type"],
                           "hash": e["hash"][:12]} for e in events],
        "safety_statement": "Prototype. All evidence is synthetic. Every action changed a simulated sandbox only; "
                            "no real system was touched.",
    }
    data["digest"] = digest_of(data)
    return data


def digest_of(data: dict) -> str:
    body = {k: v for k, v in data.items() if k != "digest"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


# ------------------------------------------------------------------ shared block model
def sections(d: dict) -> list[tuple[str, list[tuple]]]:
    T = lambda h, rows: ("table", h, rows)  # noqa: E731
    P = lambda t: ("p", t)  # noqa: E731
    L = lambda items: ("list", items)  # noqa: E731
    s = d["service"]
    out = [
        ("Executive summary", [P(d["executive_summary"])]),
        *([("Case agent briefing", [
            P(f"Run {d['agent']['run_id']} used the {'rule planner (no language model)' if d['agent']['mode'] == 'rules' else d['agent']['mode']} "
              f"and {d['agent']['tool_calls']} tool call(s). {d['agent']['headline']}"),
            T(["Verified claim", "Cites"], [[c["text"], ", ".join(c["cites"])] for c in d["agent"]["claims"]])
            if d["agent"]["claims"] else P("No claim was verified."),
            P(f"The verifier rejected {d['agent']['claims_rejected']} claim(s) and {d['agent']['proposals_rejected']} proposal(s); "
              f"{d['agent']['proposals_accepted']} proposal(s) passed it and then waited for a named human approver."
              + (f" {d['agent']['note']}" if d["agent"]["note"] else "")),
            *([L([f"{r['tool']}: {r['reason']}" for r in d["agent"]["rejections"]])] if d["agent"]["rejections"] else []),
            P(f"Trace SHA-256: {d['agent']['trace_sha256']}. Only claims that passed the verifier appear here.")])]
          if d.get("agent") else []),
        ("Service", [T(["Field", "Value"], [["Service ID", s["id"]], ["Service", s["name"]], ["Customer", s["customer"]],
                                            ["Incident", s["incident_id"]], ["Final status", s["status"].replace("_", " ")],
                                            ["Report version", str(d["report_version"])]])]),
        ("Customer request", [P(d["customer_request"])] + (
            [T(["Intake field", "Value"], [[k.replace("_", " ").capitalize(), v] for k, v in d["customer_input"].items() if v])]
            if any(d["customer_input"].values()) else [])),
        ("Scope", [P(d["scope"]), L(d["contract"]["required_deliverables"])]),
        ("Completion", [T(["Dimension", "Result", "Detail"], [[x["dimension"], x["result"], x["detail"]] for x in d["completion"]["dimensions"]]),
                        L(d["completion"]["reasons"])]),
        ("Evidence", [T(["ID", "File", "Type", "SHA-256", "Provenance", "Trust"],
                        [[e["id"], e["file"], e["type"], e["sha256"][:16] + "…", e["provenance"], e["trust"]] for e in d["evidence"]])]),
        ("Integrity", [T(["ID", "Integrity status"], [[e["id"], e["integrity"]] for e in d["evidence"]]),
                       P(f"Audit chain: {'intact' if d['integrity']['audit_chain_valid'] else 'BROKEN'} across "
                         f"{d['integrity']['audit_events']} event(s). {d['integrity']['note']}")]),
        ("Findings", [T(["ID", "Finding", "Severity", "Class", "Evidence"],
                        [[f["id"], f["title"], f["severity"], f["classification"], ", ".join(f["evidence_ids"])] for f in d["findings"]])]),
        ("Indicators", [T(["Type", "Value", "Finding", "Evidence"],
                          [[i["kind"], i["value"], i["finding"], i["evidence_id"]] for i in d["indicators"]])]
         if d["indicators"] else [P("No indicator on the local synthetic list matched.")]),
        ("Timeline", [T(["Time", "Event", "Certainty", "Statement"],
                        [[t["time"] or "unknown", t["event"], t["label"], t["statement"]] for t in d["timeline"]])]),
        ("Hypotheses", [T(["ID", "Hypothesis", "Assessment", "Note"],
                          [[h["id"], h["title"], h["status"], h["note"]] for h in d["hypotheses"]])]),
        ("Contradictions", [T(["ID", "Claim", "Conflict", "Resolution"],
                              [[c["id"], c["claim"], c["conflict"], c["resolution"]] for c in d["contradictions"]])]
         if d["contradictions"] else [P("No contradictions were found.")]),
        ("Evidence gaps", [T(["ID", "Gap", "Priority", "Blocking", "Recommended evidence"],
                             [[g["id"], g["gap"], str(g["priority"]), "yes" if g["blocking"] else "no", g["recommended_evidence"]]
                              for g in d["evidence_gaps"]])] if d["evidence_gaps"] else [P("No evidence gaps were identified.")]),
        ("Severity", [P(f"Incident rating: {d['severity']['incident_rating']}. Highest finding severity: "
                        f"{d['severity']['highest_finding_severity']}. {d['severity']['basis']}")]),
        ("Remediation", [T(["ID", "Action", "Target", "Risk", "Gate", "Status", "Scope"],
                           [[a["id"], a["action"], a["target"], a["risk"], a["gate"].replace("_", " "), a["status"].replace("_", " "), a["scope"]]
                            for a in d["remediation"]])] if d["remediation"] else [P("No action was proposed.")]),
        ("Approval", [T(["Action", "Decision", "Approver", "Proposed by", "Note", "Time"],
                        [[a["action"], a["decision"], a["approver"], a["proposed_by"], a["note"], a["at"]] for a in d["approvals"]])]
         if d["approvals"] else [P("No approval decision was recorded.")]),
        ("Execution", [T(["Action", "Time", "Sandbox entry", "Simulated"],
                         [[e["action"], e["at"], e["sandbox_kind"], "yes" if e["simulated"] else "no"] for e in d["executions"]])]
         if d["executions"] else [P("No action was run.")]),
        ("Verification", [T(["Action", "Outcome", "Checks that did not pass"],
                            [[v["action"], v["outcome"], "; ".join(f"{c['check']}: {c['detail']}" for c in v["checks"] if c["result"] != "pass") or "none"]
                             for v in d["verifications"]])] if d["verifications"] else [P("Nothing was verified because nothing was run.")]),
        ("Quality review", [P(f"Verdict: {d['qa']['verdict']}" + (f" (review {d['qa']['review']})" if d["qa"]["review"] else "")),
                            T(["#", "Check", "Result", "Detail"], [[str(c["id"]), c["name"], c["result"], c["detail"]] for c in d["qa"]["checks"]])]
         + ([T(["ID", "Level", "Target", "Issue"], [[i["id"], i["level"], i["target"], i["text"]] for i in d["qa"]["issues"]])]
            if d["qa"]["issues"] else [])),
        ("Stolen or exposed data", [P(d["data_exposure"]["note"]),
                                    T(["ID", "Type", "Item (masked)", "People affected", "Fingerprint", "Method"],
                                      [[x["id"], x["type"], x["label"], str(x["people_affected"]), x["fingerprint"], x["method"]]
                                       for x in d["data_exposure"]["items"]])]
         if d.get("data_exposure", {}).get("items") else [P("No stolen or exposed data was recorded for this case.")]),
        ("Limitations", [L(d["limitations"])] if d["limitations"] else [P("None were recorded.")]),
        ("Unresolved risks", [L(d["unresolved_risks"])] if d["unresolved_risks"] else [P("None were recorded.")]),
        ("Service tasks", [T(["ID", "Task", "Component", "Status", "Attempts"],
                             [[t["id"], t["name"], t["component"], t["status"], str(t["attempts"])] for t in d["tasks"]])]),
        ("Audit history", [T(["#", "Time", "Actor", "Event", "Hash"],
                             [[str(a["seq"]), a["time"], a["actor"], a["event"], a["hash"]] for a in d["audit_history"]])]),
    ]
    return out


# ------------------------------------------------------------------ HTML
def render_html(d: dict) -> str:
    e = html.escape
    parts = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(d['service']['id'])} service report</title>
<style>
body{{margin:0;background:{PAPER};color:{INK};font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:980px;margin:0 auto;padding:32px 20px}}
h1{{font-family:Georgia,serif;font-size:28px;margin:0 0 4px}} h2{{font-family:Georgia,serif;font-size:20px;margin:28px 0 8px;border-bottom:1px solid {LINE};padding-bottom:4px}}
.meta{{color:{BLUE};font-size:13px;margin-bottom:16px}}
table{{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}} th,td{{border:1px solid {LINE};padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th{{background:{MIST}}} .badge{{display:inline-block;padding:2px 8px;border:1px solid {LINE};border-radius:3px;background:{MIST};font-weight:600}}
.note{{border-left:4px solid {CLAY};background:#F1DDD2;padding:8px 12px;margin:12px 0}}
@media print{{body{{background:#fff}} h2{{break-after:avoid}} tr{{break-inside:avoid}}}}
</style></head><body><main>
<h1>Service report: {e(d['service']['name'])}</h1>
<div class="meta">{e(d['service']['id'])} · {e(d['service']['customer'])} · report version {d['report_version']} · status <span class="badge">{e(d['service']['status'].replace('_', ' '))}</span> · digest {e(d['digest'][:16])}</div>
<div class="note">{e(d['safety_statement'])}</div>"""]
    for title, blocks in sections(d):
        parts.append(f"<h2>{e(title)}</h2>")
        for b in blocks:
            if b[0] == "p":
                parts.append(f"<p>{e(b[1])}</p>")
            elif b[0] == "list":
                parts.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in b[1]) + "</ul>")
            else:
                parts.append("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in b[1]) + "</tr></thead><tbody>"
                             + "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>" for r in b[2])
                             + "</tbody></table>")
    parts.append("</main></body></html>")
    return "".join(parts)


# ------------------------------------------------------------------ PDF
def _latin(s: str) -> str:
    s = str(s).replace("→", "to").replace("‑", "-")
    return s.encode("cp1252", "replace").decode("cp1252")


def render_pdf(d: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import ListFlowable, ListItem, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ink, mist, line, blue = (colors.HexColor(x) for x in (INK, MIST, LINE, BLUE))
    base = ParagraphStyle("b", fontName="Helvetica", fontSize=9, leading=12, textColor=ink)
    cell = ParagraphStyle("c", parent=base, fontSize=7.5, leading=9.5)
    head = ParagraphStyle("h", parent=cell, fontName="Helvetica-Bold")
    h1 = ParagraphStyle("h1", parent=base, fontName="Times-Bold", fontSize=20, leading=24, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=base, fontName="Times-Bold", fontSize=13, leading=16, spaceBefore=12, spaceAfter=4)
    meta = ParagraphStyle("m", parent=base, textColor=blue, fontSize=8.5)
    esc = lambda x: html.escape(_latin(x))  # noqa: E731

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm,
                            bottomMargin=14 * mm, title=f"{d['service']['id']} service report", author="VERITRACE")
    width = A4[0] - 28 * mm
    story = [Paragraph(esc(f"Service report: {d['service']['name']}"), h1),
             Paragraph(esc(f"{d['service']['id']} - {d['service']['customer']} - report version {d['report_version']} - "
                           f"status {d['service']['status'].replace('_', ' ')} - digest {d['digest'][:16]}"), meta),
             Spacer(1, 4), Paragraph(esc(d["safety_statement"]), base)]
    for title, blocks in sections(d):
        story.append(Paragraph(esc(title), h2))
        for b in blocks:
            if b[0] == "p":
                story.append(Paragraph(esc(b[1]), base))
            elif b[0] == "list":
                story.append(ListFlowable([ListItem(Paragraph(esc(x), base)) for x in b[1]], bulletType="bullet", leftIndent=12))
            else:
                n = len(b[1])
                data = [[Paragraph(esc(h), head) for h in b[1]]] + [[Paragraph(esc(c), cell) for c in r] for r in b[2]]
                t = Table(data, colWidths=[width / n] * n, repeatRows=1)
                t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, line), ("BACKGROUND", (0, 0), (-1, 0), mist),
                                       ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 3),
                                       ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
                story += [t, Spacer(1, 4)]

    def footer(c, doc_):
        c.saveState()
        c.setFont("Helvetica", 7.5)
        c.setFillColor(blue)
        c.drawString(14 * mm, 8 * mm, _latin(f"VERITRACE - synthetic data, sandbox only - {d['service']['id']}"))
        c.drawRightString(A4[0] - 14 * mm, 8 * mm, f"Page {doc_.page}")
        c.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


# ------------------------------------------------------------------ store
def generate(conn, svc: dict, outcome: dict) -> dict:
    n = conn.execute("SELECT COALESCE(MAX(version), 0) + 1 AS n FROM service_reports WHERE service_id = ?",
                     (svc["id"],)).fetchone()["n"]
    data = build(conn, svc, outcome, n)
    conn.execute("INSERT INTO service_reports (service_id, version, created_at, service_status, digest, json, html, pdf) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 (svc["id"], n, now_iso(), outcome["status"], data["digest"], json.dumps(data), render_html(data),
                  render_pdf(data)))
    return {"version": n, "digest": data["digest"], "status": outcome["status"]}


def list_versions(conn, sid: str) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT version, created_at, service_status, digest, length(pdf) AS pdf_bytes, length(html) AS html_bytes "
        "FROM service_reports WHERE service_id = ? ORDER BY version DESC", (sid,))]


def fetch(conn, sid: str, version: int | None = None):
    q = "SELECT * FROM service_reports WHERE service_id = ? " + ("AND version = ?" if version else "ORDER BY version DESC LIMIT 1")  # nosec B608 - fixed text, values bound
    return conn.execute(q, (sid, version) if version else (sid,)).fetchone()


def _exposure(conn, incident_id: str) -> dict:
    """The stolen-data register: masked labels and shortened fingerprints only, never the data itself."""
    from ..exposure import TYPES
    rows = conn.execute("SELECT id, data_type, label, people_affected, fingerprint, method FROM exposures WHERE incident_id = ? "
                        "ORDER BY CAST(substr(id, 5) AS INTEGER)", (incident_id,)).fetchall()
    return {"items": [{"id": r["id"], "type": TYPES.get(r["data_type"], r["data_type"]), "label": r["label"],
                       "people_affected": r["people_affected"], "fingerprint": r["fingerprint"][:16] + "…",
                       "method": "HMAC-SHA256" if r["method"] == "hmac-sha256" else "SHA-256"} for r in rows],
            "note": "Each item is held only as a fingerprint (HMAC-SHA256 with the firm's key for text, SHA-256 for files) "
                    "and a masked label. The firm does not keep a copy of the stolen data."}
