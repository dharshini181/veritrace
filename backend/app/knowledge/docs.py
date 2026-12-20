"""The documents in the knowledge base, split into sections (chunks).

Four sources:
- hand-written procedures and the failure playbook (corpus/*.md);
- generated from code, so they never drift from what runs: the workflow templates (service/contract.PLANS), the case
  agent's tool documentation (agent/toolbox.TOOL_SPECS), the action templates (response/templates.TEMPLATES) and the
  policy gate rules (response/policy.RULES);
- past execution logs: one document per finished service in this workspace, built only from system-written records
  (task status, attempts, errors, fallbacks, action outcomes). Customer-written text (request, notes, waiver reasons)
  is never copied in, so evidence cannot plant instructions in the knowledge base.

A chunk is one `## ` section. Its reference is DOC-ID#n, for example SOP-PHISH#4.
"""
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

CORPUS = Path(__file__).resolve().parent / "corpus"
HEADER_RE = re.compile(r"<!--\s*id:\s*([A-Z0-9-]+);\s*kind:\s*(\w+);\s*service:\s*([\w-]+)\s*-->")
KINDS = ("sop", "workflow", "tool", "policy", "playbook", "log")
KIND_LABEL = {"sop": "Standard operating procedure", "workflow": "Workflow template", "tool": "Tool documentation",
              "policy": "Policy rules", "playbook": "Failure playbook", "log": "Past execution log"}
SERVICE_NAMES = {"phishing": "Phishing Investigation & Response", "signin": "Suspicious Sign-in Investigation & Response",
                 "file_triage": "Suspicious File Triage & Response"}
TERMINAL = ("completed", "completed_with_risks", "partially_completed", "failed")


@dataclass
class Chunk:
    id: str
    doc_id: str
    title: str
    section: str
    kind: str
    service: str
    text: str


@dataclass
class Doc:
    id: str
    title: str
    kind: str
    service: str
    body: str
    chunks: list[Chunk] = field(default_factory=list)
    digest: str = ""


def split(doc: Doc) -> Doc:
    """Cut a markdown document into `## ` sections. Text before the first section is folded into the first one."""
    parts = re.split(r"^## +", doc.body, flags=re.M)
    lead = re.sub(r"^#.*$|<!--.*?-->", "", parts[0], flags=re.M).strip()
    sections = parts[1:] or [f"Overview\n{lead}"]
    doc.chunks = []
    for i, s in enumerate(sections, 1):
        head, _, body = s.partition("\n")
        body = body.strip()
        if i == 1 and lead and parts[1:]:
            body = f"{lead}\n{body}"
        doc.chunks.append(Chunk(id=f"{doc.id}#{i}", doc_id=doc.id, title=doc.title, section=head.strip(),
                                kind=doc.kind, service=doc.service, text=f"{doc.title}\n{head.strip()}\n{body}"))
    doc.digest = hashlib.sha256(json.dumps([doc.title, doc.kind, doc.service, doc.body]).encode()).hexdigest()[:16]
    return doc


def _md(path: Path) -> Doc:
    text = path.read_text(encoding="utf-8")
    m = HEADER_RE.search(text)
    if not m:
        raise ValueError(f"{path.name} has no id/kind/service header")
    title = text.splitlines()[0].lstrip("# ").strip()
    return split(Doc(id=m.group(1), title=title, kind=m.group(2), service=m.group(3), body=text))


# ------------------------------------------------------------------ generated from code
def _workflows() -> list[Doc]:
    from ..service.contract import PLANS
    out = []
    for svc, plan in PLANS.items():
        name = SERVICE_NAMES.get(svc, svc)
        order = "\n".join(f"{i}. {t[0]} {t[1]}" for i, t in enumerate(plan, 1))
        body = [f"# Workflow template: {name}", "",
                "## Overview and order of steps",
                f"The Service Manager runs these {len(plan)} steps in dependency order. Each step gets two attempts, then "
                f"its named fallback if it has one, then it is recorded as failed and the steps that depend on it are "
                f"skipped.\n{order}"]
        for t in plan:
            tid, tname, desc, comp, fb, deps, required, done = t[:8]
            body += [f"## {tid} {tname}",
                     f"What it does: {desc}\nComponent: {comp}\nFallback: {fb or 'none (the step fails visibly)'}\n"
                     f"Runs after: {', '.join(deps) or 'nothing (first step)'}\nRequired: {required}\nDone when: {done}"]
        out.append(split(Doc(id=f"WF-{svc.upper().replace('_', '-')}", title=f"Workflow template: {name}",
                             kind="workflow", service=svc, body="\n".join(body))))
    return out


def _tools() -> list[Doc]:
    from ..agent.toolbox import TOOL_SPECS
    from ..response.templates import TEMPLATES
    agent = ["# Tool documentation: case agent tools", ""]
    for s in TOOL_SPECS:
        props = s["input_schema"].get("properties", {})
        args = ", ".join(f"{k} ({v.get('type', 'value')})" for k, v in props.items()) or "no arguments"
        agent += [f"## Tool {s['name']}", f"{s['description']}\nArguments: {args}"]
    acts = ["# Tool documentation: response action templates", "",
            "## How actions work",
            "These are the only response actions that exist. Each has one target, a risk level, a stated effect and an "
            "undo. Every action runs in the sandbox only, passes the policy gate, and needs approval before it runs."]
    for k, t in TEMPLATES.items():
        acts += [f"## Action {k}: {t['name']}",
                 f"Target: {t['target_label']}. Risk: {t['risk']}. Reversible: {'yes' if t.get('reversible') else 'no'}.\n"
                 f"Effect: {t['effect']}\nUndo: {t.get('rollback', 'none')}"]
    return [split(Doc(id="TOOL-AGENT", title="Tool documentation: case agent tools", kind="tool", service="any",
                      body="\n".join(agent))),
            split(Doc(id="TOOL-ACTIONS", title="Tool documentation: response action templates", kind="tool", service="any",
                      body="\n".join(acts)))]


def _policy() -> list[Doc]:
    from ..response.policy import RULES
    body = ["# Policy gate rules", "",
            "## What the policy gate does",
            "Before an action can reach an approver, ten fixed rules are checked and every result is shown. Some blocks "
            "can be overridden with a written reason of at least 20 characters; an unknown target, a protected system or "
            "out-of-date reasoning cannot. The gate is checked again at execution."]
    for rid, text in RULES:
        body += [f"## {rid}", text]
    return [split(Doc(id="POL-GATE", title="Policy gate rules", kind="policy", service="any", body="\n".join(body)))]


_STATIC: list[Doc] | None = None


def static_docs() -> list[Doc]:
    global _STATIC
    if _STATIC is None:
        _STATIC = [_md(p) for p in sorted(CORPUS.glob("*.md"))] + _workflows() + _tools() + _policy()
    return _STATIC


# ------------------------------------------------------------------ past execution logs
def _log_doc(conn, s) -> Doc:
    sid, stype = s["id"], s["service_type"]
    name = SERVICE_NAMES.get(stype, stype)
    tasks = [dict(t) for t in conn.execute(
        "SELECT id, name, component, status, attempt, error FROM service_tasks WHERE service_id = ? ORDER BY id", (sid,))]
    events = [(e["event"], e["task_id"], json.loads(e["detail"])) for e in conn.execute(
        "SELECT event, task_id, detail FROM service_events WHERE service_id = ? ORDER BY seq", (sid,))]
    tname = {t["id"]: t for t in tasks}
    counts: dict[str, int] = {}
    for t in tasks:
        counts[t["status"]] = counts.get(t["status"], 0) + 1
    outcome = (f"Service {sid} ({name}) ended as {s['status'].replace('_', ' ')}. Steps: "
               + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) + ".")
    if any(e[0] == "evidence_waived" for e in events):
        outcome += " The customer continued without some requested evidence, which became a disclosed limitation."
    paused = sorted({e[2].get("status", "") for e in events if e[0] == "paused"} - {""})
    if paused:
        outcome += f" The workflow paused for: {', '.join(p.replace('_', ' ') for p in paused)}."
    lines = []
    for ev, tid, d in events:
        t = tname.get(tid or "", {})
        label = f"{tid} {t.get('name', '')} ({t.get('component', '')})".strip()
        if ev == "task_attempt_failed":
            lines.append(f"{label} failed on attempt {d.get('attempt')}: {str(d.get('error', ''))[:160]}")
        elif ev == "task_recovered":
            lines.append(f"{label} recovered: {d.get('how', 'retry succeeded')} on attempt {d.get('attempt')}.")
        elif ev == "fallback_started":
            lines.append(f"{label} switched to fallback {d.get('fallback')} after {d.get('reason', 'repeated failures')}; the step was marked degraded.")
        elif ev == "fallback_failed":
            lines.append(f"{label} fallback also failed: {str(d.get('error', ''))[:160]}")
        elif ev == "task_skipped":
            lines.append(f"{label} was skipped: {d.get('reason', '')}")
        elif ev == "replanned":
            lines.append("The plan was reset because the evidence changed.")
    failed = [t for t in tasks if t["status"] in ("failed", "degraded")]
    for t in failed:
        if not any(l.startswith(t["id"]) for l in lines):
            lines.append(f"{t['id']} {t['name']} ({t['component']}) ended {t['status']}: {str(t['error'] or '')[:160]}")
    acts: dict[str, int] = {}
    for a in conn.execute("SELECT template, status FROM actions WHERE incident_id = ?", (s["incident_id"],)):
        k = f"{a['template']} {a['status']}"
        acts[k] = acts.get(k, 0) + 1
    body = [f"# Past execution log: {sid} ({name})", "", "## Outcome", outcome,
            "## Failures and recovery", "\n".join(lines) or "No step failed; every step completed on its first attempt.",
            "## Actions", ("Actions recorded: " + "; ".join(f"{n} x {k.replace('_', ' ')}" for k, n in sorted(acts.items())) + ".")
            if acts else "No response action was proposed."]
    return split(Doc(id=f"LOG-{sid}", title=f"Past execution log: {sid} ({name})", kind="log", service=stype,
                     body="\n".join(body)))


def log_docs(conn, limit: int = 300) -> list[Doc]:
    marks = ",".join("?" * len(TERMINAL))
    rows = conn.execute(f"SELECT id, incident_id, service_type, status FROM services WHERE status IN ({marks}) "
                        "ORDER BY updated_at DESC LIMIT ?", (*TERMINAL, limit)).fetchall()
    return [_log_doc(conn, s) for s in rows]
