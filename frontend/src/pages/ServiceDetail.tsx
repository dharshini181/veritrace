import { useState } from "react";
import { Stamp, TaskTrack } from "../viz";
import { Link, useParams } from "react-router-dom";
import { HistoryItem, ReportVersion, Service, ServiceStatus, TaskStatus, api } from "../api";
import { Btn, Row, TabPanel, Tabs } from "../motion";
import AgentsTab from "./AgentsTab";
import CaseAgent from "./CaseAgent";
import ReplayTab from "./ReplayTab";
import SourcesTab from "./SourcesTab";
import { Badge, BadgeKind, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad, CaseBand } from "../ui";

export const STATUS_LABEL: Record<ServiceStatus, string> = {
  received: "Received",
  accepted: "Accepted, not started",
  in_progress: "In progress",
  awaiting_evidence: "Waiting for evidence",
  awaiting_approval: "Waiting for approval",
  blocked: "Blocked, needs an analyst",
  completed: "Completed",
  completed_with_unresolved_risks: "Completed with unresolved risks",
  partially_completed: "Partially completed",
  failed: "Failed",
};
export const STATUS_KIND: Record<ServiceStatus, BadgeKind> = {
  received: "neutral",
  accepted: "neutral",
  in_progress: "inferred",
  awaiting_evidence: "attention",
  awaiting_approval: "attention",
  blocked: "severe",
  completed: "verified",
  completed_with_unresolved_risks: "attention",
  partially_completed: "attention",
  failed: "failed",
};
const DIM: Record<string, BadgeKind> = { pass: "verified", fail: "failed", attention: "attention", not_assessed: "unverified" };
const DIM_LABEL: Record<string, string> = { pass: "Pass", fail: "Fail", attention: "Attention", not_assessed: "Not assessed" };

function Explain({ sid }: { sid: string }) {
  const [r, setR] = useState<{ source: string; text: string; note: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const run = () => {
    setBusy(true);
    setErr("");
    api.explanation(sid).then(setR).catch((e) => setErr(String(e.message ?? e))).finally(() => setBusy(false));
  };
  return (
    <div className="card p-3 border-l-4 border-l-sky">
      <div className="flex flex-wrap items-center gap-3">
        <strong>Customer explanation</strong>
        {r && <Stamp tone={r.source === "ai" ? "clay" : "blue"}>{r.source === "ai" ? "AI-drafted" : "Rule-based"}</Stamp>}
        <span className="flex-1" />
        <Btn variant="secondary" onClick={run} disabled={busy}>{busy ? "Writing" : r ? "Write again" : "Write explanation"}</Btn>
      </div>
      {err && <p className="text-sm text-clay" role="alert">{err}</p>}
      {r && <p className="text-sm mt-2">{r.text}</p>}
      {r?.note && <p className="text-xs mt-1">{r.note}</p>}
    </div>
  );
}

function ReportTab({ s, onChanged }: { s: Service; onChanged: () => void }) {
  const reports = useLoad(() => api.reports(s.id), [s.id, s.updated_at]);
  const [version, setVersion] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const list: ReportVersion[] = reports.data ?? [];
  const current = version ?? list[0]?.version ?? null;
  const q = current ? `?version=${current}` : "";

  async function regenerate() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.newReport(s.id);
      reports.reload();
      setVersion(r.version);
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (reports.loading && !reports.data) return <Loading />;
  if (list.length === 0)
    return <p>No report yet. It is generated when the service reaches its final step.</p>;
  return (
    <div className="space-y-3">
      <Explain sid={s.id} />
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="rv">Version</label>
          <select id="rv" value={current ?? ""} onChange={(e) => setVersion(Number(e.target.value))}>
            {list.map((r) => (
              <option key={r.version} value={r.version}>
                v{r.version}, {fmtTime(r.created_at)}, {STATUS_LABEL[r.service_status]}
              </option>
            ))}
          </select>
        </div>
        <a className="btn" href={`/api/services/${s.id}/report/pdf${q}`}>Download PDF</a>
        <a className="btn" href={`/api/services/${s.id}/report/json${q}`}>Download JSON</a>
        <a className="btn" href={`/api/services/${s.id}/report${q}`} target="_blank" rel="noreferrer">Open HTML</a>
        <Btn disabled={busy} onClick={regenerate}>Generate a new version</Btn>
      </div>
      {error && <ErrorBox message={error} />}
      <p className="text-xs">
        Digest {list.find((r) => r.version === current)?.digest.slice(0, 16)}. A new version is built from the current
        records; older versions are kept unchanged.
      </p>
      <iframe
        title="Report preview"
        src={`/api/services/${s.id}/report${q}`}
        sandbox=""
        className="w-full border border-line rounded bg-paper"
        style={{ height: 640 }}
      />
    </div>
  );
}

function HistoryTab({ s }: { s: Service }) {
  const h = useLoad(() => api.history(s.id), [s.id, s.updated_at]);
  const [open, setOpen] = useState<number | null>(null);
  const detail = useLoad(() => (open ? api.historyVersion(s.id, open) : Promise.resolve(null)), [s.id, open]);
  if (h.loading && !h.data) return <Loading />;
  if (h.error) return <ErrorBox message={h.error} />;
  const items: HistoryItem[] = h.data ?? [];
  return (
    <div className="space-y-3">
      <p className="text-xs">
        A snapshot is stored at each milestone and never edited. Open one to see the request, contract, tasks, evidence,
        findings, hypotheses, QA, actions, approvals, execution, verification and report as they were then.
      </p>
      <TableWrap>
        <table>
          <thead><tr><th>#</th><th>Time</th><th>Kind</th><th>What happened</th><th>Changed</th><th></th></tr></thead>
          <tbody>
            {[...items].reverse().map((i) => (
              <tr key={i.version}>
                <td className="mono">{i.version}</td>
                <td className="mono text-xs whitespace-nowrap">{fmtTime(i.ts)}</td>
                <td>{i.kind}</td>
                <td className="text-sm">{i.label}</td>
                <td className="text-xs">{i.changes.join("; ")}</td>
                <td>
                  <button className="underline text-sm" aria-expanded={open === i.version}
                    onClick={() => setOpen(open === i.version ? null : i.version)}>
                    {open === i.version ? "Hide" : "View"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      {open && detail.data && (
        <div className="card p-4">
          <div className="font-medium mb-2">Snapshot {detail.data.version}: {detail.data.label}</div>
          <pre className="text-xs overflow-auto" style={{ maxHeight: 360 }}>{JSON.stringify(detail.data.snapshot, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}

const TASK: Record<TaskStatus, { label: string; kind: BadgeKind }> = {
  pending: { label: "Not started", kind: "neutral" },
  running: { label: "Running", kind: "inferred" },
  completed: { label: "Done", kind: "verified" },
  degraded: { label: "Done with a fallback", kind: "attention" },
  failed: { label: "Failed", kind: "failed" },
  skipped: { label: "Skipped, dependency failed", kind: "unverified" },
  not_applicable: { label: "Not applicable", kind: "neutral" },
  deferred: { label: "Deferred", kind: "unverified" },
};

type Tab = "agent" | "agents" | "tasks" | "sources" | "contract" | "report" | "history" | "replay" | "events";

export default function ServiceDetail() {
  const { id = "" } = useParams();
  const svc = useLoad(() => api.service(id), [id]);
  const [tab, setTab] = useState<Tab>("agent");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actor, setActor] = useState("");
  const [reason, setReason] = useState("");

  async function act(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      svc.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (svc.loading && !svc.data) return <Loading />;
  if (svc.error) return <ErrorBox message={svc.error} />;
  const s = svc.data!;
  const terminal = ["completed", "completed_with_unresolved_risks", "partially_completed", "failed"].includes(s.status);

  return (
    <div className="space-y-5">
      <CaseBand
        crumbs={<Link to="/services">Services</Link>}
        tag={s.id}
        title={s.contract.service_name}
        badges={<Badge kind={STATUS_KIND[s.status]}>{STATUS_LABEL[s.status]}</Badge>}
        actions={
          <Btn variant={terminal ? "secondary" : "primary"} disabled={busy} onClick={() => act(() => api.advanceService(s.id))}>
            {terminal ? "Check for new evidence" : "Continue the service"}
          </Btn>
        }
        extra={<TaskTrack tasks={s.tasks} />}
        facts={[
          { label: "Customer", value: s.customer },
          { label: "Incident", value: <Link to={`/incidents/${s.incident_id}`} className="mono">{s.incident_id}</Link> },
          { label: "Evidence and analysis", value: <Link to={`/incidents/${s.incident_id}`}>Open</Link> },
          { label: "Investigation", value: <Link to={`/incidents/${s.incident_id}/investigation`}>Open</Link> },
          { label: "Response and approvals", value: <Link to={`/incidents/${s.incident_id}/response`}>Open</Link> },
        ]}
      />
      <blockquote className="pl-4 border-l-4 border-l-clay max-w-[860px]">“{s.request}”</blockquote>
      {s.fault && <p className="text-xs">A tool failure is being simulated for this service to demonstrate recovery.</p>}
      {error && <ErrorBox message={error} />}

      {s.pause && (
        <div className="card p-4 border-l-4 border-l-clay bg-clay-tint vt-rise">
          <div className="font-serif text-lg mb-1">
            {s.pause.type === "evidence_request" ? "Evidence needed" : s.pause.type === "approval" ? "Approval needed" : "Analyst decision needed"}
          </div>
          <p>{s.pause.message}</p>
          <ul className="list-disc ml-5 mt-2 text-sm">
            {s.pause.items.map((i, k) => <li key={k}>{i}</li>)}
          </ul>
          {s.pause.type === "evidence_request" && (
            <div className="grid gap-2 md:grid-cols-2 mt-3">
              <div className="md:col-span-2 text-sm">
                Upload more evidence on the <Link to={`/incidents/${s.incident_id}`}>incident page</Link>, then continue the service. Or continue without it:
              </div>
              <div>
                <label htmlFor="w-actor">Your name</label>
                <input id="w-actor" value={actor} onChange={(e) => setActor(e.target.value)} />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="w-reason">Why you are continuing without it (at least 20 characters)</label>
                <textarea id="w-reason" rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
              </div>
              <div>
                <Btn
                  disabled={busy || !actor.trim() || reason.trim().length < 20}
                  onClick={() => act(() => api.continueWithout(s.id, { actor: actor.trim(), reason: reason.trim() }))}
                >
                  Continue without it
                </Btn>
                <span className="text-xs ml-2">The report will state this as a limitation.</span>
              </div>
            </div>
          )}
        </div>
      )}

      {s.outcome && (
        <div className="card p-4">
          <div className="font-medium mb-1">Outcome: {STATUS_LABEL[s.status]}</div>
          <p className="text-xs mb-2">
            Decided from nine checks on the records. A report existing does not complete a service.
          </p>
          <TableWrap>
            <table>
              <thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>
              <tbody>
                {s.outcome.dimensions.map((d) => (
                  <tr key={d.dimension}>
                    <td className="font-medium">{d.dimension}</td>
                    <td><Badge kind={DIM[d.result]}>{DIM_LABEL[d.result]}</Badge></td>
                    <td className="text-sm">{d.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <div className="font-medium mt-3 mb-1">Why this status</div>
          <ul className="list-disc ml-5 text-sm">
            {s.outcome.reasons.map((r, k) => <li key={k}>{r}</li>)}
          </ul>
          {s.outcome.unresolved_risks.length > 0 && (
            <>
              <div className="font-medium mt-3 mb-1">Unresolved risks</div>
              <ul className="list-disc ml-5 text-sm">
                {s.outcome.unresolved_risks.map((r, k) => <li key={k}>{r}</li>)}
              </ul>
            </>
          )}
        </div>
      )}

      {s.limitations.length > 0 && (
        <Section title="Limitations on record">
          <ul className="list-disc ml-5 text-sm">
            {s.limitations.map((l, k) => <li key={k}><span className="mono text-xs">{l.source}</span> {l.text}</li>)}
          </ul>
        </Section>
      )}

      <Tabs<Tab>
        tabs={[{ id: "agent", label: "Case agent" }, { id: "agents", label: "Workflow" }, { id: "tasks", label: "Tasks" }, { id: "sources", label: "Sources (RAG)" }, { id: "contract", label: "Contract" }, { id: "report", label: "Report" }, { id: "history", label: "History" }, { id: "replay", label: "Replay" }, { id: "events", label: `Event log (${s.events.length})` }]}
        active={tab}
        group="service"
        onChange={setTab}
      />
      <TabPanel id={tab}>
        {tab === "agent" && <CaseAgent s={s} />}
        {tab === "agents" && <AgentsTab s={s} />}
        {tab === "tasks" && (
          <TableWrap>
            <table>
              <thead>
                <tr><th>#</th><th>Task</th><th>Component</th><th>Status</th><th>Attempts</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {s.tasks.map((t) => (
                  <Row key={t.id}>
                    <td className="mono">{t.id}</td>
                    <td><div className="font-medium">{t.name}</div><div className="text-xs">{t.description}</div></td>
                    <td className="mono text-xs">{t.component}{t.fallback ? <><br />fallback: {t.fallback}</> : null}</td>
                    <td><Badge kind={TASK[t.status].kind}>{TASK[t.status].label}</Badge></td>
                    <td>{t.attempt} of {t.max_attempts}</td>
                    <td className="text-xs">
                      {t.error && <div>Error: {t.error}</div>}
                      {Object.entries(t.output).filter(([, v]) => typeof v !== "object").map(([k, v]) => (
                        <div key={k}>{k.replace(/_/g, " ")}: {String(v)}</div>
                      ))}
                    </td>
                  </Row>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        {tab === "contract" && (
          <div className="card p-4 space-y-3 text-sm">
            <p><b>Scope.</b> {s.contract.scope}</p>
            <div>
              <b>Required evidence</b>
              <ul className="list-disc ml-5">
                {s.contract.required_evidence.map((e, k) => (
                  <li key={k}>{e.item}, {e.required ? "required" : "optional"}, {e.supplied ? "supplied" : "not supplied"}</li>
                ))}
              </ul>
            </div>
            <div><b>Deliverables</b><ul className="list-disc ml-5">{s.contract.required_deliverables.map((d, k) => <li key={k}>{d}</li>)}</ul></div>
            <div><b>Acceptance criteria</b><ul className="list-disc ml-5">{s.contract.acceptance_criteria.map((d, k) => <li key={k}>{d}</li>)}</ul></div>
            <p><b>Approval.</b> {s.contract.approval_requirements}</p>
            <p><b>Verification.</b> {s.contract.verification_requirements}</p>
            <div><b>Completion conditions</b><ul className="list-disc ml-5">{s.contract.completion_conditions.map((d, k) => <li key={k}>{d}</li>)}</ul></div>
          </div>
        )}
        {tab === "sources" && <SourcesTab s={s} />}
        {tab === "report" && <ReportTab s={s} onChanged={svc.reload} />}
        {tab === "history" && <HistoryTab s={s} />}
        {tab === "replay" && <ReplayTab s={s} />}
        {tab === "events" && (
          <TableWrap>
            <table>
              <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Task</th><th>Detail</th></tr></thead>
              <tbody>
                {s.events.map((e) => (
                  <tr key={e.seq}>
                    <td className="mono">{e.seq}</td>
                    <td className="mono text-xs">{fmtTime(e.ts)}</td>
                    <td>{e.event.replace(/_/g, " ")}</td>
                    <td className="mono">{e.task_id ?? ""}</td>
                    <td className="text-xs">{Object.entries(e.detail).filter(([, v]) => v !== null && typeof v !== "object").map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(" · ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </TabPanel>
    </div>
  );
}
