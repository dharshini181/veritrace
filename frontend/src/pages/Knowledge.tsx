import { FormEvent, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { KbDoc, KbHit, KbKind, KbPlan, api } from "../api";
import { Btn, Row } from "../motion";
import { RefChip } from "./RefChip";
import { Badge, BadgeKind, Empty, ErrorBox, HealthStrip, Loading, PageHead, Section, TableWrap, useLoad } from "../ui";

const KIND_BADGE: Record<KbKind, BadgeKind> = {
  sop: "observed", workflow: "inferred", tool: "neutral", policy: "attention", playbook: "contradicted", log: "unverified",
};
const SERVICE_LABEL: Record<string, string> = { phishing: "Phishing", signin: "Sign-in", file_triage: "Script triage", any: "All services" };
const EXAMPLES = [
  "Our accountant got an invoice email with a link asking her to pay today. Can you check it?",
  "Three staff accounts signed in from two countries within an hour, and one approved an MFA prompt it did not ask for.",
  "We found a PowerShell script in the startup folder of a reception PC that downloads something.",
];

function DocViewer({ ref_, onClose }: { ref_: string; onClose: () => void }) {
  const docId = ref_.split("#")[0];
  const [doc, setDoc] = useState<KbDoc | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    setDoc(null); setErr(null);
    api.kbDoc(docId).then(setDoc).catch((e: Error) => setErr(e.message));
  }, [docId]);
  useEffect(() => {
    if (!doc) return;
    const el = box.current?.querySelector(`[data-ref="${CSS.escape(ref_)}"]`);
    el?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [doc, ref_]);
  return (
    <div className="card p-4 mb-6 border-l-4 border-l-pri" ref={box}>
      <div className="flex items-start justify-between gap-3 mb-3">
        <div>
          <div className="font-mono text-xs text-pri">{docId}</div>
          <h3 className="m-0">{doc?.title ?? "Loading…"}</h3>
          {doc && <div className="mt-1 flex gap-2"><Badge kind={KIND_BADGE[doc.kind]}>{doc.kind_label}</Badge><Badge kind="neutral">{SERVICE_LABEL[doc.service] ?? doc.service}</Badge></div>}
        </div>
        <Btn onClick={onClose}>Close</Btn>
      </div>
      {err && <ErrorBox message={err} />}
      <div className="max-h-[460px] overflow-y-auto pr-1 flex flex-col gap-2">
        {doc?.sections.map((s) => (
          <div key={s.ref} data-ref={s.ref} className={`rounded-lg border p-3 ${s.ref === ref_ ? "border-pri bg-pri/10" : "border-line"}`}>
            <div className="flex items-center gap-2 mb-1"><span className="font-mono text-[11px] text-pri">{s.ref}</span><b className="text-sm">{s.section}</b></div>
            <p className="text-sm whitespace-pre-line m-0">{s.text}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

function Hit({ h, onOpen }: { h: KbHit; onOpen: (r: string) => void }) {
  return (
    <div className="card p-3">
      <div className="flex flex-wrap items-center gap-2 mb-1">
        <RefChip r={h.ref} onOpen={onOpen} />
        <Badge kind={KIND_BADGE[h.kind]}>{h.kind_label}</Badge>
        <span className="text-xs text-on-var">{SERVICE_LABEL[h.service] ?? h.service}</span>
        <span className="ml-auto font-mono text-xs" title="Cosine similarity between the query and this section">score {h.score.toFixed(2)}</span>
      </div>
      <div className="text-sm font-semibold">{h.title}: {h.section}</div>
      <p className="text-sm mt-1 mb-0 line-clamp-4">{h.text}</p>
    </div>
  );
}

function Planner({ onOpen }: { onOpen: (r: string) => void }) {
  const [text, setText] = useState(EXAMPLES[0]);
  const [plan, setPlan] = useState<KbPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function go(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(null);
    try { setPlan(await api.kbPlan(text)); } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  }
  return (
    <>
      <form onSubmit={go} className="card p-4 mb-4">
        <label htmlFor="instr" className="font-semibold">Describe the job in plain words</label>
        <textarea id="instr" rows={3} minLength={10} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} className="mt-2" />
        <div className="flex flex-wrap items-center gap-2 mt-3">
          <Btn type="submit" variant="primary" disabled={busy || text.trim().length < 10}>{busy ? "Planning…" : "Build the workflow"}</Btn>
          <span className="text-xs text-on-var">Try:</span>
          {EXAMPLES.map((x, i) => <button key={i} type="button" className="text-xs underline" onClick={() => setText(x)}>{["phishing", "sign-in", "script"][i]}</button>)}
        </div>
      </form>
      {err && <ErrorBox message={err} />}
      {plan && (
        <div className="vt-rise">
          <div className="card p-4 mb-3">
            <div className="flex flex-wrap items-center gap-2 mb-2">
              {plan.service ? <Badge kind="verified">{plan.service_name}</Badge> : <Badge kind="attention">No matching service</Badge>}
              <Badge kind={plan.mode === "ai" ? "inferred" : "neutral"}>{plan.mode === "ai" ? "AI-drafted, checked" : "Rule-based"}</Badge>
              <span className="text-xs text-on-var">Routed by {plan.triage.source === "ai" ? "the model" : "keyword rules"}: {plan.triage.reason}</span>
            </div>
            {plan.summary && <p className="m-0 font-semibold">{plan.summary}</p>}
            {plan.note && <p className="text-sm mt-1 mb-0">{plan.note}</p>}
            {plan.label && <p className="text-xs mt-1 mb-0 text-on-var">{plan.label}</p>}
            {plan.triage.evidence_needed.length > 0 && (
              <p className="text-sm mt-2 mb-0"><b>Evidence to ask for:</b> {plan.triage.evidence_needed.join("; ")}</p>
            )}
          </div>
          {plan.steps.length > 0 && (
            <TableWrap>
              <table>
                <thead><tr><th>#</th><th>Step</th><th>Tool</th><th>Runs after</th><th>Template</th><th>Grounded in</th></tr></thead>
                <tbody>
                  {plan.steps.map((s) => (
                    <Row key={s.id}>
                      <td className="mono">{s.order}</td>
                      <td><b className="mono">{s.id}</b> {s.name}<div className="text-xs text-on-var">{s.why || s.description}</div>
                        {s.required !== "always" && <div className="text-xs">Runs only {s.required.startsWith("if") ? s.required : `when: ${s.required}`}</div>}</td>
                      <td className="mono text-xs">{s.tool}{s.fallback && <div className="text-on-var">fallback {s.fallback}</div>}</td>
                      <td className="mono text-xs">{s.depends_on.join(", ") || "start"}</td>
                      <td>{s.template_ref && <RefChip r={s.template_ref} onOpen={onOpen} />}</td>
                      <td><div className="flex flex-wrap gap-1">{s.refs.map((r) => <RefChip key={r} r={r} onOpen={onOpen} />)}</div></td>
                    </Row>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
          {plan.sources.length > 0 && (
            <>
              <h3 className="mt-5">Procedure sections retrieved for this instruction</h3>
              <div className="grid gap-3 md:grid-cols-2">{plan.sources.map((h) => <Hit key={h.ref} h={h} onOpen={onOpen} />)}</div>
            </>
          )}
          {plan.service && <p className="text-sm mt-4">To run it for a customer, open <Link to="/services">Services</Link> and request the {plan.service_name} service.</p>}
        </div>
      )}
    </>
  );
}

function Search({ kinds, onOpen }: { kinds: { id: KbKind; label: string }[]; onOpen: (r: string) => void }) {
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const [hits, setHits] = useState<KbHit[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  async function go(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    try { setHits((await api.kbSearch(q, kind || undefined)).results); } catch (x) { setErr((x as Error).message); }
  }
  return (
    <>
      <form onSubmit={go} className="flex flex-wrap gap-2 mb-4">
        <input aria-label="Search the knowledge base" placeholder="for example: what to do when the log analyzer fails" value={q} onChange={(e) => setQ(e.target.value)} className="flex-1 min-w-[240px]" />
        <select aria-label="Kind of document" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All kinds</option>
          {kinds.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
        </select>
        <Btn type="submit" variant="primary" disabled={q.trim().length < 2}>Search</Btn>
      </form>
      {err && <ErrorBox message={err} />}
      {hits && (hits.length ? <div className="grid gap-3 md:grid-cols-2">{hits.map((h) => <Hit key={h.ref} h={h} onOpen={onOpen} />)}</div>
        : <Empty>No section shares enough words with that query.</Empty>)}
    </>
  );
}

export default function Knowledge() {
  const st = useLoad(api.kbStatus, []);
  const docs = useLoad(api.kbDocs, []);
  const [params, setParams] = useSearchParams();
  const open = params.get("ref");
  const [busy, setBusy] = useState(false);
  const viewer = useRef<HTMLDivElement>(null);
  const openRef = (r: string) => { setParams({ ref: r }); window.setTimeout(() => viewer.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50); };
  async function reindex() {
    setBusy(true);
    try { await api.kbReindex(); st.reload(); docs.reload(); } finally { setBusy(false); }
  }
  if (st.loading) return <Loading />;
  if (st.error || !st.data) return <ErrorBox message={st.error || "Unavailable"} />;
  const s = st.data;
  const byKind = (k: KbKind) => (docs.data ?? []).filter((d) => d.kind === k);
  return (
    <>
      <PageHead kicker="Knowledge base · RAG" title="What the firm works from"
        sub="Procedures, workflow templates, tool documentation, policy rules, a failure playbook and this workspace's past cases. Retrieval grounds every plan, step and failure suggestion in these sections, with references."
        action={<Btn onClick={reindex} disabled={busy}>{busy ? "Rebuilding…" : "Rebuild index"}</Btn>} />
      <HealthStrip items={[
        { label: "Vector store", value: s.backend === "chromadb" ? "ChromaDB" : "In-memory", warn: s.backend !== "chromadb" },
        { label: "Documents", value: s.documents },
        { label: "Sections indexed", value: s.chunks },
        { label: "Past case logs", value: s.documents_by_kind.log ?? 0 },
      ]} />
      <p className="text-xs mt-2 mb-6 text-on-var">Embedder: {s.embedder_model}{s.embedder === "local" ? ", runs offline with no model download" : ""}.
        {!s.chromadb_installed && " ChromaDB is not installed, so a small in-memory index is used; install it with pip install chromadb."} {s.note}</p>

      <div ref={viewer}>{open && <DocViewer ref_={open} onClose={() => setParams({})} />}</div>

      <Section title="Plan a job from an instruction"><Planner onOpen={openRef} /></Section>
      <Section title="Search"><Search kinds={s.kinds} onOpen={openRef} /></Section>
      <Section title="Documents">
        {docs.loading ? <Loading /> : (
          <div className="grid gap-4 md:grid-cols-2">
            {s.kinds.map((k) => byKind(k.id).length > 0 && (
              <div key={k.id} className="card p-4">
                <div className="flex items-center gap-2 mb-2"><Badge kind={KIND_BADGE[k.id]}>{k.label}</Badge><span className="text-xs text-on-var">{byKind(k.id).length}</span></div>
                <ul className="m-0 pl-0 list-none flex flex-col gap-1">
                  {byKind(k.id).slice(0, 12).map((d) => (
                    <li key={d.id} className="text-sm flex items-center gap-2">
                      <RefChip r={d.id} onOpen={() => openRef(`${d.id}#1`)} />
                      <span className="flex-1 truncate">{d.title.replace(/^[^:]+:\s*/, "")}</span>
                      <span className="text-xs text-on-var">{d.sections} sections</span>
                    </li>
                  ))}
                  {byKind(k.id).length > 12 && <li className="text-xs text-on-var">and {byKind(k.id).length - 12} more (search to find them)</li>}
                </ul>
              </div>
            ))}
          </div>
        )}
        {(s.documents_by_kind.log ?? 0) === 0 && <p className="text-sm mt-3">No finished case yet. Each case that finishes adds a past execution log, built only from system records (step results, errors, fallbacks, action outcomes), never customer text.</p>}
      </Section>
    </>
  );
}
