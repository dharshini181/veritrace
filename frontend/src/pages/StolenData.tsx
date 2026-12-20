import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { ExposureAdd, ExposureCheck, api } from "../api";
import { Btn, Row } from "../motion";
import { Badge, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, short, useLoad } from "../ui";

const HIDDEN = { WebkitTextSecurity: "disc" } as React.CSSProperties;
const SECRET_TYPES = ["password", "api_key", "card", "government_id"];

/** Stolen-data register for one incident: record what was exposed, keep only fingerprints, check values against it. */
export default function StolenData({ incidentId, evidence, onChange }: { incidentId: string; evidence: { id: string; filename: string }[]; onChange?: () => void }) {
  const list = useLoad(() => api.exposures(incidentId), [incidentId]);
  const [type, setType] = useState("email");
  const [text, setText] = useState("");
  const [people, setPeople] = useState(1);
  const [show, setShow] = useState(false);
  const [evId, setEvId] = useState("");
  const [result, setResult] = useState<ExposureAdd | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [reason, setReason] = useState("");

  async function run(fn: () => Promise<ExposureAdd | unknown>) {
    setBusy(true); setErr(null);
    try {
      const r = await fn();
      if (r && typeof r === "object" && "added" in r) setResult(r as ExposureAdd);
      list.reload();
      onChange?.();
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  }
  function add(e: FormEvent) {
    e.preventDefault();
    const values = text.split("\n").map((v) => v.trim()).filter(Boolean);
    if (!values.length) return;
    run(async () => { const r = await api.addExposures(incidentId, { data_type: type, values, people_affected: people }); setText(""); return r; });
  }

  if (list.loading && !list.data) return <Loading />;
  if (list.error || !list.data) return <ErrorBox message={list.error || "Unavailable"} />;
  const d = list.data;
  const secret = SECRET_TYPES.includes(type);

  return (
    <Section title={`Stolen or exposed data (${d.items.length})`}>
      <p className="mb-3 max-w-[860px]">Record what was taken in this incident. The firm keeps <b>only a fingerprint</b> of each item and a masked
        label: HMAC-SHA256 with this organisation's secret key for text, plain SHA-256 for files. The stolen data itself is never stored,
        logged or shown again.</p>

      {d.by_type.length > 0 && (
        <div className="flex flex-wrap gap-2 mb-4">
          {d.by_type.map((t) => <Badge key={t.data_type} kind="severe">{t.type_label}: {t.items} · ~{t.people_affected} people</Badge>)}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2 mb-4">
        <form onSubmit={add} className="card p-4">
          <h3 className="mt-0">Add exposed items</h3>
          <div className="flex flex-wrap gap-2 mb-2">
            <select aria-label="Type of data" value={type} onChange={(e) => setType(e.target.value)}>
              {d.types.filter((t) => t.id !== "file").map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
            <label className="flex items-center gap-1 text-sm">People affected each
              <input type="number" min={0} value={people} onChange={(e) => setPeople(Math.max(0, Number(e.target.value) || 0))} className="w-24" />
            </label>
          </div>
          <textarea aria-label="Values, one per line" rows={4} value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" spellCheck={false}
            placeholder="One per line. Up to 2,000 at a time." style={secret && !show ? HIDDEN : undefined} className="font-mono text-sm" />
          <div className="flex flex-wrap items-center gap-2 mt-2">
            <Btn type="submit" variant="primary" disabled={busy || !text.trim()}>Fingerprint and record</Btn>
            {secret && <button type="button" className="text-xs underline" onClick={() => setShow(!show)}>{show ? "Hide" : "Show"} while typing</button>}
          </div>
          <p className="text-xs text-on-var mt-2 mb-0">The box is cleared after saving. Only fingerprints leave this page.</p>
        </form>

        <div className="card p-4">
          <h3 className="mt-0">Stolen files</h3>
          <label className="text-sm block mb-1">Fingerprint a file that was taken (SHA-256; the file is not kept)</label>
          <input type="file" aria-label="Stolen file" disabled={busy}
            onChange={(e) => { const f = e.target.files?.[0]; if (f) run(() => api.addExposureFile(incidentId, f, people)); e.target.value = ""; }} />
          {evidence.length > 0 && (
            <div className="mt-4">
              <label className="text-sm block mb-1">Or mark uploaded evidence as stolen data</label>
              <div className="flex gap-2">
                <select aria-label="Evidence file" value={evId} onChange={(e) => setEvId(e.target.value)} className="flex-1">
                  <option value="">Choose a file…</option>
                  {evidence.map((e) => <option key={e.id} value={e.id}>{e.id} · {e.filename}</option>)}
                </select>
                <Btn disabled={!evId || busy} onClick={() => run(() => api.exposureFromEvidence(incidentId, evId, people))}>Mark</Btn>
              </div>
            </div>
          )}
        </div>
      </div>

      {err && <ErrorBox message={err} />}
      {result && (
        <div className="card p-3 mb-4 text-sm vt-rise">
          Recorded {result.added.length} item(s){result.duplicates ? `, ${result.duplicates} already on this case` : ""}
          {result.invalid.length > 0 && <>, {result.invalid.length} rejected ({result.invalid.slice(0, 5).map((i) => `line ${i.position}: ${i.reason}`).join("; ")})</>}.
          {(result.seen_elsewhere ?? 0) > 0 && <b className="text-clay"> {result.seen_elsewhere} of them were already recorded in another case.</b>}
        </div>
      )}

      {d.items.length === 0 ? <Empty>Nothing recorded as stolen yet.</Empty> : (
        <TableWrap>
          <table>
            <thead><tr><th>ID</th><th>Type</th><th>Item (masked)</th><th>People</th><th>Fingerprint</th><th>Also in</th><th>Recorded</th><th></th></tr></thead>
            <tbody>
              {d.items.map((x) => (
                <Row key={x.id}>
                  <td className="mono">{x.id}</td>
                  <td>{x.type_label}</td>
                  <td className="mono">{x.label}</td>
                  <td>{x.people_affected}</td>
                  <td className="mono text-xs" title={`${x.method === "sha256" ? "SHA-256" : "HMAC-SHA256"} ${x.fingerprint}`}>
                    <span className="redact" tabIndex={0}>{short(x.fingerprint, 16)}</span>
                    <div className="text-on-var">{x.method === "sha256" ? "SHA-256" : "HMAC-SHA256"}</div>
                  </td>
                  <td>{x.also_in.length ? x.also_in.map((i) => <Link key={i} to={`/incidents/${i}`} className="mono mr-1"><Badge kind="attention">{i}</Badge></Link>) : <span className="text-xs text-on-var">none</span>}</td>
                  <td className="mono text-xs whitespace-nowrap">{fmtTime(x.recorded_at)}<div className="text-on-var">{x.recorded_by}</div></td>
                  <td>
                    {removing === x.id ? (
                      <div className="flex flex-col gap-1 min-w-[200px]">
                        <input aria-label="Reason for removing" placeholder="Reason (10+ characters)" value={reason} onChange={(e) => setReason(e.target.value)} />
                        <div className="flex gap-1">
                          <Btn disabled={reason.trim().length < 10 || busy} onClick={() => run(async () => { await api.removeExposure(x.id, reason); setRemoving(null); setReason(""); })}>Remove</Btn>
                          <Btn onClick={() => setRemoving(null)}>Cancel</Btn>
                        </div>
                      </div>
                    ) : <button type="button" className="text-xs underline" onClick={() => { setRemoving(x.id); setReason(""); }}>Remove</button>}
                  </td>
                </Row>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
      <p className="text-xs text-on-var mt-2">Key: {d.key_source}. Keep it out of database backups; with the database alone the fingerprints cannot be reversed. If the key is lost, new checks cannot match old entries.</p>

      <LeakCheck />
    </Section>
  );
}

/** Check one value or file against every case's register. */
export function LeakCheck() {
  const [value, setValue] = useState("");
  const [type, setType] = useState("auto");
  const [show, setShow] = useState(false);
  const [res, setRes] = useState<ExposureCheck | null>(null);
  const [err, setErr] = useState<string | null>(null);
  async function go(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    try { setRes(await api.checkExposure(value, type)); setValue(""); } catch (x) { setErr((x as Error).message); setRes(null); }
  }
  return (
    <div className="card p-4 mt-4">
      <h3 className="mt-0">Was this in a leak?</h3>
      <form onSubmit={go} className="flex flex-wrap gap-2">
        <input aria-label="Value to check" value={value} onChange={(e) => setValue(e.target.value)} autoComplete="off" spellCheck={false}
          placeholder="Paste an email, password, card or phone number" className="flex-1 min-w-[240px] font-mono" style={show ? undefined : HIDDEN} />
        <select aria-label="Check as" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="auto">Any type</option><option value="email">Email</option><option value="password">Password</option>
          <option value="card">Card</option><option value="phone">Phone</option><option value="government_id">ID number</option>
          <option value="username">Username</option><option value="api_key">API key</option>
        </select>
        <Btn type="submit" variant="primary" disabled={!value}>Check</Btn>
        <button type="button" className="text-xs underline" onClick={() => setShow(!show)}>{show ? "Hide" : "Show"}</button>
        <label className="btn btn-secondary cursor-pointer">Check a file
          <input type="file" className="hidden" onChange={async (e) => { const f = e.target.files?.[0]; e.target.value = ""; if (!f) return;
            setErr(null); try { setRes(await api.checkExposureFile(f)); } catch (x) { setErr((x as Error).message); } }} />
        </label>
      </form>
      {err && <ErrorBox message={err} />}
      {res && (
        <div className="mt-3 text-sm vt-rise">
          {res.found ? (
            <>
              <Badge kind="severe">Found in {new Set(res.matches.map((m) => m.incident_id)).size} case(s)</Badge>
              <ul className="mt-2 mb-0">{res.matches.map((m) => (
                <li key={m.exposure_id}><Link to={`/incidents/${m.incident_id}`} className="mono">{m.incident_id}</Link> {m.incident_title}: {m.label} ({m.data_type.replace("_", " ")}), recorded {fmtTime(m.recorded_at)}</li>
              ))}</ul>
            </>
          ) : <Badge kind="verified">Not in any recorded leak</Badge>}
          <p className="text-xs text-on-var mt-2 mb-0">{res.sha256 ? `SHA-256 ${res.sha256}. ` : `Checked as: ${res.checked_as.join(", ")}. `}{res.note}</p>
        </div>
      )}
    </div>
  );
}
