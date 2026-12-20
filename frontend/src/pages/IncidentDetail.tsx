import { useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { ChainCheck, IntegrityCheck, UploadResult, api } from "../api";
import StolenData from "./StolenData";
import { Btn, Row, useNewIds } from "../motion";
import {
  Badge,
  BadgeKind,
  CaseBand,
  Empty,
  ErrorBox,
  Loading,
  Section,
  TableWrap,
  fmtSize,
  fmtTime,
  severityBadge,
  short,
  statusLabel,
  useLoad,
} from "../ui";
import AnalysisPanel from "./AnalysisPanel";
import Workspace from "./Workspace";
import { EvidenceChain } from "../viz";

const OUTCOME: Record<UploadResult["outcome"], { kind: BadgeKind; label: string }> = {
  accepted: { kind: "verified", label: "Accepted" },
  duplicate: { kind: "neutral", label: "Duplicate" },
  quarantined: { kind: "attention", label: "Quarantined" },
  rejected: { kind: "failed", label: "Rejected" },
};

const ANALYSIS_LABEL: Record<string, string> = {
  pending: "Pending",
  analyzed: "Analysed",
  failed: "Failed",
};

function IntakeResults({ results }: { results: UploadResult[] }) {
  if (results.length === 0) return null;
  return (
    <Section title="Intake result">
      <TableWrap>
        <table>
          <thead>
            <tr>
              <th>File</th>
              <th>Outcome</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {results.map((r, i) => (
              <tr key={i}>
                <td className="mono">{r.filename}</td>
                <td>
                  <Badge kind={OUTCOME[r.outcome].kind}>{OUTCOME[r.outcome].label}</Badge>
                </td>
                <td>
                  {r.outcome === "accepted" && `Stored as ${r.evidence_id}`}
                  {r.outcome === "duplicate" && `Same content as ${r.duplicate_of}, not stored again`}
                  {(r.outcome === "quarantined" || r.outcome === "rejected") && r.reason}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
    </Section>
  );
}

export default function IncidentDetail() {
  const { id = "" } = useParams();
  const location = useLocation();
  const [intake, setIntake] = useState<UploadResult[]>(
    ((location.state as { intake?: UploadResult[] } | null)?.intake ?? []) as UploadResult[],
  );
  const [files, setFiles] = useState<File[]>([]);
  const [inputKey, setInputKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [integrity, setIntegrity] = useState<IntegrityCheck | null>(null);
  const [chain, setChain] = useState<ChainCheck | null>(null);

  const incident = useLoad(() => api.incident(id), [id]);
  const evidence = useLoad(() => api.evidence(id), [id]);
  const manifest = useLoad(() => api.manifest(id), [id, evidence.data]);
  const quarantine = useLoad(() => api.quarantine(id), [id]);
  const audit = useLoad(() => api.audit(id), [id]);

  const freshEvidence = useNewIds(evidence.data?.map((e) => e.id) ?? [], evidence.data !== null);
  const freshAudit = useNewIds(audit.data?.map((a) => String(a.seq)) ?? [], audit.data !== null);

  function refreshAll() {
    incident.reload();
    evidence.reload();
    quarantine.reload();
    audit.reload();
  }

  async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(true);
    setActionError(null);
    try {
      return await fn();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function addEvidence() {
    const res = await run(() => api.upload(id, files));
    if (res) {
      setIntake(res.results);
      setFiles([]);
      setIntegrity(null);
      setChain(null);
      setInputKey((k) => k + 1);
      refreshAll();
    }
  }

  async function checkIntegrity() {
    const res = await run(() => api.verifyEvidence(id));
    if (res) {
      setIntegrity(res);
      manifest.reload();
      audit.reload();
      setChain(null);
    }
  }

  async function checkChain() {
    const res = await run(() => api.verifyAudit(id));
    if (res) setChain(res);
  }

  if (incident.loading && !incident.data) return <Loading />;
  if (incident.error) return <ErrorBox message={incident.error} />;
  const inc = incident.data!;

  const pendingCount = (evidence.data ?? []).filter((e) => e.analysis_status === "pending").length;

  return (
    <div>
      <CaseBand
        crumbs={<><Link to="/">Command Centre</Link> / <span className="mono">{inc.id}</span></>}
        tag={inc.id}
        title={inc.title}
        badges={<>{severityBadge(inc.severity)}<Badge kind="neutral">{statusLabel(inc.status)}</Badge></>}
        actions={<>
          <Link to={`/incidents/${inc.id}/investigation`} className="btn btn-primary no-underline">Open investigation</Link>
          <Link to={`/incidents/${inc.id}/response`} className="btn btn-secondary no-underline">Open response</Link>
        </>}
        extra={<EvidenceChain items={(evidence.data ?? []).map((e) => {
          const m = manifest.data?.items.find((x) => x.id === e.id);
          return { id: e.id, name: e.filename, sha256: e.sha256, state: m ? (m.integrity === "verified" ? "verified" : m.integrity === "pending" ? "pending" : "failed") : "pending" };
        })} />}
        facts={[
          { label: "Category", value: inc.category },
          { label: "Assigned to", value: inc.assignee ?? "nobody" },
          { label: "Incident date", value: inc.incident_date || "not given" },
          { label: "Affected", value: inc.affected || "not given" },
          { label: "Opened", value: <span className="mono">{fmtTime(inc.created_at)}</span> },
        ]}
      />
      {inc.description && (
        <blockquote className="mb-6 pl-4 border-l-4 border-l-clay whitespace-pre-wrap max-w-[860px]">{inc.description}</blockquote>
      )}

      <Workspace id={id} onChange={refreshAll} />

      {actionError && <ErrorBox message={actionError} />}
      <IntakeResults results={intake} />

      <Section
        title="Evidence manifest"
        action={
          <Btn onClick={checkIntegrity} disabled={busy || !evidence.data?.length}>
            Re-check integrity
          </Btn>
        }
      >
        {integrity && (
          <p className="mb-3">
            {integrity.failed.length === 0 ? (
              <Badge kind="verified" pop>
                Verified
              </Badge>
            ) : (
              <Badge kind="failed" pop>
                Failed
              </Badge>
            )}{" "}
            {integrity.checked} file(s) re-hashed.{" "}
            {integrity.failed.length === 0
              ? "Every stored file still matches its recorded SHA-256."
              : `Mismatch or missing file: ${integrity.failed.join(", ")}.`}
          </p>
        )}
        {evidence.loading && !evidence.data && <Loading />}
        {evidence.error && <ErrorBox message={evidence.error} />}
        {evidence.data && evidence.data.length === 0 && <Empty>No accepted evidence yet.</Empty>}
        {manifest.data && (
          <p className="text-xs mb-2">
            Integrity is separate from trust and from the investigation verdict. {manifest.data.note}
          </p>
        )}
        {evidence.data && evidence.data.length > 0 && (
          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>File</th>
                  <th>SHA-256</th>
                  <th>Size</th>
                  <th>Received</th>
                  <th>Trust</th>
                  <th>Analysis</th>
                  <th>Integrity</th>
                </tr>
              </thead>
              <tbody>
                {evidence.data.map((e) => {
                  return (
                    <Row key={e.id} fresh={freshEvidence.has(e.id)}>
                      <td className="mono">{e.id}</td>
                      <td>{e.source_type}</td>
                      <td className="mono">{e.filename}</td>
                      <td className="mono" title={e.sha256}>
                        <span className="redact" tabIndex={0}>{short(e.sha256, 16)}</span>
                      </td>
                      <td>{fmtSize(e.size_bytes)}</td>
                      <td className="mono whitespace-nowrap">{fmtTime(e.received_at)}</td>
                      <td>
                        <Badge kind="unverified">Unverified</Badge>
                      </td>
                      <td>
                        {e.analysis_status === "failed" ? (
                          <Badge kind="failed">Failed</Badge>
                        ) : (
                          ANALYSIS_LABEL[e.analysis_status] ?? e.analysis_status
                        )}
                      </td>
                      <td>
                        {(() => {
                          const m = manifest.data?.items.find((x) => x.id === e.id);
                          if (!m) return "";
                          const k = m.integrity === "verified" ? "verified" : m.integrity === "pending" ? "unverified" : "failed";
                          return (
                            <span title={m.integrity_checked_at ? `Checked ${fmtTime(m.integrity_checked_at)}` : "Not checked yet"}>
                              <Badge kind={k}>{m.integrity_label}</Badge>
                            </span>
                          );
                        })()}
                      </td>
                    </Row>
                  );
                })}
              </tbody>
            </table>
          </TableWrap>
        )}
        <div className="card p-4 mt-3 flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[240px]">
            <label htmlFor="more-files">Add evidence</label>
            <input
              key={inputKey}
              id="more-files"
              type="file"
              multiple
              accept=".eml,.txt,.csv,.json"
              onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
            />
          </div>
          <Btn variant="primary" disabled={busy || files.length === 0} onClick={addEvidence}>
            Upload
          </Btn>
        </div>
        <p className="text-xs mt-2">
          A SHA-256 hash shows which bytes were stored. It does not prove the evidence was genuine before
          upload.
        </p>
      </Section>

      <AnalysisPanel
        incidentId={id}
        evidenceCount={evidence.data?.length ?? 0}
        pendingCount={pendingCount}
        onChanged={refreshAll}
      />

      {quarantine.data && quarantine.data.length > 0 && (
        <Section title="Quarantine">
          <p className="mb-3">These files were stored apart and are never analysed.</p>
          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th>File</th>
                  <th>Reason</th>
                  <th>SHA-256</th>
                  <th>Size</th>
                  <th>Received</th>
                </tr>
              </thead>
              <tbody>
                {quarantine.data.map((q, i) => (
                  <tr key={i}>
                    <td className="mono">{q.original_name}</td>
                    <td>
                      <Badge kind="attention">Quarantined</Badge> {q.reason}
                    </td>
                    <td className="mono" title={q.sha256}>
                      <span className="redact" tabIndex={0}>{short(q.sha256, 16)}</span>
                    </td>
                    <td>{fmtSize(q.size_bytes)}</td>
                    <td className="mono whitespace-nowrap">{fmtTime(q.received_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </Section>
      )}

      <StolenData incidentId={id} evidence={(evidence.data ?? []).map((e) => ({ id: e.id, filename: e.filename }))} onChange={refreshAll} />

      <Section
        title="Audit ledger"
        action={
          <Btn onClick={checkChain} disabled={busy}>
            Verify chain
          </Btn>
        }
      >
        {chain && (
          <p className="mb-3">
            {chain.valid ? (
              <Badge kind="verified" pop>
                Verified
              </Badge>
            ) : (
              <Badge kind="failed" pop>
                Failed
              </Badge>
            )}{" "}
            {chain.valid
              ? `Hash chain intact across ${chain.events} event(s).`
              : `Chain broken at event ${chain.first_broken_seq}: ${chain.reason}.`}
          </p>
        )}
        {audit.loading && !audit.data && <Loading />}
        {audit.error && <ErrorBox message={audit.error} />}
        {audit.data && (
          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Event</th>
                  <th>Hash</th>
                </tr>
              </thead>
              <tbody>
                {audit.data.map((a) => (
                  <Row key={a.seq} fresh={freshAudit.has(String(a.seq))}>
                    <td>{a.seq}</td>
                    <td className="mono whitespace-nowrap">{fmtTime(a.ts)}</td>
                    <td>{a.actor}</td>
                    <td>
                      <span className="font-medium">{a.event_type.replace(/_/g, " ")}</span>
                      <div className="mono break-all">{JSON.stringify(a.detail)}</div>
                    </td>
                    <td className="mono" title={a.hash}>
                      {short(a.hash ?? "", 12)}
                    </td>
                  </Row>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        <p className="text-xs mt-2">
          The hash chain makes edits detectable. It is not an independently protected immutable log.
        </p>
      </Section>
    </div>
  );
}
