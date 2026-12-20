import { useAuth } from "../auth";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ActionStatus, ReplayStep, ResponseAction, api } from "../api";
import { Btn, TabPanel, Tabs, motion } from "../motion";
import { Badge, BadgeKind, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad, CaseBand } from "../ui";

type Tab = "actions" | "checklist" | "sandbox" | "replay";
const TABS: { id: Tab; label: string }[] = [
  { id: "actions", label: "Actions" },
  { id: "checklist", label: "Checklist" },
  { id: "sandbox", label: "Sandbox state" },
  { id: "replay", label: "Replay" },
];

const STATUS: Record<ActionStatus, { label: string; kind: BadgeKind }> = {
  pending_approval: { label: "Awaiting approval", kind: "attention" },
  blocked: { label: "Blocked by policy", kind: "severe" },
  approved: { label: "Approved, not run", kind: "inferred" },
  rejected: { label: "Rejected", kind: "neutral" },
  executed: { label: "Run in sandbox, not verified", kind: "unverified" },
  verified: { label: "Verified", kind: "verified" },
  partly_verified: { label: "Partially verified", kind: "attention" },
  unverified: { label: "Unverified: ran, effect not shown", kind: "unverified" },
  verification_blocked: { label: "Verification blocked", kind: "attention" },
  verification_failed: { label: "Verification failed", kind: "failed" },
  rolled_back: { label: "Rolled back", kind: "neutral" },
};

const RISK: Record<string, BadgeKind> = { low: "neutral", medium: "attention", high: "severe" };
const RESULT: Record<string, BadgeKind> = { pass: "verified", fail: "failed", not_verifiable: "unverified", partial: "attention", blocked: "attention" };
const RESULT_LABEL: Record<string, string> = { pass: "Pass", fail: "Fail", not_verifiable: "Cannot show", partial: "Partly achieved", blocked: "Blocked" };

/* ---------------- Propose ---------------- */
function Propose({ id, onDone }: { id: string; onDone: () => void }) {
  const tpl = useLoad(() => api.templates(id), [id]);
  const [template, setTemplate] = useState("block_ip");
  const [target, setTarget] = useState("");
  const [why, setWhy] = useState("");
  const { user: me, authEnabled: signedIn } = useAuth();
  const [typedBy, setBy] = useState("analyst");
  const by = signedIn && me ? me.username : typedBy;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const t = tpl.data?.find((x) => x.id === template);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await api.propose(id, { template, target: target.trim(), rationale: why.trim(), proposed_by: by.trim() });
      setTarget("");
      setWhy("");
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card p-4 mb-5">
      <h3 className="font-serif text-lg mb-2">Propose an action</h3>
      <p className="mb-3 text-sm">
        Actions come from a fixed list and change the sandbox only. The policy gate decides whether an action may reach
        an approver; it never approves one.
      </p>
      {tpl.loading && !tpl.data && <Loading />}
      {t && (
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label htmlFor="tpl">Action</label>
            <select id="tpl" value={template} onChange={(e) => { setTemplate(e.target.value); setTarget(""); }}>
              {tpl.data!.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name} ({x.risk} risk)
                </option>
              ))}
            </select>
            <p className="text-xs mt-1">{t.effect} Reversal: {t.rollback}</p>
          </div>
          <div>
            <label htmlFor="tgt">{t.target_label}</label>
            <input id="tgt" list="targets" value={target} onChange={(e) => setTarget(e.target.value)} />
            <datalist id="targets">
              {t.targets.map((x) => (
                <option key={x} value={x} />
              ))}
            </datalist>
            <p className="text-xs mt-1">
              {t.targets.length} recorded in this incident. A target that is not recorded is blocked by the gate.
            </p>
          </div>
          <div className="md:col-span-2">
            <label htmlFor="why">Why this action (at least 10 characters)</label>
            <textarea id="why" rows={2} value={why} onChange={(e) => setWhy(e.target.value)} />
          </div>
          <div>
            <label htmlFor="by">Proposed by</label>
            <input id="by" value={by} readOnly={signedIn} onChange={(e) => setBy(e.target.value)} />
          </div>
        </div>
      )}
      {error && <ErrorBox message={error} />}
      <div className="mt-3">
        <Btn variant="primary" disabled={busy || !target.trim() || why.trim().length < 10 || !by.trim()} onClick={submit}>
          Submit to policy gate
        </Btn>
      </div>
    </div>
  );
}

/* ---------------- One action ---------------- */
function ActionCard({ id, a, onChanged }: { id: string; a: ResponseAction; onChanged: () => void }) {
  const { user, authEnabled } = useAuth();
  const [typedApprover, setApprover] = useState("");
  // With sign-in on, the server records the signed-in person, so the name is not typed.
  const approver = authEnabled && user ? user.username : typedApprover;
  const [note, setNote] = useState("");
  const [override, setOverride] = useState("");
  const [open, setOpen] = useState(false);
  const [proof, setProof] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const st = STATUS[a.status];

  async function go(step: string, body: Record<string, string> = {}) {
    setBusy(true);
    setError(null);
    try {
      await api.actionStep(id, a.id, step, body);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
      onChanged();
    }
  }

  async function showProof() {
    try {
      const p = await api.proof(id, a.id);
      setProof(JSON.stringify(p, null, 2));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const canDecide = a.status === "pending_approval" || (a.status === "blocked" && a.gate.override_allowed);
  const live = ["executed", "verified", "partly_verified", "verification_failed", "unverified", "verification_blocked"].includes(a.status);

  return (
    <motion.div
      className={`card p-4 ${a.status === "blocked" ? "border-l-4 border-l-clay" : ""}`}
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16 }}
    >
      <div className="flex flex-wrap items-center gap-2 mb-1">
        <span className="mono">{a.id}</span>
        <Badge kind={st.kind}>{st.label}</Badge>
        <Badge kind={RISK[a.risk]}>{a.risk} risk</Badge>
        <span className="font-medium">{a.template_name}</span>
        <span className="mono">{a.target}</span>
      </div>
      <p>{a.rationale}</p>
      <p className="text-xs mt-1">
        Proposed by {a.proposed_by}{a.requested_by && a.requested_by !== a.proposed_by ? ` for ${a.requested_by}` : ""} at {fmtTime(a.proposed_at)} · reasoning version {a.reasoning_version ?? "none"}
      </p>

      <dl className="grid gap-x-6 gap-y-1 text-sm mt-2 md:grid-cols-[150px_1fr]">
        <dt className="font-medium">Related findings</dt>
        <dd>
          {a.details.related_findings.length
            ? a.details.related_findings.map((f) => `${f.id} ${f.title}`).join("; ")
            : "None name this target."}
        </dd>
        <dt className="font-medium">Evidence</dt>
        <dd className="mono">{a.details.evidence_ids.join(", ") || "none"}</dd>
        <dt className="font-medium">Expected outcome</dt>
        <dd>{a.details.expected_outcome}</dd>
        <dt className="font-medium">Scope</dt>
        <dd>{a.details.scope}</dd>
        <dt className="font-medium">Undo</dt>
        <dd>{a.details.rollback}</dd>
        <dt className="font-medium">Approval</dt>
        <dd>{a.details.approval_requirement}</dd>
      </dl>

      <button className="text-sm mt-2 underline" onClick={() => setOpen(!open)} aria-expanded={open}>
        {open ? "Hide" : "Show"} policy gate ({a.gate.rules.length} rules)
      </button>
      {open && (
        <ul className="mt-2 space-y-1">
          {a.gate.rules.map((r) => (
            <li key={r.rule} className="text-sm">
              <Badge kind={RESULT[r.result]}>{r.result === "pass" ? "Pass" : "Fail"}</Badge>{" "}
              <span className="mono text-xs">{r.rule}</span> {r.text} <span className="text-xs">{r.note}</span>
            </li>
          ))}
        </ul>
      )}

      {a.status === "blocked" && (
        <p className="mt-2">
          {a.gate.summary}{" "}
          {a.gate.override_allowed
            ? "An approver may override with a written reason. The override is recorded."
            : "This block cannot be overridden."}
        </p>
      )}

      {canDecide && (
        <div className="mt-3 grid gap-2 md:grid-cols-2">
          <div>
            <label htmlFor={`ap-${a.id}`}>Approver (not {a.requested_by && a.requested_by !== a.proposed_by ? `${a.proposed_by} or ${a.requested_by}` : a.proposed_by})</label>
            <input id={`ap-${a.id}`} value={approver} readOnly={authEnabled} onChange={(e) => setApprover(e.target.value)} />
            {authEnabled && <p className="text-xs">You approve as yourself. Needs the approver role.</p>}
          </div>
          <div>
            <label htmlFor={`nt-${a.id}`}>Note</label>
            <input id={`nt-${a.id}`} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          {a.status === "blocked" && (
            <div className="md:col-span-2">
              <label htmlFor={`ov-${a.id}`}>Override reason (at least 20 characters)</label>
              <textarea id={`ov-${a.id}`} rows={2} value={override} onChange={(e) => setOverride(e.target.value)} />
            </div>
          )}
          <div className="flex gap-2 md:col-span-2">
            <Btn
              variant="primary"
              disabled={busy || !approver.trim() || (a.status === "blocked" && override.trim().length < 20)}
              onClick={() => go("approve", { approver: approver.trim(), note, override_reason: override })}
            >
              {a.status === "blocked" ? "Approve with override" : "Approve"}
            </Btn>
            <Btn disabled={busy || !approver.trim()} onClick={() => go("reject", { approver: approver.trim(), note })}>
              Reject
            </Btn>
          </div>
        </div>
      )}
      {a.status === "blocked" && !a.gate.override_allowed && (
        <div className="mt-3">
          <Btn disabled={busy || !approver.trim()} onClick={() => go("reject", { approver: approver.trim() || "reviewer", note: "Dismissed" })}>
            Dismiss
          </Btn>
        </div>
      )}

      {a.approval && (
        <p className="text-sm mt-2">
          {a.approval.rejected ? "Rejected" : "Approved"} by <span className="font-medium">{a.approval.approver}</span> at{" "}
          {fmtTime(a.approval.at)}. {a.approval.note}
          {a.approval.override_reason && (
            <>
              {" "}
              Override of {a.approval.overridden_rules.join(", ")}: “{a.approval.override_reason}”
            </>
          )}
        </p>
      )}

      {a.status === "approved" && (
        <div className="mt-3">
          <Btn variant="primary" disabled={busy} onClick={() => go("execute")}>
            Run in sandbox
          </Btn>
        </div>
      )}
      {a.execution && <p className="text-sm mt-2">Ran at {fmtTime(a.execution.at)}. {a.execution.note}</p>}

      {live && (
        <div className="mt-3 flex flex-wrap gap-2">
          <Btn variant="primary" disabled={busy} onClick={() => go("verify")}>
            {a.verification ? "Verify again" : "Verify outcome"}
          </Btn>
          <Btn
            disabled={busy}
            onClick={() => go("rollback", { actor: approver.trim() || "manager", reason: note || "Rolled back from the workspace" })}
          >
            Roll back
          </Btn>
          <Btn onClick={showProof}>Proof of response</Btn>
        </div>
      )}

      {a.verification && (
        <div className="mt-3 border-t border-line pt-3">
          <div className="flex items-center gap-2 mb-1">
            <Badge kind={a.status === "verified" ? "verified" : a.status === "verification_failed" ? "failed" : "attention"}>
              {a.verification.outcome}
            </Badge>
            <span className="text-xs">{fmtTime(a.verification.at)}</span>
          </div>
          <ul className="space-y-1">
            {a.verification.checks.map((c) => (
              <li key={c.check} className="text-sm">
                <Badge kind={RESULT[c.result]}>{RESULT_LABEL[c.result]}</Badge>{" "}
                <span className="font-medium">{c.check}.</span> {c.detail}
              </li>
            ))}
          </ul>
          <p className="text-xs mt-1">{a.verification.limits}</p>
        </div>
      )}
      {a.rollback && <p className="text-sm mt-2">Rolled back by {a.rollback.by}: {a.rollback.reason}</p>}
      {error && <ErrorBox message={error} />}
      {proof && (
        <pre className="mono text-xs mt-3 p-3 bg-mist overflow-auto max-h-80" aria-label="Proof of response">
          {proof}
        </pre>
      )}
    </motion.div>
  );
}

/* ---------------- Replay ---------------- */
function ChecklistTab({ id, version }: { id: string; version: string }) {
  const c = useLoad(() => api.checklist(id), [id, version]);
  if (c.loading && !c.data) return <Loading />;
  if (c.error) return <ErrorBox message={c.error} />;
  const d = c.data!;
  return (
    <>
      <p className="mb-3">{d.summary}</p>
      <TableWrap>
        <table>
          <thead>
            <tr><th>#</th><th>Step</th><th>Who</th><th>Status</th><th>Why</th></tr>
          </thead>
          <tbody>
            {d.items.map((i) => (
              <tr key={i.id}>
                <td className="mono whitespace-nowrap">{i.id}</td>
                <td className="font-medium">{i.step}</td>
                <td>{i.kind === "automated" ? "VERITRACE (sandbox)" : "Responder"}</td>
                <td>{i.status}</td>
                <td>{i.why}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      <h3 className="font-serif text-lg mt-5 mb-2">What this prototype never does</h3>
      <ul className="list-disc ml-5 text-sm space-y-1">
        {d.safety.map((s) => (
          <li key={s}>{s}</li>
        ))}
      </ul>
    </>
  );
}

function Replay({ id }: { id: string }) {
  const rp = useLoad(() => api.replay(id), [id]);
  if (rp.loading && !rp.data) return <Loading />;
  if (rp.error) return <ErrorBox message={rp.error} />;
  const steps = rp.data!.steps;
  const decisions = steps.filter((s) => s.decision);
  return (
    <>
      <p className="mb-3">
        What was known at each response decision, rebuilt from the audit ledger and the reasoning versions stored at the
        time. {rp.data!.note}
      </p>
      {decisions.length === 0 ? (
        <Empty>No response decisions yet. Propose an action to start the record.</Empty>
      ) : (
        <div className="space-y-3 mb-6">
          {decisions.map((s: ReplayStep) => (
            <div key={s.seq} className="card p-4">
              <div className="flex flex-wrap items-center gap-2 mb-1">
                <span className="mono text-xs">#{s.seq}</span>
                <span className="font-medium">{s.event.replace(/_/g, " ")}</span>
                {typeof s.detail.action_id === "string" && <span className="mono text-xs">{s.detail.action_id}</span>}
                <span className="mono text-xs">{fmtTime(s.ts)} · {s.actor}</span>
              </div>
              <p className="text-sm">
                Known then: {s.known_then?.evidence_items} evidence item(s), {s.known_then?.analysis_runs} analysis
                run(s)
                {s.known_then?.reasoning
                  ? `, reasoning v${s.known_then.reasoning.version} (${Object.entries(s.known_then.reasoning.hypotheses)
                      .map(([k, v]) => `${k} ${v}`)
                      .join("; ")}; ${s.known_then.reasoning.blocking_challenges} blocking challenge(s))`
                  : ", no reasoning run yet"}
                .
              </p>
              {s.hindsight && (
                <p className="text-sm mt-1 border-l-2 border-clay pl-2">
                  Since then: {s.hindsight.newer_versions} newer reasoning version(s).{" "}
                  {Object.keys(s.hindsight.hypotheses_changed).length
                    ? Object.entries(s.hindsight.hypotheses_changed)
                        .map(([k, [a, b]]) => `${k} moved from ${a} to ${b}`)
                        .join("; ") + "."
                    : "No hypothesis label changed."}
                </p>
              )}
            </div>
          ))}
        </div>
      )}
      <h3 className="font-serif text-lg mb-2">Full ledger</h3>
      <TableWrap>
        <table>
          <thead>
            <tr><th>#</th><th>Time</th><th>Actor</th><th>Event</th><th>Hash</th></tr>
          </thead>
          <tbody>
            {steps.map((s) => (
              <tr key={s.seq} className={s.decision ? "bg-mist" : ""}>
                <td className="mono">{s.seq}</td>
                <td className="mono text-xs">{fmtTime(s.ts)}</td>
                <td>{s.actor}</td>
                <td>{s.event.replace(/_/g, " ")}</td>
                <td className="mono text-xs">{s.hash}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
    </>
  );
}

/* ---------------- Page ---------------- */
export default function ResponsePage() {
  const { id = "" } = useParams();
  const [tab, setTab] = useState<Tab>("actions");
  const actions = useLoad(() => api.actions(id), [id]);
  const sandbox = useLoad(() => api.sandbox(id), [id]);
  const refresh = () => {
    actions.reload();
    sandbox.reload();
  };

  return (
    <div>
      <CaseBand
        crumbs={<><Link to="/">Command Centre</Link> / <Link to={`/incidents/${id}`}>{id}</Link> / Response</>}
        tag={id}
        title="Response"
        actions={<Link to={`/incidents/${id}/investigation`} className="btn btn-secondary no-underline">See the investigation</Link>}
        facts={[{ label: "Sandbox only", value: "Every action changes a simulated environment and nothing else." },
                { label: "Verified, not assumed", value: "Running an action is not proof it worked, so each one is checked against the recorded evidence." }]}
      />
      <Tabs tabs={TABS} active={tab} onChange={setTab} group="response" />
      <TabPanel id={tab}>
        {tab === "actions" && (
          <Section title="Actions">
            <Propose id={id} onDone={refresh} />
            {actions.error && <ErrorBox message={actions.error} />}
            {actions.data && actions.data.length === 0 && <Empty>No actions proposed yet.</Empty>}
            <div className="space-y-3">
              {[...(actions.data ?? [])].reverse().map((a) => (
                <ActionCard key={a.id} id={id} a={a} onChanged={refresh} />
              ))}
            </div>
          </Section>
        )}
        {tab === "checklist" && (
          <Section title="Response checklist">
            <ChecklistTab id={id} version={(actions.data ?? []).map((a) => a.status).join()} />
          </Section>
        )}
        {tab === "sandbox" && (
          <Section title="Sandbox state">
            <p className="mb-3">The simulated environment. Nothing here exists outside VERITRACE.</p>
            {sandbox.data && sandbox.data.length === 0 ? (
              <Empty>The sandbox is empty. No action has been run.</Empty>
            ) : (
              <TableWrap>
                <table>
                  <thead>
                    <tr><th>Action</th><th>Kind</th><th>Value</th><th>Applied</th><th>State</th></tr>
                  </thead>
                  <tbody>
                    {(sandbox.data ?? []).map((e, i) => (
                      <tr key={i}>
                        <td className="mono">{e.action_id}</td>
                        <td>{e.kind.replace(/_/g, " ")}</td>
                        <td className="mono">{e.value}</td>
                        <td className="mono text-xs">{fmtTime(e.applied_at)}</td>
                        <td>{e.removed_at ? `Removed ${fmtTime(e.removed_at)}` : "Active"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            )}
          </Section>
        )}
        {tab === "replay" && (
          <Section title="Replay of decisions">
            <Replay id={id} />
          </Section>
        )}
      </TabPanel>
    </div>
  );
}
