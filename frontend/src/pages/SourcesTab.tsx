import { api, Service } from "../api";
import { Row } from "../motion";
import { Badge, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad } from "../ui";
import { RefChip } from "./RefChip";

/** Where this service's plan and failure handling came from: the knowledge-base sections retrieved for them. */
export default function SourcesTab({ s }: { s: Service }) {
  const g = useLoad(() => api.grounding(s.id), [s.id, s.events.length]);
  if (g.loading) return <Loading />;
  if (g.error || !g.data) return <ErrorBox message={g.error || "Unavailable"} />;
  const { plan, failure_advice, unavailable } = g.data;
  return (
    <>
      {unavailable.length > 0 && <div className="card p-3 mb-4 border-l-4 border-l-clay text-sm">Retrieval was not available for part of this service: {unavailable.join("; ")}. The workflow ran without it.</div>}
      <Section title="Procedures this case follows">
        {plan ? (
          <>
            <div className="flex flex-wrap gap-2 mb-2">{plan.sources.map((r) => <span key={r.ref} className="inline-flex items-center gap-1.5"><RefChip r={r.ref} /><span className="text-sm">{r.section}</span></span>)}</div>
            <p className="text-xs text-on-var">{plan.note} Retrieved {fmtTime(plan.ts)}.</p>
          </>
        ) : <Empty>No grounding was recorded for this service (it was created before the knowledge base existed).</Empty>}
      </Section>
      {plan && (
        <Section title="Each step and its sources">
          <TableWrap>
            <table>
              <thead><tr><th>Step</th><th>Template</th><th>Procedure guidance</th></tr></thead>
              <tbody>
                {plan.tasks.map((t) => (
                  <Row key={t.id}>
                    <td><b className="mono">{t.id}</b> {t.name}</td>
                    <td>{t.template && <RefChip r={t.template} />}</td>
                    <td><div className="flex flex-col gap-1">{t.guidance.map((r) => <span key={r.ref} className="flex items-center gap-2"><RefChip r={r.ref} /><span className="text-xs">{r.section}</span></span>)}
                      {t.guidance.length === 0 && <span className="text-xs text-on-var">no close match</span>}</div></td>
                  </Row>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </Section>
      )}
      <Section title={`Failure-handling suggestions (${failure_advice.length})`}>
        {failure_advice.length === 0 ? <Empty>No step failed, so no suggestion was needed.</Empty> : (
          <div className="flex flex-col gap-3">
            {failure_advice.map((a, i) => (
              <div key={i} className="card p-4 border-l-4 border-l-clay">
                <div className="flex flex-wrap items-center gap-2 mb-1"><Badge kind="attention">{a.task_id}</Badge><b>{a.task_name}</b><span className="text-xs text-on-var ml-auto">{fmtTime(a.ts)}</span></div>
                <p className="text-sm m-0">{a.suggestion}</p>
                <div className="flex flex-wrap gap-1 mt-2">{a.sources.map((r) => <RefChip key={r.ref} r={r.ref} />)}</div>
              </div>
            ))}
            <p className="text-xs text-on-var">Suggestions are drawn from the failure playbook and logs of earlier cases. The retries and fallbacks themselves are fixed rules; a suggestion never changes what runs.</p>
          </div>
        )}
      </Section>
    </>
  );
}
