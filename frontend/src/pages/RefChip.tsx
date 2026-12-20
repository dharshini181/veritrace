import { Link } from "react-router-dom";

/** A source reference. Clicking it opens the document at that section. */
export function RefChip({ r, onOpen }: { r: string; onOpen?: (ref: string) => void }) {
  const cls = "inline-flex items-center whitespace-nowrap rounded-md border border-line bg-s3 px-1.5 py-0.5 font-mono text-[11px] text-pri hover:border-pri no-underline";
  if (onOpen) return <button type="button" className={cls} onClick={() => onOpen(r)} title="Open this source">{r}</button>;
  return <Link className={cls} to={`/knowledge?ref=${encodeURIComponent(r)}`} title="Open this source in the knowledge base">{r}</Link>;
}
