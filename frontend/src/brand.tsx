/** Brand mark, Material Symbols icons and the two illustrations. Palette: Patchwork dark (docs/ui-system.md). */
import { CSSProperties } from "react";

/** Rounded mint tile with a trace running through it and one amber node. */
export function Mark({ size = 28 }: { size?: number; onDark?: boolean }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" role="img" aria-label="VERITRACE">
      <rect width="32" height="32" rx="9" fill="#8BD6B6" />
      <path d="M8 10 L14 23 L19 13 L24 20" fill="none" stroke="#003828" strokeWidth="2.6" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx="24" cy="20" r="3.2" fill="#D97706" stroke="#8BD6B6" strokeWidth="1.5" />
    </svg>
  );
}

/** App icon names map to Material Symbols (the icon set used by the Stitch design). */
const MS: Record<string, string> = {
  dashboard: "dashboard", services: "inventory_2", lab: "science", evaluation: "monitoring", plus: "add_circle", admin: "verified_user",
  out: "logout", menu: "menu", close: "close", search: "search", arrow: "arrow_forward", up: "arrow_upward", shield: "shield_lock",
  desk: "support_agent", inbox: "inbox", portal: "contacts", day: "schedule", tour: "tour", economics: "payments", waiver: "rule",
  check: "check_circle", warn: "warning", bolt: "bolt", doc: "description", clock: "timer", radar: "radar", book: "menu_book",
};

export function Icon({ name, size = 18, fill = false }: { name: string; size?: number; fill?: boolean }) {
  const style: CSSProperties = { fontSize: size, fontVariationSettings: `'FILL' ${fill ? 1 : 0}, 'wght' 400, 'opsz' 24` };
  return <span className="material-symbols-outlined ms shrink-0" style={style} aria-hidden="true">{MS[name] ?? name}</span>;
}

/** Evidence-ledger picture for the sign-in panel: linked records, one marked as disputed. */
export function LedgerArt() {
  const rec = (x: number, y: number, id: string, hash: string, flag = false, d = 0) => (
    <g key={id} className="vt-rise" style={{ ["--d" as string]: `${d}ms` }}>
      <rect x={x} y={y} width="196" height="60" rx="12" fill="#1F201E" stroke={flag ? "#D97706" : "#3F4944"} strokeWidth="1.4" strokeDasharray={flag ? "5 4" : undefined} />
      <rect x={x + 1} y={y + 12} width="3.5" height="36" rx="2" fill={flag ? "#D97706" : "#8BD6B6"} />
      <text x={x + 18} y={y + 24} fontFamily="Fira Code, monospace" fontSize="12" fontWeight="500" fill={flag ? "#FFB77D" : "#8BD6B6"}>{id}</text>
      <text x={x + 18} y={y + 44} fontFamily="Fira Code, monospace" fontSize="10.5" fill="#BEC9C2">sha256 {hash}</text>
      <rect x={x + 120} y={y + 11} width="66" height="19" rx="9.5" fill={flag ? "#33260F" : "rgba(139,214,182,.12)"} />
      <text x={x + 153} y={y + 24} fontFamily="Work Sans, sans-serif" fontSize="9.5" fontWeight="600" textAnchor="middle" fill={flag ? "#FFB77D" : "#8BD6B6"}>{flag ? "Disputed" : "Observed"}</text>
    </g>
  );
  return (
    <svg viewBox="0 0 260 340" className="w-full max-w-[300px] float-slow" role="img" aria-label="Three evidence records, each linked to the one before by its hash. One is marked disputed.">
      {rec(6, 8, "EV-001", "9f3a…c1", false, 150)}
      <g className="vt-fade" style={{ ["--d" as string]: "450ms" }}><path d="M104 68v28" stroke="#8BD6B6" strokeWidth="2" strokeLinecap="round" /><circle cx="104" cy="96" r="4.5" fill="#8BD6B6" /></g>
      {rec(34, 104, "EV-002", "41be…07", false, 600)}
      <g className="vt-fade" style={{ ["--d" as string]: "900ms" }}><path d="M132 164v28" stroke="#8BD6B6" strokeWidth="2" strokeLinecap="round" /><circle cx="132" cy="192" r="4.5" fill="#8BD6B6" /></g>
      {rec(58, 200, "EV-003", "e7d0…5a", true, 1050)}
      <path d="M156 260v24" stroke="#D97706" strokeWidth="2" strokeDasharray="3 4" />
      <text x="130" y="308" fontFamily="Work Sans, sans-serif" fontSize="12" textAnchor="middle" fill="#E4E2DF">Each record carries the hash of the last.</text>
      <text x="130" y="326" fontFamily="Work Sans, sans-serif" fontSize="12" textAnchor="middle" fill="#BEC9C2">Change one and the chain shows it.</text>
    </svg>
  );
}

/** Case-board picture for page heroes: three records staircase down, a trace runs to one marked node. Draws once. */
export function HeroArt() {
  const card = (x: number, y: number, id: string, d: number, flag = false) => (
    <g key={id} className="vt-rise" style={{ ["--d" as string]: `${d}ms` }}>
      <rect x={x} y={y} width="112" height="44" rx="11" fill="#1B1C1A" stroke={flag ? "#D97706" : "#3F4944"} strokeWidth="1.3" strokeDasharray={flag ? "5 4" : undefined} />
      <rect x={x + 1} y={y + 10} width="3.5" height="24" rx="2" fill={flag ? "#D97706" : "#8BD6B6"} />
      <text x={x + 16} y={y + 19} fontFamily="Fira Code, monospace" fontSize="11" fontWeight="500" fill={flag ? "#FFB77D" : "#8BD6B6"}>{id}</text>
      <rect x={x + 16} y={y + 27} width={flag ? 52 : 70} height="4" rx="2" fill="#3F4944" />
      <rect x={x + 16 + (flag ? 58 : 76)} y={y + 27} width="8" height="4" rx="2" fill={flag ? "#D97706" : "#5E9482"} />
    </g>
  );
  const nodes: [number, number][] = [[206, 22], [240, 58], [270, 36], [302, 86]];
  return (
    <svg viewBox="0 0 330 170" className="hero-art float-slow" role="img" aria-label="Three evidence records linked to a trace that ends at one marked node.">
      {card(0, 6, "EV-001", 150)}
      {card(52, 60, "EV-002", 300)}
      {card(104, 114, "EV-003", 450, true)}
      <path d="M112 28 H206" stroke="#5E9482" strokeWidth="1.6" strokeDasharray="3 4" fill="none" className="vt-fade" style={{ ["--d" as string]: "500ms" }} />
      <path d="M206 22 L240 58 L270 36 L302 86 L258 120" pathLength={1} className="vt-draw" style={{ ["--d" as string]: "600ms" }}
        fill="none" stroke="#8BD6B6" strokeWidth="2.4" strokeLinejoin="round" strokeLinecap="round" />
      {nodes.map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r="5.5" fill="#131412" stroke="#8BD6B6" strokeWidth="2" className="vt-fade" style={{ ["--d" as string]: `${700 + i * 120}ms` }} />
      ))}
      <circle cx="258" cy="120" r="7" fill="#D97706" stroke="#131412" strokeWidth="2" className="vt-fade" style={{ ["--d" as string]: "1200ms" }} />
      <text x="326" y="156" fontFamily="Fira Code, monospace" fontSize="10" fill="#BEC9C2" textAnchor="end" className="vt-fade" style={{ ["--d" as string]: "1300ms" }}>3 records, 1 disputed</text>
    </svg>
  );
}
