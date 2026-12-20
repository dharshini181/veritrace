import { AnimatePresence, motion } from "framer-motion";
import { Suspense, lazy, useEffect, useState } from "react";
import { Link, Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";
import CommandCentre from "./pages/CommandCentre";
const IncidentIntake = lazy(() => import("./pages/IncidentIntake"));
const IncidentDetail = lazy(() => import("./pages/IncidentDetail"));
const Investigation = lazy(() => import("./pages/Investigation"));
const Services = lazy(() => import("./pages/Services"));
const ServiceDetail = lazy(() => import("./pages/ServiceDetail"));
const Lab = lazy(() => import("./pages/Lab"));
const Evaluation = lazy(() => import("./pages/Evaluation"));
const Admin = lazy(() => import("./pages/Admin"));
const Economics = lazy(() => import("./pages/Economics"));
const Knowledge = lazy(() => import("./pages/Knowledge"));
const Inbox = lazy(() => import("./pages/Inbox"));
const PublicPage = lazy(() => import("./pages/PublicPage"));
const Approve = lazy(() => import("./pages/Approve"));
const Tour = lazy(() => import("./pages/Tour"));
const Waivers = lazy(() => import("./pages/Waivers"));
const FirmDay = lazy(() => import("./pages/FirmDay"));
const Weekly = lazy(() => import("./pages/Weekly"));
const FirmDesk = lazy(() => import("./pages/FirmDesk"));
const PortalList = lazy(() => import("./pages/Portal").then((m) => ({ default: m.PortalList })));
const PortalCaseView = lazy(() => import("./pages/Portal").then((m) => ({ default: m.PortalCaseView })));
import Login from "./pages/Login";
import { api } from "./api";
import { can, useAuth } from "./auth";
const ResponsePage = lazy(() => import("./pages/Response"));
import { Icon, Mark } from "./brand";
import { MotionRoot, PageTransition } from "./motion";
import { Palette, PaletteItem } from "./palette";
import { ScrollFlow } from "./flow";
import ClickSpark from "./ui-kit/reactbits/ClickSpark";
import { Avatar, PillBadge } from "./ui-kit/untitled";

function NoAccess() {
  return (
    <div className="card p-6 max-w-[520px] vt-rise border-l-4 border-l-clay no-reveal">
      <div className="font-mono text-xs">403</div>
      <h1 className="mb-1">Administrators only</h1>
      <p className="mb-4">Your role does not include this page. The server also refuses these requests, so hiding the link is not the only protection.</p>
      <Link to="/" className="btn btn-primary no-underline">Back to the Command Centre</Link>
    </div>
  );
}

const GROUPS: { label: string; items: { to: string; label: string; icon: string; end?: boolean }[] }[] = [
  { label: "Work", items: [
    { to: "/", label: "Command Centre", icon: "dashboard", end: true },
    { to: "/desk", label: "Firm desk", icon: "desk" },
    { to: "/approve", label: "Approve", icon: "admin" },
    { to: "/waivers", label: "Waived evidence", icon: "waiver" },
    { to: "/inbox", label: "Requests", icon: "inbox" },
    { to: "/services", label: "Services", icon: "services" },
    { to: "/knowledge", label: "Knowledge base", icon: "book" },
    { to: "/portal", label: "Client portal", icon: "portal" },
    { to: "/intake", label: "New incident", icon: "plus" },
  ] },
  { label: "Prove it", items: [
    { to: "/lab", label: "Simulation Lab", icon: "lab" },
    { to: "/evaluation", label: "Evaluation", icon: "evaluation" },
    { to: "/day", label: "Firm in a day", icon: "day" },
    { to: "/tour", label: "Reviewer tour", icon: "tour" },
    { to: "/economics", label: "Economics", icon: "economics" },
  ] },
];

const CLIENT_GROUPS: typeof GROUPS = [{ label: "Your cases", items: [{ to: "/portal", label: "My cases", icon: "portal" }, { to: "/weekly", label: "Weekly report", icon: "evaluation" }] }];
const ROLE_NAME = { client: "Customer", viewer: "Viewer", analyst: "Analyst", approver: "Approver", admin: "Administrator" } as const;

/** How many cases are waiting for a person, refreshed every 20 seconds, so the side bar can show it. */
function useCounts(on: boolean) {
  const [c, setC] = useState({ desk: 0, approve: 0, inbox: 0 });
  useEffect(() => {
    if (!on) return;
    let live = true;
    const tick = () => Promise.all([api.escalations(), api.inbox().catch(() => [])]).then(([e, q]) => {
      if (live) setC({ desk: e.length, approve: e.reduce((n, x) => n + x.pending_actions.length, 0), inbox: q.filter((r) => r.status === "received").length });
    }).catch(() => undefined);
    tick();
    const t = window.setInterval(tick, 20000);
    return () => { live = false; window.clearInterval(t); };
  }, [on]);
  return c;
}

export default function App() {
  const location = useLocation();
  const { user, loading, authEnabled, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [jump, setJump] = useState(false);
  useEffect(() => setOpen(false), [location.pathname]);
  const isClientEarly = user?.role === "client";
  const counts = useCounts(!!user && !isClientEarly);
  // The customer's public request page and status page need no sign-in. They are links, not part of the staff app.
  if (/^\/(intake|status)\/./.test(location.pathname)) return <Suspense fallback={<p className="p-8">Loading.</p>}><PublicPage /></Suspense>;
  if (loading) return <p className="p-8">Loading.</p>;
  if (!user) return <Login />;
  const isClient = user.role === "client";
  const groups = isClient ? CLIENT_GROUPS : can(user, "admin") && authEnabled
    ? [...GROUPS, { label: "Manage", items: [{ to: "/admin", label: "Administration", icon: "admin" }] }]
    : GROUPS;
  const initial = (user.display || user.username).trim().charAt(0).toUpperCase();

  const items: PaletteItem[] = [
    ...groups.flatMap((g) => g.items.map((n) => ({ label: n.label, group: g.label, icon: n.icon, to: n.to }))),
    ...(authEnabled ? [{ label: "Sign out", group: "Account", icon: "out", run: () => void logout() }] : []),
  ];
  const nav = (
    <nav aria-label="Main" className="spine flex flex-col gap-6 py-2">
      {groups.map((g, gi) => (
        <div key={g.label} className="nav-group" style={{ ["--d" as string]: `${120 + gi * 90}ms` }}>
          <div className="drawer-tag"><span>{g.label}</span><i>{g.items.length}</i></div>
          {g.items.map((n) => {
            const pip = n.to === "/desk" ? counts.desk : n.to === "/approve" ? counts.approve : n.to === "/inbox" ? counts.inbox : 0;
            return (
              <NavLink key={n.to} to={n.to} end={n.end} className={({ isActive }) => `tab ${isActive ? "tab-on" : ""}`}>
                {({ isActive }) => (
                  <>
                    {isActive && <motion.span layoutId="nav-ind" className="nav-ind" aria-hidden="true" transition={{ type: "spring", stiffness: 500, damping: 38 }} />}
                    <Icon name={n.icon} />
                    <span className="flex-1">{n.label}</span>
                    {pip > 0 && <span className="pip" title={`${pip} waiting for a person`}>{pip}</span>}
                  </>
                )}
              </NavLink>
            );
          })}
        </div>
      ))}
    </nav>
  );

  const here = [...groups.flatMap((g) => g.items.map((n) => ({ ...n, group: g.label })))].filter((n) => (n.end ? location.pathname === n.to : location.pathname.startsWith(n.to)))
    .sort((x, y) => y.to.length - x.to.length)[0];
  const crumb = here?.label ?? (location.pathname.startsWith("/incidents") ? "Incident" : location.pathname.startsWith("/services/") ? "Service" : "Page");
  const crumbGroup = here?.group ?? (location.pathname.startsWith("/incidents") ? "Work" : "Work");

  return (
    <MotionRoot>
      <ClickSpark sparkColor="#8BD6B6" sparkSize={9} sparkRadius={22} sparkCount={9} duration={520} sparkWidth={2} className="!h-auto min-h-full">
      <div className="ambient" aria-hidden="true" />
      <div className="flex min-h-full flex-col md:flex-row">
        <header className="md:hidden sticky top-0 z-40 bg-s2/90 backdrop-blur-md border-b border-line flex items-center justify-between px-4 py-3">
          <div className="flex items-center gap-2.5"><Mark size={28} /><span className="font-display font-bold text-lg tracking-tight">VERITRACE</span></div>
          <button type="button" className="btn btn-secondary !py-1.5" aria-expanded={open} aria-controls="side" onClick={() => setOpen((o) => !o)}>
            <Icon name={open ? "close" : "menu"} />Menu
          </button>
        </header>
        <aside id="side" className={`${open ? "flex" : "hidden"} md:flex md:w-[252px] w-full shrink-0 text-on flex-col spine-bar md:sticky md:top-0 md:h-screen md:overflow-y-auto`}>
          <div className="hidden md:flex items-center gap-3 px-5 pt-6 pb-5">
            <Mark size={36} />
            <div>
              <div className="font-display font-bold text-[19px] leading-none tracking-tight">VERITRACE</div>
              <div className="text-[11.5px] mt-1.5 text-on-var leading-snug">AI-run security firm.<br />Every claim verified.</div>
            </div>
          </div>
          <div className="px-4 pb-4">
            <button type="button" className="w-full flex items-center justify-between gap-2 rounded-xl bg-s0 border border-line px-3 py-2 text-on-var hover:border-pri hover:text-on transition-colors" onClick={() => setJump(true)} aria-keyshortcuts="Control+K">
              <span className="flex items-center gap-2"><Icon name="search" size={18} />Jump to</span>
              <span className="kbd-row" aria-hidden="true"><kbd>Ctrl</kbd><kbd>K</kbd></span>
            </button>
          </div>
          {nav}
          <div className="mt-auto px-4 py-4">
            <div className="rounded-2xl bg-s3 border border-line p-3">
              <div className="flex items-center gap-3">
                <Avatar name={initial} size={40} />
                <div className="min-w-0">
                  <div className="font-semibold truncate">{user.display}</div>
                  <div className="text-xs truncate text-on-var">{authEnabled ? `${ROLE_NAME[user.role]} · ${user.org}` : "Sign-in is off (local use only)"}</div>
                </div>
              </div>
              {authEnabled && (
                <button type="button" className="btn btn-secondary w-full mt-3 !py-1.5" onClick={() => void logout()}>
                  <Icon name="out" size={16} />Sign out
                </button>
              )}
            </div>
            <p className="text-[11px] mt-3 text-outline leading-snug">Prototype. All demo data is synthetic. No real systems are touched.</p>
          </div>
        </aside>
        <main className="relative flex-1 min-w-0 p-4 md:p-8 md:pt-7 md:pr-12 max-w-[1280px]">
          <span key={location.pathname} className="route-bar" aria-hidden="true" />
          <div className="topbar hidden md:flex">
            <nav aria-label="Breadcrumb" className="crumb"><span>{crumbGroup}</span><Icon name="chevron_right" size={16} /><b>{crumb}</b></nav>
            <div className="flex items-center gap-2">
              {authEnabled && <PillBadge color="brand" dot>{ROLE_NAME[user.role]}</PillBadge>}
              <button type="button" className="btn btn-secondary !py-1.5 !px-3" onClick={() => setJump(true)}><Icon name="search" size={16} />Search<span className="kbd-row" aria-hidden="true"><kbd>Ctrl</kbd><kbd>K</kbd></span></button>
              <Link to="/intake" className="btn btn-primary !py-1.5 !px-3 no-underline"><Icon name="plus" size={16} />New incident</Link>
            </div>
          </div>
          <AnimatePresence mode="wait" initial={false}>
            <PageTransition id={location.pathname}>
              <Suspense fallback={<div className="p-6 text-sm" role="status">Loading</div>}>
              {isClient ? (
                <Routes location={location}>
                  <Route path="/portal" element={<PortalList />} />
                  <Route path="/portal/:id" element={<PortalCaseView />} />
                  <Route path="/weekly" element={<Weekly portal />} />
                  <Route path="*" element={<Navigate to="/portal" replace />} />
                </Routes>
              ) : (
              <Routes location={location}>
                <Route path="/portal" element={<PortalList />} />
                <Route path="/portal/:id" element={<PortalCaseView />} />
                <Route path="/desk" element={<FirmDesk />} />
                <Route path="/day" element={<FirmDay />} />
                <Route path="/waivers" element={<Waivers />} />
                <Route path="/approve" element={<Approve />} />
                <Route path="/tour" element={<Tour />} />
                <Route path="/weekly/:customer" element={<Weekly />} />
                <Route path="/weekly" element={<Weekly portal />} />
                <Route path="/economics" element={<Economics />} />
                <Route path="/knowledge" element={<Knowledge />} />
                <Route path="/inbox" element={<Inbox />} />
                <Route path="/" element={<CommandCentre />} />
                <Route path="/services" element={<Services />} />
                <Route path="/lab" element={<Lab />} />
                <Route path="/evaluation" element={<Evaluation />} />
                <Route path="/services/:id" element={<ServiceDetail />} />
                <Route path="/admin" element={can(user, "admin") || !authEnabled ? <Admin /> : <NoAccess />} />
                <Route path="/intake" element={<IncidentIntake />} />
                <Route path="/incidents/:id" element={<IncidentDetail />} />
                <Route path="/incidents/:id/investigation" element={<Investigation />} />
                <Route path="/incidents/:id/response" element={<ResponsePage />} />
                <Route path="*" element={
                  <div className="card p-6 max-w-[520px] vt-rise border-l-4 border-l-clay no-reveal">
                    <div className="font-mono text-xs">404</div>
                    <h1 className="mb-1">That page does not exist</h1>
                    <p className="mb-4">The link may be old, or the incident or service was never created in this workspace.</p>
                    <Link to="/" className="btn btn-primary no-underline">Back to the Command Centre</Link>
                  </div>
                } />
              </Routes>
              )}
              </Suspense>
            </PageTransition>
          </AnimatePresence>
        </main>
      </div>
      <Palette items={items} open={jump} setOpen={setJump} />
      <ScrollFlow watch={location.pathname} />
      </ClickSpark>
    </MotionRoot>
  );
}
