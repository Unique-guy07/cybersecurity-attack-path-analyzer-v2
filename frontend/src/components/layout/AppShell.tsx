import { Activity, BarChart3, FileText, GitBranch, LayoutDashboard, Menu, Network, Plus, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { NavLink, Outlet, useParams } from "react-router-dom";
import { useState } from "react";
import { apiClient } from "../../services/api/client";
import { useApi } from "../../hooks/useApi";

const links = [
  ["topology", "Topology", Network, false],
  ["paths", "Attack paths", GitBranch, false],
  ["findings", "Findings", ShieldAlert, true],
  ["risk", "Risk analysis", BarChart3, true],
  ["simulations", "Simulations", Activity, false],
  ["recommendations", "Recommendations", ShieldCheck, true],
  ["reports", "Reports", FileText, false],
] as const;

export function AppShell() {
  const { assessmentId } = useParams();
  const [open, setOpen] = useState(false);
  const health = useApi(() => apiClient.health(), []);
  const assessment = useApi(() => assessmentId ? apiClient.assessment(assessmentId) : Promise.resolve(null), [assessmentId]);
  const securityMode = assessment.data?.assessment_mode === "security_assessment";
  const liveLabel = health.data
    ? health.data.live_collection_enabled
      ? "Live collection enabled on server"
      : "Live collection disabled (server-controlled)"
    : "Live collection is server-controlled";
  const apiStatusText = health.data
    ? (health.data.version ? `API connected · v${health.data.version}` : "API-connected workspace")
    : health.error ? "API unreachable" : "Connecting to API…";
  return <div className="app-shell">
    <header className="topbar"><button className="mobile-menu" aria-label="Toggle navigation" onClick={() => setOpen((value) => !value)}>{open ? <X /> : <Menu />}</button><NavLink to="/" className="brand"><span className="brand-mark">⌁</span><span>Attack Path <strong>Analyzer</strong></span></NavLink><div className="topbar-meta"><span className={health.error ? "live-dot live-dot-error" : "live-dot"} /> {apiStatusText}</div></header>
    <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
      <nav aria-label="Primary navigation"><NavLink to="/" end className="nav-link" onClick={() => setOpen(false)}><LayoutDashboard size={17} />Dashboard</NavLink><NavLink to="/assessments/new" className="nav-link" onClick={() => setOpen(false)}><Plus size={17} />New assessment</NavLink>{assessmentId && <><div className="nav-section">CURRENT ASSESSMENT</div>{links.filter(([, , , securityOnly]) => !securityOnly || securityMode).map(([path, label, Icon]) => <NavLink key={path} to={`/assessments/${assessmentId}/${path}`} className="nav-link" onClick={() => setOpen(false)}><Icon size={17} />{label}</NavLink>)}</>}</nav>
      <div className="sidebar-footer"><span className="status-dot" />{liveLabel}</div>
    </aside>
    {open && <button className="scrim" aria-label="Close navigation" onClick={() => setOpen(false)} />}
    <main className="main-content"><Outlet /></main>
  </div>;
}
