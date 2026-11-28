import { ArrowUpRight, Clock3, Plus, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { titleCase } from "../utils/display";

export function DashboardPage() {
  const { data, loading, error, reload } = useApi(() => apiClient.assessments(), []);
  return <div className="page"><div className="hero"><div><p className="eyebrow">SECURITY OPERATIONS WORKSPACE</p><h1>Understand your attack surface.</h1><p className="hero-copy">Trace network reachability, correlate security findings, and prioritize defensive action from one evidence-backed workspace.</p></div><Link className="button button-primary" to="/assessments/new"><Plus size={17} />New assessment</Link></div><div className="section-title"><div><h2>Assessment overview</h2><p className="muted">Only results returned by the backend are shown.</p></div><span className="api-status"><span className="live-dot" />Process-local API</span></div>{loading ? <LoadingState label="Loading assessments…" /> : error ? <ErrorState message={error.message} retry={() => void reload()} /> : data?.assessments.length === 0 ? <EmptyState title="No assessments yet" description="Create a legacy network analysis or a full security assessment to populate this workspace." action /> : <div className="assessment-grid">{data?.assessments.map((assessment) => <Link className="assessment-card" to={`/assessments/${assessment.assessment_id}/topology`} key={assessment.assessment_id}><div className="card-top"><span className="card-icon"><ShieldCheck size={18} /></span><StatusBadge value={assessment.status} /></div><h3>{assessment.name}</h3><p className="muted">{assessment.assessment_mode === "legacy_network" ? "Legacy Network Mode" : "Full Security Assessment"}</p><div className="card-meta"><span><Clock3 size={14} />{new Date(assessment.updated_at).toLocaleString()}</span><ArrowUpRight size={16} /></div></Link>)}</div>}<div className="notice"><strong>Backend availability</strong><span>Assessments are held in process memory by M15.2. A backend restart can make a previously selected assessment unavailable.</span></div></div>;
}
