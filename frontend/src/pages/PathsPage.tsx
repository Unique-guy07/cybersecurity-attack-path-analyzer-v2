import { AlertTriangle, ArrowRight, Route } from "lucide-react";
import { Link } from "react-router-dom";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { field, formatValue, titleCase } from "../utils/display";
import { useAssessmentId } from "../components/layout/AssessmentHeader";

function emptyPathsCopy(warnings: string[] | undefined): { title: string; description: string } {
  const joined = (warnings || []).join(" ");
  const lower = joined.toLowerCase();
  if (lower.includes("vulnerability intelligence source is unavailable")) {
    return {
      title: "Required evidence unavailable",
      description: "Vulnerability correlation could not run because no NVD cache or fixture source is configured.",
    };
  }
  const pathNotice = (warnings || []).find((w) => w.toLowerCase().includes("no attack paths traced"));
  if (pathNotice) {
    return {
      title: "No eligible paths found",
      description: pathNotice,
    };
  }
  return {
    title: "No eligible paths found",
    description: "No continuous attack paths met the entry-point, protected-target, and reachability criteria.",
  };
}

export function PathsPage() {
  const id = useAssessmentId();
  const result = useApi(() => apiClient.paths(id), [id]);
  const criticalNodes = result.data?.critical_nodes || [];
  const criticalEdges = result.data?.critical_edges || [];

  return <section className="content-section">
    <div className="section-title">
      <div>
        <h2>Attack paths</h2>
        <p className="muted">Paths are enumerated by the backend analysis pipeline.</p>
      </div>
      {result.data && <span className="metric-chip"><Route size={15} />{result.data.paths.length} paths</span>}
    </div>
    {result.data?.warnings?.length ? (
      <div className="notice"><AlertTriangle size={16} /><span>{result.data.warnings.join(" ")}</span></div>
    ) : null}
    {result.loading ? <LoadingState /> : result.error ? <ErrorState message={result.error.message} retry={() => void result.reload()} /> : !result.data?.paths.length ? <EmptyState {...emptyPathsCopy(result.data?.warnings)} /> : (
      <div className="data-list">
        {result.data.paths.map((path, index) => {
          const idValue = String(field(path, "path_id", "id") || `path-${index + 1}`);
          const rawNodes = path.nodes ?? path.node_ids;
          const nodes = Array.isArray(rawNodes) ? rawNodes.map(String) : [];
          const hops = Array.isArray(path.hops) ? path.hops as Record<string, unknown>[] : [];
          const evalStatus = field(path, "evaluation_status", "risk_category", "risk_view", "status");
          const verifStatus = field(path, "verification_status");
          const confidence = field(path, "overall_confidence");
          return <article className="data-card" key={idValue}>
            <div className="card-top">
              <span className="eyebrow"><Route size={14} />{idValue}</span>
              <div className="badge-row">
                {evalStatus !== undefined && <StatusBadge value={evalStatus} />}
                {verifStatus !== undefined && verifStatus !== evalStatus && <StatusBadge value={verifStatus} />}
              </div>
            </div>
            <h3>{nodes.length ? `${nodes[0]} → ${nodes[nodes.length - 1]}` : "Path details"}</h3>
            <div className="path-steps">{nodes.map((node, step) => <span key={`${node}-${step}`}>{node}{step < nodes.length - 1 && <ArrowRight size={13} />}</span>)}</div>
            {hops.length > 0 && (
              <div className="hop-list">
                {hops.map((hop, hopIdx) => {
                  const rep = (hop.representative_transition || {}) as Record<string, unknown>;
                  return <div className="hop-item" key={`${idValue}-hop-${hopIdx}`}>
                    <strong>Hop {hopIdx + 1}: {formatValue(rep.label)}</strong>
                    <span className="mono">transition_id: {formatValue(rep.transition_id)}</span>
                    {rep.condition ? <span className="muted">Condition: {formatValue(rep.condition)}</span> : null}
                  </div>;
                })}
              </div>
            )}
            <div className="data-meta">
              <span>
                Length: {formatValue(field(path, "length", "path_length") ?? (nodes.length ? nodes.length - 1 : undefined))}
                {confidence ? ` · Confidence: ${titleCase(confidence)}` : ""}
                {path.is_conditionally_feasible !== undefined ? ` · Feasible: ${path.is_conditionally_feasible ? "Yes" : "No"}` : ""}
                {path.path_verified === false ? " · Path verified: No" : ""}
              </span>
              <Link to={`/assessments/${id}/topology?path=${encodeURIComponent(idValue)}`} className="text-link">Highlight in topology <ArrowRight size={14} /></Link>
            </div>
          </article>;
        })}
      </div>
    )}
    {(criticalNodes.length > 0 || criticalEdges.length > 0) && (
      <div className="panel" style={{ marginTop: 20 }}>
        <h3>Critical node & edge impact analysis</h3>
        <div className="critical-grid">
          <div>
            <h4>Nodes evaluated ({criticalNodes.length})</h4>
            <ul className="compact-list">
              {criticalNodes.map((node) => (
                <li key={node.node_id}>
                  <strong>{node.node_id}</strong>{" "}
                  <StatusBadge value={node.is_critical ? "critical" : "low"} />{" "}
                  <span>impact={node.impact_count}, lost targets: {node.lost_targets?.join(", ") || "none"}</span>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h4>Edges evaluated ({criticalEdges.length})</h4>
            <ul className="compact-list">
              {criticalEdges.map((edge) => (
                <li key={`${edge.source}-${edge.target}`}>
                  <strong>{edge.source} → {edge.target}</strong>{" "}
                  <StatusBadge value={edge.is_critical ? "critical" : "low"} />{" "}
                  <span>impact={edge.impact_count}, lost targets: {edge.lost_targets?.join(", ") || "none"}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    )}
  </section>;
}
