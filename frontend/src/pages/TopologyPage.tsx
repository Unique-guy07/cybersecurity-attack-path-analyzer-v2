import { AlertTriangle } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { TopologyView } from "../components/topology/TopologyView";
import { useAssessmentId } from "../components/layout/AssessmentHeader";

export function TopologyPage() {
  const id = useAssessmentId();
  const [params] = useSearchParams();
  const result = useApi(() => apiClient.topology(id), [id]);
  const paths = useApi(() => apiClient.paths(id), [id]);
  const selectedPath = paths.data?.paths.find((path) => String(path.path_id || path.id) === params.get("path"));
  const rawNodes = selectedPath?.nodes ?? selectedPath?.node_ids;
  const highlightedIds = Array.isArray(rawNodes) ? rawNodes.map(String) : [];
  const criticalNodes = paths.data?.critical_nodes?.filter((item) => item.is_critical) || [];
  const criticalEdges = paths.data?.critical_edges?.filter((item) => item.is_critical) || [];
  return <section className="content-section">
    <div className="section-title">
      <div>
        <h2>Network topology</h2>
        <p className="muted">Backend-provided nodes and edges. Zoom, pan, and fit the view with the canvas controls.</p>
      </div>
      {result.data && <span className="metric-chip">{result.data.nodes.length} nodes · {result.data.edges.length} edges</span>}
    </div>
    {result.data?.warnings?.length ? (
      <div className="notice"><AlertTriangle size={16} /><span>{result.data.warnings.join(" ")}</span></div>
    ) : null}
    {result.loading ? <LoadingState /> : result.error ? <ErrorState message={result.error.message} retry={() => void result.reload()} /> : !result.data?.nodes.length ? <EmptyState title="No topology returned" description="This assessment has no graph data available from the backend." /> : <TopologyView nodes={result.data.nodes} edges={result.data.edges} highlightedIds={highlightedIds} />}
    {(criticalNodes.length > 0 || criticalEdges.length > 0) && (
      <div className="panel risk-panel" style={{ marginTop: 18 }}>
        <h3>Backend critical components (M3)</h3>
        <div className="critical-grid">
          <div>
            <h4>Critical nodes ({criticalNodes.length})</h4>
            {criticalNodes.length === 0 ? <p className="muted">No single critical node.</p> : <ul className="compact-list">{criticalNodes.map((node) => <li key={node.node_id}><strong>{node.node_id}</strong> <StatusBadge value="critical" /> <span>Lost targets: {node.lost_targets?.join(", ") || "none"} (impact {node.impact_count})</span></li>)}</ul>}
          </div>
          <div>
            <h4>Critical edges ({criticalEdges.length})</h4>
            {criticalEdges.length === 0 ? <p className="muted">No single critical edge.</p> : <ul className="compact-list">{criticalEdges.map((edge) => <li key={`${edge.source}-${edge.target}`}><strong>{edge.source} → {edge.target}</strong> <StatusBadge value="critical" /> <span>Lost targets: {edge.lost_targets?.join(", ") || "none"} (impact {edge.impact_count})</span></li>)}</ul>}
          </div>
        </div>
      </div>
    )}
  </section>;
}
