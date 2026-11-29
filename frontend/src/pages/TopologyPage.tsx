import { AlertTriangle, RotateCcw } from "lucide-react";
import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { TopologyView } from "../components/topology/TopologyView";
import { useAssessmentId } from "../components/layout/AssessmentHeader";
import type { TopologyEdge } from "../types/api";

function isolatePathGraph(
  allNodes: import("../types/api").TopologyNode[],
  allEdges: TopologyEdge[],
  selectedPath: Record<string, unknown> | undefined
) {
  if (!selectedPath) {
    return { nodes: allNodes, edges: allEdges, highlightedIds: [] as string[], isIsolated: false };
  }
  const rawNodes = selectedPath.nodes ?? selectedPath.node_ids;
  const orderedNodeIds = Array.isArray(rawNodes) ? rawNodes.map(String) : [];
  const nodeSet = new Set(orderedNodeIds);
  const hops = Array.isArray(selectedPath.hops) ? (selectedPath.hops as Record<string, unknown>[]) : [];

  const nodes = allNodes.filter((n) => nodeSet.has(n.id));
  const edges: TopologyEdge[] = [];

  if (hops.length > 0) {
    for (const hop of hops) {
      const src = String(hop.source_node_id || "");
      const tgt = String(hop.target_node_id || "");
      const rep = (hop.representative_transition || {}) as Record<string, unknown>;
      const repTid = typeof rep.transition_id === "string" ? rep.transition_id : undefined;
      const altTids = new Set(
        Array.isArray(hop.alternative_transitions)
          ? (hop.alternative_transitions as Record<string, unknown>[])
              .map((alt) => (typeof alt.transition_id === "string" ? alt.transition_id : ""))
              .filter(Boolean)
          : []
      );
      const matched = allEdges.find((edge) => {
        if (edge.source !== src || edge.target !== tgt) return false;
        if (typeof edge.transition_id === "string" && repTid) {
          return edge.transition_id === repTid || altTids.has(edge.transition_id);
        }
        return true;
      });
      if (matched) {
        edges.push({
          ...matched,
          label: typeof rep.label === "string" && rep.label ? rep.label : matched.label,
        });
      }
    }
  } else {
    for (let i = 0; i < orderedNodeIds.length - 1; i += 1) {
      const src = orderedNodeIds[i];
      const tgt = orderedNodeIds[i + 1];
      const matched = allEdges.find((edge) => edge.source === src && edge.target === tgt);
      if (matched) edges.push(matched);
    }
  }

  return { nodes, edges, highlightedIds: orderedNodeIds, isIsolated: true };
}

export function TopologyPage() {
  const id = useAssessmentId();
  const [params, setParams] = useSearchParams();
  const selectedPathParam = params.get("path");
  const result = useApi(() => apiClient.topology(id), [id]);
  const paths = useApi(() => apiClient.paths(id), [id]);
  const selectedPath = paths.data?.paths.find((path) => String(path.path_id || path.id) === selectedPathParam);

  const isolated = useMemo(
    () => isolatePathGraph(result.data?.nodes || [], result.data?.edges || [], selectedPath),
    [result.data?.nodes, result.data?.edges, selectedPath]
  );

  const criticalNodes = paths.data?.critical_nodes?.filter((item) => item.is_critical) || [];
  const criticalEdges = paths.data?.critical_edges?.filter((item) => item.is_critical) || [];
  return <section className="content-section">
    <div className="section-title">
      <div>
        <h2>Network topology</h2>
        <p className="muted">
          {isolated.isIsolated
            ? `Isolated attack path: ${String(selectedPath?.path_id || selectedPath?.id || selectedPathParam)}`
            : "Backend-provided nodes and edges. Zoom, pan, and fit the view with the canvas controls."}
        </p>
      </div>
      <div className="badge-row">
        {isolated.isIsolated && (
          <button
            type="button"
            className="button button-secondary"
            onClick={() => {
              const next = new URLSearchParams(params);
              next.delete("path");
              setParams(next);
            }}
          >
            <RotateCcw size={14} /> Show all paths
          </button>
        )}
        {result.data && <span className="metric-chip">{isolated.nodes.length} nodes · {isolated.edges.length} edges</span>}
      </div>
    </div>
    {result.data?.warnings?.length ? (
      <div className="notice"><AlertTriangle size={16} /><span>{result.data.warnings.join(" ")}</span></div>
    ) : null}
    {result.loading ? <LoadingState /> : result.error ? <ErrorState message={result.error.message} retry={() => void result.reload()} /> : !isolated.nodes.length ? <EmptyState title="No topology returned" description="This assessment has no graph data available from the backend." /> : <TopologyView nodes={isolated.nodes} edges={isolated.edges} highlightedIds={isolated.highlightedIds} fitKey={selectedPathParam || "all"} isIsolated={isolated.isIsolated} />}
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
