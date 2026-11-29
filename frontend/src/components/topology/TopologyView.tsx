import { Background, Controls, MarkerType, MiniMap, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { TopologyEdge, TopologyNode } from "../../types/api";

function nodeClass(node: TopologyNode) { if (node.is_entry_point) return "node-entry"; if (node.is_protected_target) return "node-target"; if (String(node.node_type).toLowerCase().includes("host")) return "node-host"; return "node-default"; }

export function TopologyView({
  nodes: sourceNodes,
  edges: sourceEdges,
  highlightedIds = [],
  fitKey = "all",
  isIsolated = false,
}: {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  highlightedIds?: string[];
  fitKey?: string;
  isIsolated?: boolean;
}) {
  const highlighted = new Set(highlightedIds);
  const orderIndex = new Map<string, number>();
  highlightedIds.forEach((id, idx) => orderIndex.set(id, idx));
  const orderedNodes = isIsolated
    ? [...sourceNodes].sort((a, b) => (orderIndex.get(a.id) ?? 999) - (orderIndex.get(b.id) ?? 999))
    : sourceNodes;
  const layoutNodes: Node[] = orderedNodes.map((item, index) => ({
    id: item.id,
    position: isIsolated
      ? { x: index * 260, y: 120 }
      : { x: (index % 4) * 220, y: Math.floor(index / 4) * 130 },
    data: { label: <div><strong>{item.label || item.id}</strong><small>{item.node_type || "node"}</small></div> },
    className: `${nodeClass(item)} ${highlighted.has(item.id) ? "node-highlight" : ""}`,
  }));
  const layoutEdges: Edge[] = sourceEdges.map((item, index) => ({
    id: `${item.source}-${item.target}-${index}`,
    source: item.source,
    target: item.target,
    label: typeof item.label === "string" ? item.label : undefined,
    markerEnd: { type: MarkerType.ArrowClosed },
    animated: highlighted.has(item.source) && highlighted.has(item.target),
    className: highlighted.has(item.source) && highlighted.has(item.target) ? "edge-highlight" : "",
  }));
  return <div className="topology-canvas"><ReactFlow key={fitKey} nodes={layoutNodes} edges={layoutEdges} fitView proOptions={{ hideAttribution: true }}><Background color="#233850" gap={24} /><Controls /><MiniMap nodeColor={(node) => node.className?.includes("node-target") ? "#f97316" : node.className?.includes("node-entry") ? "#22d3ee" : "#52708c"} /></ReactFlow></div>;
}
