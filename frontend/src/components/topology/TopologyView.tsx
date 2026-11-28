import { Background, Controls, MiniMap, ReactFlow, useEdgesState, useNodesState, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { TopologyEdge, TopologyNode } from "../../types/api";

function nodeClass(node: TopologyNode) { if (node.is_entry_point) return "node-entry"; if (node.is_protected_target) return "node-target"; if (String(node.node_type).toLowerCase().includes("host")) return "node-host"; return "node-default"; }

export function TopologyView({ nodes: sourceNodes, edges: sourceEdges, highlightedIds = [] }: { nodes: TopologyNode[]; edges: TopologyEdge[]; highlightedIds?: string[] }) {
  const highlighted = new Set(highlightedIds);
  const layoutNodes: Node[] = sourceNodes.map((item, index) => ({ id: item.id, position: { x: (index % 4) * 220, y: Math.floor(index / 4) * 130 }, data: { label: <div><strong>{item.label || item.id}</strong><small>{item.node_type || "node"}</small></div> }, className: `${nodeClass(item)} ${highlighted.has(item.id) ? "node-highlight" : ""}` }));
  const layoutEdges: Edge[] = sourceEdges.map((item, index) => ({ id: `${item.source}-${item.target}-${index}`, source: item.source, target: item.target, label: typeof item.label === "string" ? item.label : undefined, animated: highlighted.has(item.source) && highlighted.has(item.target), className: highlighted.has(item.source) && highlighted.has(item.target) ? "edge-highlight" : "" }));
  return <div className="topology-canvas"><ReactFlow nodes={layoutNodes} edges={layoutEdges} fitView proOptions={{ hideAttribution: true }}><Background color="#233850" gap={24} /><Controls /><MiniMap nodeColor={(node) => node.className?.includes("node-target") ? "#f97316" : node.className?.includes("node-entry") ? "#22d3ee" : "#52708c"} /></ReactFlow></div>;
}
