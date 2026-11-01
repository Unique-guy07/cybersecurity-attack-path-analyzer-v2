"""Directed adjacency-list graph implementation."""

from __future__ import annotations

from collections.abc import Iterable

from .models import Edge, Node


class DirectedGraph:
    """A deterministic directed graph of immutable :class:`Node` objects.

    Self-loops are allowed. Parallel edges with the same ordered source and
    target are rejected regardless of metadata. Returned nodes and edges are
    immutable value objects.
    """

    def __init__(self, nodes: Iterable[Node] | None = None) -> None:
        self._nodes: dict[str, Node] = {}
        self._adjacency: dict[str, set[str]] = {}
        self._edges: dict[tuple[str, str], Edge] = {}
        if nodes is not None:
            for node in nodes:
                self.add_node(node)

    def add_node(self, node: Node) -> None:
        """Add a unique node, raising ``ValueError`` for duplicate IDs."""
        if not isinstance(node, Node):
            raise TypeError("node must be a Node instance")
        if node.id in self._nodes:
            raise ValueError(f"node already exists: {node.id}")
        self._nodes[node.id] = node
        self._adjacency[node.id] = set()

    def remove_node(self, node_id: str) -> None:
        """Remove a node and every incoming or outgoing incident edge."""
        self._require_existing_node(node_id)
        del self._nodes[node_id]
        del self._adjacency[node_id]
        for neighbors in self._adjacency.values():
            neighbors.discard(node_id)
        # Purge all incident edges from edge storage
        incident_edges = [
            pair for pair in self._edges if pair[0] == node_id or pair[1] == node_id
        ]
        for pair in incident_edges:
            del self._edges[pair]

    def add_edge(
        self,
        source: str,
        target: str,
        *,
        condition: str | None = None,
        weakness: str | None = None,
        label: str | None = None,
    ) -> None:
        """Add one directed edge, rejecting missing endpoints or duplicates."""
        self._require_existing_node(source)
        self._require_existing_node(target)
        if target in self._adjacency[source]:
            raise ValueError(f"edge already exists: {source} -> {target}")
        edge = Edge(
            source,
            target,
            condition=condition,
            weakness=weakness,
            label=label,
        )
        self._adjacency[source].add(target)
        self._edges[(source, target)] = edge

    def remove_edge(self, source: str, target: str) -> None:
        """Remove one directed edge, raising ``KeyError`` if it is absent."""
        self._require_existing_node(source)
        self._require_existing_node(target)
        if target not in self._adjacency[source]:
            raise KeyError(f"edge does not exist: {source} -> {target}")
        self._adjacency[source].remove(target)
        del self._edges[(source, target)]

    def has_node(self, node_id: str) -> bool:
        """Return whether ``node_id`` is present."""
        return node_id in self._nodes

    def has_edge(self, source: str, target: str) -> bool:
        """Return whether the directed edge exists."""
        return source in self._adjacency and target in self._adjacency[source]

    def get_node(self, node_id: str) -> Node:
        """Return immutable information for a node."""
        self._require_existing_node(node_id)
        return self._nodes[node_id]

    def get_edge(self, source: str, target: str) -> Edge:
        """Return immutable information for a directed edge."""
        if (source, target) not in self._edges:
            raise KeyError(f"edge does not exist: {source} -> {target}")
        return self._edges[(source, target)]

    def node_ids(self) -> tuple[str, ...]:
        """Return node identifiers in deterministic lexicographic order."""
        return tuple(sorted(self._nodes))

    def outgoing_neighbors(self, node_id: str) -> tuple[str, ...]:
        """Return direct outgoing neighbors in deterministic order."""
        self._require_existing_node(node_id)
        return tuple(sorted(self._adjacency[node_id]))

    def incoming_neighbors(self, node_id: str) -> tuple[str, ...]:
        """Return direct incoming neighbors in deterministic order."""
        self._require_existing_node(node_id)
        return tuple(
            sorted(
                source
                for source, neighbors in self._adjacency.items()
                if node_id in neighbors
            )
        )

    def edges(self) -> tuple[Edge, ...]:
        """Return all directed edges in deterministic order."""
        return tuple(
            self._edges[(source, target)]
            for source in sorted(self._adjacency)
            for target in sorted(self._adjacency[source])
        )

    @property
    def vertex_count(self) -> int:
        """Return the number of vertices."""
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        """Return the number of directed edges."""
        return len(self._edges)

    def is_empty(self) -> bool:
        """Return whether the graph contains no vertices."""
        return not self._nodes

    def copy(self) -> DirectedGraph:
        """Return an independent graph copy."""
        copied = DirectedGraph()
        copied._nodes = self._nodes.copy()
        copied._adjacency = {
            source: neighbors.copy()
            for source, neighbors in self._adjacency.items()
        }
        copied._edges = self._edges.copy()
        return copied

    def _require_existing_node(self, node_id: str) -> None:
        if node_id not in self._nodes:
            raise KeyError(f"unknown node: {node_id}")
