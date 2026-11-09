"""Directed multigraph implementation for transition-preserving projections."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .conditions import validate_condition_syntax
from .models import Node


def _require_non_empty_string(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if value != value.strip():
        raise ValueError(f"{field_name} must not contain leading or trailing whitespace")
    return value


@dataclass(frozen=True, slots=True)
class MultiEdge:
    """An immutable directed edge identified independently of its endpoints."""

    source: str
    target: str
    key: str
    condition: str | None = None
    weakness: str | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_string(self.source, "source")
        _require_non_empty_string(self.target, "target")
        _require_non_empty_string(self.key, "key")
        for value, field_name in (
            (self.condition, "condition"),
            (self.weakness, "weakness"),
            (self.label, "label"),
        ):
            if value is not None:
                _require_non_empty_string(value, field_name)
        if self.condition is not None:
            validate_condition_syntax(self.condition)
        if self.weakness is not None and len(self.weakness) > 128:
            raise ValueError("weakness must not exceed 128 characters")
        if self.label is not None and len(self.label) > 128:
            raise ValueError("label must not exceed 128 characters")


class MultiDirectedGraph:
    """A deterministic directed graph that preserves parallel keyed edges."""

    def __init__(self, nodes: Iterable[Node] | None = None) -> None:
        self._nodes: dict[str, Node] = {}
        self._edges: dict[str, MultiEdge] = {}
        if nodes is not None:
            for node in nodes:
                self.add_node(node)

    def add_node(self, node: Node) -> None:
        if not isinstance(node, Node):
            raise TypeError("node must be a Node instance")
        if node.id in self._nodes:
            raise ValueError(f"node already exists: {node.id}")
        self._nodes[node.id] = node

    def remove_node(self, node_id: str) -> None:
        self._require_existing_node(node_id)
        del self._nodes[node_id]
        for key in tuple(
            edge.key
            for edge in self._edges.values()
            if edge.source == node_id or edge.target == node_id
        ):
            del self._edges[key]

    def add_edge(
        self,
        source: str,
        target: str,
        key: str,
        *,
        condition: str | None = None,
        weakness: str | None = None,
        label: str | None = None,
    ) -> None:
        source = _require_non_empty_string(source, "source")
        target = _require_non_empty_string(target, "target")
        key = _require_non_empty_string(key, "key")
        self._require_existing_node(source)
        self._require_existing_node(target)
        if key in self._edges:
            raise ValueError(f"edge key already exists: {key}")
        self._edges[key] = MultiEdge(
            source,
            target,
            key,
            condition=condition,
            weakness=weakness,
            label=label,
        )

    def remove_edge(self, key: str) -> None:
        key = _require_non_empty_string(key, "key")
        if key not in self._edges:
            raise KeyError(f"edge does not exist: {key}")
        del self._edges[key]

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def has_edge(self, source: str, target: str, key: str | None = None) -> bool:
        if key is not None:
            edge = self._edges.get(key)
            return edge is not None and edge.source == source and edge.target == target
        return any(
            edge.source == source and edge.target == target
            for edge in self._edges.values()
        )

    def get_node(self, node_id: str) -> Node:
        self._require_existing_node(node_id)
        return self._nodes[node_id]

    def get_edge(self, key: str) -> MultiEdge:
        key = _require_non_empty_string(key, "key")
        if key not in self._edges:
            raise KeyError(f"edge does not exist: {key}")
        return self._edges[key]

    def edges_between(self, source: str, target: str) -> tuple[MultiEdge, ...]:
        self._require_existing_node(source)
        self._require_existing_node(target)
        return tuple(
            edge
            for edge in self.edges()
            if edge.source == source and edge.target == target
        )

    def get_edges_between(self, source: str, target: str) -> tuple[MultiEdge, ...]:
        """Return all keyed edges between an ordered pair of nodes."""
        return self.edges_between(source, target)

    def outgoing_edges(self, node_id: str) -> tuple[MultiEdge, ...]:
        self._require_existing_node(node_id)
        return tuple(edge for edge in self.edges() if edge.source == node_id)

    def incoming_edges(self, node_id: str) -> tuple[MultiEdge, ...]:
        self._require_existing_node(node_id)
        return tuple(edge for edge in self.edges() if edge.target == node_id)

    def predecessors(self, node_id: str) -> tuple[str, ...]:
        return tuple(sorted({edge.source for edge in self.incoming_edges(node_id)}))

    def successors(self, node_id: str) -> tuple[str, ...]:
        return tuple(sorted({edge.target for edge in self.outgoing_edges(node_id)}))

    def in_degree(self, node_id: str) -> int:
        return len(self.incoming_edges(node_id))

    def out_degree(self, node_id: str) -> int:
        return len(self.outgoing_edges(node_id))

    def node_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._nodes))

    def edges(self) -> tuple[MultiEdge, ...]:
        return tuple(
            sorted(
                self._edges.values(),
                key=lambda edge: (edge.source, edge.target, edge.key),
            )
        )

    @property
    def vertex_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    def is_empty(self) -> bool:
        return not self._nodes

    def _require_existing_node(self, node_id: str) -> None:
        if node_id not in self._nodes:
            raise KeyError(f"unknown node: {node_id}")


__all__ = ["MultiDirectedGraph", "MultiEdge"]
