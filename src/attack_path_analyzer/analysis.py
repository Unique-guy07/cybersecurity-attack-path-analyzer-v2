"""Critical-node and critical-edge analysis for modeled attack paths."""

from __future__ import annotations

from dataclasses import dataclass

from .graph import DirectedGraph
from .traversal import bfs_reachable


@dataclass(frozen=True, slots=True)
class NodeImpact:
    """Impact analysis record for an intermediate candidate node."""

    node_id: str
    baseline_targets: tuple[str, ...]
    retained_targets: tuple[str, ...]
    lost_targets: tuple[str, ...]
    impact_count: int
    is_critical: bool

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("node_id must be a non-empty string")
        if not isinstance(self.baseline_targets, tuple):
            raise TypeError("baseline_targets must be a tuple")
        if not isinstance(self.retained_targets, tuple):
            raise TypeError("retained_targets must be a tuple")
        if not isinstance(self.lost_targets, tuple):
            raise TypeError("lost_targets must be a tuple")
        if not isinstance(self.impact_count, int) or self.impact_count < 0:
            raise ValueError("impact_count must be a non-negative integer")
        if not isinstance(self.is_critical, bool):
            raise TypeError("is_critical must be a boolean")
        if self.is_critical != (self.impact_count > 0):
            raise ValueError("is_critical must be True if and only if impact_count > 0")
        if self.impact_count != len(self.lost_targets):
            raise ValueError("impact_count must equal len(lost_targets)")


@dataclass(frozen=True, slots=True)
class EdgeImpact:
    """Impact analysis record for a candidate directed edge."""

    source: str
    target: str
    baseline_targets: tuple[str, ...]
    retained_targets: tuple[str, ...]
    lost_targets: tuple[str, ...]
    impact_count: int
    is_critical: bool

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("source must be a non-empty string")
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("target must be a non-empty string")
        if not isinstance(self.baseline_targets, tuple):
            raise TypeError("baseline_targets must be a tuple")
        if not isinstance(self.retained_targets, tuple):
            raise TypeError("retained_targets must be a tuple")
        if not isinstance(self.lost_targets, tuple):
            raise TypeError("lost_targets must be a tuple")
        if not isinstance(self.impact_count, int) or self.impact_count < 0:
            raise ValueError("impact_count must be a non-negative integer")
        if not isinstance(self.is_critical, bool):
            raise TypeError("is_critical must be a boolean")
        if self.is_critical != (self.impact_count > 0):
            raise ValueError("is_critical must be True if and only if impact_count > 0")
        if self.impact_count != len(self.lost_targets):
            raise ValueError("impact_count must equal len(lost_targets)")


def _compute_reachable_targets(
    graph: DirectedGraph,
    entry_points: tuple[str, ...],
    protected_targets: set[str],
    *,
    context: frozenset[str] | set[str] | None = None,
) -> tuple[str, ...]:
    """Return lexicographically sorted protected targets reachable from entry points under context."""
    if not entry_points or not protected_targets:
        return ()

    reachable: set[str] = set()
    for entry_point in entry_points:
        if graph.has_node(entry_point):
            for reached in bfs_reachable(graph, entry_point, context=context):
                if reached in protected_targets:
                    reachable.add(reached)
    return tuple(sorted(reachable))


def analyze_critical_nodes(
    graph: DirectedGraph,
    *,
    context: frozenset[str] | set[str] | None = None,
) -> tuple[NodeImpact, ...]:
    """Analyze the impact of removing each intermediate candidate node on target reachability.

    Intermediate candidate nodes are vertices that are neither entry points nor protected targets.
    A candidate is critical if its removal causes at least one baseline-reachable protected target
    to become unreachable (impact_count > 0) under the active context.

    Results are returned in deterministic lexicographical order of node_id.
    """
    if not isinstance(graph, DirectedGraph):
        raise TypeError(f"graph must be an instance of DirectedGraph, got {type(graph).__name__}")

    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    entry_points = tuple(
        sorted(
            node_id
            for node_id in graph.node_ids()
            if graph.get_node(node_id).is_entry_point
        )
    )
    protected_targets = {
        node_id
        for node_id in graph.node_ids()
        if graph.get_node(node_id).is_protected_target
    }

    baseline_targets = _compute_reachable_targets(
        graph, entry_points, protected_targets, context=active_context
    )

    candidate_ids = sorted(
        node_id
        for node_id in graph.node_ids()
        if not graph.get_node(node_id).is_entry_point
        and not graph.get_node(node_id).is_protected_target
    )

    baseline_target_set = set(baseline_targets)
    impacts: list[NodeImpact] = []

    for candidate_id in candidate_ids:
        scenario_graph = graph.copy()
        scenario_graph.remove_node(candidate_id)

        retained = _compute_reachable_targets(
            scenario_graph, entry_points, protected_targets, context=active_context
        )
        lost = tuple(sorted(baseline_target_set - set(retained)))
        impact_count = len(lost)
        is_critical = impact_count > 0

        impacts.append(
            NodeImpact(
                node_id=candidate_id,
                baseline_targets=baseline_targets,
                retained_targets=retained,
                lost_targets=lost,
                impact_count=impact_count,
                is_critical=is_critical,
            )
        )

    return tuple(impacts)


def analyze_critical_edges(
    graph: DirectedGraph,
    *,
    context: frozenset[str] | set[str] | None = None,
) -> tuple[EdgeImpact, ...]:
    """Analyze the impact of removing each directed edge on target reachability.

    Every edge in the graph is evaluated as a candidate. A candidate edge is critical
    if its removal causes at least one baseline-reachable protected target to become
    unreachable (impact_count > 0) under the active context.

    Results are returned in deterministic lexicographical order of (source, target).
    """
    if not isinstance(graph, DirectedGraph):
        raise TypeError(f"graph must be an instance of DirectedGraph, got {type(graph).__name__}")

    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    entry_points = tuple(
        sorted(
            node_id
            for node_id in graph.node_ids()
            if graph.get_node(node_id).is_entry_point
        )
    )
    protected_targets = {
        node_id
        for node_id in graph.node_ids()
        if graph.get_node(node_id).is_protected_target
    }

    baseline_targets = _compute_reachable_targets(
        graph, entry_points, protected_targets, context=active_context
    )

    candidate_edges = sorted(
        graph.edges(),
        key=lambda edge: (edge.source, edge.target),
    )

    baseline_target_set = set(baseline_targets)
    impacts: list[EdgeImpact] = []

    for edge in candidate_edges:
        scenario_graph = graph.copy()
        scenario_graph.remove_edge(edge.source, edge.target)

        retained = _compute_reachable_targets(
            scenario_graph, entry_points, protected_targets, context=active_context
        )
        lost = tuple(sorted(baseline_target_set - set(retained)))
        impact_count = len(lost)
        is_critical = impact_count > 0

        impacts.append(
            EdgeImpact(
                source=edge.source,
                target=edge.target,
                baseline_targets=baseline_targets,
                retained_targets=retained,
                lost_targets=lost,
                impact_count=impact_count,
                is_critical=is_critical,
            )
        )

    return tuple(impacts)
