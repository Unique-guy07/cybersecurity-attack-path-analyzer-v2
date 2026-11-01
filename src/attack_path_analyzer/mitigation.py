"""Defensive mitigation scenarios and baseline-versus-mitigated comparison."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .analysis import _compute_reachable_targets
from .graph import DirectedGraph
from .models import Edge
from .traversal import find_simple_paths


@dataclass(frozen=True, slots=True)
class MitigationScenario:
    """A declared hypothetical mitigation scenario specifying components to disable."""

    disabled_nodes: tuple[str, ...] = ()
    disabled_edges: tuple[Edge, ...] = ()

    def __init__(
        self,
        disabled_nodes: Iterable[str] | None = None,
        disabled_edges: Iterable[Edge | tuple[str, str]] | None = None,
    ) -> None:
        nodes_input = () if disabled_nodes is None else disabled_nodes
        edges_input = () if disabled_edges is None else disabled_edges

        if isinstance(nodes_input, (str, bytes)):
            raise TypeError("disabled_nodes must be an iterable of strings, not a string")
        if isinstance(edges_input, (str, bytes, Edge)):
            raise TypeError("disabled_edges must be an iterable of Edge objects or tuples, not a single edge or string")

        nodes_list: list[str] = []
        for node in nodes_input:
            if not isinstance(node, str) or not node.strip():
                raise ValueError("Disabled node identifiers must be non-empty strings")
            nodes_list.append(node)

        edges_list: list[Edge] = []
        for edge in edges_input:
            if isinstance(edge, Edge):
                edges_list.append(edge)
            elif isinstance(edge, tuple) and len(edge) == 2:
                source, target = edge
                edges_list.append(Edge(source, target))
            else:
                raise TypeError(
                    f"Disabled edge must be an Edge instance or (source, target) tuple, got {type(edge).__name__}"
                )

        norm_nodes = tuple(sorted(set(nodes_list)))
        norm_edges = tuple(sorted(set(edges_list), key=lambda e: (e.source, e.target)))

        object.__setattr__(self, "disabled_nodes", norm_nodes)
        object.__setattr__(self, "disabled_edges", norm_edges)


@dataclass(frozen=True, slots=True)
class MitigationComparisonResult:
    """Structured result of comparing a baseline graph with a mitigated graph."""

    scenario: MitigationScenario
    baseline_targets: tuple[str, ...]
    mitigated_targets: tuple[str, ...]
    retained_targets: tuple[str, ...]
    lost_targets: tuple[str, ...]
    impact_count: int
    reachability_reduced: bool
    baseline_paths: tuple[tuple[str, ...], ...]
    mitigated_paths: tuple[tuple[str, ...], ...]
    removed_paths: tuple[tuple[str, ...], ...]
    new_paths: tuple[tuple[str, ...], ...]
    baseline_truncated: bool
    mitigated_truncated: bool
    path_comparison_complete: bool
    warnings: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.scenario, MitigationScenario):
            raise TypeError("scenario must be an instance of MitigationScenario")
        if not isinstance(self.baseline_targets, tuple):
            raise TypeError("baseline_targets must be a tuple")
        if not isinstance(self.mitigated_targets, tuple):
            raise TypeError("mitigated_targets must be a tuple")
        if not isinstance(self.retained_targets, tuple):
            raise TypeError("retained_targets must be a tuple")
        if not isinstance(self.lost_targets, tuple):
            raise TypeError("lost_targets must be a tuple")
        if not isinstance(self.baseline_paths, tuple):
            raise TypeError("baseline_paths must be a tuple")
        if not isinstance(self.mitigated_paths, tuple):
            raise TypeError("mitigated_paths must be a tuple")
        if not isinstance(self.removed_paths, tuple):
            raise TypeError("removed_paths must be a tuple")
        if not isinstance(self.new_paths, tuple):
            raise TypeError("new_paths must be a tuple")
        if not isinstance(self.baseline_truncated, bool):
            raise TypeError("baseline_truncated must be a boolean")
        if not isinstance(self.mitigated_truncated, bool):
            raise TypeError("mitigated_truncated must be a boolean")
        if not isinstance(self.path_comparison_complete, bool):
            raise TypeError("path_comparison_complete must be a boolean")
        if not isinstance(self.warnings, tuple):
            raise TypeError("warnings must be a tuple")
        if not isinstance(self.impact_count, int) or self.impact_count < 0:
            raise ValueError("impact_count must be a non-negative integer")
        if not isinstance(self.reachability_reduced, bool):
            raise TypeError("reachability_reduced must be a boolean")

        if self.impact_count != len(self.lost_targets):
            raise ValueError("impact_count must equal len(lost_targets)")
        if self.reachability_reduced != (self.impact_count > 0):
            raise ValueError("reachability_reduced must be True if and only if impact_count > 0")
        if self.retained_targets != self.mitigated_targets:
            raise ValueError("For removal-only mitigations, retained_targets must equal mitigated_targets")
        if set(self.retained_targets) | set(self.lost_targets) != set(self.baseline_targets):
            raise ValueError("retained_targets and lost_targets must partition baseline_targets")
        if set(self.retained_targets) & set(self.lost_targets):
            raise ValueError("retained_targets and lost_targets must be disjoint")
        if self.path_comparison_complete != (not self.baseline_truncated and not self.mitigated_truncated):
            raise ValueError("path_comparison_complete must match (not baseline_truncated and not mitigated_truncated)")
        if self.path_comparison_complete and len(self.new_paths) > 0:
            raise ValueError("A complete removal-only mitigation comparison cannot introduce new paths")

    @property
    def is_critical(self) -> bool:
        """Alias for reachability_reduced for consistency with M3 impact records."""
        return self.reachability_reduced

    @property
    def warning(self) -> str | None:
        """Consolidated warning string or None if no warnings."""
        return " ".join(self.warnings) if self.warnings else None


def _collect_bounded_paths(
    graph: DirectedGraph,
    entry_points: tuple[str, ...],
    protected_targets: tuple[str, ...],
    *,
    context: frozenset[str] | set[str] | None = None,
    max_paths: int | None = 100,
    max_depth: int | None = None,
) -> tuple[tuple[tuple[str, ...], ...], bool, str | None]:
    """Collect bounded simple paths from all entry points to all protected targets.

    Returns:
        (paths, truncated, warning)
    """
    if not entry_points or not protected_targets:
        return (), False, None

    pairs = [
        (s, t)
        for s in entry_points
        for t in protected_targets
        if graph.has_node(s) and graph.has_node(t)
    ]

    if not pairs:
        return (), False, None

    if len(pairs) == 1:
        s, t = pairs[0]
        res = find_simple_paths(
            graph, s, t, context=context, max_paths=max_paths, max_depth=max_depth
        )
        return res.paths, res.truncated, res.warning

    collected_paths: list[tuple[str, ...]] = []
    path_limit_reached = False
    depth_truncated = False
    captured_warning: str | None = None

    # For multiple pairs, allow collecting up to max_paths + 1 to detect exact truncation
    budget = (max_paths + 1) if max_paths is not None else None

    for s, t in pairs:
        if path_limit_reached:
            # Probe whether additional paths exist to verify truncation
            probe = find_simple_paths(
                graph, s, t, context=context, max_paths=1, max_depth=max_depth
            )
            if probe.paths or probe.truncated:
                path_limit_reached = True
            continue

        remaining_budget = (
            (budget - len(collected_paths)) if budget is not None else None
        )
        res = find_simple_paths(
            graph,
            s,
            t,
            context=context,
            max_paths=remaining_budget,
            max_depth=max_depth,
        )
        collected_paths.extend(res.paths)

        if res.truncated and res.warning and "depth" in res.warning.lower():
            depth_truncated = True

        if captured_warning is None and res.warning:
            captured_warning = res.warning

        if max_paths is not None and len(collected_paths) > max_paths:
            path_limit_reached = True

    is_truncated = path_limit_reached or depth_truncated
    warning: str | None = None
    if is_truncated:
        if path_limit_reached and depth_truncated:
            warning = (
                f"Path enumeration limit reached ({max_paths} paths). "
                f"Additional paths were also truncated by maximum depth limit ({max_depth} edges)."
            )
        elif path_limit_reached:
            warning = f"Path enumeration limit reached ({max_paths} paths). Additional paths exist."
        elif depth_truncated:
            warning = (
                f"Path enumeration reached maximum depth limit ({max_depth} edges). "
                "Additional paths exist beyond this depth."
            )
        elif captured_warning:
            warning = captured_warning

    final_paths = (
        tuple(collected_paths[:max_paths])
        if max_paths is not None
        else tuple(collected_paths)
    )
    return final_paths, is_truncated, warning


def compare_mitigation(
    graph: DirectedGraph,
    scenario: MitigationScenario,
    *,
    context: frozenset[str] | set[str] | None = None,
    max_paths: int | None = 100,
    max_depth: int | None = None,
) -> MitigationComparisonResult:
    """Compare baseline target reachability and simple attack paths against a mitigated scenario.

    Parameters:
        graph: The baseline directed graph (preserved without mutation).
        scenario: The hypothetical mitigation specifying components to disable.
        context: Active condition identifiers applied to both baseline and mitigated graphs.
        max_paths: Maximum simple paths returned per enumeration.
        max_depth: Maximum edge depth per simple path.

    Returns:
        MitigationComparisonResult with baseline and mitigated metrics.

    Raises:
        TypeError: If graph, scenario, or context has an invalid type.
        ValueError: If max_paths <= 0, max_depth < 0, or an entry point or protected target is disabled.
        KeyError: If a disabled node or edge does not exist in the baseline graph.
    """
    if not isinstance(graph, DirectedGraph):
        raise TypeError(f"graph must be an instance of DirectedGraph, got {type(graph).__name__}")
    if not isinstance(scenario, MitigationScenario):
        raise TypeError(f"scenario must be an instance of MitigationScenario, got {type(scenario).__name__}")

    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    if max_paths is not None and max_paths <= 0:
        raise ValueError("max_paths must be a positive integer")
    if max_depth is not None and max_depth < 0:
        raise ValueError("max_depth must be a non-negative integer")

    # Validate scenario against baseline graph
    for node_id in scenario.disabled_nodes:
        if not graph.has_node(node_id):
            raise KeyError(f"Disabled node '{node_id}' does not exist in graph")
        node = graph.get_node(node_id)
        if node.is_entry_point:
            raise ValueError(f"Cannot disable entry point '{node_id}' in mitigation scenario")
        if node.is_protected_target:
            raise ValueError(f"Cannot disable protected target '{node_id}' in mitigation scenario")

    for edge in scenario.disabled_edges:
        if not graph.has_edge(edge.source, edge.target):
            raise KeyError(f"Disabled edge '{edge.source} -> {edge.target}' does not exist in graph")

    entry_points = tuple(
        sorted(
            node_id
            for node_id in graph.node_ids()
            if graph.get_node(node_id).is_entry_point
        )
    )
    protected_targets = tuple(
        sorted(
            node_id
            for node_id in graph.node_ids()
            if graph.get_node(node_id).is_protected_target
        )
    )

    # 1. Compute baseline reachability and simple paths
    baseline_targets = _compute_reachable_targets(
        graph, entry_points, set(protected_targets), context=active_context
    )
    base_paths, base_truncated, base_warning = _collect_bounded_paths(
        graph, entry_points, protected_targets, context=active_context, max_paths=max_paths, max_depth=max_depth
    )

    # 2. Instantiate independent graph copy and apply scenario
    mitigated_graph = graph.copy()

    # Remove disabled edges first (allows redundant edges incident to disabled nodes)
    for edge in scenario.disabled_edges:
        if mitigated_graph.has_edge(edge.source, edge.target):
            mitigated_graph.remove_edge(edge.source, edge.target)

    # Remove disabled nodes
    for node_id in scenario.disabled_nodes:
        if mitigated_graph.has_node(node_id):
            mitigated_graph.remove_node(node_id)

    # 3. Compute mitigated reachability and simple paths
    mitigated_targets = _compute_reachable_targets(
        mitigated_graph, entry_points, set(protected_targets), context=active_context
    )
    retained_targets = mitigated_targets
    lost_targets = tuple(sorted(set(baseline_targets) - set(mitigated_targets)))
    impact_count = len(lost_targets)
    reachability_reduced = impact_count > 0

    # Correctness check: monotonicity invariant
    newly_reachable = set(mitigated_targets) - set(baseline_targets)
    if newly_reachable:
        raise RuntimeError(
            f"Monotonicity violation: removal-only mitigation created new reachable targets: {newly_reachable}"
        )

    mit_paths, mit_truncated, mit_warning = _collect_bounded_paths(
        mitigated_graph, entry_points, protected_targets, context=active_context, max_paths=max_paths, max_depth=max_depth
    )

    # 4. Compare bounded path collections
    mit_path_set = set(mit_paths)
    removed_paths = tuple(p for p in base_paths if p not in mit_path_set)
    base_path_set = set(base_paths)
    new_paths = tuple(p for p in mit_paths if p not in base_path_set)

    # 5. Determine completeness and compile warnings
    path_comparison_complete = (not base_truncated and not mit_truncated)
    warnings_list: list[str] = []

    if base_truncated and base_warning:
        warnings_list.append(f"Baseline path enumeration was truncated: {base_warning}")
    elif base_truncated:
        warnings_list.append("Baseline path enumeration was truncated by configured limits.")

    if mit_truncated and mit_warning:
        warnings_list.append(f"Mitigated path enumeration was truncated: {mit_warning}")
    elif mit_truncated:
        warnings_list.append("Mitigated path enumeration was truncated by configured limits.")

    if not path_comparison_complete:
        warnings_list.append(
            "Path comparison is incomplete due to enumeration limits; removed_paths and new_paths "
            "reflect differences between bounded returned collections, not complete mathematical path sets."
        )

    return MitigationComparisonResult(
        scenario=scenario,
        baseline_targets=baseline_targets,
        mitigated_targets=mitigated_targets,
        retained_targets=retained_targets,
        lost_targets=lost_targets,
        impact_count=impact_count,
        reachability_reduced=reachability_reduced,
        baseline_paths=base_paths,
        mitigated_paths=mit_paths,
        removed_paths=removed_paths,
        new_paths=new_paths,
        baseline_truncated=base_truncated,
        mitigated_truncated=mit_truncated,
        path_comparison_complete=path_comparison_complete,
        warnings=tuple(warnings_list),
    )
