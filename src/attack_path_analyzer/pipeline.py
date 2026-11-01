"""Analysis pipeline: orchestrate end-to-end attack-path and mitigation analysis.

This module provides a unified orchestration function, ``run_analysis_pipeline``,
which coordinates target reachability (M2/M3), shortest-path calculation (M2),
bounded simple-path enumeration (M2/M4), critical-component impact analysis (M3),
and optional defensive mitigation comparison (M4) to assemble a complete, immutable
``AnalysisReport`` (M5/M7).

Public API
----------
- ``AnalysisConfiguration``   – frozen dataclass controlling limits, title, extra warnings, and context.
- ``run_analysis_pipeline``    – execute the full analysis pipeline across a DirectedGraph.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .analysis import (
    _compute_reachable_targets,
    analyze_critical_edges,
    analyze_critical_nodes,
)
from .graph import DirectedGraph
from .mitigation import MitigationScenario, _collect_bounded_paths, compare_mitigation
from .reporting import AnalysisReport, build_analysis_report
from .traversal import PathEnumerationResult, bfs_shortest_path

_IDENTIFIER_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True, slots=True)
class AnalysisConfiguration:
    """Execution parameters and metadata configuration for the analysis pipeline.

    Attributes:
        max_paths: Maximum simple paths to enumerate globally (positive integer or None).
        max_depth: Maximum edge depth for simple attack paths (non-negative integer or None).
        title: Explicit report title override (string or None).
        extra_warnings: Additional caller-specified warnings (tuple of non-empty strings).
        context: Optional active condition identifiers for transition evaluation.
    """

    max_paths: int | None = 100
    max_depth: int | None = None
    title: str | None = None
    extra_warnings: tuple[str, ...] = ()
    context: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if self.title is not None and (
            not isinstance(self.title, str) or not self.title.strip()
        ):
            raise ValueError("title must be a non-empty string or None")
        if self.max_paths is not None and (
            not isinstance(self.max_paths, int)
            or isinstance(self.max_paths, bool)
            or self.max_paths <= 0
        ):
            raise ValueError("max_paths must be a positive integer or None")
        if self.max_depth is not None and (
            not isinstance(self.max_depth, int)
            or isinstance(self.max_depth, bool)
            or self.max_depth < 0
        ):
            raise ValueError("max_depth must be a non-negative integer or None")
        if not isinstance(self.extra_warnings, tuple):
            raise TypeError("extra_warnings must be a tuple of strings")
        for w in self.extra_warnings:
            if not isinstance(w, str) or not w.strip():
                raise ValueError("extra_warnings items must be non-empty strings")
        if self.context is not None and not isinstance(self.context, (frozenset, set)):
            raise TypeError(
                f"context must be a frozenset, set, or None, got {type(self.context).__name__}"
            )
        if self.context is not None:
            normalized: list[str] = []
            for item in self.context:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("Context identifier must be a non-empty string")
                if not _IDENTIFIER_REGEX.match(item):
                    raise ValueError(f"Invalid context identifier: '{item}'")
                if len(item) > 64:
                    raise ValueError(
                        f"Context identifier '{item}' exceeds maximum length of 64 characters"
                    )
                normalized.append(item)
            object.__setattr__(self, "context", frozenset(normalized))


def run_analysis_pipeline(
    graph: DirectedGraph,
    scenario: MitigationScenario | None = None,
    config: AnalysisConfiguration | None = None,
    metadata: dict[str, Any] | None = None,
    context: frozenset[str] | set[str] | None = None,
) -> AnalysisReport:
    """Execute end-to-end attack-path and mitigation analysis across a DirectedGraph.

    This function does not mutate the input graph. It performs:
      1. Entry-point to protected-target reachability via BFS under active context.
      2. Shortest-path discovery from each entry point to each reachable protected target.
      3. Bounded simple-path enumeration across all entry-to-target pairs under active context.
      4. Critical-node impact analysis on all intermediate candidates under active context.
      5. Critical-edge impact analysis on all candidate edges under active context.
      6. Defensive mitigation comparison if a scenario is provided under active context.
      7. Assembly of an immutable AnalysisReport with all warnings and limits preserved.

    Parameters:
        graph: The baseline directed graph to analyze.
        scenario: Optional MitigationScenario specifying components to disable.
        config: Optional AnalysisConfiguration controlling limits, title, and extra warnings.
        metadata: Optional dictionary of scenario metadata for title resolution.
        context: Optional active condition identifiers overriding config and document context.

    Returns:
        AnalysisReport: Complete, immutable report ready for text or JSON rendering.

    Raises:
        TypeError: If graph, scenario, config, metadata, or context have invalid types.
        KeyError: If scenario components do not exist in graph.
        ValueError: If scenario disables entry points or protected targets.
    """
    if not isinstance(graph, DirectedGraph):
        raise TypeError(
            f"graph must be a DirectedGraph instance, got {type(graph).__name__}"
        )
    if scenario is not None and not isinstance(scenario, MitigationScenario):
        raise TypeError(
            f"scenario must be a MitigationScenario instance or None, got {type(scenario).__name__}"
        )
    if config is None:
        config = AnalysisConfiguration()
    elif not isinstance(config, AnalysisConfiguration):
        raise TypeError(
            f"config must be an AnalysisConfiguration instance or None, got {type(config).__name__}"
        )
    if metadata is not None and not isinstance(metadata, dict):
        raise TypeError(
            f"metadata must be a dictionary or None, got {type(metadata).__name__}"
        )
    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(
            f"context must be a frozenset, set, or None, got {type(context).__name__}"
        )

    # Resolve context precedence: explicit context arg > config.context > empty fallback
    active_context: frozenset[str]
    if context is not None:
        active_context = frozenset(context)
    elif config.context is not None:
        active_context = config.context
    else:
        active_context = frozenset()

    # 1. Resolve title precedence: config.title > metadata.title > default
    report_title: str
    if config.title is not None:
        report_title = config.title
    elif (
        metadata is not None
        and isinstance(metadata.get("title"), str)
        and metadata["title"].strip()
    ):
        report_title = metadata["title"].strip()
    else:
        report_title = "Cybersecurity Attack-Path Analysis Report"

    # 2. Extract entry points and protected targets
    node_ids = sorted(graph.node_ids())
    entry_point_ids = tuple(
        nid for nid in node_ids if graph.get_node(nid).is_entry_point
    )
    protected_target_ids = tuple(
        nid for nid in node_ids if graph.get_node(nid).is_protected_target
    )

    # 3. Detect topology edge cases
    pipeline_warnings: list[str] = []
    if graph.vertex_count == 0:
        pipeline_warnings.append("Network graph is empty (0 vertices, 0 edges).")
    elif not entry_point_ids:
        pipeline_warnings.append(
            "Network model defines no entry points; reachability is empty."
        )
    elif not protected_target_ids:
        pipeline_warnings.append(
            "Network model defines no protected targets; reachability is empty."
        )

    # 4. Target reachability under active context
    reachable_targets = _compute_reachable_targets(
        graph, entry_point_ids, set(protected_target_ids), context=active_context
    )

    # 5. Shortest paths for reachable entry-target pairs under active context
    shortest_paths_list: list[tuple[str, ...]] = []
    reachable_set = set(reachable_targets)
    for s in entry_point_ids:
        for t in protected_target_ids:
            if t in reachable_set:
                sp = bfs_shortest_path(graph, s, t, context=active_context)
                if sp is not None:
                    shortest_paths_list.append(sp)
    shortest_paths = tuple(shortest_paths_list)

    # 6. Bounded simple-path enumeration under active context
    paths, is_truncated, path_warning = _collect_bounded_paths(
        graph,
        entry_point_ids,
        protected_target_ids,
        context=active_context,
        max_paths=config.max_paths,
        max_depth=config.max_depth,
    )
    path_enumeration = PathEnumerationResult(
        paths=paths,
        truncated=is_truncated,
        warning=path_warning,
    )

    # 7. Critical component analysis under active context
    critical_nodes = analyze_critical_nodes(graph, context=active_context)
    critical_edges = analyze_critical_edges(graph, context=active_context)

    # 8. Defensive mitigation comparison under active context
    mitigation_comparison = None
    if scenario is not None:
        mitigation_comparison = compare_mitigation(
            graph,
            scenario,
            context=active_context,
            max_paths=config.max_paths,
            max_depth=config.max_depth,
        )

    # 9. Assemble warnings and build report
    all_extra_warnings = tuple(pipeline_warnings) + config.extra_warnings

    return build_analysis_report(
        graph,
        title=report_title,
        baseline_reachable_targets=reachable_targets,
        shortest_paths=shortest_paths,
        path_enumeration=path_enumeration,
        path_max_paths=config.max_paths,
        path_max_depth=config.max_depth,
        critical_node_analysis=critical_nodes,
        critical_edge_analysis=critical_edges,
        mitigation_comparison=mitigation_comparison,
        extra_warnings=all_extra_warnings,
        metadata=metadata,
    )
