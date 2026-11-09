"""Reporting layer: format M1–M4 analysis results as text or JSON.

This module converts pre-computed analysis results into deterministic
human-readable text reports and machine-readable JSON reports.  It never
reruns graph algorithms; every analysis section must be supplied by the
caller or left as ``None`` (meaning "not performed").

Public API
----------
- ``AnalysisReport``      – frozen dataclass holding all optional report sections.
- ``build_analysis_report`` – construct an ``AnalysisReport`` from graph + results.
- ``render_text_report``  – render an ``AnalysisReport`` as a plain-text string.
- ``render_json_report``  – render an ``AnalysisReport`` as a deterministic JSON string.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from .analysis import EdgeImpact, NodeImpact
from .graph import DirectedGraph
from .mitigation import MitigationComparisonResult
from .security_models import FrozenDict
from .traversal import PathEnumerationResult

_SIMULATION_NOTE = (
    "All findings are based on a simulated, offline graph model. "
    "Results are not verified against a live network and do not constitute "
    "proof of a real-world vulnerability or proof that a network is secure."
)

_SCHEMA_VERSION = "1.0"


# ---------------------------------------------------------------------------
# AnalysisReport dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    """Immutable container for a complete M1–M4 analysis report.

    Optional sections use ``None`` to indicate that the corresponding
    analysis was not performed.  An empty tuple ``()`` means the analysis
    was performed but produced no results.

    Fields
    ------
    title : str
        Human-readable report title.
    schema_version : str
        JSON schema version identifier (currently ``"1.0"``).
    verification_status : str
        Always ``"not_verified"`` – results are modelled, not confirmed.
    simulation_note : str
        Mandatory disclaimer clarifying that results are simulated.
    node_count : int
        Number of vertices in the graph at report-build time.
    edge_count : int
        Number of directed edges in the graph at report-build time.
    entry_point_ids : tuple[str, ...]
        Lexicographically sorted IDs of entry-point nodes.
    protected_target_ids : tuple[str, ...]
        Lexicographically sorted IDs of protected-target nodes.
    baseline_reachable_targets : tuple[str, ...] | None
        Sorted IDs of protected targets reachable from entry points, or
        ``None`` if reachability analysis was not performed.
    baseline_unreachable_targets : tuple[str, ...] | None
        Sorted IDs of protected targets *not* reachable, or ``None`` if
        reachability analysis was not performed.
    shortest_paths : tuple[tuple[str, ...], ...] | None
        Shortest paths provided by the caller, or ``None`` if not supplied.
    path_enumeration : PathEnumerationResult | None
        Bounded simple-path enumeration result, or ``None`` if not performed.
    path_max_paths : int | None
        The ``max_paths`` bound used for enumeration, or ``None``.
    path_max_depth : int | None
        The ``max_depth`` bound used for enumeration, or ``None``.
    critical_node_analysis : tuple[NodeImpact, ...] | None
        Ordered node-impact records, or ``None`` if not performed.
    critical_edge_analysis : tuple[EdgeImpact, ...] | None
        Ordered edge-impact records, or ``None`` if not performed.
    mitigation_comparison : MitigationComparisonResult | None
        Mitigation comparison result, or ``None`` if not performed.
    report_warnings : tuple[str, ...]
        Accumulated warnings from all sections plus any extra warnings.
    """

    title: str
    schema_version: str
    verification_status: str
    simulation_note: str

    # Graph summary
    node_count: int
    edge_count: int
    entry_point_ids: tuple[str, ...]
    protected_target_ids: tuple[str, ...]

    # Reachability
    baseline_reachable_targets: tuple[str, ...] | None
    baseline_unreachable_targets: tuple[str, ...] | None

    # Path analysis
    shortest_paths: tuple[tuple[str, ...], ...] | None
    path_enumeration: PathEnumerationResult | None
    path_max_paths: int | None
    path_max_depth: int | None

    # Critical analysis
    critical_node_analysis: tuple[NodeImpact, ...] | None
    critical_edge_analysis: tuple[EdgeImpact, ...] | None

    # Mitigation
    mitigation_comparison: MitigationComparisonResult | None

    # Warnings (collected from all sections)
    report_warnings: tuple[str, ...]

    # Optional metadata and target sensitivities (Milestone 7)
    metadata: dict[str, Any] | None = None
    target_sensitivities: dict[str, str] | None = None
    security_metadata: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("title must be a non-empty string")
        if not isinstance(self.schema_version, str):
            raise TypeError("schema_version must be a string")
        if not isinstance(self.verification_status, str):
            raise TypeError("verification_status must be a string")
        if not isinstance(self.simulation_note, str):
            raise TypeError("simulation_note must be a string")
        if not isinstance(self.node_count, int) or self.node_count < 0:
            raise ValueError("node_count must be a non-negative integer")
        if not isinstance(self.edge_count, int) or self.edge_count < 0:
            raise ValueError("edge_count must be a non-negative integer")
        if not isinstance(self.entry_point_ids, tuple):
            raise TypeError("entry_point_ids must be a tuple")
        if not isinstance(self.protected_target_ids, tuple):
            raise TypeError("protected_target_ids must be a tuple")
        if self.baseline_reachable_targets is not None and not isinstance(
            self.baseline_reachable_targets, tuple
        ):
            raise TypeError("baseline_reachable_targets must be a tuple or None")
        if self.baseline_unreachable_targets is not None and not isinstance(
            self.baseline_unreachable_targets, tuple
        ):
            raise TypeError("baseline_unreachable_targets must be a tuple or None")
        if self.shortest_paths is not None and not isinstance(
            self.shortest_paths, tuple
        ):
            raise TypeError("shortest_paths must be a tuple or None")
        if self.path_enumeration is not None and not isinstance(
            self.path_enumeration, PathEnumerationResult
        ):
            raise TypeError("path_enumeration must be a PathEnumerationResult or None")
        if self.critical_node_analysis is not None and not isinstance(
            self.critical_node_analysis, tuple
        ):
            raise TypeError("critical_node_analysis must be a tuple or None")
        if self.critical_edge_analysis is not None and not isinstance(
            self.critical_edge_analysis, tuple
        ):
            raise TypeError("critical_edge_analysis must be a tuple or None")
        if self.mitigation_comparison is not None and not isinstance(
            self.mitigation_comparison, MitigationComparisonResult
        ):
            raise TypeError(
                "mitigation_comparison must be a MitigationComparisonResult or None"
            )
        if not isinstance(self.report_warnings, tuple):
            raise TypeError("report_warnings must be a tuple")
        if self.metadata is not None and not isinstance(self.metadata, dict):
            raise TypeError("metadata must be a dictionary or None")
        if self.target_sensitivities is not None and not isinstance(
            self.target_sensitivities, dict
        ):
            raise TypeError("target_sensitivities must be a dictionary or None")
        if self.security_metadata is not None and not isinstance(
            self.security_metadata, dict
        ):
            raise TypeError("security_metadata must be a dictionary or None")
        if self.metadata is not None:
            from .loader import _validate_metadata_recursively

            object.__setattr__(
                self, "metadata", _validate_metadata_recursively(self.metadata)
            )
        if self.target_sensitivities is not None:
            object.__setattr__(
                self, "target_sensitivities", dict(self.target_sensitivities)
            )
        if self.security_metadata is not None:
            from .loader import _validate_metadata_recursively

            object.__setattr__(
                self,
                "security_metadata",
                FrozenDict(self.security_metadata),
            )


# ---------------------------------------------------------------------------
# build_analysis_report
# ---------------------------------------------------------------------------


def build_analysis_report(
    graph: DirectedGraph,
    *,
    title: str = "Cybersecurity Attack-Path Analysis Report",
    baseline_reachable_targets: tuple[str, ...] | None = None,
    shortest_paths: tuple[tuple[str, ...], ...] | None = None,
    path_enumeration: PathEnumerationResult | None = None,
    path_max_paths: int | None = None,
    path_max_depth: int | None = None,
    critical_node_analysis: tuple[NodeImpact, ...] | None = None,
    critical_edge_analysis: tuple[EdgeImpact, ...] | None = None,
    mitigation_comparison: MitigationComparisonResult | None = None,
    extra_warnings: tuple[str, ...] = (),
    metadata: dict[str, Any] | None = None,
    target_sensitivities: dict[str, str] | None = None,
    security_metadata: dict[str, Any] | None = None,
) -> AnalysisReport:
    """Construct an :class:`AnalysisReport` from a graph and pre-computed results.

    This function reads graph metadata (node count, edge count, entry points,
    protected targets) and assembles all supplied results into a single
    immutable report object.  It does **not** rerun any graph algorithms.

    Parameters
    ----------
    graph:
        The directed graph whose metadata populates the graph-summary section.
        Must be a :class:`~attack_path_analyzer.graph.DirectedGraph` instance.
    title:
        Human-readable report title.
    baseline_reachable_targets:
        Sorted tuple of protected-target IDs reachable from entry points, or
        ``None`` to mark the reachability section as not performed.
    shortest_paths:
        Ordered collection of shortest-path node sequences, or ``None``.
    path_enumeration:
        :class:`~attack_path_analyzer.traversal.PathEnumerationResult` from a
        prior call to :func:`~attack_path_analyzer.traversal.find_simple_paths`,
        or ``None``.
    path_max_paths:
        The ``max_paths`` limit applied during enumeration, or ``None``.
    path_max_depth:
        The ``max_depth`` limit applied during enumeration, or ``None``.
    critical_node_analysis:
        Tuple of :class:`~attack_path_analyzer.analysis.NodeImpact` records from
        a prior call to
        :func:`~attack_path_analyzer.analysis.analyze_critical_nodes`, or ``None``.
    critical_edge_analysis:
        Tuple of :class:`~attack_path_analyzer.analysis.EdgeImpact` records from
        a prior call to
        :func:`~attack_path_analyzer.analysis.analyze_critical_edges`, or ``None``.
    mitigation_comparison:
        :class:`~attack_path_analyzer.mitigation.MitigationComparisonResult` from a
        prior call to
        :func:`~attack_path_analyzer.mitigation.compare_mitigation`, or ``None``.
    extra_warnings:
        Additional caller-supplied warnings appended to the warnings section.

    Returns
    -------
    AnalysisReport
        Frozen, immutable report containing all supplied sections.

    Raises
    ------
    TypeError
        If ``graph`` is not a :class:`DirectedGraph` instance, or if any
        supplied argument has an unexpected type.
    """
    if not isinstance(graph, DirectedGraph):
        raise TypeError(
            f"graph must be an instance of DirectedGraph, got {type(graph).__name__}"
        )
    if not isinstance(extra_warnings, tuple):
        raise TypeError("extra_warnings must be a tuple of strings")

    # Derive graph metadata
    node_ids = sorted(graph.node_ids())
    entry_point_ids = tuple(
        nid for nid in node_ids if graph.get_node(nid).is_entry_point
    )
    protected_target_ids = tuple(
        nid for nid in node_ids if graph.get_node(nid).is_protected_target
    )

    # Derive unreachable targets (complement of reachable within protected set)
    baseline_unreachable: tuple[str, ...] | None
    if baseline_reachable_targets is None:
        baseline_unreachable = None
    else:
        reachable_set = set(baseline_reachable_targets)
        baseline_unreachable = tuple(
            t for t in protected_target_ids if t not in reachable_set
        )

    # Collect warnings from all supplied results
    accumulated_warnings: list[str] = []

    if path_enumeration is not None and path_enumeration.truncated:
        if path_enumeration.warning:
            accumulated_warnings.append(path_enumeration.warning)
        else:
            accumulated_warnings.append(
                "Path enumeration was truncated by configured limits."
            )

    if mitigation_comparison is not None:
        for w in mitigation_comparison.warnings:
            accumulated_warnings.append(w)

    for w in extra_warnings:
        accumulated_warnings.append(w)

    derived_sensitivities: dict[str, str] | None = target_sensitivities
    if derived_sensitivities is None and metadata is not None:
        derived_sensitivities = {
            t: graph.get_node(t).sensitivity for t in protected_target_ids
        }

    return AnalysisReport(
        title=title,
        schema_version=_SCHEMA_VERSION,
        verification_status="not_verified",
        simulation_note=_SIMULATION_NOTE,
        node_count=graph.vertex_count,
        edge_count=graph.edge_count,
        entry_point_ids=entry_point_ids,
        protected_target_ids=protected_target_ids,
        baseline_reachable_targets=baseline_reachable_targets,
        baseline_unreachable_targets=baseline_unreachable,
        shortest_paths=shortest_paths,
        path_enumeration=path_enumeration,
        path_max_paths=path_max_paths,
        path_max_depth=path_max_depth,
        critical_node_analysis=critical_node_analysis,
        critical_edge_analysis=critical_edge_analysis,
        mitigation_comparison=mitigation_comparison,
        report_warnings=tuple(accumulated_warnings),
        metadata=metadata,
        target_sensitivities=derived_sensitivities,
        security_metadata=security_metadata,
    )


# ---------------------------------------------------------------------------
# render_text_report
# ---------------------------------------------------------------------------

_SEPARATOR = "=" * 72
_SECTION_SEP = "-" * 72


def _section(heading: str) -> str:
    return f"\n{_SECTION_SEP}\n{heading}\n{_SECTION_SEP}"


def _path_str(path: tuple[str, ...]) -> str:
    return " -> ".join(path)


def _sort_dict_recursively(data: Any) -> Any:
    """Recursively sort dictionary keys for deterministic serialization."""
    if isinstance(data, dict):
        return {k: _sort_dict_recursively(v) for k, v in sorted(data.items())}
    if isinstance(data, list):
        return [_sort_dict_recursively(item) for item in data]
    return data


def _render_metadata_lines(
    meta: dict[str, Any], lines: list[str], indent: int = 2
) -> None:
    """Recursively format metadata into deterministic plain-text bullet points."""
    for k in sorted(meta):
        v = meta[k]
        prefix = " " * indent
        if isinstance(v, dict):
            lines.append(f"{prefix}- {k}:")
            _render_metadata_lines(v, lines, indent=indent + 2)
        elif isinstance(v, list):
            lines.append(f"{prefix}- {k}: {json.dumps(v)}")
        else:
            lines.append(f"{prefix}- {k}: {v}")


def render_text_report(report: AnalysisReport) -> str:
    """Render an :class:`AnalysisReport` as a deterministic plain-text string.

    Sections are always emitted in the same order.  A section that was not
    performed (``None``) is labelled "Not performed".  A section that was
    performed but produced no results is labelled accordingly (e.g.
    "No paths found").

    Parameters
    ----------
    report:
        The :class:`AnalysisReport` to render.

    Returns
    -------
    str
        Multi-line plain-text report string.  The result is deterministic:
        identical inputs produce byte-for-byte identical output.

    Raises
    ------
    TypeError
        If *report* is not an :class:`AnalysisReport` instance.
    """
    if not isinstance(report, AnalysisReport):
        raise TypeError(
            f"report must be an AnalysisReport instance, got {type(report).__name__}"
        )

    lines: list[str] = []

    # ------------------------------------------------------------------
    # 1. Header
    # ------------------------------------------------------------------
    lines.append(_SEPARATOR)
    lines.append(report.title)
    lines.append(_SEPARATOR)
    lines.append(f"Verification status : {report.verification_status}")
    lines.append(f"Schema version      : {report.schema_version}")
    lines.append(f"Note: {report.simulation_note}")

    # ------------------------------------------------------------------
    # 2. Scenario Metadata (if present)
    # ------------------------------------------------------------------
    if report.metadata:
        lines.append(_section("Scenario Metadata"))
        _render_metadata_lines(report.metadata, lines, indent=2)
    if report.security_metadata:
        lines.append(_section("Security Assessment Metadata"))
        _render_metadata_lines(report.security_metadata, lines, indent=2)

    # ------------------------------------------------------------------
    # 3. Graph Summary
    # ------------------------------------------------------------------
    lines.append(_section("Graph Summary"))
    lines.append(f"  Nodes            : {report.node_count}")
    lines.append(f"  Directed edges   : {report.edge_count}")
    if report.entry_point_ids:
        lines.append(f"  Entry points     : {', '.join(report.entry_point_ids)}")
    else:
        lines.append("  Entry points     : (none)")
    if report.protected_target_ids:
        lines.append(
            f"  Protected targets: {', '.join(report.protected_target_ids)}"
        )
    else:
        lines.append("  Protected targets: (none)")
    if report.target_sensitivities:
        sens_items = [
            f"{t}: {report.target_sensitivities[t]}"
            for t in sorted(report.target_sensitivities)
        ]
        lines.append(f"  Target sensitivities: {', '.join(sens_items)}")

    # ------------------------------------------------------------------
    # 3. Reachability Analysis
    # ------------------------------------------------------------------
    lines.append(_section("Reachability Analysis"))
    if report.baseline_reachable_targets is None:
        lines.append("  Not performed.")
    else:
        if report.baseline_reachable_targets:
            lines.append(
                "  Reachable protected targets   : "
                + ", ".join(report.baseline_reachable_targets)
            )
        else:
            lines.append("  Reachable protected targets   : (none)")
        if report.baseline_unreachable_targets:
            lines.append(
                "  Unreachable protected targets : "
                + ", ".join(report.baseline_unreachable_targets)
            )
        else:
            lines.append("  Unreachable protected targets : (none)")

    # ------------------------------------------------------------------
    # 4. Shortest Paths
    # ------------------------------------------------------------------
    lines.append(_section("Shortest Paths"))
    if report.shortest_paths is None:
        lines.append("  Not performed.")
    elif not report.shortest_paths:
        lines.append("  No shortest paths found.")
    else:
        for idx, path in enumerate(report.shortest_paths, 1):
            hops = len(path) - 1
            lines.append(f"  Path {idx} ({hops} hop{'s' if hops != 1 else ''}): {_path_str(path)}")

    # ------------------------------------------------------------------
    # 5. Attack Path Enumeration
    # ------------------------------------------------------------------
    lines.append(_section("Attack Path Enumeration"))
    if report.path_enumeration is None:
        lines.append("  Not performed.")
    else:
        enum_result = report.path_enumeration
        count = len(enum_result.paths)
        truncated_flag = "yes" if enum_result.truncated else "no"
        lines.append(f"  Paths found   : {count}")
        lines.append(f"  Truncated     : {truncated_flag}")
        if report.path_max_paths is not None:
            lines.append(f"  Max paths     : {report.path_max_paths}")
        if report.path_max_depth is not None:
            lines.append(f"  Max depth     : {report.path_max_depth} edges")
        if enum_result.warning:
            lines.append(f"  Warning       : {enum_result.warning}")
        if count == 0:
            lines.append("  No simple paths found.")
        else:
            for idx, path in enumerate(enum_result.paths, 1):
                edges = len(path) - 1
                lines.append(
                    f"  Path {idx} ({edges} edge{'s' if edges != 1 else ''}): {_path_str(path)}"
                )

    # ------------------------------------------------------------------
    # 6. Critical-Node Analysis
    # ------------------------------------------------------------------
    lines.append(_section("Critical-Node Analysis"))
    if report.critical_node_analysis is None:
        lines.append("  Not performed.")
    elif not report.critical_node_analysis:
        lines.append("  No intermediate candidate nodes found.")
    else:
        critical_count = sum(
            1 for ni in report.critical_node_analysis if ni.is_critical
        )
        total = len(report.critical_node_analysis)
        lines.append(
            f"  Candidates evaluated: {total}  |  Critical: {critical_count}"
        )
        for ni in report.critical_node_analysis:
            status = "CRITICAL" if ni.is_critical else "non-critical"
            lost = ", ".join(ni.lost_targets) if ni.lost_targets else "none"
            lines.append(
                f"  - Node {ni.node_id}: {status} "
                f"(impact={ni.impact_count}, lost targets: [{lost}])"
            )

    # ------------------------------------------------------------------
    # 7. Critical-Edge Analysis
    # ------------------------------------------------------------------
    lines.append(_section("Critical-Edge Analysis"))
    if report.critical_edge_analysis is None:
        lines.append("  Not performed.")
    elif not report.critical_edge_analysis:
        lines.append("  No candidate edges found.")
    else:
        critical_count = sum(
            1 for ei in report.critical_edge_analysis if ei.is_critical
        )
        total = len(report.critical_edge_analysis)
        lines.append(
            f"  Candidates evaluated: {total}  |  Critical: {critical_count}"
        )
        for ei in report.critical_edge_analysis:
            status = "CRITICAL" if ei.is_critical else "non-critical"
            lost = ", ".join(ei.lost_targets) if ei.lost_targets else "none"
            lines.append(
                f"  - Edge {ei.source} -> {ei.target}: {status} "
                f"(impact={ei.impact_count}, lost targets: [{lost}])"
            )

    # ------------------------------------------------------------------
    # 8. Mitigation Comparison
    # ------------------------------------------------------------------
    lines.append(_section("Mitigation Comparison"))
    if report.mitigation_comparison is None:
        lines.append("  Not performed.")
    else:
        mc = report.mitigation_comparison
        scenario = mc.scenario
        if scenario.disabled_nodes:
            lines.append(
                "  Disabled nodes : " + ", ".join(scenario.disabled_nodes)
            )
        else:
            lines.append("  Disabled nodes : (none)")
        if scenario.disabled_edges:
            edge_strs = [f"{e.source} -> {e.target}" for e in scenario.disabled_edges]
            lines.append("  Disabled edges : " + ", ".join(edge_strs))
        else:
            lines.append("  Disabled edges : (none)")
        lines.append(
            "  Baseline reachable targets : "
            + (", ".join(mc.baseline_targets) if mc.baseline_targets else "(none)")
        )
        lines.append(
            "  Mitigated reachable targets: "
            + (", ".join(mc.mitigated_targets) if mc.mitigated_targets else "(none)")
        )
        lines.append(
            "  Retained targets           : "
            + (", ".join(mc.retained_targets) if mc.retained_targets else "(none)")
        )
        lines.append(
            "  Lost targets               : "
            + (", ".join(mc.lost_targets) if mc.lost_targets else "(none)")
        )
        lines.append(f"  Impact count               : {mc.impact_count}")
        lines.append(
            f"  Reachability reduced       : {'yes' if mc.reachability_reduced else 'no'}"
        )
        lines.append(
            f"  Baseline simple paths      : {len(mc.baseline_paths)} "
            f"(truncated={'yes' if mc.baseline_truncated else 'no'})"
        )
        lines.append(
            f"  Mitigated simple paths     : {len(mc.mitigated_paths)} "
            f"(truncated={'yes' if mc.mitigated_truncated else 'no'})"
        )
        lines.append(f"  Removed paths              : {len(mc.removed_paths)}")
        lines.append(f"  New paths                  : {len(mc.new_paths)}")
        complete_str = "yes" if mc.path_comparison_complete else "no"
        lines.append(f"  Path comparison complete   : {complete_str}")
        if not mc.path_comparison_complete:
            lines.append(
                "  Warning: Path comparison is bounded; removed/new path counts "
                "reflect differences between bounded collections only."
            )

    # ------------------------------------------------------------------
    # 9. Limitations and Warnings
    # ------------------------------------------------------------------
    lines.append(_section("Limitations and Warnings"))
    if report.report_warnings:
        for w in report.report_warnings:
            lines.append(f"  [WARNING] {w}")
    else:
        lines.append("  No warnings.")
    lines.append(
        "\n  " + report.simulation_note
    )

    lines.append(_SEPARATOR)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# render_json_report
# ---------------------------------------------------------------------------


def _path_to_list(path: tuple[str, ...]) -> list[str]:
    return list(path)


def _paths_to_list(paths: tuple[tuple[str, ...], ...]) -> list[list[str]]:
    return [_path_to_list(p) for p in paths]


def _node_impact_to_dict(ni: NodeImpact) -> dict:
    return {
        "node_id": ni.node_id,
        "baseline_targets": list(ni.baseline_targets),
        "retained_targets": list(ni.retained_targets),
        "lost_targets": list(ni.lost_targets),
        "impact_count": ni.impact_count,
        "is_critical": ni.is_critical,
    }


def _edge_impact_to_dict(ei: EdgeImpact) -> dict:
    return {
        "source": ei.source,
        "target": ei.target,
        "baseline_targets": list(ei.baseline_targets),
        "retained_targets": list(ei.retained_targets),
        "lost_targets": list(ei.lost_targets),
        "impact_count": ei.impact_count,
        "is_critical": ei.is_critical,
    }


def _mitigation_to_dict(mc: MitigationComparisonResult) -> dict:
    scenario = mc.scenario
    return {
        "scenario": {
            "disabled_nodes": list(scenario.disabled_nodes),
            "disabled_edges": [
                {"source": e.source, "target": e.target}
                for e in scenario.disabled_edges
            ],
        },
        "baseline_targets": list(mc.baseline_targets),
        "mitigated_targets": list(mc.mitigated_targets),
        "retained_targets": list(mc.retained_targets),
        "lost_targets": list(mc.lost_targets),
        "impact_count": mc.impact_count,
        "reachability_reduced": mc.reachability_reduced,
        "baseline_paths": _paths_to_list(mc.baseline_paths),
        "mitigated_paths": _paths_to_list(mc.mitigated_paths),
        "removed_paths": _paths_to_list(mc.removed_paths),
        "new_paths": _paths_to_list(mc.new_paths),
        "baseline_truncated": mc.baseline_truncated,
        "mitigated_truncated": mc.mitigated_truncated,
        "path_comparison_complete": mc.path_comparison_complete,
        "warnings": list(mc.warnings),
    }


def render_json_report(report: AnalysisReport) -> str:
    """Render an :class:`AnalysisReport` as a deterministic JSON string.

    The JSON document uses the schema version ``"1.0"``.  ``None`` values
    are serialised as JSON ``null``.  Tuples are serialised as JSON arrays.
    All keys are in snake_case consistent with the Python field names.

    The output is deterministic: given the same ``AnalysisReport`` the
    function produces the exact same byte sequence on every call.

    Parameters
    ----------
    report:
        The :class:`AnalysisReport` to serialise.

    Returns
    -------
    str
        A valid, prettily-indented JSON string parseable with
        ``json.loads()``.

    Raises
    ------
    TypeError
        If *report* is not an :class:`AnalysisReport` instance.
    """
    if not isinstance(report, AnalysisReport):
        raise TypeError(
            f"report must be an AnalysisReport instance, got {type(report).__name__}"
        )

    # Build path_analysis section
    path_analysis: dict | None
    if report.path_enumeration is None:
        path_analysis = None
    else:
        pe = report.path_enumeration
        path_analysis = {
            "paths": _paths_to_list(pe.paths),
            "truncated": pe.truncated,
            "warning": pe.warning,
            "max_paths": report.path_max_paths,
            "max_depth": report.path_max_depth,
        }

    # Build critical analyses
    cna: list[dict] | None = (
        None
        if report.critical_node_analysis is None
        else [_node_impact_to_dict(ni) for ni in report.critical_node_analysis]
    )
    cea: list[dict] | None = (
        None
        if report.critical_edge_analysis is None
        else [_edge_impact_to_dict(ei) for ei in report.critical_edge_analysis]
    )

    # Build shortest_paths section
    shortest_paths_json: list[list[str]] | None = (
        None
        if report.shortest_paths is None
        else _paths_to_list(report.shortest_paths)
    )

    graph_summary: dict[str, Any] = {
        "node_count": report.node_count,
        "edge_count": report.edge_count,
        "entry_points": list(report.entry_point_ids),
        "protected_targets": list(report.protected_target_ids),
    }
    if report.target_sensitivities is not None:
        graph_summary["target_sensitivities"] = {
            k: report.target_sensitivities[k]
            for k in sorted(report.target_sensitivities)
        }

    doc: dict[str, Any] = {
        "schema_version": report.schema_version,
        "title": report.title,
        "verification_status": report.verification_status,
        "simulation_note": report.simulation_note,
    }
    if report.metadata is not None:
        doc["metadata"] = _sort_dict_recursively(report.metadata)
    if report.security_metadata is not None:
        doc["security_metadata"] = _sort_dict_recursively(report.security_metadata)
    doc["graph_summary"] = graph_summary
    doc["reachability"] = {
        "baseline_reachable_targets": (
            list(report.baseline_reachable_targets)
            if report.baseline_reachable_targets is not None
            else None
        ),
        "baseline_unreachable_targets": (
            list(report.baseline_unreachable_targets)
            if report.baseline_unreachable_targets is not None
            else None
        ),
    }
    doc["shortest_paths"] = shortest_paths_json
    doc["path_analysis"] = path_analysis
    doc["critical_node_analysis"] = cna
    doc["critical_edge_analysis"] = cea
    doc["mitigation_comparison"] = (
        _mitigation_to_dict(report.mitigation_comparison)
        if report.mitigation_comparison is not None
        else None
    )
    doc["warnings"] = list(report.report_warnings)

    return json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
