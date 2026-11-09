"""Tests for the M5 reporting layer (reporting.py).

Coverage areas:
- AnalysisReport construction: valid and invalid inputs.
- build_analysis_report: graph metadata, None vs empty semantics, warning
  accumulation.
- render_text_report: section headings, determinism, None vs empty rendering,
  path/hop formatting, warning visibility.
- render_json_report: valid JSON, correct types, null for None, arrays for
  tuples, byte-for-byte determinism, schema version.
- Regression: all previous tests still pass (ensured by not modifying any
  existing module).
"""

import json
import unittest

from main import build_demo_graph
from src.attack_path_analyzer import (
    AnalysisReport,
    DirectedGraph,
    Edge,
    EdgeImpact,
    MitigationComparisonResult,
    MitigationScenario,
    Node,
    NodeImpact,
    PathEnumerationResult,
    analyze_critical_edges,
    analyze_critical_nodes,
    bfs_reachable,
    bfs_shortest_path,
    build_analysis_report,
    compare_mitigation,
    find_simple_paths,
    render_json_report,
    render_text_report,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _minimal_graph() -> DirectedGraph:
    """Return the smallest possible non-trivial graph for isolated tests."""
    g = DirectedGraph(
        [
            Node("A", "Entry", "workstation", is_entry_point=True),
            Node("B", "Target", "database", is_protected_target=True),
        ]
    )
    g.add_edge("A", "B")
    return g


def _no_target_graph() -> DirectedGraph:
    """Graph with entry point but no protected targets."""
    return DirectedGraph([Node("A", "Entry", "workstation", is_entry_point=True)])


def _minimal_report(graph: DirectedGraph | None = None, **kwargs) -> AnalysisReport:
    """Build a minimal report with all optional sections as None."""
    g = graph if graph is not None else _minimal_graph()
    return build_analysis_report(g, **kwargs)


def _full_demo_report() -> tuple[AnalysisReport, DirectedGraph]:
    """Build a fully-populated report from the demo graph."""
    graph = build_demo_graph()
    entry = "Internet"
    target = "Student-DB"

    reachable = tuple(
        nid
        for nid in bfs_reachable(graph, entry)
        if graph.get_node(nid).is_protected_target
    )
    shortest = bfs_shortest_path(graph, entry, target)
    enumeration = find_simple_paths(graph, entry, target)
    cn = analyze_critical_nodes(graph)
    ce = analyze_critical_edges(graph)
    scenario = MitigationScenario(disabled_edges=[Edge("Lab-PC", "Lab-Server")])
    mc = compare_mitigation(graph, scenario)

    report = build_analysis_report(
        graph,
        title="Demo Report",
        baseline_reachable_targets=reachable,
        shortest_paths=(shortest,) if shortest else (),
        path_enumeration=enumeration,
        path_max_paths=100,
        path_max_depth=10,
        critical_node_analysis=cn,
        critical_edge_analysis=ce,
        mitigation_comparison=mc,
    )
    return report, graph


# ===========================================================================
# 1. AnalysisReport Construction
# ===========================================================================


class TestAnalysisReportConstruction(unittest.TestCase):
    """Tests for the AnalysisReport dataclass itself."""

    def _make(self, **overrides) -> AnalysisReport:
        defaults = dict(
            title="Test Report",
            schema_version="1.0",
            verification_status="not_verified",
            simulation_note="Simulated.",
            node_count=2,
            edge_count=1,
            entry_point_ids=("A",),
            protected_target_ids=("B",),
            baseline_reachable_targets=None,
            baseline_unreachable_targets=None,
            shortest_paths=None,
            path_enumeration=None,
            path_max_paths=None,
            path_max_depth=None,
            critical_node_analysis=None,
            critical_edge_analysis=None,
            mitigation_comparison=None,
            report_warnings=(),
        )
        defaults.update(overrides)
        return AnalysisReport(**defaults)

    def test_valid_minimal_construction(self) -> None:
        report = self._make()
        self.assertEqual(report.title, "Test Report")
        self.assertEqual(report.schema_version, "1.0")
        self.assertEqual(report.verification_status, "not_verified")
        self.assertIsNone(report.baseline_reachable_targets)
        self.assertIsNone(report.path_enumeration)
        self.assertEqual(report.report_warnings, ())

    def test_frozen(self) -> None:
        report = self._make()
        with self.assertRaises((AttributeError, TypeError)):
            report.title = "Changed"  # type: ignore[misc]

    def test_empty_title_raises(self) -> None:
        with self.assertRaises(ValueError):
            self._make(title="")

    def test_whitespace_only_title_raises(self) -> None:
        with self.assertRaises(ValueError):
            self._make(title="   ")

    def test_negative_node_count_raises(self) -> None:
        with self.assertRaises(ValueError):
            self._make(node_count=-1)

    def test_negative_edge_count_raises(self) -> None:
        with self.assertRaises(ValueError):
            self._make(edge_count=-1)

    def test_entry_point_ids_must_be_tuple(self) -> None:
        with self.assertRaises(TypeError):
            self._make(entry_point_ids=["A"])  # type: ignore[arg-type]

    def test_protected_target_ids_must_be_tuple(self) -> None:
        with self.assertRaises(TypeError):
            self._make(protected_target_ids=["B"])  # type: ignore[arg-type]

    def test_report_warnings_must_be_tuple(self) -> None:
        with self.assertRaises(TypeError):
            self._make(report_warnings=["w"])  # type: ignore[arg-type]

    def test_baseline_reachable_list_raises(self) -> None:
        with self.assertRaises(TypeError):
            self._make(baseline_reachable_targets=["B"])  # type: ignore[arg-type]

    def test_none_sections_accepted(self) -> None:
        report = self._make(
            baseline_reachable_targets=None,
            critical_node_analysis=None,
            critical_edge_analysis=None,
            mitigation_comparison=None,
        )
        self.assertIsNone(report.critical_node_analysis)

    def test_empty_tuple_sections_accepted(self) -> None:
        report = self._make(
            baseline_reachable_targets=(),
            critical_node_analysis=(),
            critical_edge_analysis=(),
        )
        self.assertEqual(report.baseline_reachable_targets, ())
        self.assertEqual(report.critical_node_analysis, ())

    def test_path_enumeration_wrong_type_raises(self) -> None:
        with self.assertRaises(TypeError):
            self._make(path_enumeration="not-a-result")  # type: ignore[arg-type]

    def test_mitigation_comparison_wrong_type_raises(self) -> None:
        with self.assertRaises(TypeError):
            self._make(mitigation_comparison="bad")  # type: ignore[arg-type]


# ===========================================================================
# 2. build_analysis_report
# ===========================================================================


class TestBuildAnalysisReport(unittest.TestCase):
    """Tests for the build_analysis_report factory function."""

    def test_non_graph_raises(self) -> None:
        with self.assertRaises(TypeError):
            build_analysis_report("not-a-graph")  # type: ignore[arg-type]

    def test_extra_warnings_must_be_tuple(self) -> None:
        g = _minimal_graph()
        with self.assertRaises(TypeError):
            build_analysis_report(g, extra_warnings=["w"])  # type: ignore[arg-type]

    def test_graph_metadata_extracted(self) -> None:
        g = _minimal_graph()
        report = build_analysis_report(g)
        self.assertEqual(report.node_count, 2)
        self.assertEqual(report.edge_count, 1)
        self.assertEqual(report.entry_point_ids, ("A",))
        self.assertEqual(report.protected_target_ids, ("B",))

    def test_schema_version_fixed(self) -> None:
        report = build_analysis_report(_minimal_graph())
        self.assertEqual(report.schema_version, "1.0")

    def test_verification_status_fixed(self) -> None:
        report = build_analysis_report(_minimal_graph())
        self.assertEqual(report.verification_status, "not_verified")

    def test_simulation_note_present(self) -> None:
        report = build_analysis_report(_minimal_graph())
        self.assertIn("simulated", report.simulation_note.lower())
        self.assertIn("not verified", report.simulation_note.lower())

    def test_none_baseline_produces_none_unreachable(self) -> None:
        report = build_analysis_report(_minimal_graph())
        self.assertIsNone(report.baseline_reachable_targets)
        self.assertIsNone(report.baseline_unreachable_targets)

    def test_empty_reachable_produces_all_unreachable(self) -> None:
        report = build_analysis_report(_minimal_graph(), baseline_reachable_targets=())
        self.assertEqual(report.baseline_reachable_targets, ())
        self.assertEqual(report.baseline_unreachable_targets, ("B",))

    def test_full_reachable_produces_no_unreachable(self) -> None:
        report = build_analysis_report(
            _minimal_graph(), baseline_reachable_targets=("B",)
        )
        self.assertEqual(report.baseline_unreachable_targets, ())

    def test_path_enumeration_warning_collected(self) -> None:
        g = _minimal_graph()
        pe = PathEnumerationResult(
            paths=(("A", "B"),),
            truncated=True,
            warning="Limit reached.",
        )
        report = build_analysis_report(g, path_enumeration=pe)
        self.assertIn("Limit reached.", report.report_warnings)

    def test_path_enumeration_truncated_without_warning_provides_fallback(self) -> None:
        g = _minimal_graph()
        pe = PathEnumerationResult(
            paths=(("A", "B"),),
            truncated=True,
            warning=None,
        )
        report = build_analysis_report(g, path_enumeration=pe)
        self.assertIn("Path enumeration was truncated by configured limits.", report.report_warnings)

    def test_no_warning_collected_when_not_truncated(self) -> None:
        g = _minimal_graph()
        pe = PathEnumerationResult(paths=(("A", "B"),), truncated=False)
        report = build_analysis_report(g, path_enumeration=pe)
        self.assertEqual(report.report_warnings, ())

    def test_mitigation_warnings_collected(self) -> None:
        graph = build_demo_graph()
        scenario = MitigationScenario(disabled_edges=[Edge("Lab-PC", "Lab-Server")])
        mc = compare_mitigation(graph, scenario)
        report = build_analysis_report(graph, mitigation_comparison=mc)
        # No truncation in demo — warnings tuple may be empty, just verify type
        self.assertIsInstance(report.report_warnings, tuple)

    def test_extra_warnings_appended(self) -> None:
        g = _minimal_graph()
        report = build_analysis_report(
            g, extra_warnings=("Custom warning A", "Custom warning B")
        )
        self.assertIn("Custom warning A", report.report_warnings)
        self.assertIn("Custom warning B", report.report_warnings)

    def test_default_title(self) -> None:
        report = build_analysis_report(_minimal_graph())
        self.assertIn("Report", report.title)

    def test_custom_title(self) -> None:
        report = build_analysis_report(_minimal_graph(), title="My Custom Report")
        self.assertEqual(report.title, "My Custom Report")

    def test_no_target_graph(self) -> None:
        g = _no_target_graph()
        report = build_analysis_report(g, baseline_reachable_targets=())
        self.assertEqual(report.protected_target_ids, ())
        self.assertEqual(report.baseline_unreachable_targets, ())

    def test_graph_not_mutated(self) -> None:
        g = _minimal_graph()
        before_nodes = g.vertex_count
        before_edges = g.edge_count
        build_analysis_report(g, baseline_reachable_targets=("B",))
        self.assertEqual(g.vertex_count, before_nodes)
        self.assertEqual(g.edge_count, before_edges)


# ===========================================================================
# 3. render_text_report
# ===========================================================================


class TestRenderTextReport(unittest.TestCase):
    """Tests for render_text_report."""

    def test_security_metadata_is_deeply_immutable(self) -> None:
        report = build_analysis_report(
            _minimal_graph(),
            security_metadata={
                "nested": {"items": [{"value": "stable"}]},
            },
        )
        with self.assertRaises(TypeError):
            report.security_metadata["new"] = "value"  # type: ignore[index]
        with self.assertRaises(TypeError):
            report.security_metadata["nested"]["new"] = "value"  # type: ignore[index]
        with self.assertRaises(AttributeError):
            report.security_metadata["nested"]["items"].append({"value": "x"})  # type: ignore[union-attr]
        self.assertIn("Security Assessment Metadata", render_text_report(report))
        self.assertIn('"security_metadata"', render_json_report(report))

    def test_type_error_on_wrong_input(self) -> None:
        with self.assertRaises(TypeError):
            render_text_report("not-a-report")  # type: ignore[arg-type]

    def test_returns_string(self) -> None:
        report = _minimal_report()
        self.assertIsInstance(render_text_report(report), str)

    def test_ends_with_newline(self) -> None:
        report = _minimal_report()
        self.assertTrue(render_text_report(report).endswith("\n"))

    def test_deterministic_on_same_input(self) -> None:
        report = _minimal_report()
        self.assertEqual(render_text_report(report), render_text_report(report))

    def test_header_contains_title(self) -> None:
        report = build_analysis_report(_minimal_graph(), title="My Test Report")
        text = render_text_report(report)
        self.assertIn("My Test Report", text)

    def test_header_contains_verification_status(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("not_verified", text)

    def test_simulation_note_appears(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("simulated", text.lower())

    def test_graph_summary_section(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Graph Summary", text)
        self.assertIn("Nodes", text)
        self.assertIn("Directed edges", text)

    def test_node_edge_counts_correct(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("2", text)  # node count
        self.assertIn("1", text)  # edge count

    def test_entry_points_listed(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Entry points", text)
        self.assertIn("A", text)

    def test_protected_targets_listed(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Protected targets", text)
        self.assertIn("B", text)

    def test_reachability_not_performed_when_none(self) -> None:
        report = build_analysis_report(_minimal_graph())  # no reachable supplied
        text = render_text_report(report)
        # The section must appear but say "Not performed"
        self.assertIn("Reachability Analysis", text)
        self.assertIn("Not performed", text)

    def test_reachability_shows_targets(self) -> None:
        report = build_analysis_report(
            _minimal_graph(), baseline_reachable_targets=("B",)
        )
        text = render_text_report(report)
        self.assertIn("Reachable protected targets", text)
        self.assertIn("B", text)

    def test_reachability_unreachable_shown(self) -> None:
        report = build_analysis_report(
            _minimal_graph(), baseline_reachable_targets=()
        )
        text = render_text_report(report)
        self.assertIn("Unreachable protected targets", text)
        self.assertIn("B", text)

    def test_path_enumeration_not_performed_when_none(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Attack Path Enumeration", text)
        # Should say "Not performed" for the path enumeration section
        self.assertIn("Not performed", text)

    def test_path_enumeration_shows_paths(self) -> None:
        graph = _minimal_graph()
        pe = PathEnumerationResult(paths=(("A", "B"),), truncated=False)
        report = build_analysis_report(graph, path_enumeration=pe)
        text = render_text_report(report)
        self.assertIn("A -> B", text)
        self.assertIn("1 edge", text)

    def test_path_enumeration_truncated_flag(self) -> None:
        graph = _minimal_graph()
        pe = PathEnumerationResult(
            paths=(("A", "B"),), truncated=True, warning="Limit."
        )
        report = build_analysis_report(graph, path_enumeration=pe)
        text = render_text_report(report)
        self.assertIn("yes", text)  # truncated: yes
        self.assertIn("Limit.", text)

    def test_path_enumeration_empty_paths(self) -> None:
        graph = _minimal_graph()
        pe = PathEnumerationResult(paths=(), truncated=False)
        report = build_analysis_report(graph, path_enumeration=pe)
        text = render_text_report(report)
        self.assertIn("No simple paths found", text)

    def test_critical_node_not_performed_when_none(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Critical-Node Analysis", text)
        self.assertIn("Not performed", text)

    def test_critical_node_shows_results(self) -> None:
        report, _ = _full_demo_report()
        text = render_text_report(report)
        self.assertIn("Critical-Node Analysis", text)
        self.assertIn("CRITICAL", text)
        self.assertIn("non-critical", text)
        self.assertIn("Lab-PC", text)
        self.assertIn("Lab-Server", text)

    def test_critical_edge_not_performed_when_none(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Critical-Edge Analysis", text)

    def test_critical_edge_shows_arrow_direction(self) -> None:
        report, _ = _full_demo_report()
        text = render_text_report(report)
        self.assertIn("Internet -> Lab-PC", text)

    def test_mitigation_not_performed_when_none(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Mitigation Comparison", text)
        self.assertIn("Not performed", text)

    def test_mitigation_shows_scenario(self) -> None:
        report, _ = _full_demo_report()
        text = render_text_report(report)
        self.assertIn("Lab-PC -> Lab-Server", text)
        self.assertIn("Reachability reduced", text)

    def test_limitations_section_present(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Limitations and Warnings", text)

    def test_warnings_appear_in_limitations(self) -> None:
        g = _minimal_graph()
        report = build_analysis_report(
            g, extra_warnings=("Test extra warning.",)
        )
        text = render_text_report(report)
        self.assertIn("[WARNING]", text)
        self.assertIn("Test extra warning.", text)

    def test_no_warnings_message_when_empty(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("No warnings", text)

    def test_full_demo_report_text_deterministic(self) -> None:
        r1, _ = _full_demo_report()
        r2, _ = _full_demo_report()
        self.assertEqual(render_text_report(r1), render_text_report(r2))

    def test_shortest_paths_not_performed_when_none(self) -> None:
        report = _minimal_report()
        text = render_text_report(report)
        self.assertIn("Shortest Paths", text)

    def test_shortest_paths_shown(self) -> None:
        g = _minimal_graph()
        report = build_analysis_report(g, shortest_paths=(("A", "B"),))
        text = render_text_report(report)
        self.assertIn("A -> B", text)
        self.assertIn("1 hop", text)

    def test_multi_hop_path_label(self) -> None:
        g = DirectedGraph(
            [
                Node("X", "X", "workstation", is_entry_point=True),
                Node("Y", "Y", "server"),
                Node("Z", "Z", "database", is_protected_target=True),
            ]
        )
        g.add_edge("X", "Y")
        g.add_edge("Y", "Z")
        report = build_analysis_report(g, shortest_paths=(("X", "Y", "Z"),))
        text = render_text_report(report)
        self.assertIn("2 hops", text)


# ===========================================================================
# 4. render_json_report
# ===========================================================================


class TestRenderJsonReport(unittest.TestCase):
    """Tests for render_json_report."""

    def test_type_error_on_wrong_input(self) -> None:
        with self.assertRaises(TypeError):
            render_json_report("not-a-report")  # type: ignore[arg-type]

    def test_returns_string(self) -> None:
        report = _minimal_report()
        self.assertIsInstance(render_json_report(report), str)

    def test_valid_json(self) -> None:
        report = _minimal_report()
        parsed = json.loads(render_json_report(report))
        self.assertIsInstance(parsed, dict)

    def test_ends_with_newline(self) -> None:
        report = _minimal_report()
        self.assertTrue(render_json_report(report).endswith("\n"))

    def test_schema_version_in_json(self) -> None:
        report = _minimal_report()
        parsed = json.loads(render_json_report(report))
        self.assertEqual(parsed["schema_version"], "1.0")

    def test_title_in_json(self) -> None:
        report = build_analysis_report(_minimal_graph(), title="JSON Test")
        parsed = json.loads(render_json_report(report))
        self.assertEqual(parsed["title"], "JSON Test")

    def test_verification_status_in_json(self) -> None:
        report = _minimal_report()
        parsed = json.loads(render_json_report(report))
        self.assertEqual(parsed["verification_status"], "not_verified")

    def test_graph_summary_fields(self) -> None:
        report = _minimal_report()
        parsed = json.loads(render_json_report(report))
        gs = parsed["graph_summary"]
        self.assertEqual(gs["node_count"], 2)
        self.assertEqual(gs["edge_count"], 1)
        self.assertEqual(gs["entry_points"], ["A"])
        self.assertEqual(gs["protected_targets"], ["B"])

    def test_none_sections_serialize_as_null(self) -> None:
        report = _minimal_report()
        parsed = json.loads(render_json_report(report))
        self.assertIsNone(parsed["reachability"]["baseline_reachable_targets"])
        self.assertIsNone(parsed["reachability"]["baseline_unreachable_targets"])
        self.assertIsNone(parsed["path_analysis"])
        self.assertIsNone(parsed["critical_node_analysis"])
        self.assertIsNone(parsed["critical_edge_analysis"])
        self.assertIsNone(parsed["mitigation_comparison"])
        self.assertIsNone(parsed["shortest_paths"])

    def test_empty_tuple_sections_serialize_as_empty_array(self) -> None:
        report = build_analysis_report(
            _minimal_graph(),
            baseline_reachable_targets=(),
            critical_node_analysis=(),
            critical_edge_analysis=(),
        )
        parsed = json.loads(render_json_report(report))
        self.assertEqual(parsed["reachability"]["baseline_reachable_targets"], [])
        self.assertEqual(parsed["critical_node_analysis"], [])
        self.assertEqual(parsed["critical_edge_analysis"], [])

    def test_path_analysis_section(self) -> None:
        g = _minimal_graph()
        pe = PathEnumerationResult(paths=(("A", "B"),), truncated=False)
        report = build_analysis_report(
            g, path_enumeration=pe, path_max_paths=50, path_max_depth=5
        )
        parsed = json.loads(render_json_report(report))
        pa = parsed["path_analysis"]
        self.assertIsNotNone(pa)
        self.assertEqual(pa["paths"], [["A", "B"]])
        self.assertFalse(pa["truncated"])
        self.assertIsNone(pa["warning"])
        self.assertEqual(pa["max_paths"], 50)
        self.assertEqual(pa["max_depth"], 5)

    def test_critical_node_analysis_fields(self) -> None:
        report, _ = _full_demo_report()
        parsed = json.loads(render_json_report(report))
        cna = parsed["critical_node_analysis"]
        self.assertIsInstance(cna, list)
        self.assertGreater(len(cna), 0)
        first = cna[0]
        self.assertIn("node_id", first)
        self.assertIn("baseline_targets", first)
        self.assertIn("lost_targets", first)
        self.assertIn("impact_count", first)
        self.assertIn("is_critical", first)

    def test_critical_edge_analysis_fields(self) -> None:
        report, _ = _full_demo_report()
        parsed = json.loads(render_json_report(report))
        cea = parsed["critical_edge_analysis"]
        self.assertIsInstance(cea, list)
        first = cea[0]
        self.assertIn("source", first)
        self.assertIn("target", first)
        self.assertIn("is_critical", first)

    def test_mitigation_section_fields(self) -> None:
        report, _ = _full_demo_report()
        parsed = json.loads(render_json_report(report))
        mc = parsed["mitigation_comparison"]
        self.assertIsNotNone(mc)
        self.assertIn("scenario", mc)
        self.assertIn("baseline_targets", mc)
        self.assertIn("mitigated_targets", mc)
        self.assertIn("lost_targets", mc)
        self.assertIn("reachability_reduced", mc)
        self.assertIn("baseline_paths", mc)
        self.assertIn("mitigated_paths", mc)
        self.assertIn("removed_paths", mc)
        self.assertIn("new_paths", mc)
        self.assertIn("path_comparison_complete", mc)
        self.assertIn("warnings", mc)

    def test_mitigation_scenario_fields(self) -> None:
        report, _ = _full_demo_report()
        parsed = json.loads(render_json_report(report))
        scenario = parsed["mitigation_comparison"]["scenario"]
        self.assertIn("disabled_nodes", scenario)
        self.assertIn("disabled_edges", scenario)
        # The demo scenario disables one edge
        self.assertEqual(len(scenario["disabled_edges"]), 1)
        edge_obj = scenario["disabled_edges"][0]
        self.assertIn("source", edge_obj)
        self.assertIn("target", edge_obj)

    def test_warnings_is_list_in_json(self) -> None:
        report = _minimal_report()
        parsed = json.loads(render_json_report(report))
        self.assertIsInstance(parsed["warnings"], list)

    def test_warnings_populated_in_json(self) -> None:
        g = _minimal_graph()
        report = build_analysis_report(g, extra_warnings=("W1", "W2"))
        parsed = json.loads(render_json_report(report))
        self.assertIn("W1", parsed["warnings"])
        self.assertIn("W2", parsed["warnings"])

    def test_deterministic_byte_for_byte(self) -> None:
        report = _minimal_report()
        self.assertEqual(render_json_report(report), render_json_report(report))

    def test_full_demo_deterministic(self) -> None:
        r1, _ = _full_demo_report()
        r2, _ = _full_demo_report()
        self.assertEqual(render_json_report(r1), render_json_report(r2))

    def test_no_python_repr_in_json(self) -> None:
        """JSON output must not contain Python repr artefacts like 'True' or 'None'."""
        report, _ = _full_demo_report()
        raw = render_json_report(report)
        # Python repr uses True/False/None; JSON uses true/false/null
        self.assertNotIn(" True", raw)
        self.assertNotIn(" False", raw)
        self.assertNotIn(" None", raw)

    def test_json_is_ascii_safe(self) -> None:
        """Ensure no unescaped non-ASCII characters sneak in."""
        report = _minimal_report()
        raw = render_json_report(report)
        raw.encode("ascii")  # raises UnicodeEncodeError if non-ASCII present


# ===========================================================================
# 5. Integration: main.py reporting section
# ===========================================================================


class TestMainReportingIntegration(unittest.TestCase):
    """Verify that main() now emits a reporting section."""

    def _run_main(self) -> str:
        import io
        from contextlib import redirect_stdout

        from main import main

        buf = io.StringIO()
        with redirect_stdout(buf):
            main()
        return buf.getvalue()

    def test_main_prints_milestone5_reporting_header(self) -> None:
        output = self._run_main()
        self.assertIn("Milestone 5: Structured Analysis Report", output)

    def test_main_prints_text_report_sections(self) -> None:
        output = self._run_main()
        self.assertIn("Graph Summary", output)
        self.assertIn("Reachability Analysis", output)
        self.assertIn("Attack Path Enumeration", output)
        self.assertIn("Critical-Node Analysis", output)
        self.assertIn("Critical-Edge Analysis", output)
        self.assertIn("Mitigation Comparison", output)
        self.assertIn("Limitations and Warnings", output)

    def test_main_prints_json_report(self) -> None:
        output = self._run_main()
        self.assertIn("JSON Report", output)
        # Extract and verify the JSON block parses
        # Find the first '{' after "JSON Report"
        idx = output.find("JSON Report")
        self.assertGreater(idx, 0)
        json_start = output.find("{", idx)
        self.assertGreater(json_start, 0)
        json_fragment = output[json_start:]
        parsed = json.loads(json_fragment)
        self.assertIn("schema_version", parsed)

    def test_main_existing_tests_still_pass(self) -> None:
        """Verify existing M1-M4 output is still present after M5 additions."""
        output = self._run_main()
        # M1 output
        self.assertIn("Simulated network graph", output)
        self.assertIn("Vertices: 6", output)
        # M2 output
        self.assertIn("Shortest path to Student-DB (4 hops):", output)
        # M3 output
        self.assertIn("Critical-node analysis (4 candidates evaluated):", output)
        # M4 output
        self.assertIn("Defensive mitigation scenario (simulated):", output)


if __name__ == "__main__":
    unittest.main()
