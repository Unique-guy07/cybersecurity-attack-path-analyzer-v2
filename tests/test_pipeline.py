"""Unit tests for pipeline orchestration and AnalysisConfiguration (Milestone 6)."""

import unittest

from main import build_demo_graph
from src.attack_path_analyzer import (
    AnalysisConfiguration,
    DirectedGraph,
    Edge,
    MitigationScenario,
    Node,
    analyze_critical_edges,
    analyze_critical_nodes,
    bfs_shortest_path,
    build_analysis_report,
    compare_mitigation,
    find_simple_paths,
    run_analysis_pipeline,
)


class PipelineConfigContractTests(unittest.TestCase):
    """Test the AnalysisConfiguration data contract and validation."""

    def test_default_values(self) -> None:
        cfg = AnalysisConfiguration()
        self.assertEqual(cfg.max_paths, 100)
        self.assertIsNone(cfg.max_depth)
        self.assertIsNone(cfg.title)
        self.assertEqual(cfg.extra_warnings, ())

    def test_immutability(self) -> None:
        cfg = AnalysisConfiguration()
        with self.assertRaises(Exception):
            cfg.max_paths = 50  # type: ignore[misc]

    def test_max_paths_validation(self) -> None:
        for bad in (0, -1, -100, "100", 10.5, [100], True):
            with self.assertRaises(ValueError):
                AnalysisConfiguration(max_paths=bad)  # type: ignore[arg-type]

    def test_max_depth_validation(self) -> None:
        for bad in (-1, -10, "2", 2.5, True):
            with self.assertRaises(ValueError):
                AnalysisConfiguration(max_depth=bad)  # type: ignore[arg-type]
        # 0 is valid non-negative integer
        cfg = AnalysisConfiguration(max_depth=0)
        self.assertEqual(cfg.max_depth, 0)

    def test_title_validation(self) -> None:
        for bad in ("", "   ", 123, ["title"]):
            with self.assertRaises(ValueError):
                AnalysisConfiguration(title=bad)  # type: ignore[arg-type]

    def test_extra_warnings_validation(self) -> None:
        cfg = AnalysisConfiguration(extra_warnings=("warn1", "warn2"))
        self.assertEqual(cfg.extra_warnings, ("warn1", "warn2"))

        # Must be a tuple, not a list
        with self.assertRaises(TypeError):
            AnalysisConfiguration(extra_warnings=["warn1"])  # type: ignore[arg-type]

        # Items must be non-empty strings
        with self.assertRaises(ValueError):
            AnalysisConfiguration(extra_warnings=("",))
        with self.assertRaises(ValueError):
            AnalysisConfiguration(extra_warnings=(123,))  # type: ignore[arg-type]


class PipelineExecutionTests(unittest.TestCase):
    """Test run_analysis_pipeline with various topologies and configurations."""

    def test_demo_graph_pipeline_matches_m5_manual_assembly(self) -> None:
        graph = build_demo_graph()
        scenario = MitigationScenario(
            disabled_edges=[Edge("Lab-PC", "Lab-Server")]
        )
        entry_node = "Internet"
        target_node = "Student-DB"
        shortest = bfs_shortest_path(graph, entry_node, target_node)
        enumeration = find_simple_paths(graph, entry_node, target_node)
        critical_nodes = analyze_critical_nodes(graph)
        critical_edges = analyze_critical_edges(graph)
        comparison = compare_mitigation(graph, scenario)

        manual_report = build_analysis_report(
            graph,
            title="Cybersecurity Attack-Path Analysis Report",
            baseline_reachable_targets=("Student-DB",),
            shortest_paths=(shortest,) if shortest else (),
            path_enumeration=enumeration,
            path_max_paths=None,
            path_max_depth=None,
            critical_node_analysis=critical_nodes,
            critical_edge_analysis=critical_edges,
            mitigation_comparison=comparison,
        )

        pipeline_report = run_analysis_pipeline(
            graph=graph,
            scenario=scenario,
            config=AnalysisConfiguration(
                max_paths=None,
                max_depth=None,
                title="Cybersecurity Attack-Path Analysis Report",
            ),
        )

        self.assertEqual(manual_report, pipeline_report)

    def test_title_precedence_rules(self) -> None:
        graph = build_demo_graph()

        # Case 1: Default fallback
        rep1 = run_analysis_pipeline(graph)
        self.assertEqual(rep1.title, "Cybersecurity Attack-Path Analysis Report")

        # Case 2: Metadata title
        rep2 = run_analysis_pipeline(graph, metadata={"title": "Metadata Title"})
        self.assertEqual(rep2.title, "Metadata Title")

        # Case 3: Config title overrides metadata title
        cfg = AnalysisConfiguration(title="Config Title")
        rep3 = run_analysis_pipeline(graph, metadata={"title": "Metadata Title"}, config=cfg)
        self.assertEqual(rep3.title, "Config Title")

    def test_empty_graph_produces_warning(self) -> None:
        empty_graph = DirectedGraph()
        report = run_analysis_pipeline(empty_graph)
        self.assertEqual(report.node_count, 0)
        self.assertEqual(report.edge_count, 0)
        self.assertTrue(
            any("Network graph is empty (0 vertices, 0 edges)." in w for w in report.report_warnings)
        )

    def test_no_entry_points_produces_warning(self) -> None:
        graph = DirectedGraph([
            Node("N1", "Node 1", "server"),
            Node("Target", "Target DB", "db", is_protected_target=True),
        ])
        graph.add_edge("N1", "Target")

        report = run_analysis_pipeline(graph)
        self.assertEqual(report.entry_point_ids, ())
        self.assertEqual(report.baseline_reachable_targets, ())
        self.assertTrue(
            any("no entry points" in w for w in report.report_warnings)
        )

    def test_no_protected_targets_produces_warning(self) -> None:
        graph = DirectedGraph([
            Node("Entry", "Entry", "external", is_entry_point=True),
            Node("N1", "Node 1", "server"),
        ])
        graph.add_edge("Entry", "N1")

        report = run_analysis_pipeline(graph)
        self.assertEqual(report.protected_target_ids, ())
        self.assertEqual(report.baseline_reachable_targets, ())
        self.assertTrue(
            any("no protected targets" in w for w in report.report_warnings)
        )

    def test_unreachable_protected_target_reported(self) -> None:
        graph = DirectedGraph([
            Node("Entry", "Entry", "external", is_entry_point=True),
            Node("Reachable-DB", "RDB", "db", is_protected_target=True),
            Node("Isolated-DB", "IDB", "db", is_protected_target=True),
        ])
        graph.add_edge("Entry", "Reachable-DB")

        report = run_analysis_pipeline(graph)
        self.assertEqual(report.baseline_reachable_targets, ("Reachable-DB",))
        self.assertEqual(report.baseline_unreachable_targets, ("Isolated-DB",))

    def test_multiple_entry_points_and_targets(self) -> None:
        graph = DirectedGraph([
            Node("E1", "Entry 1", "external", is_entry_point=True),
            Node("E2", "Entry 2", "external", is_entry_point=True),
            Node("T1", "Target 1", "db", is_protected_target=True),
            Node("T2", "Target 2", "db", is_protected_target=True),
        ])
        graph.add_edge("E1", "T1")
        graph.add_edge("E2", "T2")

        report = run_analysis_pipeline(graph)
        self.assertEqual(report.entry_point_ids, ("E1", "E2"))
        self.assertEqual(report.protected_target_ids, ("T1", "T2"))
        self.assertEqual(report.baseline_reachable_targets, ("T1", "T2"))
        # Shortest paths sorted lexicographically: (E1, T1), (E2, T2)
        self.assertEqual(
            report.shortest_paths,
            (("E1", "T1"), ("E2", "T2")),
        )

    def test_global_max_paths_truncation(self) -> None:
        graph = build_demo_graph()
        # Demo graph has 2 simple paths from Internet to Student-DB
        cfg = AnalysisConfiguration(max_paths=1)
        report = run_analysis_pipeline(graph, config=cfg)

        assert report.path_enumeration is not None
        self.assertTrue(report.path_enumeration.truncated)
        self.assertEqual(len(report.path_enumeration.paths), 1)
        self.assertIsNotNone(report.path_enumeration.warning)
        self.assertTrue(
            any("limit reached" in w.lower() or "truncated" in w.lower() for w in report.report_warnings)
        )

    def test_max_depth_truncation(self) -> None:
        graph = build_demo_graph()
        # Demo graph paths have 4 edges. Set max_depth=2.
        cfg = AnalysisConfiguration(max_depth=2)
        report = run_analysis_pipeline(graph, config=cfg)

        assert report.path_enumeration is not None
        self.assertTrue(report.path_enumeration.truncated)
        self.assertEqual(len(report.path_enumeration.paths), 0)
        self.assertTrue(
            any("depth" in w.lower() or "truncated" in w.lower() for w in report.report_warnings)
        )

    def test_pipeline_without_scenario(self) -> None:
        graph = build_demo_graph()
        report = run_analysis_pipeline(graph, scenario=None)
        self.assertIsNone(report.mitigation_comparison)

    def test_pipeline_with_empty_scenario(self) -> None:
        graph = build_demo_graph()
        scenario = MitigationScenario()
        report = run_analysis_pipeline(graph, scenario=scenario)
        self.assertIsNotNone(report.mitigation_comparison)
        assert report.mitigation_comparison is not None
        self.assertFalse(report.mitigation_comparison.reachability_reduced)
        self.assertEqual(report.mitigation_comparison.removed_paths, ())

    def test_graph_immutability_through_pipeline(self) -> None:
        graph = build_demo_graph()
        v_before = graph.vertex_count
        e_before = graph.edge_count
        edges_before = set(graph.edges())

        run_analysis_pipeline(
            graph,
            scenario=MitigationScenario(disabled_edges=[Edge("Lab-PC", "Lab-Server")]),
        )

        self.assertEqual(graph.vertex_count, v_before)
        self.assertEqual(graph.edge_count, e_before)
        self.assertEqual(set(graph.edges()), edges_before)


if __name__ == "__main__":
    unittest.main()
