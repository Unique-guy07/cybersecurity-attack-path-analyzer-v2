"""Unit tests for defensive mitigation scenarios and comparison (Milestone 4)."""

import unittest
from dataclasses import FrozenInstanceError

from src.attack_path_analyzer import (
    DirectedGraph,
    Edge,
    MitigationComparisonResult,
    MitigationScenario,
    Node,
    analyze_critical_edges,
    analyze_critical_nodes,
    compare_mitigation,
)


class ScenarioContractTests(unittest.TestCase):
    """Test scenario validation, immutability, and deterministic normalization."""

    def test_default_empty_scenario(self) -> None:
        scenario = MitigationScenario()
        self.assertEqual(scenario.disabled_nodes, ())
        self.assertEqual(scenario.disabled_edges, ())

    def test_scenario_immutability(self) -> None:
        scenario = MitigationScenario(disabled_nodes=["Server-A"])
        with self.assertRaises(FrozenInstanceError):
            scenario.disabled_nodes = ()  # type: ignore[misc]

    def test_deterministic_normalization_and_deduplication(self) -> None:
        scenario = MitigationScenario(
            disabled_nodes=["Server-Z", "Server-A", "Server-Z"],
            disabled_edges=[
                Edge("Node-B", "Node-C"),
                ("Node-A", "Node-B"),
                Edge("Node-B", "Node-C"),
            ],
        )
        self.assertEqual(scenario.disabled_nodes, ("Server-A", "Server-Z"))
        self.assertEqual(
            scenario.disabled_edges,
            (Edge("Node-A", "Node-B"), Edge("Node-B", "Node-C")),
        )

    def test_invalid_node_identifiers_raise(self) -> None:
        with self.assertRaises(ValueError):
            MitigationScenario(disabled_nodes=[""])
        with self.assertRaises(ValueError):
            MitigationScenario(disabled_nodes=["   "])
        with self.assertRaises(ValueError):
            MitigationScenario(disabled_nodes=[123])  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            MitigationScenario(disabled_nodes="Server-A")  # String instead of iterable

    def test_invalid_edge_identifiers_raise(self) -> None:
        with self.assertRaises(TypeError):
            MitigationScenario(disabled_edges=Edge("A", "B"))  # Single Edge instead of iterable
        with self.assertRaises(TypeError):
            MitigationScenario(disabled_edges=["A -> B"])  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            MitigationScenario(disabled_edges=[("A", "B", "C")])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            MitigationScenario(disabled_edges=[("", "B")])


class ComparisonResultContractTests(unittest.TestCase):
    """Test MitigationComparisonResult immutability and invariant enforcement."""

    def test_result_immutability(self) -> None:
        scenario = MitigationScenario()
        result = MitigationComparisonResult(
            scenario=scenario,
            baseline_targets=("DB",),
            mitigated_targets=("DB",),
            retained_targets=("DB",),
            lost_targets=(),
            impact_count=0,
            reachability_reduced=False,
            baseline_paths=((("Internet", "DB"),)),
            mitigated_paths=((("Internet", "DB"),)),
            removed_paths=(),
            new_paths=(),
            baseline_truncated=False,
            mitigated_truncated=False,
            path_comparison_complete=True,
            warnings=(),
        )
        with self.assertRaises(FrozenInstanceError):
            result.reachability_reduced = True  # type: ignore[misc]
        self.assertFalse(result.is_critical)
        self.assertIsNone(result.warning)

    def test_result_invariant_validation(self) -> None:
        scenario = MitigationScenario()
        # impact_count mismatch with len(lost_targets)
        with self.assertRaises(ValueError):
            MitigationComparisonResult(
                scenario=scenario,
                baseline_targets=("DB",),
                mitigated_targets=(),
                retained_targets=(),
                lost_targets=("DB",),
                impact_count=0,  # should be 1
                reachability_reduced=False,
                baseline_paths=(),
                mitigated_paths=(),
                removed_paths=(),
                new_paths=(),
                baseline_truncated=False,
                mitigated_truncated=False,
                path_comparison_complete=True,
                warnings=(),
            )

        # reachability_reduced mismatch with (impact_count > 0)
        with self.assertRaises(ValueError):
            MitigationComparisonResult(
                scenario=scenario,
                baseline_targets=("DB",),
                mitigated_targets=(),
                retained_targets=(),
                lost_targets=("DB",),
                impact_count=1,
                reachability_reduced=False,  # should be True
                baseline_paths=(),
                mitigated_paths=(),
                removed_paths=(),
                new_paths=(),
                baseline_truncated=False,
                mitigated_truncated=False,
                path_comparison_complete=True,
                warnings=(),
            )

        # retained_targets != mitigated_targets
        with self.assertRaises(ValueError):
            MitigationComparisonResult(
                scenario=scenario,
                baseline_targets=("DB",),
                mitigated_targets=("DB",),
                retained_targets=(),  # mismatch
                lost_targets=(),
                impact_count=0,
                reachability_reduced=False,
                baseline_paths=(),
                mitigated_paths=(),
                removed_paths=(),
                new_paths=(),
                baseline_truncated=False,
                mitigated_truncated=False,
                path_comparison_complete=True,
                warnings=(),
            )

        # path_comparison_complete mismatch with truncation
        with self.assertRaises(ValueError):
            MitigationComparisonResult(
                scenario=scenario,
                baseline_targets=(),
                mitigated_targets=(),
                retained_targets=(),
                lost_targets=(),
                impact_count=0,
                reachability_reduced=False,
                baseline_paths=(),
                mitigated_paths=(),
                removed_paths=(),
                new_paths=(),
                baseline_truncated=True,
                mitigated_truncated=False,
                path_comparison_complete=True,  # should be False
                warnings=(),
            )

        # complete comparison cannot introduce new_paths
        with self.assertRaises(ValueError):
            MitigationComparisonResult(
                scenario=scenario,
                baseline_targets=(),
                mitigated_targets=(),
                retained_targets=(),
                lost_targets=(),
                impact_count=0,
                reachability_reduced=False,
                baseline_paths=(),
                mitigated_paths=((("A", "B"),)),
                removed_paths=(),
                new_paths=((("A", "B"),)),  # new paths in complete comparison
                baseline_truncated=False,
                mitigated_truncated=False,
                path_comparison_complete=True,
                warnings=(),
            )


class MitigationReachabilityTests(unittest.TestCase):
    """Test reachability comparison under varied mitigation scenarios."""

    def test_invalid_types_raise(self) -> None:
        graph = DirectedGraph()
        scenario = MitigationScenario()
        with self.assertRaises(TypeError):
            compare_mitigation("not a graph", scenario)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            compare_mitigation(graph, "not a scenario")  # type: ignore[arg-type]

    def test_empty_graph(self) -> None:
        graph = DirectedGraph()
        scenario = MitigationScenario()
        res = compare_mitigation(graph, scenario)
        self.assertEqual(res.baseline_targets, ())
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ())
        self.assertEqual(res.impact_count, 0)
        self.assertFalse(res.reachability_reduced)

    def test_empty_scenario_preserves_baseline(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Server", "Server", "server"),
                Node("DB", "Database", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Server")
        graph.add_edge("Server", "DB")

        scenario = MitigationScenario()
        res = compare_mitigation(graph, scenario)
        self.assertEqual(res.baseline_targets, ("DB",))
        self.assertEqual(res.mitigated_targets, ("DB",))
        self.assertEqual(res.retained_targets, ("DB",))
        self.assertEqual(res.lost_targets, ())
        self.assertEqual(res.impact_count, 0)
        self.assertFalse(res.reachability_reduced)
        self.assertEqual(res.baseline_paths, ((("Internet", "Server", "DB")),))
        self.assertEqual(res.mitigated_paths, ((("Internet", "Server", "DB")),))
        self.assertEqual(res.removed_paths, ())
        self.assertEqual(res.new_paths, ())
        self.assertTrue(res.path_comparison_complete)

    def test_no_entry_points_or_no_targets(self) -> None:
        # No entry point
        g1 = DirectedGraph(
            [
                Node("Server", "Server", "server"),
                Node("DB", "Database", "database", is_protected_target=True),
            ]
        )
        g1.add_edge("Server", "DB")
        res1 = compare_mitigation(g1, MitigationScenario(disabled_nodes=["Server"]))
        self.assertEqual(res1.baseline_targets, ())
        self.assertEqual(res1.mitigated_targets, ())
        self.assertEqual(res1.lost_targets, ())
        self.assertEqual(res1.impact_count, 0)

        # No protected target
        g2 = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Server", "Server", "server"),
            ]
        )
        g2.add_edge("Internet", "Server")
        res2 = compare_mitigation(g2, MitigationScenario(disabled_nodes=["Server"]))
        self.assertEqual(res2.baseline_targets, ())
        self.assertEqual(res2.mitigated_targets, ())
        self.assertEqual(res2.impact_count, 0)

    def test_unreachable_target_in_baseline(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Server", "Server", "server"),
                Node("DB-Reachable", "Reachable DB", "database", is_protected_target=True),
                Node("DB-Isolated", "Isolated DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Server")
        graph.add_edge("Server", "DB-Reachable")

        res = compare_mitigation(graph, MitigationScenario(disabled_nodes=["Server"]))
        self.assertEqual(res.baseline_targets, ("DB-Reachable",))
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("DB-Reachable",))
        self.assertEqual(res.impact_count, 1)
        self.assertTrue(res.reachability_reduced)
        self.assertNotIn("DB-Isolated", res.lost_targets)

    def test_disable_intermediate_node_on_only_route(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Bridge", "Bridge Server", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Bridge")
        graph.add_edge("Bridge", "Target")

        res = compare_mitigation(graph, MitigationScenario(disabled_nodes=["Bridge"]))
        self.assertEqual(res.baseline_targets, ("Target",))
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("Target",))
        self.assertEqual(res.impact_count, 1)
        self.assertTrue(res.reachability_reduced)
        self.assertEqual(res.removed_paths, ((("Internet", "Bridge", "Target")),))

    def test_disable_edge_on_only_route(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Bridge", "Bridge Server", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Bridge")
        graph.add_edge("Bridge", "Target")

        res = compare_mitigation(
            graph,
            MitigationScenario(disabled_edges=[Edge("Bridge", "Target")]),
        )
        self.assertEqual(res.baseline_targets, ("Target",))
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("Target",))
        self.assertEqual(res.impact_count, 1)
        self.assertTrue(res.reachability_reduced)

    def test_alternative_route_preserves_reachability(self) -> None:
        # Diamond topology: Internet -> {B1, B2} -> Target
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("B1", "Branch 1", "server"),
                Node("B2", "Branch 2", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "B1")
        graph.add_edge("Internet", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        # Disabling only B1 leaves B2 route intact
        res = compare_mitigation(graph, MitigationScenario(disabled_nodes=["B1"]))
        self.assertEqual(res.baseline_targets, ("Target",))
        self.assertEqual(res.mitigated_targets, ("Target",))
        self.assertEqual(res.retained_targets, ("Target",))
        self.assertEqual(res.lost_targets, ())
        self.assertEqual(res.impact_count, 0)
        self.assertFalse(res.reachability_reduced)
        self.assertEqual(res.removed_paths, ((("Internet", "B1", "Target")),))
        self.assertEqual(res.mitigated_paths, ((("Internet", "B2", "Target")),))

        # Disabling both branches disconnects target
        res_both = compare_mitigation(
            graph, MitigationScenario(disabled_nodes=["B1", "B2"])
        )
        self.assertEqual(res_both.mitigated_targets, ())
        self.assertEqual(res_both.lost_targets, ("Target",))
        self.assertEqual(res_both.impact_count, 1)
        self.assertTrue(res_both.reachability_reduced)
        self.assertEqual(len(res_both.removed_paths), 2)
        self.assertEqual(res_both.mitigated_paths, ())

    def test_multiple_simultaneous_edges(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("B1", "Branch 1", "server"),
                Node("B2", "Branch 2", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "B1")
        graph.add_edge("Internet", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        res = compare_mitigation(
            graph,
            MitigationScenario(
                disabled_edges=[Edge("Internet", "B1"), Edge("Internet", "B2")]
            ),
        )
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("Target",))
        self.assertTrue(res.reachability_reduced)

    def test_combined_node_and_edge_removals(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("B1", "Branch 1", "server"),
                Node("B2", "Branch 2", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "B1")
        graph.add_edge("Internet", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        res = compare_mitigation(
            graph,
            MitigationScenario(
                disabled_nodes=["B1"],
                disabled_edges=[Edge("B2", "Target")],
            ),
        )
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("Target",))
        self.assertTrue(res.reachability_reduced)

    def test_edge_incident_to_disabled_node_is_valid_redundancy(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Mid", "Middle", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Mid")
        graph.add_edge("Mid", "Target")

        # Edge Mid -> Target is incident to disabled node Mid
        res = compare_mitigation(
            graph,
            MitigationScenario(
                disabled_nodes=["Mid"],
                disabled_edges=[Edge("Mid", "Target")],
            ),
        )
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("Target",))
        self.assertTrue(res.reachability_reduced)

    def test_rejection_of_entry_point_removal(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Target")

        with self.assertRaises(ValueError) as ctx:
            compare_mitigation(graph, MitigationScenario(disabled_nodes=["Internet"]))
        self.assertIn("Cannot disable entry point", str(ctx.exception))

    def test_rejection_of_protected_target_removal(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Target")

        with self.assertRaises(ValueError) as ctx:
            compare_mitigation(graph, MitigationScenario(disabled_nodes=["Target"]))
        self.assertIn("Cannot disable protected target", str(ctx.exception))

    def test_rejection_of_dual_role_node(self) -> None:
        graph = DirectedGraph(
            [
                Node("Dual", "Dual Role", "server", is_entry_point=True, is_protected_target=True),
            ]
        )
        with self.assertRaises(ValueError):
            compare_mitigation(graph, MitigationScenario(disabled_nodes=["Dual"]))

    def test_rejection_of_unknown_node(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        with self.assertRaises(KeyError):
            compare_mitigation(graph, MitigationScenario(disabled_nodes=["Ghost-Node"]))

    def test_rejection_of_unknown_edge(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Mid", "Mid", "server"),
                Node("Target", "Target DB", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Mid")
        with self.assertRaises(KeyError):
            # Mid -> Target does not exist in graph
            compare_mitigation(
                graph, MitigationScenario(disabled_edges=[Edge("Mid", "Target")])
            )

    def test_multiple_entry_points_preserves_reachability(self) -> None:
        # Entry-1 -> Mid -> Target; Entry-2 -> Target (direct)
        graph = DirectedGraph(
            [
                Node("Entry-1", "Entry 1", "external", is_entry_point=True),
                Node("Entry-2", "Entry 2", "external", is_entry_point=True),
                Node("Mid", "Middle", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry-1", "Mid")
        graph.add_edge("Mid", "Target")
        graph.add_edge("Entry-2", "Target")

        # Disabling Mid still leaves Target reachable from Entry-2
        res = compare_mitigation(graph, MitigationScenario(disabled_nodes=["Mid"]))
        self.assertEqual(res.baseline_targets, ("Target",))
        self.assertEqual(res.mitigated_targets, ("Target",))
        self.assertEqual(res.lost_targets, ())
        self.assertEqual(res.impact_count, 0)
        self.assertFalse(res.reachability_reduced)
        self.assertEqual(res.removed_paths, ((("Entry-1", "Mid", "Target")),))
        self.assertEqual(res.mitigated_paths, ((("Entry-2", "Target")),))

    def test_multiple_protected_targets_exact_loss(self) -> None:
        # Entry -> Bridge -> T1; Entry -> Direct -> T2
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Bridge", "Bridge", "server"),
                Node("Direct", "Direct", "server"),
                Node("T1", "Target 1", "database", is_protected_target=True),
                Node("T2", "Target 2", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Bridge")
        graph.add_edge("Bridge", "T1")
        graph.add_edge("Entry", "Direct")
        graph.add_edge("Direct", "T2")

        res = compare_mitigation(graph, MitigationScenario(disabled_nodes=["Bridge"]))
        self.assertEqual(res.baseline_targets, ("T1", "T2"))
        self.assertEqual(res.mitigated_targets, ("T2",))
        self.assertEqual(res.retained_targets, ("T2",))
        self.assertEqual(res.lost_targets, ("T1",))
        self.assertEqual(res.impact_count, 1)
        self.assertTrue(res.reachability_reduced)

    def test_cyclic_graph_and_self_loops(self) -> None:
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("A", "Node A", "server"),
                Node("B", "Node B", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "A")
        graph.add_edge("A", "B")
        graph.add_edge("B", "A")  # cycle
        graph.add_edge("A", "A")  # self loop
        graph.add_edge("B", "Target")

        # Disabling cycle back-edge B -> A leaves path Entry -> A -> B -> Target intact
        res1 = compare_mitigation(
            graph, MitigationScenario(disabled_edges=[Edge("B", "A")])
        )
        self.assertEqual(res1.mitigated_targets, ("Target",))
        self.assertEqual(res1.lost_targets, ())

        # Disabling forward edge A -> B disconnects Target
        res2 = compare_mitigation(
            graph, MitigationScenario(disabled_edges=[Edge("A", "B")])
        )
        self.assertEqual(res2.mitigated_targets, ())
        self.assertEqual(res2.lost_targets, ("Target",))


class MitigationPathComparisonTests(unittest.TestCase):
    """Test simple path comparison, limit enforcement, and truncation reporting."""

    def test_demo_topology_mitigation_paths(self) -> None:
        # Demo network: Internet -> Lab-PC -> Lab-Server -> {App-Server, Backup-Server} -> Student-DB
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Lab-PC", "Lab PC", "workstation"),
                Node("Lab-Server", "Lab Server", "server"),
                Node("App-Server", "App Server", "server"),
                Node("Backup-Server", "Backup Server", "server"),
                Node("Student-DB", "Student DB", "database", is_protected_target=True),
            ]
        )
        for u, v in (
            ("Internet", "Lab-PC"),
            ("Lab-PC", "Lab-Server"),
            ("Lab-Server", "App-Server"),
            ("Lab-Server", "Backup-Server"),
            ("App-Server", "Student-DB"),
            ("Backup-Server", "Student-DB"),
        ):
            graph.add_edge(u, v)

        # Mitigation 1: Disable App-Server
        res1 = compare_mitigation(
            graph, MitigationScenario(disabled_nodes=["App-Server"])
        )
        self.assertEqual(len(res1.baseline_paths), 2)
        self.assertEqual(len(res1.mitigated_paths), 1)
        self.assertEqual(len(res1.removed_paths), 1)
        self.assertEqual(
            res1.removed_paths[0],
            ("Internet", "Lab-PC", "Lab-Server", "App-Server", "Student-DB"),
        )
        self.assertEqual(
            res1.mitigated_paths[0],
            ("Internet", "Lab-PC", "Lab-Server", "Backup-Server", "Student-DB"),
        )
        self.assertTrue(res1.path_comparison_complete)
        self.assertEqual(res1.warnings, ())

        # Mitigation 2: Disable choke-point edge Lab-PC -> Lab-Server
        res2 = compare_mitigation(
            graph,
            MitigationScenario(disabled_edges=[Edge("Lab-PC", "Lab-Server")]),
        )
        self.assertEqual(len(res2.baseline_paths), 2)
        self.assertEqual(len(res2.mitigated_paths), 0)
        self.assertEqual(len(res2.removed_paths), 2)
        self.assertEqual(res2.lost_targets, ("Student-DB",))
        self.assertTrue(res2.path_comparison_complete)

    def test_invalid_path_limits_raise(self) -> None:
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Target")
        scenario = MitigationScenario()

        with self.assertRaises(ValueError):
            compare_mitigation(graph, scenario, max_paths=0)
        with self.assertRaises(ValueError):
            compare_mitigation(graph, scenario, max_paths=-5)
        with self.assertRaises(ValueError):
            compare_mitigation(graph, scenario, max_depth=-1)

    def test_baseline_truncated_by_max_paths(self) -> None:
        # Diamond graph with 2 paths, capped at max_paths=1
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("B1", "Branch 1", "server"),
                Node("B2", "Branch 2", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "B1")
        graph.add_edge("Entry", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        res = compare_mitigation(
            graph,
            MitigationScenario(disabled_nodes=["B1"]),
            max_paths=1,
        )
        self.assertTrue(res.baseline_truncated)
        self.assertFalse(res.mitigated_truncated)
        self.assertFalse(res.path_comparison_complete)
        self.assertTrue(any("incomplete" in w.lower() for w in res.warnings))
        self.assertTrue(any("baseline" in w.lower() for w in res.warnings))

    def test_exact_max_paths_not_truncated(self) -> None:
        # 2 paths, max_paths=2 -> NOT truncated
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("B1", "Branch 1", "server"),
                Node("B2", "Branch 2", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "B1")
        graph.add_edge("Entry", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        res = compare_mitigation(graph, MitigationScenario(), max_paths=2)
        self.assertEqual(len(res.baseline_paths), 2)
        self.assertFalse(res.baseline_truncated)
        self.assertFalse(res.mitigated_truncated)
        self.assertTrue(res.path_comparison_complete)

    def test_max_depth_truncation(self) -> None:
        # Path length = 3 edges (Entry -> N1 -> N2 -> Target)
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("N1", "Node 1", "server"),
                Node("N2", "Node 2", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "N1")
        graph.add_edge("N1", "N2")
        graph.add_edge("N2", "Target")

        # max_depth=2 prunes the 3-edge path
        res = compare_mitigation(graph, MitigationScenario(), max_depth=2)
        self.assertEqual(res.baseline_paths, ())
        self.assertTrue(res.baseline_truncated)
        self.assertFalse(res.path_comparison_complete)


class IsolationAndRegressionTests(unittest.TestCase):
    """Test graph isolation, baseline preservation, and regression across prior milestones."""

    def test_baseline_graph_not_mutated(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Server", "Server", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Server")
        graph.add_edge("Server", "Target")

        v_count = graph.vertex_count
        e_count = graph.edge_count
        nodes_before = graph.node_ids()
        edges_before = graph.edges()

        # Run comparison with multiple component removals
        compare_mitigation(
            graph,
            MitigationScenario(
                disabled_nodes=["Server"],
                disabled_edges=[Edge("Internet", "Server")],
            ),
        )

        self.assertEqual(graph.vertex_count, v_count)
        self.assertEqual(graph.edge_count, e_count)
        self.assertEqual(graph.node_ids(), nodes_before)
        self.assertEqual(graph.edges(), edges_before)

    def test_sequential_scenarios_are_independent(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("B1", "Branch 1", "server"),
                Node("B2", "Branch 2", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "B1")
        graph.add_edge("Internet", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        res_a = compare_mitigation(graph, MitigationScenario(disabled_nodes=["B1"]))
        res_b = compare_mitigation(graph, MitigationScenario(disabled_nodes=["B2"]))

        self.assertEqual(res_a.removed_paths, ((("Internet", "B1", "Target")),))
        self.assertEqual(res_a.mitigated_paths, ((("Internet", "B2", "Target")),))

        self.assertEqual(res_b.removed_paths, ((("Internet", "B2", "Target")),))
        self.assertEqual(res_b.mitigated_paths, ((("Internet", "B1", "Target")),))

    def test_failed_validation_does_not_mutate_graph(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Target")
        v_count = graph.vertex_count

        with self.assertRaises(ValueError):
            compare_mitigation(graph, MitigationScenario(disabled_nodes=["Internet"]))

        self.assertEqual(graph.vertex_count, v_count)

    def test_m3_critical_analysis_unchanged_after_mitigation(self) -> None:
        graph = DirectedGraph(
            [
                Node("Internet", "Internet", "external", is_entry_point=True),
                Node("Server", "Server", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Internet", "Server")
        graph.add_edge("Server", "Target")

        crit_nodes_before = analyze_critical_nodes(graph)
        crit_edges_before = analyze_critical_edges(graph)

        compare_mitigation(graph, MitigationScenario(disabled_nodes=["Server"]))

        crit_nodes_after = analyze_critical_nodes(graph)
        crit_edges_after = analyze_critical_edges(graph)

        self.assertEqual(crit_nodes_before, crit_nodes_after)
        self.assertEqual(crit_edges_before, crit_edges_after)

    def test_insertion_order_invariance(self) -> None:
        g1 = DirectedGraph(
            [
                Node("E", "E", "external", is_entry_point=True),
                Node("A", "A", "server"),
                Node("B", "B", "server"),
                Node("T", "T", "database", is_protected_target=True),
            ]
        )
        g1.add_edge("E", "A")
        g1.add_edge("E", "B")
        g1.add_edge("A", "T")
        g1.add_edge("B", "T")

        g2 = DirectedGraph(
            [
                Node("T", "T", "database", is_protected_target=True),
                Node("B", "B", "server"),
                Node("A", "A", "server"),
                Node("E", "E", "external", is_entry_point=True),
            ]
        )
        g2.add_edge("B", "T")
        g2.add_edge("A", "T")
        g2.add_edge("E", "B")
        g2.add_edge("E", "A")

        scenario = MitigationScenario(disabled_nodes=["A"])
        r1 = compare_mitigation(g1, scenario)
        r2 = compare_mitigation(g2, scenario)

        self.assertEqual(r1.baseline_targets, r2.baseline_targets)
        self.assertEqual(r1.mitigated_targets, r2.mitigated_targets)
        self.assertEqual(r1.lost_targets, r2.lost_targets)
        self.assertEqual(r1.baseline_paths, r2.baseline_paths)
        self.assertEqual(r1.mitigated_paths, r2.mitigated_paths)
        self.assertEqual(r1.removed_paths, r2.removed_paths)


if __name__ == "__main__":
    unittest.main()
