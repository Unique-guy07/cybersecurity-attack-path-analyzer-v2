"""Unit tests for critical-node and critical-edge analysis (Milestone 3)."""

import unittest
from dataclasses import FrozenInstanceError

from src.attack_path_analyzer import (
    DirectedGraph,
    Edge,
    EdgeImpact,
    Node,
    NodeImpact,
    analyze_critical_edges,
    analyze_critical_nodes,
)


class AnalysisDataContractTests(unittest.TestCase):
    """Test immutability, fields, and validation for NodeImpact and EdgeImpact."""

    def test_node_impact_fields_and_immutability(self) -> None:
        impact = NodeImpact(
            node_id="Router-1",
            baseline_targets=("DB",),
            retained_targets=(),
            lost_targets=("DB",),
            impact_count=1,
            is_critical=True,
        )
        self.assertEqual(impact.node_id, "Router-1")
        self.assertEqual(impact.baseline_targets, ("DB",))
        self.assertEqual(impact.retained_targets, ())
        self.assertEqual(impact.lost_targets, ("DB",))
        self.assertEqual(impact.impact_count, 1)
        self.assertTrue(impact.is_critical)

        with self.assertRaises(FrozenInstanceError):
            impact.is_critical = False  # type: ignore[misc]

    def test_edge_impact_fields_and_immutability(self) -> None:
        impact = EdgeImpact(
            source="Firewall",
            target="Server",
            baseline_targets=("DB-1", "DB-2"),
            retained_targets=("DB-2",),
            lost_targets=("DB-1",),
            impact_count=1,
            is_critical=True,
        )
        self.assertEqual(impact.source, "Firewall")
        self.assertEqual(impact.target, "Server")
        self.assertEqual(impact.baseline_targets, ("DB-1", "DB-2"))
        self.assertEqual(impact.retained_targets, ("DB-2",))
        self.assertEqual(impact.lost_targets, ("DB-1",))
        self.assertEqual(impact.impact_count, 1)
        self.assertTrue(impact.is_critical)

        with self.assertRaises(FrozenInstanceError):
            impact.source = "Other"  # type: ignore[misc]

    def test_node_impact_validation(self) -> None:
        with self.assertRaises(ValueError):
            NodeImpact("", (), (), (), 0, False)
        with self.assertRaises(TypeError):
            NodeImpact("N1", [], (), (), 0, False)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            NodeImpact("N1", (), [], (), 0, False)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            NodeImpact("N1", (), (), [], 0, False)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            NodeImpact("N1", (), (), (), -1, False)
        with self.assertRaises(TypeError):
            NodeImpact("N1", (), (), (), 0, "false")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            # is_critical mismatch with impact_count
            NodeImpact("N1", ("T",), (), ("T",), 1, False)
        with self.assertRaises(ValueError):
            # impact_count mismatch with len(lost_targets)
            NodeImpact("N1", ("T",), (), ("T",), 2, True)

    def test_edge_impact_validation(self) -> None:
        with self.assertRaises(ValueError):
            EdgeImpact("", "B", (), (), (), 0, False)
        with self.assertRaises(ValueError):
            EdgeImpact("A", "", (), (), (), 0, False)
        with self.assertRaises(TypeError):
            EdgeImpact("A", "B", [], (), (), 0, False)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            EdgeImpact("A", "B", (), [], (), 0, False)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            EdgeImpact("A", "B", (), (), [], 0, False)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            EdgeImpact("A", "B", (), (), (), -1, False)
        with self.assertRaises(TypeError):
            EdgeImpact("A", "B", (), (), (), 0, 1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            # is_critical mismatch with impact_count
            EdgeImpact("A", "B", (), (), (), 0, True)
        with self.assertRaises(ValueError):
            # impact_count mismatch with len(lost_targets)
            EdgeImpact("A", "B", ("T",), (), ("T",), 0, False)


class CriticalAnalysisTests(unittest.TestCase):
    """Test critical-node and critical-edge analysis on various network topologies."""

    def test_invalid_graph_type_raises(self) -> None:
        with self.assertRaises(TypeError):
            analyze_critical_nodes(None)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            analyze_critical_edges("not a graph")  # type: ignore[arg-type]

    def test_empty_graph(self) -> None:
        graph = DirectedGraph()
        self.assertEqual(analyze_critical_nodes(graph), ())
        self.assertEqual(analyze_critical_edges(graph), ())

    def test_graph_with_no_entry_points(self) -> None:
        graph = DirectedGraph(
            [
                Node("A", "A", "workstation"),
                Node("B", "B", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("A", "B")
        graph.add_edge("B", "Target")

        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 2)  # A and B
        for impact in node_impacts:
            self.assertEqual(impact.baseline_targets, ())
            self.assertEqual(impact.retained_targets, ())
            self.assertEqual(impact.lost_targets, ())
            self.assertEqual(impact.impact_count, 0)
            self.assertFalse(impact.is_critical)

        edge_impacts = analyze_critical_edges(graph)
        self.assertEqual(len(edge_impacts), 2)
        for impact in edge_impacts:
            self.assertEqual(impact.baseline_targets, ())
            self.assertEqual(impact.impact_count, 0)
            self.assertFalse(impact.is_critical)

    def test_graph_with_no_protected_targets(self) -> None:
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Mid", "Mid", "workstation"),
                Node("End", "End", "server"),
            ]
        )
        graph.add_edge("Entry", "Mid")
        graph.add_edge("Mid", "End")

        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 2)  # Mid and End
        for impact in node_impacts:
            self.assertEqual(impact.baseline_targets, ())
            self.assertEqual(impact.lost_targets, ())
            self.assertEqual(impact.impact_count, 0)
            self.assertFalse(impact.is_critical)

        edge_impacts = analyze_critical_edges(graph)
        self.assertEqual(len(edge_impacts), 2)
        for impact in edge_impacts:
            self.assertEqual(impact.baseline_targets, ())
            self.assertEqual(impact.impact_count, 0)
            self.assertFalse(impact.is_critical)

    def test_graph_with_no_intermediate_nodes(self) -> None:
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Target")

        # Candidate nodes must be intermediate (neither entry nor target)
        self.assertEqual(analyze_critical_nodes(graph), ())

        edge_impacts = analyze_critical_edges(graph)
        self.assertEqual(len(edge_impacts), 1)
        impact = edge_impacts[0]
        self.assertEqual(impact.source, "Entry")
        self.assertEqual(impact.target, "Target")
        self.assertEqual(impact.baseline_targets, ("Target",))
        self.assertEqual(impact.retained_targets, ())
        self.assertEqual(impact.lost_targets, ("Target",))
        self.assertEqual(impact.impact_count, 1)
        self.assertTrue(impact.is_critical)

    def test_graph_with_no_edges(self) -> None:
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Mid", "Mid", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 1)
        self.assertEqual(node_impacts[0].node_id, "Mid")
        self.assertEqual(node_impacts[0].baseline_targets, ())
        self.assertEqual(node_impacts[0].impact_count, 0)
        self.assertFalse(node_impacts[0].is_critical)

        self.assertEqual(analyze_critical_edges(graph), ())

    def test_single_path_all_intermediates_critical(self) -> None:
        # Linear bridge: Entry -> N1 -> N2 -> Target
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("N1", "Node 1", "workstation"),
                Node("N2", "Node 2", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "N1")
        graph.add_edge("N1", "N2")
        graph.add_edge("N2", "Target")

        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 2)
        for impact in node_impacts:
            self.assertEqual(impact.baseline_targets, ("Target",))
            self.assertEqual(impact.retained_targets, ())
            self.assertEqual(impact.lost_targets, ("Target",))
            self.assertEqual(impact.impact_count, 1)
            self.assertTrue(impact.is_critical)

        edge_impacts = analyze_critical_edges(graph)
        self.assertEqual(len(edge_impacts), 3)
        for impact in edge_impacts:
            self.assertEqual(impact.baseline_targets, ("Target",))
            self.assertEqual(impact.retained_targets, ())
            self.assertEqual(impact.lost_targets, ("Target",))
            self.assertEqual(impact.impact_count, 1)
            self.assertTrue(impact.is_critical)

    def test_redundant_paths_no_single_component_critical(self) -> None:
        # Diamond topology: Entry -> {B1, B2} -> Target
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("B1", "Branch 1", "workstation"),
                Node("B2", "Branch 2", "workstation"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "B1")
        graph.add_edge("Entry", "B2")
        graph.add_edge("B1", "Target")
        graph.add_edge("B2", "Target")

        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 2)
        for impact in node_impacts:
            self.assertEqual(impact.baseline_targets, ("Target",))
            self.assertEqual(impact.retained_targets, ("Target",))
            self.assertEqual(impact.lost_targets, ())
            self.assertEqual(impact.impact_count, 0)
            self.assertFalse(impact.is_critical)

        edge_impacts = analyze_critical_edges(graph)
        self.assertEqual(len(edge_impacts), 4)
        for impact in edge_impacts:
            self.assertEqual(impact.baseline_targets, ("Target",))
            self.assertEqual(impact.retained_targets, ("Target",))
            self.assertEqual(impact.lost_targets, ())
            self.assertEqual(impact.impact_count, 0)
            self.assertFalse(impact.is_critical)

    def test_demo_topology_critical_and_non_critical_components(self) -> None:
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

        node_impacts = {i.node_id: i for i in analyze_critical_nodes(graph)}
        self.assertEqual(set(node_impacts.keys()), {"App-Server", "Backup-Server", "Lab-PC", "Lab-Server"})

        # Choke-point nodes are critical
        self.assertTrue(node_impacts["Lab-PC"].is_critical)
        self.assertEqual(node_impacts["Lab-PC"].lost_targets, ("Student-DB",))
        self.assertEqual(node_impacts["Lab-PC"].impact_count, 1)

        self.assertTrue(node_impacts["Lab-Server"].is_critical)
        self.assertEqual(node_impacts["Lab-Server"].lost_targets, ("Student-DB",))
        self.assertEqual(node_impacts["Lab-Server"].impact_count, 1)

        # Redundant branch nodes are non-critical
        self.assertFalse(node_impacts["App-Server"].is_critical)
        self.assertEqual(node_impacts["App-Server"].lost_targets, ())
        self.assertEqual(node_impacts["App-Server"].retained_targets, ("Student-DB",))
        self.assertEqual(node_impacts["App-Server"].impact_count, 0)

        self.assertFalse(node_impacts["Backup-Server"].is_critical)
        self.assertEqual(node_impacts["Backup-Server"].lost_targets, ())
        self.assertEqual(node_impacts["Backup-Server"].retained_targets, ("Student-DB",))
        self.assertEqual(node_impacts["Backup-Server"].impact_count, 0)

        edge_impacts = {(i.source, i.target): i for i in analyze_critical_edges(graph)}
        self.assertEqual(len(edge_impacts), 6)

        # Choke-point edges are critical
        self.assertTrue(edge_impacts[("Internet", "Lab-PC")].is_critical)
        self.assertEqual(edge_impacts[("Internet", "Lab-PC")].lost_targets, ("Student-DB",))

        self.assertTrue(edge_impacts[("Lab-PC", "Lab-Server")].is_critical)
        self.assertEqual(edge_impacts[("Lab-PC", "Lab-Server")].lost_targets, ("Student-DB",))

        # Redundant edges are non-critical
        self.assertFalse(edge_impacts[("Lab-Server", "App-Server")].is_critical)
        self.assertFalse(edge_impacts[("Lab-Server", "Backup-Server")].is_critical)
        self.assertFalse(edge_impacts[("App-Server", "Student-DB")].is_critical)
        self.assertFalse(edge_impacts[("Backup-Server", "Student-DB")].is_critical)

    def test_multiple_entry_points_preserves_reachability(self) -> None:
        # Entry-1 -> Mid -> Target; Entry-2 -> Target (direct)
        graph = DirectedGraph(
            [
                Node("Entry-1", "Entry 1", "external", is_entry_point=True),
                Node("Entry-2", "Entry 2", "external", is_entry_point=True),
                Node("Mid", "Middle", "workstation"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry-1", "Mid")
        graph.add_edge("Mid", "Target")
        graph.add_edge("Entry-2", "Target")

        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 1)
        mid_impact = node_impacts[0]
        self.assertEqual(mid_impact.node_id, "Mid")
        # Mid is non-critical because Entry-2 still reaches Target
        self.assertFalse(mid_impact.is_critical)
        self.assertEqual(mid_impact.retained_targets, ("Target",))
        self.assertEqual(mid_impact.lost_targets, ())
        self.assertEqual(mid_impact.impact_count, 0)

    def test_multiple_protected_targets_selective_loss(self) -> None:
        # Entry -> Bridge -> T1
        # Entry -> Bridge -> T2
        # Entry -> Direct -> T3
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Bridge", "Bridge", "server"),
                Node("Direct", "Direct", "server"),
                Node("T1", "Target 1", "database", is_protected_target=True),
                Node("T2", "Target 2", "database", is_protected_target=True),
                Node("T3", "Target 3", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Bridge")
        graph.add_edge("Bridge", "T1")
        graph.add_edge("Bridge", "T2")
        graph.add_edge("Entry", "Direct")
        graph.add_edge("Direct", "T3")

        node_impacts = {i.node_id: i for i in analyze_critical_nodes(graph)}
        self.assertEqual(node_impacts["Bridge"].baseline_targets, ("T1", "T2", "T3"))
        self.assertEqual(node_impacts["Bridge"].retained_targets, ("T3",))
        self.assertEqual(node_impacts["Bridge"].lost_targets, ("T1", "T2"))
        self.assertEqual(node_impacts["Bridge"].impact_count, 2)
        self.assertTrue(node_impacts["Bridge"].is_critical)

        self.assertEqual(node_impacts["Direct"].retained_targets, ("T1", "T2"))
        self.assertEqual(node_impacts["Direct"].lost_targets, ("T3",))
        self.assertEqual(node_impacts["Direct"].impact_count, 1)
        self.assertTrue(node_impacts["Direct"].is_critical)

    def test_disconnected_target_not_in_baseline_nor_lost(self) -> None:
        # Entry -> Mid -> T-Reachable; T-Disconnected is isolated
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Mid", "Middle", "server"),
                Node("T-Reachable", "Reachable Target", "database", is_protected_target=True),
                Node("T-Disconnected", "Disconnected Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Mid")
        graph.add_edge("Mid", "T-Reachable")

        node_impacts = analyze_critical_nodes(graph)
        self.assertEqual(len(node_impacts), 1)
        impact = node_impacts[0]
        self.assertEqual(impact.baseline_targets, ("T-Reachable",))
        self.assertEqual(impact.retained_targets, ())
        self.assertEqual(impact.lost_targets, ("T-Reachable",))
        self.assertEqual(impact.impact_count, 1)
        self.assertTrue(impact.is_critical)

    def test_exclusion_of_entry_points_and_targets_from_node_candidates(self) -> None:
        graph = DirectedGraph(
            [
                Node("E1", "Entry 1", "external", is_entry_point=True),
                Node("E2_and_T1", "Dual Role", "server", is_entry_point=True, is_protected_target=True),
                Node("Mid", "Intermediate", "server"),
                Node("T2", "Target 2", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("E1", "Mid")
        graph.add_edge("Mid", "T2")
        graph.add_edge("E1", "E2_and_T1")

        node_impacts = analyze_critical_nodes(graph)
        evaluated_nodes = [i.node_id for i in node_impacts]
        self.assertEqual(evaluated_nodes, ["Mid"])
        self.assertNotIn("E1", evaluated_nodes)
        self.assertNotIn("E2_and_T1", evaluated_nodes)
        self.assertNotIn("T2", evaluated_nodes)

    def test_self_loops_handling(self) -> None:
        # Entry -> Mid -> Target, with self-loops on Mid
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Mid", "Middle", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Mid")
        graph.add_edge("Mid", "Target")
        graph.add_edge("Mid", "Mid")

        edge_impacts = {(i.source, i.target): i for i in analyze_critical_edges(graph)}
        self.assertIn(("Mid", "Mid"), edge_impacts)
        self.assertFalse(edge_impacts[("Mid", "Mid")].is_critical)
        self.assertEqual(edge_impacts[("Mid", "Mid")].impact_count, 0)
        self.assertEqual(edge_impacts[("Mid", "Mid")].retained_targets, ("Target",))

        # Main route edges remain critical
        self.assertTrue(edge_impacts[("Entry", "Mid")].is_critical)
        self.assertTrue(edge_impacts[("Mid", "Target")].is_critical)

    def test_cyclic_graph_handling(self) -> None:
        # Entry -> A -> B -> Target, with cycle B -> A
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
        graph.add_edge("B", "Target")
        graph.add_edge("B", "A")

        node_impacts = {i.node_id: i for i in analyze_critical_nodes(graph)}
        self.assertTrue(node_impacts["A"].is_critical)
        self.assertTrue(node_impacts["B"].is_critical)

        edge_impacts = {(i.source, i.target): i for i in analyze_critical_edges(graph)}
        # Removing back-edge B -> A does not prevent reachability to Target
        self.assertFalse(edge_impacts[("B", "A")].is_critical)
        self.assertEqual(edge_impacts[("B", "A")].impact_count, 0)
        # Forward edges are critical
        self.assertTrue(edge_impacts[("Entry", "A")].is_critical)
        self.assertTrue(edge_impacts[("A", "B")].is_critical)
        self.assertTrue(edge_impacts[("B", "Target")].is_critical)

    def test_reverse_edge_independence(self) -> None:
        # Entry -> A <-> B -> Target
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
        graph.add_edge("B", "A")
        graph.add_edge("B", "Target")

        edge_impacts = {(i.source, i.target): i for i in analyze_critical_edges(graph)}
        # Removing A -> B disconnects Target
        self.assertTrue(edge_impacts[("A", "B")].is_critical)
        # Removing B -> A does not disconnect Target
        self.assertFalse(edge_impacts[("B", "A")].is_critical)

    def test_original_graph_is_not_mutated(self) -> None:
        graph = DirectedGraph(
            [
                Node("Entry", "Entry", "external", is_entry_point=True),
                Node("Mid", "Middle", "server"),
                Node("Target", "Target", "database", is_protected_target=True),
            ]
        )
        graph.add_edge("Entry", "Mid")
        graph.add_edge("Mid", "Target")

        initial_node_count = graph.vertex_count
        initial_edge_count = graph.edge_count
        initial_nodes = graph.node_ids()
        initial_edges = graph.edges()

        analyze_critical_nodes(graph)
        analyze_critical_edges(graph)

        self.assertEqual(graph.vertex_count, initial_node_count)
        self.assertEqual(graph.edge_count, initial_edge_count)
        self.assertEqual(graph.node_ids(), initial_nodes)
        self.assertEqual(graph.edges(), initial_edges)

    def test_deterministic_lexicographical_ordering(self) -> None:
        # Create graphs with different insertion orders
        g1 = DirectedGraph(
            [
                Node("E", "E", "external", is_entry_point=True),
                Node("Z", "Z", "server"),
                Node("M", "M", "server"),
                Node("A", "A", "server"),
                Node("T", "T", "database", is_protected_target=True),
            ]
        )
        g1.add_edge("E", "Z")
        g1.add_edge("Z", "M")
        g1.add_edge("M", "A")
        g1.add_edge("A", "T")

        g2 = DirectedGraph(
            [
                Node("T", "T", "database", is_protected_target=True),
                Node("A", "A", "server"),
                Node("M", "M", "server"),
                Node("Z", "Z", "server"),
                Node("E", "E", "external", is_entry_point=True),
            ]
        )
        g2.add_edge("A", "T")
        g2.add_edge("M", "A")
        g2.add_edge("Z", "M")
        g2.add_edge("E", "Z")

        nodes1 = [i.node_id for i in analyze_critical_nodes(g1)]
        nodes2 = [i.node_id for i in analyze_critical_nodes(g2)]
        self.assertEqual(nodes1, ["A", "M", "Z"])
        self.assertEqual(nodes2, ["A", "M", "Z"])

        edges1 = [(i.source, i.target) for i in analyze_critical_edges(g1)]
        edges2 = [(i.source, i.target) for i in analyze_critical_edges(g2)]
        expected_edges = [("A", "T"), ("E", "Z"), ("M", "A"), ("Z", "M")]
        self.assertEqual(edges1, expected_edges)
        self.assertEqual(edges2, expected_edges)


if __name__ == "__main__":
    unittest.main()
