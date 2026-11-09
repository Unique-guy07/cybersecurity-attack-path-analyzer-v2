"""Unit tests for the transition-preserving directed multigraph."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import unittest

from src.attack_path_analyzer import MultiDirectedGraph, MultiEdge, Node


class MultiDirectedGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.node_a = Node("a", "A", "host")
        self.node_b = Node("b", "B", "host")
        self.graph = MultiDirectedGraph([self.node_a, self.node_b])

    def test_empty_graph_and_basic_nodes(self) -> None:
        graph = MultiDirectedGraph()
        self.assertTrue(graph.is_empty())
        self.assertEqual(graph.vertex_count, 0)
        self.assertEqual(graph.edge_count, 0)
        self.assertEqual(self.graph.node_ids(), ("a", "b"))

    def test_node_addition_and_removal_removes_incident_edges(self) -> None:
        self.graph.add_edge("a", "b", "t1")
        self.graph.add_edge("b", "a", "t2")
        self.graph.remove_node("b")
        self.assertEqual(self.graph.vertex_count, 1)
        self.assertEqual(self.graph.edge_count, 0)
        self.assertFalse(self.graph.has_node("b"))

    def test_edge_addition_lookup_and_removal(self) -> None:
        self.graph.add_edge("a", "b", "t1", label="SSH", weakness="CWE-287")
        edge = self.graph.get_edge("t1")
        self.assertEqual(edge, MultiEdge("a", "b", "t1", weakness="CWE-287", label="SSH"))
        self.assertTrue(self.graph.has_edge("a", "b"))
        self.assertTrue(self.graph.has_edge("a", "b", "t1"))
        self.graph.remove_edge("t1")
        self.assertFalse(self.graph.has_edge("a", "b"))
        with self.assertRaises(KeyError):
            self.graph.get_edge("t1")

    def test_parallel_edges_have_unique_keys(self) -> None:
        self.graph.add_edge("a", "b", "t2", label="B")
        self.graph.add_edge("a", "b", "t1", label="A")
        self.assertEqual(tuple(edge.key for edge in self.graph.edges_between("a", "b")), ("t1", "t2"))
        self.assertEqual(self.graph.get_edges_between("a", "b"), self.graph.edges_between("a", "b"))
        self.assertEqual(self.graph.edge_count, 2)
        self.assertEqual(self.graph.out_degree("a"), 2)
        self.assertEqual(self.graph.in_degree("b"), 2)
        with self.assertRaises(ValueError):
            self.graph.add_edge("b", "a", "t1")

    def test_missing_nodes_and_duplicate_nodes_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.graph.add_node(self.node_a)
        with self.assertRaises(KeyError):
            self.graph.add_edge("missing", "b", "t1")
        with self.assertRaises(KeyError):
            self.graph.add_edge("a", "missing", "t1")
        with self.assertRaises(KeyError):
            self.graph.remove_node("missing")

    def test_incoming_outgoing_predecessors_and_successors(self) -> None:
        self.graph.add_edge("a", "b", "t1")
        self.graph.add_edge("a", "b", "t2")
        self.graph.add_edge("b", "a", "t3")
        self.assertEqual(tuple(edge.key for edge in self.graph.outgoing_edges("a")), ("t1", "t2"))
        self.assertEqual(tuple(edge.key for edge in self.graph.incoming_edges("a")), ("t3",))
        self.assertEqual(self.graph.predecessors("a"), ("b",))
        self.assertEqual(self.graph.successors("a"), ("b",))

    def test_self_loop_and_degree_counting(self) -> None:
        self.graph.add_edge("a", "a", "loop")
        self.assertEqual(self.graph.in_degree("a"), 1)
        self.assertEqual(self.graph.out_degree("a"), 1)
        self.assertEqual(self.graph.edges_between("a", "a")[0].key, "loop")

    def test_deterministic_iteration(self) -> None:
        self.graph.add_edge("b", "a", "t2")
        self.graph.add_edge("a", "b", "t3")
        self.graph.add_edge("a", "b", "t1")
        self.assertEqual(
            tuple((edge.source, edge.target, edge.key) for edge in self.graph.edges()),
            (("a", "b", "t1"), ("a", "b", "t3"), ("b", "a", "t2")),
        )

    def test_invalid_edges_and_immutable_records(self) -> None:
        with self.assertRaises(TypeError):
            self.graph.add_edge("a", "b", 1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.graph.add_edge("a", "b", " ")
        with self.assertRaises(TypeError):
            self.graph.add_edge("a", "b", "t1", label=1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.graph.add_edge("a", "b", "t2", condition="not valid syntax")
        self.graph.add_edge("a", "b", "t1")
        with self.assertRaises(FrozenInstanceError):
            self.graph.get_edge("t1").label = "changed"  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
