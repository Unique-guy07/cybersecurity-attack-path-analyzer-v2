import unittest

from src.attack_path_analyzer import DirectedGraph, Edge, Node


def node(node_id: str, **kwargs: object) -> Node:
    return Node(node_id, node_id, "server", **kwargs)


class NodeTests(unittest.TestCase):
    def test_valid_node_defaults_and_fields(self) -> None:
        item = Node("db", "Student DB", "database")
        self.assertEqual(item.id, "db")
        self.assertEqual(item.sensitivity, "normal")
        self.assertFalse(item.is_entry_point)
        self.assertFalse(item.is_protected_target)

    def test_node_fields_are_validated(self) -> None:
        with self.assertRaises(ValueError):
            Node(" ", "label", "server")
        with self.assertRaises(ValueError):
            Node("id", "", "server")
        with self.assertRaises(ValueError):
            Node("id", "label", " ")
        with self.assertRaises(ValueError):
            Node("id", "label", "server", sensitivity="")
        with self.assertRaises(ValueError):
            Node("id", "label", "server", sensitivity="  ")
        with self.assertRaises(TypeError):
            Node("id", "label", "server", is_entry_point=1)
        with self.assertRaises(TypeError):
            Node("id", "label", "server", is_protected_target=1)

    def test_node_is_immutable(self) -> None:
        item = node("a")
        with self.assertRaises(AttributeError):
            item.id = "b"  # type: ignore[misc]


class DirectedGraphTests(unittest.TestCase):
    def test_empty_graph(self) -> None:
        graph = DirectedGraph()
        self.assertTrue(graph.is_empty())
        self.assertEqual(graph.vertex_count, 0)
        self.assertEqual(graph.edge_count, 0)
        self.assertEqual(graph.node_ids(), ())
        self.assertEqual(graph.edges(), ())

    def test_nodes_and_counts(self) -> None:
        graph = DirectedGraph([node("b"), node("a")])
        graph.add_edge("a", "b")
        self.assertFalse(graph.is_empty())
        self.assertEqual(graph.vertex_count, 2)
        self.assertEqual(graph.edge_count, 1)
        self.assertEqual(graph.node_ids(), ("a", "b"))

    def test_duplicate_node_is_rejected(self) -> None:
        graph = DirectedGraph([node("a")])
        with self.assertRaises(ValueError):
            graph.add_node(node("a"))

    def test_has_node_and_missing_node_queries(self) -> None:
        graph = DirectedGraph([node("a")])
        self.assertTrue(graph.has_node("a"))
        self.assertFalse(graph.has_node("missing"))
        with self.assertRaises(KeyError):
            graph.get_node("missing")

    def test_invalid_node_type_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            DirectedGraph(["not a node"])  # type: ignore[list-item]

    def test_directed_edges_and_reverse_edges(self) -> None:
        graph = DirectedGraph([node("a"), node("b")])
        graph.add_edge("a", "b")
        self.assertTrue(graph.has_edge("a", "b"))
        self.assertFalse(graph.has_edge("b", "a"))
        graph.add_edge("b", "a")
        self.assertEqual(graph.edges(), (Edge("a", "b"), Edge("b", "a")))

    def test_duplicate_edge_is_rejected(self) -> None:
        graph = DirectedGraph([node("a"), node("b")])
        graph.add_edge("a", "b")
        with self.assertRaises(ValueError):
            graph.add_edge("a", "b")

    def test_missing_edge_endpoint_is_rejected(self) -> None:
        graph = DirectedGraph([node("a")])
        with self.assertRaises(KeyError):
            graph.add_edge("missing", "a")
        with self.assertRaises(KeyError):
            graph.add_edge("a", "missing")

    def test_edge_model_validates_and_is_immutable(self) -> None:
        edge = Edge("a", "b")
        self.assertEqual(edge.source, "a")
        self.assertEqual(edge.target, "b")
        with self.assertRaises(ValueError):
            Edge("", "b")
        with self.assertRaises(ValueError):
            Edge("a", "")
        with self.assertRaises(ValueError):
            Edge(" ", "b")
        with self.assertRaises(ValueError):
            Edge("a", " ")
        with self.assertRaises(ValueError):
            Edge(1, "b")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Edge("a", 2)  # type: ignore[arg-type]
        with self.assertRaises(AttributeError):
            edge.source = "changed"  # type: ignore[misc]

    def test_self_loop_is_allowed(self) -> None:
        graph = DirectedGraph([node("a")])
        graph.add_edge("a", "a")
        self.assertTrue(graph.has_edge("a", "a"))
        self.assertEqual(graph.outgoing_neighbors("a"), ("a",))
        self.assertEqual(graph.incoming_neighbors("a"), ("a",))

    def test_node_removal_removes_incident_edges(self) -> None:
        graph = DirectedGraph([node("a"), node("b"), node("c")])
        graph.add_edge("a", "b")
        graph.add_edge("b", "a")
        graph.add_edge("b", "c")
        graph.remove_node("b")
        self.assertEqual(graph.node_ids(), ("a", "c"))
        self.assertEqual(graph.edges(), ())

    def test_edge_removal_preserves_unrelated_edges(self) -> None:
        graph = DirectedGraph([node("a"), node("b"), node("c")])
        graph.add_edge("a", "b")
        graph.add_edge("a", "c")
        graph.remove_edge("a", "b")
        self.assertFalse(graph.has_edge("a", "b"))
        self.assertTrue(graph.has_edge("a", "c"))

    def test_nonexistent_removals_raise(self) -> None:
        graph = DirectedGraph([node("a")])
        with self.assertRaises(KeyError):
            graph.remove_node("missing")
        with self.assertRaises(KeyError):
            graph.remove_edge("a", "a")
        with self.assertRaises(KeyError):
            graph.remove_edge("missing", "a")
        with self.assertRaises(KeyError):
            graph.remove_edge("a", "missing")

    def test_nonexistent_edge_with_existing_endpoints_raises(self) -> None:
        graph = DirectedGraph([node("a"), node("b")])
        with self.assertRaises(KeyError):
            graph.remove_edge("a", "b")

    def test_readding_removed_node_and_edge(self) -> None:
        graph = DirectedGraph([node("a"), node("b")])
        graph.add_edge("a", "b")
        graph.remove_node("b")
        graph.add_node(node("b"))
        graph.add_edge("a", "b")
        self.assertTrue(graph.has_edge("a", "b"))

    def test_neighbors_and_unknown_queries(self) -> None:
        graph = DirectedGraph([node("a"), node("b"), node("c")])
        graph.add_edge("a", "b")
        graph.add_edge("c", "b")
        self.assertEqual(graph.outgoing_neighbors("a"), ("b",))
        self.assertEqual(graph.incoming_neighbors("b"), ("a", "c"))
        with self.assertRaises(KeyError):
            graph.outgoing_neighbors("missing")
        with self.assertRaises(KeyError):
            graph.incoming_neighbors("missing")

    def test_disconnected_graph_queries(self) -> None:
        graph = DirectedGraph([node("a"), node("b")])
        self.assertEqual(graph.outgoing_neighbors("a"), ())
        self.assertEqual(graph.incoming_neighbors("b"), ())

    def test_copy_is_independent(self) -> None:
        original = DirectedGraph([node("a"), node("b")])
        original.add_edge("a", "b")
        copied = original.copy()
        copied.add_node(node("c"))
        copied.remove_edge("a", "b")
        self.assertEqual(original.node_ids(), ("a", "b"))
        self.assertTrue(original.has_edge("a", "b"))
        self.assertFalse(copied.has_edge("a", "b"))
        original.add_node(node("d"))
        original.add_edge("a", "d")
        original.remove_node("b")
        self.assertTrue(copied.has_node("b"))
        self.assertFalse(copied.has_node("d"))
        self.assertFalse(copied.has_edge("a", "b"))

    def test_copy_of_empty_graph_is_independent(self) -> None:
        original = DirectedGraph()
        copied = original.copy()
        copied.add_node(node("a"))
        self.assertTrue(copied.has_node("a"))
        self.assertTrue(original.is_empty())

    def test_nodes_are_not_mutable_through_graph(self) -> None:
        graph = DirectedGraph([node("a")])
        stored = graph.get_node("a")
        with self.assertRaises(AttributeError):
            stored.label = "changed"  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
