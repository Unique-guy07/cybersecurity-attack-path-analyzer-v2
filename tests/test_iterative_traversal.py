"""Deep-chain and ordering coverage for iterative traversal implementations."""

from __future__ import annotations

import unittest

from src.attack_path_analyzer import (
    DirectedGraph,
    Node,
    dfs_traversal,
    find_simple_paths,
)


class IterativeTraversalTests(unittest.TestCase):
    def test_dfs_preserves_recursive_order_and_cycles(self) -> None:
        graph = DirectedGraph(Node(node_id, node_id, "test") for node_id in ("a", "b", "c", "d"))
        graph.add_edge("a", "b")
        graph.add_edge("a", "c")
        graph.add_edge("b", "d")
        graph.add_edge("d", "a")
        self.assertEqual(dfs_traversal(graph, "a"), ("a", "b", "d", "c"))

    def test_simple_paths_are_deterministic_and_simple(self) -> None:
        graph = DirectedGraph(Node(node_id, node_id, "test") for node_id in ("a", "b", "c", "d"))
        graph.add_edge("a", "b")
        graph.add_edge("a", "c")
        graph.add_edge("b", "d")
        graph.add_edge("c", "d")
        graph.add_edge("b", "c")
        graph.add_edge("c", "a")
        result = find_simple_paths(graph, "a", "d", max_paths=None)
        self.assertEqual(
            result.paths,
            (("a", "b", "c", "d"), ("a", "b", "d"), ("a", "c", "d")),
        )
        self.assertTrue(all(len(path) == len(set(path)) for path in result.paths))

    def test_deep_chains_do_not_use_recursion(self) -> None:
        for size in (1500, 2000):
            graph = DirectedGraph(
                Node(str(index), str(index), "chain") for index in range(size)
            )
            for index in range(size - 1):
                graph.add_edge(str(index), str(index + 1))
            self.assertEqual(len(dfs_traversal(graph, "0")), size)
            result = find_simple_paths(graph, "0", str(size - 1), max_paths=1)
            self.assertEqual(result.paths, (("0", *map(str, range(1, size))),))


if __name__ == "__main__":
    unittest.main()
