import unittest

from src.attack_path_analyzer import (
    DirectedGraph,
    Node,
    PathEnumerationResult,
    bfs_reachable,
    bfs_shortest_path,
    dfs_traversal,
    find_simple_paths,
)


def make_node(node_id: str) -> Node:
    return Node(node_id, node_id, "server")


def make_graph(edges: list[tuple[str, str]], extra_nodes: list[str] | None = None) -> DirectedGraph:
    nodes = set(extra_nodes or [])
    for src, tgt in edges:
        nodes.add(src)
        nodes.add(tgt)
    graph = DirectedGraph([make_node(nid) for nid in sorted(nodes)])
    for src, tgt in edges:
        graph.add_edge(src, tgt)
    return graph


class BFSTests(unittest.TestCase):
    def test_bfs_reachable_linear(self) -> None:
        graph = make_graph([("A", "B"), ("B", "C")])
        self.assertEqual(bfs_reachable(graph, "A"), ("A", "B", "C"))
        self.assertEqual(bfs_reachable(graph, "B"), ("B", "C"))
        self.assertEqual(bfs_reachable(graph, "C"), ("C",))

    def test_bfs_reachable_branching(self) -> None:
        graph = make_graph([("A", "C"), ("A", "B"), ("B", "D"), ("C", "E")])
        # Neighbors visited in lexicographical order: A -> B, C -> D, E
        self.assertEqual(bfs_reachable(graph, "A"), ("A", "B", "C", "D", "E"))

    def test_bfs_reachable_cyclic(self) -> None:
        graph = make_graph([("A", "B"), ("B", "C"), ("C", "A")])
        self.assertEqual(bfs_reachable(graph, "A"), ("A", "B", "C"))

    def test_bfs_reachable_disconnected(self) -> None:
        graph = make_graph([("A", "B")], extra_nodes=["C", "D"])
        graph.add_edge("C", "D")
        self.assertEqual(bfs_reachable(graph, "A"), ("A", "B"))
        self.assertEqual(bfs_reachable(graph, "C"), ("C", "D"))

    def test_bfs_reachable_self_loop(self) -> None:
        graph = make_graph([("A", "A"), ("A", "B")])
        self.assertEqual(bfs_reachable(graph, "A"), ("A", "B"))

    def test_bfs_reachable_single_node(self) -> None:
        graph = DirectedGraph([make_node("A")])
        self.assertEqual(bfs_reachable(graph, "A"), ("A",))

    def test_bfs_reachable_unknown_source_raises(self) -> None:
        graph = make_graph([("A", "B")])
        with self.assertRaises(KeyError):
            bfs_reachable(graph, "missing")

    def test_bfs_shortest_path_direct_edge(self) -> None:
        graph = make_graph([("A", "B")])
        self.assertEqual(bfs_shortest_path(graph, "A", "B"), ("A", "B"))

    def test_bfs_shortest_path_multiple_lengths(self) -> None:
        # A -> B -> C -> D (3 edges) vs A -> D (1 edge)
        graph = make_graph([("A", "B"), ("B", "C"), ("C", "D"), ("A", "D")])
        self.assertEqual(bfs_shortest_path(graph, "A", "D"), ("A", "D"))

    def test_bfs_shortest_path_equal_lengths_lexicographical_tie_break(self) -> None:
        # A -> B -> D vs A -> C -> D (both 2 edges). B is visited before C.
        graph = make_graph([("A", "C"), ("A", "B"), ("B", "D"), ("C", "D")])
        self.assertEqual(bfs_shortest_path(graph, "A", "D"), ("A", "B", "D"))

    def test_bfs_shortest_path_source_equals_target(self) -> None:
        graph = make_graph([("A", "B")])
        self.assertEqual(bfs_shortest_path(graph, "A", "A"), ("A",))

    def test_bfs_shortest_path_unreachable_returns_none(self) -> None:
        graph = make_graph([("A", "B")], extra_nodes=["C"])
        self.assertIsNone(bfs_shortest_path(graph, "A", "C"))
        self.assertIsNone(bfs_shortest_path(graph, "B", "A"))

    def test_bfs_shortest_path_unknown_endpoints_raise(self) -> None:
        graph = make_graph([("A", "B")])
        with self.assertRaises(KeyError):
            bfs_shortest_path(graph, "missing", "A")
        with self.assertRaises(KeyError):
            bfs_shortest_path(graph, "A", "missing")

    def test_bfs_shortest_path_cyclic_graph(self) -> None:
        graph = make_graph([("A", "B"), ("B", "A"), ("B", "C")])
        self.assertEqual(bfs_shortest_path(graph, "A", "C"), ("A", "B", "C"))


class DFSTests(unittest.TestCase):
    def test_dfs_traversal_order(self) -> None:
        graph = make_graph([("A", "B"), ("A", "C"), ("B", "D"), ("C", "E")])
        # In lexicographical preorder: A -> B -> D -> C -> E
        self.assertEqual(dfs_traversal(graph, "A"), ("A", "B", "D", "C", "E"))

    def test_dfs_traversal_cyclic_graph(self) -> None:
        graph = make_graph([("A", "B"), ("B", "C"), ("C", "A"), ("C", "D")])
        self.assertEqual(dfs_traversal(graph, "A"), ("A", "B", "C", "D"))

    def test_dfs_traversal_disconnected(self) -> None:
        graph = make_graph([("A", "B")], extra_nodes=["C"])
        self.assertEqual(dfs_traversal(graph, "A"), ("A", "B"))
        self.assertEqual(dfs_traversal(graph, "C"), ("C",))

    def test_dfs_traversal_self_loop(self) -> None:
        graph = make_graph([("A", "A"), ("A", "B")])
        self.assertEqual(dfs_traversal(graph, "A"), ("A", "B"))

    def test_dfs_traversal_unknown_source_raises(self) -> None:
        graph = make_graph([("A", "B")])
        with self.assertRaises(KeyError):
            dfs_traversal(graph, "missing")


class SimplePathsTests(unittest.TestCase):
    def test_find_simple_paths_linear(self) -> None:
        graph = make_graph([("A", "B"), ("B", "C")])
        res = find_simple_paths(graph, "A", "C")
        self.assertEqual(res.paths, (("A", "B", "C"),))
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_multiple_routes(self) -> None:
        # A -> B -> D and A -> C -> D
        graph = make_graph([("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")])
        res = find_simple_paths(graph, "A", "D")
        self.assertEqual(res.paths, (("A", "B", "D"), ("A", "C", "D")))
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_cyclic_graph_no_vertex_repetition(self) -> None:
        # Cycle B -> C -> B, plus A -> B and C -> D
        graph = make_graph([("A", "B"), ("B", "C"), ("C", "B"), ("C", "D")])
        res = find_simple_paths(graph, "A", "D")
        # Only simple path without repeating B is A -> B -> C -> D
        self.assertEqual(res.paths, (("A", "B", "C", "D"),))
        self.assertFalse(res.truncated)

    def test_find_simple_paths_self_loop_ignored(self) -> None:
        graph = make_graph([("A", "A"), ("A", "B"), ("B", "B"), ("B", "C")])
        res = find_simple_paths(graph, "A", "C")
        self.assertEqual(res.paths, (("A", "B", "C"),))
        self.assertFalse(res.truncated)

    def test_find_simple_paths_source_equals_target(self) -> None:
        graph = make_graph([("A", "B"), ("B", "A")])
        res = find_simple_paths(graph, "A", "A")
        self.assertEqual(res.paths, (("A",),))
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_no_path_exists(self) -> None:
        graph = make_graph([("A", "B")], extra_nodes=["C"])
        res = find_simple_paths(graph, "A", "C")
        self.assertEqual(res.paths, ())
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_unknown_nodes_raise(self) -> None:
        graph = make_graph([("A", "B")])
        with self.assertRaises(KeyError):
            find_simple_paths(graph, "missing", "B")
        with self.assertRaises(KeyError):
            find_simple_paths(graph, "A", "missing")

    def test_find_simple_paths_invalid_limits_raise(self) -> None:
        graph = make_graph([("A", "B")])
        with self.assertRaises(ValueError):
            find_simple_paths(graph, "A", "B", max_paths=0)
        with self.assertRaises(ValueError):
            find_simple_paths(graph, "A", "B", max_paths=-5)
        with self.assertRaises(ValueError):
            find_simple_paths(graph, "A", "B", max_depth=-1)

    def test_find_simple_paths_max_paths_exact_match_not_truncated(self) -> None:
        graph = make_graph([("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")])
        # Exactly 2 paths exist; max_paths=2 must NOT report truncated
        res = find_simple_paths(graph, "A", "D", max_paths=2)
        self.assertEqual(len(res.paths), 2)
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_max_paths_truncated(self) -> None:
        graph = make_graph([("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")])
        # 2 paths exist; max_paths=1 must report truncated
        res = find_simple_paths(graph, "A", "D", max_paths=1)
        self.assertEqual(len(res.paths), 1)
        self.assertEqual(res.paths, (("A", "B", "D"),))
        self.assertTrue(res.truncated)
        self.assertIsNotNone(res.warning)
        self.assertIn("Path enumeration limit reached", res.warning or "")

    def test_find_simple_paths_max_depth_exact_not_truncated(self) -> None:
        # Path length is 2 edges: A -> B -> C
        graph = make_graph([("A", "B"), ("B", "C")])
        res = find_simple_paths(graph, "A", "C", max_depth=2)
        self.assertEqual(res.paths, (("A", "B", "C"),))
        self.assertFalse(res.truncated)

    def test_find_simple_paths_max_depth_prunes_path_truncated(self) -> None:
        # Path length is 2 edges: A -> B -> C. With max_depth=1 edge, path is pruned.
        graph = make_graph([("A", "B"), ("B", "C")])
        res = find_simple_paths(graph, "A", "C", max_depth=1)
        self.assertEqual(res.paths, ())
        self.assertTrue(res.truncated)
        self.assertIsNotNone(res.warning)
        self.assertIn("maximum depth limit", res.warning or "")

    def test_find_simple_paths_max_depth_zero(self) -> None:
        graph = make_graph([("A", "B")])
        # source == target with max_depth=0 has 0 edges -> allowed
        res_same = find_simple_paths(graph, "A", "A", max_depth=0)
        self.assertEqual(res_same.paths, (("A",),))
        self.assertFalse(res_same.truncated)

        # source != target with max_depth=0 cannot reach B -> truncated because path exists
        res_diff = find_simple_paths(graph, "A", "B", max_depth=0)
        self.assertEqual(res_diff.paths, ())
        self.assertTrue(res_diff.truncated)

    def test_find_simple_paths_dead_end_at_max_depth_does_not_falsely_truncate(self) -> None:
        # A -> B -> DeadEnd. Target is C (completely unreachable).
        graph = make_graph([("A", "B"), ("B", "DeadEnd")], extra_nodes=["C"])
        res = find_simple_paths(graph, "A", "C", max_depth=1)
        self.assertEqual(res.paths, ())
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_demo_topology(self) -> None:
        # Internet -> Lab-PC -> Lab-Server -> App-Server/Backup-Server -> Student-DB
        graph = make_graph([
            ("Internet", "Lab-PC"),
            ("Lab-PC", "Lab-Server"),
            ("Lab-Server", "App-Server"),
            ("Lab-Server", "Backup-Server"),
            ("App-Server", "Student-DB"),
            ("Backup-Server", "Student-DB"),
        ])
        res = find_simple_paths(graph, "Internet", "Student-DB")
        self.assertEqual(len(res.paths), 2)
        self.assertEqual(
            res.paths,
            (
                ("Internet", "Lab-PC", "Lab-Server", "App-Server", "Student-DB"),
                ("Internet", "Lab-PC", "Lab-Server", "Backup-Server", "Student-DB"),
            ),
        )
        self.assertFalse(res.truncated)

    def test_find_simple_paths_both_max_paths_and_max_depth(self) -> None:
        """Test A: Both max_paths and max_depth configured simultaneously."""
        # Graph with 3 paths of lengths 2, 2, and 3 edges:
        # S -> A -> T (2 edges)
        # S -> B -> T (2 edges)
        # S -> C -> D -> T (3 edges)
        graph = make_graph([
            ("S", "A"), ("A", "T"),
            ("S", "B"), ("B", "T"),
            ("S", "C"), ("C", "D"), ("D", "T"),
        ])

        # Subcase A1: Restrictive max_depth=2 prunes the 3-edge path, max_paths=2
        res = find_simple_paths(graph, "S", "T", max_paths=2, max_depth=2)
        self.assertEqual(len(res.paths), 2)
        self.assertEqual(res.paths, (("S", "A", "T"), ("S", "B", "T")))
        for p in res.paths:
            self.assertEqual(p[0], "S")
            self.assertEqual(p[-1], "T")
            self.assertEqual(len(p), len(set(p)))
            self.assertLessEqual(len(p) - 1, 2)
        self.assertTrue(res.truncated)
        self.assertIsNotNone(res.warning)
        self.assertIn("maximum depth limit", res.warning or "")

        # Subcase A2: Restrictive max_paths=1 with max_depth=2
        res_paths_trunc = find_simple_paths(graph, "S", "T", max_paths=1, max_depth=2)
        self.assertEqual(len(res_paths_trunc.paths), 1)
        self.assertEqual(res_paths_trunc.paths, (("S", "A", "T"),))
        self.assertTrue(res_paths_trunc.truncated)
        self.assertIn("limit reached", res_paths_trunc.warning or "")

        # Subcase A3: Boundary where paths exactly equal max_paths and all satisfy max_depth
        graph_two = make_graph([
            ("S", "A"), ("A", "T"),
            ("S", "B"), ("B", "T"),
        ])
        res_exact = find_simple_paths(graph_two, "S", "T", max_paths=2, max_depth=3)
        self.assertEqual(len(res_exact.paths), 2)
        self.assertEqual(res_exact.paths, (("S", "A", "T"), ("S", "B", "T")))
        self.assertFalse(res_exact.truncated)
        self.assertIsNone(res_exact.warning)

    def test_find_simple_paths_continuation_blocked_by_path_visited(self) -> None:
        """Test B: Continuation to target only possible by repeating vertices in current path."""
        # S -> X -> T (valid simple path of 2 edges)
        # S -> A -> B -> C -> S (cycle back to S). Target T is reachable from S generally,
        # but from branch S->A->B, the only path to T would require revisiting S, which is
        # already in path_visited.
        graph = make_graph([
            ("S", "X"), ("X", "T"),
            ("S", "A"), ("A", "B"), ("B", "C"), ("C", "S"),
        ])
        # With max_depth=2, at B (depth 2), neighbor C is pruned because edge B->C is depth 3 > 2.
        # _can_reach_target("C") must recognize that S is in path_visited, so C cannot reach T
        # without repeating S. Thus, depth_truncated must NOT be set to True.
        res = find_simple_paths(graph, "S", "T", max_depth=2)
        self.assertEqual(res.paths, (("S", "X", "T"),))
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)

    def test_find_simple_paths_different_length_valid_paths(self) -> None:
        """Test C: Distinct simple paths with different edge counts are all returned."""
        # Paths of lengths 1, 2, and 3 edges:
        # S -> T (1 edge)
        # S -> A -> T (2 edges)
        # S -> B -> C -> T (3 edges)
        graph = make_graph([
            ("S", "T"),
            ("S", "A"), ("A", "T"),
            ("S", "B"), ("B", "C"), ("C", "T"),
        ])
        res = find_simple_paths(graph, "S", "T")
        expected = (
            ("S", "A", "T"),
            ("S", "B", "C", "T"),
            ("S", "T"),
        )
        self.assertEqual(res.paths, expected)
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)
        for p in res.paths:
            self.assertEqual(p[0], "S")
            self.assertEqual(p[-1], "T")
            self.assertEqual(len(p), len(set(p)))

    def test_find_simple_paths_isolated_single_node(self) -> None:
        """Test D: Graph containing a single isolated node with no edges."""
        graph = DirectedGraph([Node("Isolated", "Isolated Host", "server")])
        res = find_simple_paths(graph, "Isolated", "Isolated")
        self.assertEqual(res.paths, (("Isolated",),))
        self.assertFalse(res.truncated)
        self.assertIsNone(res.warning)
        self.assertIsInstance(res, PathEnumerationResult)
        with self.assertRaises(AttributeError):
            res.truncated = True  # type: ignore[misc]


class PathEnumerationResultTests(unittest.TestCase):
    def test_result_is_immutable(self) -> None:
        result = PathEnumerationResult(paths=(("A", "B"),), truncated=False)
        self.assertEqual(result.paths, (("A", "B"),))
        self.assertFalse(result.truncated)
        with self.assertRaises(AttributeError):
            result.truncated = True  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
