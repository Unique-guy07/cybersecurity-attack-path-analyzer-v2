"""Integration tests for Milestone 7: Modeled Weaknesses, Boolean Conditions, and Scenario Metadata."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from main import main
from src.attack_path_analyzer import (
    AnalysisConfiguration,
    DirectedGraph,
    Edge,
    LoadedNetwork,
    MitigationScenario,
    Node,
    analyze_critical_edges,
    analyze_critical_nodes,
    bfs_reachable,
    bfs_shortest_path,
    build_analysis_report,
    compare_mitigation,
    find_simple_paths,
    load_network_from_dict,
    load_network_from_json,
    render_json_report,
    render_text_report,
    run_analysis_pipeline,
)


class Schema11LoaderIntegrationTests(unittest.TestCase):
    """Test Schema 1.1 loading, edge metadata validation, and Schema 1.0 strictness."""

    def test_load_schema_11_conditional_network_fixture(self) -> None:
        fixture_path = Path("examples/conditional_network.json")
        self.assertTrue(fixture_path.exists())

        loaded = load_network_from_json(fixture_path)
        self.assertIsInstance(loaded, LoadedNetwork)
        self.assertEqual(loaded.graph.vertex_count, 5)
        self.assertEqual(loaded.graph.edge_count, 5)
        self.assertIsNotNone(loaded.scenario)
        self.assertEqual(loaded.context, frozenset({"vpn_access", "unpatched_cve", "db_credentials"}))
        self.assertEqual(loaded.metadata["scenario_id"], "SCENARIO-2026-M7-001")

        # Verify edge metadata preservation
        e1 = loaded.graph.get_edge("Internet", "VPN-Gateway")
        self.assertEqual(e1.condition, "vpn_access")
        self.assertIn("CWE-306", e1.weakness)
        self.assertEqual(e1.label, "Establish VPN Tunnel")

        e2 = loaded.graph.get_edge("Internet", "DMZ-Web")
        self.assertIsNone(e2.condition)
        self.assertIsNone(e2.weakness)
        self.assertEqual(e2.label, "Public HTTP Traffic")

    def test_schema_10_strictly_rejects_conditional_fields(self) -> None:
        schema_10_doc = {
            "schema_version": "1.0",
            "nodes": [
                {"id": "A", "label": "A", "node_type": "workstation", "is_entry_point": True},
                {"id": "B", "label": "B", "node_type": "database", "is_protected_target": True},
            ],
            "edges": [
                {"source": "A", "target": "B", "condition": "vpn"}
            ],
        }
        with self.assertRaises(ValueError):
            load_network_from_dict(schema_10_doc)

    def test_schema_10_strictly_rejects_root_context(self) -> None:
        schema_10_doc = {
            "schema_version": "1.0",
            "context": ["vpn"],
            "nodes": [
                {"id": "A", "label": "A", "node_type": "workstation", "is_entry_point": True},
                {"id": "B", "label": "B", "node_type": "database", "is_protected_target": True},
            ],
            "edges": [{"source": "A", "target": "B"}],
        }
        with self.assertRaises(ValueError):
            load_network_from_dict(schema_10_doc)

    def test_schema_11_rejects_unexpected_root_key(self) -> None:
        doc = {
            "schema_version": "1.1",
            "unknown_root": "bad",
            "nodes": [
                {"id": "A", "label": "A", "node_type": "workstation"},
            ],
            "edges": [],
        }
        with self.assertRaises(ValueError):
            load_network_from_dict(doc)

    def test_schema_11_rejects_unexpected_edge_key(self) -> None:
        doc = {
            "schema_version": "1.1",
            "nodes": [
                {"id": "A", "label": "A", "node_type": "workstation"},
                {"id": "B", "label": "B", "node_type": "server"},
            ],
            "edges": [{"source": "A", "target": "B", "forbidden_key": 123}],
        }
        with self.assertRaises(ValueError):
            load_network_from_dict(doc)


class EdgeMetadataAndStorageTests(unittest.TestCase):
    """Test Edge metadata storage, graph identity, retrieval, removal, and copying."""

    def test_edge_equality_and_hashing(self) -> None:
        e1 = Edge("A", "B", condition="c", weakness="w", label="l")
        e2 = Edge("A", "B", condition="c", weakness="w", label="l")
        e3 = Edge("A", "B", condition="other", weakness="w", label="l")
        e_unconditional = Edge("A", "B")

        self.assertEqual(e1, e2)
        self.assertEqual(hash(e1), hash(e2))
        self.assertNotEqual(e1, e3)
        self.assertNotEqual(e1, e_unconditional)

    def test_duplicate_edge_rejected_regardless_of_metadata(self) -> None:
        graph = DirectedGraph([
            Node("A", "A", "workstation"),
            Node("B", "B", "server"),
        ])
        graph.add_edge("A", "B", condition="c1")
        with self.assertRaises(ValueError):
            graph.add_edge("A", "B", condition="c2")

    def test_directed_edges_independent_metadata(self) -> None:
        graph = DirectedGraph([
            Node("A", "A", "workstation"),
            Node("B", "B", "server"),
        ])
        graph.add_edge("A", "B", condition="c_ab", label="forward")
        graph.add_edge("B", "A", condition="c_ba", label="reverse")

        self.assertEqual(graph.get_edge("A", "B").condition, "c_ab")
        self.assertEqual(graph.get_edge("B", "A").condition, "c_ba")

    def test_edge_metadata_preserved_through_graph_copy(self) -> None:
        graph = DirectedGraph([
            Node("A", "A", "workstation"),
            Node("B", "B", "server"),
        ])
        graph.add_edge("A", "B", condition="c", weakness="w", label="l")

        copied = graph.copy()
        copied_edge = copied.get_edge("A", "B")
        self.assertEqual(copied_edge.condition, "c")
        self.assertEqual(copied_edge.weakness, "w")
        self.assertEqual(copied_edge.label, "l")

        # Modifying copied graph does not affect original
        copied.remove_edge("A", "B")
        self.assertFalse(copied.has_edge("A", "B"))
        self.assertTrue(graph.has_edge("A", "B"))

    def test_remove_node_purges_stored_edges(self) -> None:
        graph = DirectedGraph([
            Node("A", "A", "workstation"),
            Node("B", "B", "server"),
            Node("C", "C", "server"),
        ])
        graph.add_edge("A", "B", condition="c1")
        graph.add_edge("B", "C", condition="c2")

        graph.remove_node("B")
        self.assertEqual(graph.edge_count, 0)
        with self.assertRaises(KeyError):
            graph.get_edge("A", "B")
        with self.assertRaises(KeyError):
            graph.get_edge("B", "C")


class ConditionalTraversalIntegrationTests(unittest.TestCase):
    """Test BFS, shortest path, and simple path enumeration under active context."""

    def _build_test_network(self) -> DirectedGraph:
        # Topology:
        # Entry: Internet
        # Internet -> Web (unconditional)
        # Internet -> VPN (condition: "vpn")
        # Web -> App (condition: "exploit")
        # VPN -> App (unconditional)
        # App -> DB (condition: "creds")
        # Target: DB
        graph = DirectedGraph([
            Node("Internet", "Internet", "external", is_entry_point=True),
            Node("Web", "Web", "server"),
            Node("VPN", "VPN", "gateway"),
            Node("App", "App", "server"),
            Node("DB", "DB", "database", is_protected_target=True, sensitivity="high"),
        ])
        graph.add_edge("Internet", "Web")
        graph.add_edge("Internet", "VPN", condition="vpn")
        graph.add_edge("Web", "App", condition="exploit")
        graph.add_edge("VPN", "App")
        graph.add_edge("App", "DB", condition="creds")
        return graph

    def test_bfs_reachable_with_varying_contexts(self) -> None:
        g = self._build_test_network()

        # Empty context: only unconditional edges passable (Internet -> Web)
        res_empty = bfs_reachable(g, "Internet", context=frozenset())
        self.assertEqual(res_empty, ("Internet", "Web"))

        # Context with vpn only: reaches VPN and App
        res_vpn = bfs_reachable(g, "Internet", context=frozenset({"vpn"}))
        self.assertEqual(res_vpn, ("Internet", "VPN", "Web", "App"))

        # Context with vpn and creds: reaches DB
        res_vpn_creds = bfs_reachable(g, "Internet", context=frozenset({"vpn", "creds"}))
        self.assertIn("DB", res_vpn_creds)

        # Context with exploit and creds: reaches Web, App, DB
        res_exploit = bfs_reachable(g, "Internet", context=frozenset({"exploit", "creds"}))
        self.assertIn("DB", res_exploit)
        self.assertNotIn("VPN", res_exploit)

    def test_bfs_shortest_path_conditional(self) -> None:
        g = self._build_test_network()

        # Target unreachable without creds
        self.assertIsNone(bfs_shortest_path(g, "Internet", "DB", context=frozenset({"vpn"})))

        # Target reachable when path is complete
        sp = bfs_shortest_path(g, "Internet", "DB", context=frozenset({"vpn", "creds"}))
        self.assertEqual(sp, ("Internet", "VPN", "App", "DB"))

    def test_find_simple_paths_conditional_pruning(self) -> None:
        g = self._build_test_network()

        # Both routes available (VPN and Web)
        res_all = find_simple_paths(g, "Internet", "DB", context=frozenset({"vpn", "exploit", "creds"}))
        self.assertEqual(len(res_all.paths), 2)
        self.assertFalse(res_all.truncated)

        # Only VPN route available
        res_vpn = find_simple_paths(g, "Internet", "DB", context=frozenset({"vpn", "creds"}))
        self.assertEqual(len(res_vpn.paths), 1)
        self.assertEqual(res_vpn.paths[0], ("Internet", "VPN", "App", "DB"))

        # Neither route available
        res_none = find_simple_paths(g, "Internet", "DB", context=frozenset())
        self.assertEqual(len(res_none.paths), 0)


class ConditionalCriticalityAndMitigationTests(unittest.TestCase):
    """Test critical component analysis and mitigation comparison under active context."""

    def test_critical_analysis_respects_context(self) -> None:
        g = DirectedGraph([
            Node("Entry", "Entry", "external", is_entry_point=True),
            Node("A", "Node A", "server"),
            Node("B", "Node B", "server"),
            Node("Target", "Target", "database", is_protected_target=True),
        ])
        # Two parallel paths: Entry -> A -> Target, and Entry -> B -> Target (conditional)
        g.add_edge("Entry", "A")
        g.add_edge("A", "Target")
        g.add_edge("Entry", "B", condition="unlocked")
        g.add_edge("B", "Target")

        # When "unlocked" is absent: B's path is impassable, so Node A is a single point of failure (CRITICAL)
        crit_nodes_locked = analyze_critical_nodes(g, context=frozenset())
        crit_map_locked = {ni.node_id: ni.is_critical for ni in crit_nodes_locked}
        self.assertTrue(crit_map_locked["A"])
        self.assertFalse(crit_map_locked["B"])

        # When "unlocked" is present: redundant path exists through B, so Node A is NO LONGER critical
        crit_nodes_unlocked = analyze_critical_nodes(g, context=frozenset({"unlocked"}))
        crit_map_unlocked = {ni.node_id: ni.is_critical for ni in crit_nodes_unlocked}
        self.assertFalse(crit_map_unlocked["A"])
        self.assertFalse(crit_map_unlocked["B"])

    def test_mitigation_comparison_applies_identical_context(self) -> None:
        g = DirectedGraph([
            Node("Entry", "Entry", "external", is_entry_point=True),
            Node("Gateway", "Gateway", "gateway"),
            Node("Target", "Target", "database", is_protected_target=True),
        ])
        g.add_edge("Entry", "Gateway", condition="auth")
        g.add_edge("Gateway", "Target")

        scenario = MitigationScenario(disabled_nodes=["Gateway"])

        # Compare under active context containing "auth"
        res = compare_mitigation(g, scenario, context=frozenset({"auth"}))
        self.assertEqual(res.baseline_targets, ("Target",))
        self.assertEqual(res.mitigated_targets, ())
        self.assertEqual(res.lost_targets, ("Target",))
        self.assertTrue(res.reachability_reduced)

        # Compare under empty context: Target was already unreachable in baseline
        res_empty = compare_mitigation(g, scenario, context=frozenset())
        self.assertEqual(res_empty.baseline_targets, ())
        self.assertEqual(res_empty.mitigated_targets, ())
        self.assertEqual(res_empty.lost_targets, ())
        self.assertFalse(res_empty.reachability_reduced)


class MetadataPreservationAndReportingTests(unittest.TestCase):
    """Test metadata deep-copying, deterministic key sorting, and additive report fields."""

    def test_metadata_defensive_deep_copy(self) -> None:
        original_meta = {
            "title": "Initial",
            "nested": {"key": [1, 2, 3]},
        }
        report = build_analysis_report(
            DirectedGraph([Node("A", "A", "workstation")]),
            metadata=original_meta,
        )

        # Mutate original caller dictionary
        original_meta["title"] = "Mutated"
        original_meta["nested"]["key"].append(4)  # type: ignore[union-attr]

        # Stored report metadata is pristine
        self.assertEqual(report.metadata["title"], "Initial")
        self.assertEqual(report.metadata["nested"]["key"], [1, 2, 3])

    def test_json_report_renders_metadata_and_target_sensitivities(self) -> None:
        graph = DirectedGraph([
            Node("Entry", "Entry", "external", is_entry_point=True),
            Node("Target", "Target", "database", is_protected_target=True, sensitivity="critical"),
        ])
        graph.add_edge("Entry", "Target")

        meta = {"b_key": "val_b", "a_key": "val_a"}
        report = build_analysis_report(graph, metadata=meta)

        rendered_json = render_json_report(report)
        data = json.loads(rendered_json)

        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["verification_status"], "not_verified")
        self.assertEqual(data["metadata"], {"a_key": "val_a", "b_key": "val_b"})
        self.assertEqual(data["graph_summary"]["protected_targets"], ["Target"])
        self.assertEqual(data["graph_summary"]["target_sensitivities"], {"Target": "critical"})

    def test_text_report_renders_scenario_metadata_and_sensitivities(self) -> None:
        graph = DirectedGraph([
            Node("Entry", "Entry", "external", is_entry_point=True),
            Node("Target", "Target", "database", is_protected_target=True, sensitivity="critical"),
        ])
        graph.add_edge("Entry", "Target")

        meta = {"title": "Test Scenario", "version": "1.1"}
        report = build_analysis_report(graph, metadata=meta)

        rendered_text = render_text_report(report)
        self.assertIn("Scenario Metadata", rendered_text)
        self.assertIn("title: Test Scenario", rendered_text)
        self.assertIn("Target sensitivities: Target: critical", rendered_text)


class CLIContextPrecedenceAndPureJsonTests(unittest.TestCase):
    """Test CLI --context flag, context precedence, and stdout pure JSON formatting."""

    def test_cli_explicit_context_overrides_document_context(self) -> None:
        fixture_path = "examples/conditional_network.json"
        # Overriding with empty context clears vpn_access -> Target becomes unreachable
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = main(["-i", fixture_path, "-f", "json", "-c"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["reachability"]["baseline_reachable_targets"], [])

    def test_cli_supplied_context_enables_paths(self) -> None:
        fixture_path = "examples/conditional_network.json"
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = main(["-i", fixture_path, "-f", "json", "-c", "vpn_access", "db_credentials"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["reachability"]["baseline_reachable_targets"], ["Corp-DB"])

    def test_cli_json_only_format_is_pure_json(self) -> None:
        fixture_path = "examples/conditional_network.json"
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = main(["-i", fixture_path, "-f", "json"])
        self.assertEqual(code, 0)

        raw = out.getvalue()
        # Verify raw output starts with { and parses cleanly
        self.assertTrue(raw.strip().startswith("{"))
        data = json.loads(raw)
        self.assertIn("schema_version", data)
        self.assertIn("graph_summary", data)

    def test_cli_invalid_context_identifier_exits_code_1(self) -> None:
        fixture_path = "examples/conditional_network.json"
        err = io.StringIO()
        with patch("sys.stderr", err):
            code = main(["-i", fixture_path, "-c", "invalid-ident!"])
        self.assertEqual(code, 1)
        self.assertIn("Context error", err.getvalue())


if __name__ == "__main__":
    unittest.main()
