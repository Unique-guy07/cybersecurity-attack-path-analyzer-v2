"""Unit tests for offline network ingestion and schema validation (Milestone 6)."""

import json
import tempfile
import unittest
from pathlib import Path

from src.attack_path_analyzer import (
    DirectedGraph,
    Edge,
    LoadedNetwork,
    MitigationScenario,
    Node,
    load_network_from_dict,
    load_network_from_json,
)


class LoaderContractTests(unittest.TestCase):
    """Test the LoadedNetwork data contract and immutability."""

    def test_loaded_network_fields_and_immutability(self) -> None:
        graph = DirectedGraph([Node("A", "Node A", "workstation")])
        metadata = {"title": "Test Title"}
        loaded = LoadedNetwork(graph=graph, scenario=None, metadata=metadata)

        self.assertIs(loaded.graph, graph)
        self.assertIsNone(loaded.scenario)
        self.assertEqual(loaded.metadata, {"title": "Test Title"})

        with self.assertRaises(Exception):
            loaded.graph = graph  # type: ignore[misc]

    def test_loaded_network_defensive_metadata_copy(self) -> None:
        graph = DirectedGraph([Node("A", "Node A", "workstation")])
        meta_dict = {"title": "Original"}
        loaded = LoadedNetwork(graph=graph, scenario=None, metadata=meta_dict)

        meta_dict["title"] = "Mutated"
        self.assertEqual(loaded.metadata["title"], "Original")

    def test_loaded_network_tuple_unpacking(self) -> None:
        graph = DirectedGraph([Node("A", "Node A", "workstation")])
        scenario = MitigationScenario()
        metadata = {"description": "Sample"}
        loaded = LoadedNetwork(graph=graph, scenario=scenario, metadata=metadata)

        g, s, m = loaded
        self.assertIs(g, graph)
        self.assertIs(s, scenario)
        self.assertEqual(m, metadata)


class LoaderValidationTests(unittest.TestCase):
    """Test schema validation, duplicate detection, and type enforcement."""

    def _minimal_valid_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "nodes": [
                {
                    "id": "N1",
                    "label": "Node 1",
                    "node_type": "workstation",
                    "is_entry_point": True,
                    "is_protected_target": False,
                },
                {
                    "id": "N2",
                    "label": "Node 2",
                    "node_type": "database",
                    "is_entry_point": False,
                    "is_protected_target": True,
                    "sensitivity": "high",
                },
            ],
            "edges": [{"source": "N1", "target": "N2"}],
        }

    def test_valid_minimal_dict_loads(self) -> None:
        d = self._minimal_valid_dict()
        loaded = load_network_from_dict(d)
        self.assertEqual(loaded.graph.vertex_count, 2)
        self.assertEqual(loaded.graph.edge_count, 1)
        self.assertIsNone(loaded.scenario)
        self.assertEqual(loaded.metadata, {})

    def test_non_dict_root_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            load_network_from_dict(["not", "a", "dict"])  # type: ignore[arg-type]

    def test_missing_required_root_keys(self) -> None:
        for key in ("schema_version", "nodes", "edges"):
            d = self._minimal_valid_dict()
            del d[key]
            with self.assertRaises(ValueError):
                load_network_from_dict(d)

    def test_invalid_schema_version_raises(self) -> None:
        for bad_version in ("2.0", "0.9", 1.0, 1, None):
            d = self._minimal_valid_dict()
            d["schema_version"] = bad_version
            with self.assertRaises(ValueError):
                load_network_from_dict(d)

    def test_unknown_root_keys_rejected(self) -> None:
        d = self._minimal_valid_dict()
        d["unknown_key"] = "forbidden"
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

    def test_nodes_type_and_element_type(self) -> None:
        d = self._minimal_valid_dict()
        d["nodes"] = "not-a-list"
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

        d = self._minimal_valid_dict()
        d["nodes"] = ["not-a-dict"]
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

    def test_missing_node_required_keys(self) -> None:
        for key in ("id", "label", "node_type"):
            d = self._minimal_valid_dict()
            del d["nodes"][0][key]
            with self.assertRaises(ValueError):
                load_network_from_dict(d)

    def test_blank_node_strings_rejected(self) -> None:
        for key in ("id", "label", "node_type"):
            d = self._minimal_valid_dict()
            d["nodes"][0][key] = "   "
            with self.assertRaises(ValueError):
                load_network_from_dict(d)

    def test_node_unknown_keys_rejected(self) -> None:
        d = self._minimal_valid_dict()
        d["nodes"][0]["extra"] = True
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

    def test_node_flags_must_be_strict_bool(self) -> None:
        for flag in ("is_entry_point", "is_protected_target"):
            for bad_val in (1, 0, "true", "false", None):
                d = self._minimal_valid_dict()
                d["nodes"][0][flag] = bad_val
                with self.assertRaises(TypeError):
                    load_network_from_dict(d)

    def test_duplicate_node_ids_rejected(self) -> None:
        d = self._minimal_valid_dict()
        d["nodes"].append(
            {
                "id": "N1",
                "label": "Duplicate N1",
                "node_type": "server",
            }
        )
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

    def test_edges_type_and_element_type(self) -> None:
        d = self._minimal_valid_dict()
        d["edges"] = "not-a-list"
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

        d = self._minimal_valid_dict()
        d["edges"] = ["not-a-dict"]
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

    def test_missing_edge_required_keys(self) -> None:
        for key in ("source", "target"):
            d = self._minimal_valid_dict()
            del d["edges"][0][key]
            with self.assertRaises(ValueError):
                load_network_from_dict(d)

    def test_edge_unknown_keys_rejected(self) -> None:
        d = self._minimal_valid_dict()
        d["edges"][0]["weight"] = 10
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

    def test_edge_endpoints_must_exist_in_nodes(self) -> None:
        d = self._minimal_valid_dict()
        d["edges"][0]["source"] = "Nonexistent"
        with self.assertRaises(KeyError):
            load_network_from_dict(d)

        d = self._minimal_valid_dict()
        d["edges"][0]["target"] = "Nonexistent"
        with self.assertRaises(KeyError):
            load_network_from_dict(d)

    def test_duplicate_edges_rejected(self) -> None:
        d = self._minimal_valid_dict()
        d["edges"].append({"source": "N1", "target": "N2"})
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

    def test_metadata_validation(self) -> None:
        d = self._minimal_valid_dict()
        d["metadata"] = "not-a-dict"
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

        d = self._minimal_valid_dict()
        d["metadata"] = {123: "non-str-key"}
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

    def test_mitigation_validation(self) -> None:
        d = self._minimal_valid_dict()
        d["mitigation"] = "not-a-dict"
        with self.assertRaises(TypeError):
            load_network_from_dict(d)

        # Unknown mitigation key
        d = self._minimal_valid_dict()
        d["mitigation"] = {"unknown": []}
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

        # Disabled node does not exist
        d = self._minimal_valid_dict()
        d["mitigation"] = {"disabled_nodes": ["Ghost"]}
        with self.assertRaises(KeyError):
            load_network_from_dict(d)

        # Disabled node is entry point
        d = self._minimal_valid_dict()
        d["mitigation"] = {"disabled_nodes": ["N1"]}
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

        # Disabled node is protected target
        d = self._minimal_valid_dict()
        d["mitigation"] = {"disabled_nodes": ["N2"]}
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

        # Disabled edge does not exist in graph
        d = self._minimal_valid_dict()
        d["mitigation"] = {
            "disabled_edges": [{"source": "N2", "target": "N1"}]
        }
        with self.assertRaises(KeyError):
            load_network_from_dict(d)

        # Disabled edge missing source/target
        d = self._minimal_valid_dict()
        d["mitigation"] = {
            "disabled_edges": [{"source": "N1"}]
        }
        with self.assertRaises(ValueError):
            load_network_from_dict(d)

    def test_valid_mitigation_scenario_with_intermediate_node(self) -> None:
        d = {
            "schema_version": "1.0",
            "nodes": [
                {"id": "E", "label": "Entry", "node_type": "external", "is_entry_point": True},
                {"id": "M", "label": "Middle", "node_type": "server"},
                {"id": "T", "label": "Target", "node_type": "db", "is_protected_target": True},
            ],
            "edges": [
                {"source": "E", "target": "M"},
                {"source": "M", "target": "T"},
            ],
            "mitigation": {
                "disabled_nodes": ["M"],
                "disabled_edges": [{"source": "E", "target": "M"}],
            },
        }
        loaded = load_network_from_dict(d)
        self.assertIsNotNone(loaded.scenario)
        assert loaded.scenario is not None
        self.assertEqual(loaded.scenario.disabled_nodes, ("M",))
        self.assertEqual(loaded.scenario.disabled_edges, (Edge("E", "M"),))


class LoaderJsonTests(unittest.TestCase):
    """Test load_network_from_json via file path and raw JSON string."""

    def test_load_enterprise_network_fixture_file(self) -> None:
        fixture_path = Path("examples/enterprise_network.json")
        self.assertTrue(fixture_path.exists())

        loaded = load_network_from_json(fixture_path)
        self.assertEqual(loaded.graph.vertex_count, 8)
        self.assertEqual(loaded.graph.edge_count, 8)
        self.assertIsNotNone(loaded.scenario)
        assert loaded.scenario is not None
        self.assertEqual(loaded.scenario.disabled_nodes, ("Admin-Jumpbox",))
        self.assertEqual(
            loaded.scenario.disabled_edges, (Edge("DMZ-Web", "App-Server"),)
        )
        self.assertEqual(
            loaded.metadata.get("title"), "Corporate Branch Office Network Model"
        )

    def test_load_from_raw_json_string(self) -> None:
        json_str = json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {"id": "A", "label": "Alpha", "node_type": "server", "is_entry_point": True},
                    {"id": "B", "label": "Beta", "node_type": "db", "is_protected_target": True},
                ],
                "edges": [{"source": "A", "target": "B"}],
            }
        )
        loaded = load_network_from_json(json_str)
        self.assertEqual(loaded.graph.vertex_count, 2)
        self.assertEqual(loaded.graph.edge_count, 1)

    def test_load_from_missing_file_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_network_from_json("nonexistent_path_file.json")

    def test_load_from_malformed_json_raises_json_decode_error(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
            tmp.write("{ invalid json")
            tmp_path = tmp.name

        try:
            with self.assertRaises(json.JSONDecodeError):
                load_network_from_json(tmp_path)
        finally:
            Path(tmp_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
