"""Offline network loader: deserialize and validate network models from JSON or dict.

This module provides schema-validated ingestion of simulated network topologies,
optional metadata, and optional mitigation scenarios from disk or in-memory dicts.
It enforces schema versions "1.0" and "1.1" and constructs immutable domain objects
(DirectedGraph, Node, Edge, MitigationScenario).

Public API
----------
- ``LoadedNetwork``          – frozen dataclass containing graph, scenario, metadata, and optional context.
- ``load_network_from_dict`` – parse and validate a dictionary.
- ``load_network_from_json`` – parse and validate a JSON file path or raw JSON string.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .conditions import validate_condition_syntax
from .graph import DirectedGraph
from .mitigation import MitigationScenario
from .models import Edge, Node

_SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0", "1.1"})
_ALLOWED_TOP_LEVEL_KEYS_V10 = frozenset(
    {"schema_version", "metadata", "nodes", "edges", "mitigation"}
)
_ALLOWED_TOP_LEVEL_KEYS_V11 = frozenset(
    {"schema_version", "metadata", "nodes", "edges", "mitigation", "context"}
)
_ALLOWED_NODE_KEYS = frozenset(
    {"id", "label", "node_type", "is_entry_point", "is_protected_target", "sensitivity"}
)
_REQUIRED_NODE_KEYS = ("id", "label", "node_type")
_ALLOWED_EDGE_KEYS_V10 = frozenset({"source", "target"})
_ALLOWED_EDGE_KEYS_V11 = frozenset({"source", "target", "condition", "weakness", "label"})
_ALLOWED_MITIGATION_KEYS = frozenset({"disabled_nodes", "disabled_edges"})
_ALLOWED_DISABLED_EDGE_KEYS = frozenset({"source", "target"})

_IDENTIFIER_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_metadata_recursively(value: Any) -> Any:
    """Defensively validate and deep-copy JSON-compatible metadata.

    Accepted types: str, int, bool, float (non-NaN/inf), None, and nested dict/list.
    All dict keys must be non-empty strings.
    """
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Metadata float values cannot be NaN or Infinity")
        return value
    if isinstance(value, dict):
        new_dict: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k.strip():
                raise TypeError(f"Metadata keys must be non-empty strings, got {k!r}")
            new_dict[k] = _validate_metadata_recursively(v)
        return new_dict
    if isinstance(value, list):
        return [_validate_metadata_recursively(item) for item in value]
    raise TypeError(
        f"Unsupported metadata value of type {type(value).__name__}: {value!r}"
    )


@dataclass(frozen=True, slots=True)
class LoadedNetwork:
    """Immutable result of loading an offline simulated network document.

    Attributes:
        graph: DirectedGraph populated with validated Node and Edge records.
        scenario: Optional MitigationScenario if declared in the input document, or None.
        metadata: An independent deep copy of document metadata as a dict[str, Any].
        context: Optional active condition identifiers declared at the document root, or None.
    """

    graph: DirectedGraph
    scenario: MitigationScenario | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    context: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.graph, DirectedGraph):
            raise TypeError(
                f"graph must be a DirectedGraph instance, got {type(self.graph).__name__}"
            )
        if self.scenario is not None and not isinstance(self.scenario, MitigationScenario):
            raise TypeError(
                f"scenario must be a MitigationScenario instance or None, got {type(self.scenario).__name__}"
            )
        if not isinstance(self.metadata, dict):
            raise TypeError(
                f"metadata must be a dictionary, got {type(self.metadata).__name__}"
            )
        if self.context is not None and not isinstance(self.context, (frozenset, set)):
            raise TypeError(
                f"context must be a frozenset, set, or None, got {type(self.context).__name__}"
            )
        # Defensive isolation: ensure metadata is deeply validated and independent
        validated_metadata = _validate_metadata_recursively(self.metadata)
        object.__setattr__(self, "metadata", validated_metadata)
        if self.context is not None:
            object.__setattr__(self, "context", frozenset(self.context))

    def __iter__(self):
        """Enable tuple unpacking: graph, scenario, metadata = loaded_network."""
        yield self.graph
        yield self.scenario
        yield self.metadata


def load_network_from_dict(data: dict[str, Any]) -> LoadedNetwork:
    """Construct a validated DirectedGraph, optional MitigationScenario, metadata, and context.

    Parameters:
        data: Deserialized dictionary conforming to schema version 1.0 or 1.1.

    Returns:
        LoadedNetwork containing the graph, optional scenario, metadata, and optional context.

    Raises:
        TypeError: If data is not a dict, or field types are invalid.
        ValueError: If schema_version is unsupported, required keys are missing,
                    unexpected fields are present, IDs are duplicates, or string
                    fields are empty or whitespace-only.
        KeyError: If an edge or mitigation references a nonexistent node or edge.
    """
    if not isinstance(data, dict):
        raise TypeError(f"Input data must be a dictionary, got {type(data).__name__}")

    if "schema_version" not in data:
        raise ValueError("Missing required field 'schema_version'")

    schema_version = data["schema_version"]
    if not isinstance(schema_version, str) or schema_version not in _SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(
            f"Unsupported schema_version '{schema_version}'; expected '1.0' or '1.1'"
        )

    allowed_top_keys = (
        _ALLOWED_TOP_LEVEL_KEYS_V11 if schema_version == "1.1" else _ALLOWED_TOP_LEVEL_KEYS_V10
    )
    for key in data:
        if key not in allowed_top_keys:
            raise ValueError(f"Unexpected top-level field '{key}' in network definition")

    if "nodes" not in data:
        raise ValueError("Missing required field 'nodes'")
    if not isinstance(data["nodes"], list):
        raise TypeError(f"'nodes' must be a list, got {type(data['nodes']).__name__}")

    if "edges" not in data:
        raise ValueError("Missing required field 'edges'")
    if not isinstance(data["edges"], list):
        raise TypeError(f"'edges' must be a list, got {type(data['edges']).__name__}")

    # Metadata extraction
    metadata: dict[str, Any] = {}
    if "metadata" in data:
        raw_meta = data["metadata"]
        if not isinstance(raw_meta, dict):
            raise TypeError(f"'metadata' must be a dictionary, got {type(raw_meta).__name__}")
        metadata = _validate_metadata_recursively(raw_meta)

    # Document-level context extraction (Schema 1.1 only)
    parsed_context: frozenset[str] | None = None
    if "context" in data and data["context"] is not None:
        raw_context = data["context"]
        if not isinstance(raw_context, list):
            raise TypeError(f"'context' must be a list, got {type(raw_context).__name__}")
        context_items: list[str] = []
        for c_idx, item in enumerate(raw_context):
            if not isinstance(item, str) or not item.strip():
                raise ValueError(
                    f"Context identifier at index {c_idx} must be a non-empty string"
                )
            if not _IDENTIFIER_REGEX.match(item):
                raise ValueError(f"Invalid context identifier '{item}' at index {c_idx}")
            if len(item) > 64:
                raise ValueError(
                    f"Context identifier '{item}' exceeds maximum length of 64 characters"
                )
            context_items.append(item)
        parsed_context = frozenset(context_items)

    # Node parsing and validation
    parsed_nodes: list[Node] = []
    for idx, raw_node in enumerate(data["nodes"]):
        if not isinstance(raw_node, dict):
            raise TypeError(
                f"Node definition at index {idx} must be a dictionary, got {type(raw_node).__name__}"
            )
        for k in raw_node:
            if k not in _ALLOWED_NODE_KEYS:
                raise ValueError(
                    f"Unexpected field '{k}' in node definition at index {idx}"
                )
        for req in _REQUIRED_NODE_KEYS:
            if req not in raw_node:
                raise ValueError(
                    f"Missing required field '{req}' in node definition at index {idx}"
                )

        node_id = raw_node["id"]
        node_label = raw_node["label"]
        node_type = raw_node["node_type"]

        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError(f"Node id at index {idx} must be a non-empty string")
        if not isinstance(node_label, str) or not node_label.strip():
            raise ValueError(f"Node label at index {idx} must be a non-empty string")
        if not isinstance(node_type, str) or not node_type.strip():
            raise ValueError(f"Node node_type at index {idx} must be a non-empty string")

        is_entry = raw_node.get("is_entry_point", False)
        if not isinstance(is_entry, bool):
            raise TypeError(
                f"is_entry_point for node '{node_id}' must be a boolean, got {type(is_entry).__name__}"
            )

        is_target = raw_node.get("is_protected_target", False)
        if not isinstance(is_target, bool):
            raise TypeError(
                f"is_protected_target for node '{node_id}' must be a boolean, got {type(is_target).__name__}"
            )

        sensitivity = raw_node.get("sensitivity", "normal")
        if not isinstance(sensitivity, str) or not sensitivity.strip():
            raise ValueError(f"sensitivity for node '{node_id}' must be a non-empty string")

        parsed_nodes.append(
            Node(
                id=node_id,
                label=node_label,
                node_type=node_type,
                is_entry_point=is_entry,
                is_protected_target=is_target,
                sensitivity=sensitivity,
            )
        )

    # Graph instantiation (checks for duplicate node IDs)
    graph = DirectedGraph(parsed_nodes)

    # Edge parsing and validation
    allowed_edge_keys = (
        _ALLOWED_EDGE_KEYS_V11 if schema_version == "1.1" else _ALLOWED_EDGE_KEYS_V10
    )
    for idx, raw_edge in enumerate(data["edges"]):
        if not isinstance(raw_edge, dict):
            raise TypeError(
                f"Edge definition at index {idx} must be a dictionary, got {type(raw_edge).__name__}"
            )
        for k in raw_edge:
            if k not in allowed_edge_keys:
                raise ValueError(
                    f"Unexpected field '{k}' in edge definition at index {idx}"
                )
        if "source" not in raw_edge:
            raise ValueError(f"Missing required field 'source' in edge definition at index {idx}")
        if "target" not in raw_edge:
            raise ValueError(f"Missing required field 'target' in edge definition at index {idx}")

        source = raw_edge["source"]
        target = raw_edge["target"]

        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"Edge source at index {idx} must be a non-empty string")
        if not isinstance(target, str) or not target.strip():
            raise ValueError(f"Edge target at index {idx} must be a non-empty string")

        if not graph.has_node(source):
            raise KeyError(f"Edge source '{source}' at index {idx} does not exist in nodes")
        if not graph.has_node(target):
            raise KeyError(f"Edge target '{target}' at index {idx} does not exist in nodes")

        condition = raw_edge.get("condition")
        weakness = raw_edge.get("weakness")
        label = raw_edge.get("label")

        if condition is not None:
            if not isinstance(condition, str) or not condition.strip():
                raise ValueError(f"Edge condition at index {idx} must be a non-empty string")
            validate_condition_syntax(condition)

        if weakness is not None:
            if not isinstance(weakness, str) or not weakness.strip():
                raise ValueError(f"Edge weakness at index {idx} must be a non-empty string")
            if len(weakness) > 128:
                raise ValueError(
                    f"Edge weakness at index {idx} exceeds maximum length of 128 characters"
                )

        if label is not None:
            if not isinstance(label, str) or not label.strip():
                raise ValueError(f"Edge label at index {idx} must be a non-empty string")
            if len(label) > 128:
                raise ValueError(
                    f"Edge label at index {idx} exceeds maximum length of 128 characters"
                )

        graph.add_edge(source, target, condition=condition, weakness=weakness, label=label)

    # Mitigation scenario parsing and validation
    scenario: MitigationScenario | None = None
    if "mitigation" in data and data["mitigation"] is not None:
        raw_mit = data["mitigation"]
        if not isinstance(raw_mit, dict):
            raise TypeError(
                f"'mitigation' must be a dictionary or null, got {type(raw_mit).__name__}"
            )
        for k in raw_mit:
            if k not in _ALLOWED_MITIGATION_KEYS:
                raise ValueError(f"Unexpected field '{k}' in mitigation definition")

        disabled_nodes_raw = raw_mit.get("disabled_nodes", [])
        if not isinstance(disabled_nodes_raw, list):
            raise TypeError(
                f"'disabled_nodes' in mitigation must be a list, got {type(disabled_nodes_raw).__name__}"
            )
        disabled_nodes: list[str] = []
        for nid in disabled_nodes_raw:
            if not isinstance(nid, str) or not nid.strip():
                raise ValueError("Disabled node identifiers must be non-empty strings")
            if not graph.has_node(nid):
                raise KeyError(f"Disabled node '{nid}' in mitigation does not exist in graph")
            node = graph.get_node(nid)
            if node.is_entry_point:
                raise ValueError(
                    f"Cannot disable entry point '{nid}' in mitigation scenario"
                )
            if node.is_protected_target:
                raise ValueError(
                    f"Cannot disable protected target '{nid}' in mitigation scenario"
                )
            disabled_nodes.append(nid)

        disabled_edges_raw = raw_mit.get("disabled_edges", [])
        if not isinstance(disabled_edges_raw, list):
            raise TypeError(
                f"'disabled_edges' in mitigation must be a list, got {type(disabled_edges_raw).__name__}"
            )
        disabled_edges: list[Edge] = []
        for e_idx, raw_edge in enumerate(disabled_edges_raw):
            if not isinstance(raw_edge, dict):
                raise TypeError(
                    f"Disabled edge at index {e_idx} must be a dictionary, got {type(raw_edge).__name__}"
                )
            for k in raw_edge:
                if k not in _ALLOWED_DISABLED_EDGE_KEYS:
                    raise ValueError(
                        f"Unexpected field '{k}' in disabled edge at index {e_idx}"
                    )
            if "source" not in raw_edge or "target" not in raw_edge:
                raise ValueError(
                    f"Disabled edge at index {e_idx} must contain 'source' and 'target'"
                )
            s = raw_edge["source"]
            t = raw_edge["target"]
            if not isinstance(s, str) or not s.strip() or not isinstance(t, str) or not t.strip():
                raise ValueError(f"Disabled edge endpoints at index {e_idx} must be non-empty strings")
            if not graph.has_edge(s, t):
                raise KeyError(
                    f"Disabled edge '{s} -> {t}' in mitigation does not exist in graph"
                )
            disabled_edges.append(Edge(s, t))

        scenario = MitigationScenario(
            disabled_nodes=disabled_nodes,
            disabled_edges=disabled_edges,
        )

    return LoadedNetwork(
        graph=graph,
        scenario=scenario,
        metadata=metadata,
        context=parsed_context,
    )


def load_network_from_json(path_or_str: str | Path) -> LoadedNetwork:
    """Read a JSON file from disk or parse a raw JSON string into a LoadedNetwork.

    Parameters:
        path_or_str: File system path (str or Path) or a valid JSON string (starting with '{').

    Returns:
        LoadedNetwork containing graph, optional scenario, metadata, and optional context.

    Raises:
        FileNotFoundError: If path_or_str is a file path that does not exist.
        OSError: If an operating system error occurs while reading the file.
        json.JSONDecodeError: If JSON syntax is invalid.
        TypeError / ValueError / KeyError: If JSON structure fails schema validation.
    """
    if isinstance(path_or_str, Path):
        with open(path_or_str, "r", encoding="utf-8") as f:
            data = json.load(f)
    elif isinstance(path_or_str, str):
        stripped = path_or_str.strip()
        if stripped.startswith("{"):
            data = json.loads(path_or_str)
        else:
            with open(path_or_str, "r", encoding="utf-8") as f:
                data = json.load(f)
    else:
        raise TypeError(
            f"path_or_str must be a string or Path, got {type(path_or_str).__name__}"
        )

    return load_network_from_dict(data)


def load_security_assessment_bundle(data: dict[str, Any]) -> dict[str, Any]:
    """Load a canonical M8 bundle without changing legacy network loading."""
    from .security_serialization import load_assessment_bundle

    return load_assessment_bundle(data)


def load_security_assessment_bundle_json(text: str) -> dict[str, Any]:
    """Load canonical M8 JSON through the domain serializer."""
    from .security_serialization import load_assessment_bundle_json

    return load_assessment_bundle_json(text)
