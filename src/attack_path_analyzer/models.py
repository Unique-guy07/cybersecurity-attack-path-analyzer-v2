"""Immutable data models for the simulated network graph."""

from dataclasses import KW_ONLY, dataclass


def _require_non_empty_string(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


@dataclass(frozen=True, slots=True)
class Node:
    """A graph vertex representing a modeled system or network component."""

    id: str
    label: str
    node_type: str
    is_entry_point: bool = False
    is_protected_target: bool = False
    sensitivity: str = "normal"

    def __post_init__(self) -> None:
        _require_non_empty_string(self.id, "id")
        _require_non_empty_string(self.label, "label")
        _require_non_empty_string(self.node_type, "node_type")
        _require_non_empty_string(self.sensitivity, "sensitivity")
        if not isinstance(self.is_entry_point, bool):
            raise TypeError("is_entry_point must be a boolean")
        if not isinstance(self.is_protected_target, bool):
            raise TypeError("is_protected_target must be a boolean")


@dataclass(frozen=True, slots=True)
class Edge:
    """A directed connection between two node identifiers with optional transition metadata."""

    source: str
    target: str
    _: KW_ONLY
    condition: str | None = None
    weakness: str | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_string(self.source, "source")
        _require_non_empty_string(self.target, "target")
        if self.condition is not None:
            _require_non_empty_string(self.condition, "condition")
            from .conditions import validate_condition_syntax

            validate_condition_syntax(self.condition)
        if self.weakness is not None:
            _require_non_empty_string(self.weakness, "weakness")
            if len(self.weakness) > 128:
                raise ValueError("weakness must not exceed 128 characters")
        if self.label is not None:
            _require_non_empty_string(self.label, "label")
            if len(self.label) > 128:
                raise ValueError("label must not exceed 128 characters")
