"""Canonical JSON serialization for M8 security domain records."""

from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any, TypeVar

from .security_models import (
    Assessment,
    Asset,
    AttackTransition,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    FrozenDict,
    Host,
    Observation,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
    validate_security_records,
)

T = TypeVar("T")
SUPPORTED_ENTITIES = (
    Assessment,
    Asset,
    Host,
    Service,
    Observation,
    Evidence,
    Finding,
    AttackTransition,
)
ENTITY_TYPES = {entity.__name__: entity for entity in SUPPORTED_ENTITIES}
SERIALIZATION_SCHEMA_VERSION = "1.0"
REPORT_SCHEMA_VERSION = "1.0"
SUPPORTED_INPUT_SCHEMA_VERSIONS = frozenset({"1.0", "1.1"})
_SECRET_KEY_PARTS = ("password", "passwd", "private_key", "privatekey", "credential", "secret")


@dataclass(frozen=True, slots=True)
class LoadedAssessmentBundle:
    """Validated canonical M8 records and their independent schema versions."""

    assessment: Assessment
    assets: tuple[Asset, ...]
    hosts: tuple[Host, ...]
    services: tuple[Service, ...]
    observations: tuple[Observation, ...]
    evidence: tuple[Evidence, ...]
    findings: tuple[Finding, ...]
    transitions: tuple[AttackTransition, ...]
    serialization_schema_version: str
    input_schema_version: str
    domain_schema_version: str
    report_schema_version: str

    def __getitem__(self, key: str) -> Any:
        """Retain the previous mapping-style access contract."""
        if not isinstance(key, str):
            raise TypeError("bundle keys must be strings")
        try:
            return getattr(self, key)
        except AttributeError as exc:
            raise KeyError(key) from exc


def _json_value(value: Any, path: str = "value") -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{path} must be timezone-aware")
        utc = value.astimezone(timezone.utc)
        return utc.isoformat(timespec="microseconds").replace("+00:00", "Z")
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"{path} cannot contain NaN or Infinity")
        return value
    if isinstance(value, FrozenDict):
        return _json_value(dict(value), path)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path} contains a non-string mapping key")
            if any(part in key.lower() for part in _SECRET_KEY_PARTS):
                raise ValueError(f"{path} contains a prohibited secret field")
            result[key] = _json_value(item, f"{path}.{key}")
        return result
    if isinstance(value, (list, tuple, set, frozenset)):
        if isinstance(value, (set, frozenset)):
            raise TypeError(f"{path} contains unsupported unordered collection")
        return [_json_value(item, f"{path}[{index}]") for index, item in enumerate(value)]
    if is_dataclass(value):
        if not isinstance(value, SUPPORTED_ENTITIES):
            raise TypeError(f"Unsupported dataclass type: {type(value).__name__}")
        return {
            field.name: _json_value(getattr(value, field.name), f"{path}.{field.name}")
            for field in fields(value)
        }
    raise TypeError(f"Unsupported serialization type: {type(value).__name__}")


def serialize_entity(entity: T) -> dict[str, Any]:
    """Return one supported domain entity as a canonical JSON-compatible mapping."""
    if not isinstance(entity, SUPPORTED_ENTITIES):
        raise TypeError(f"Unsupported security entity: {type(entity).__name__}")
    return _json_value(entity, type(entity).__name__)


def serialize_entities(entities: tuple[T, ...] | list[T]) -> list[dict[str, Any]]:
    """Serialize a homogeneous collection of supported domain entities."""
    if not isinstance(entities, (tuple, list)):
        raise TypeError("entities must be a tuple or list")
    serialized = [serialize_entity(entity) for entity in entities]
    return sorted(
        serialized,
        key=lambda item: (
            item.get("record_id")
            or item.get("observation_id")
            or item.get("evidence_id")
            or item.get("finding_id")
            or item.get("transition_id")
            or "",
        ),
    )


def serialize_assessment_bundle(
    assessment: Assessment,
    *,
    assets: tuple[Asset, ...] | list[Asset] = (),
    hosts: tuple[Host, ...] | list[Host] = (),
    services: tuple[Service, ...] | list[Service] = (),
    observations: tuple[Observation, ...] | list[Observation] = (),
    evidence: tuple[Evidence, ...] | list[Evidence] = (),
    findings: tuple[Finding, ...] | list[Finding] = (),
    transitions: tuple[AttackTransition, ...] | list[AttackTransition] = (),
    input_schema_version: str = "1.0",
    report_schema_version: str = REPORT_SCHEMA_VERSION,
) -> dict[str, Any]:
    """Serialize an assessment and all associated records in a versioned envelope."""
    records = {
        "assets": serialize_entities(assets),
        "hosts": serialize_entities(hosts),
        "services": serialize_entities(services),
        "observations": serialize_entities(observations),
        "evidence": serialize_entities(evidence),
        "findings": serialize_entities(findings),
        "transitions": serialize_entities(transitions),
    }
    validate_security_records(
        assessment=assessment,
        assets=assets,
        hosts=hosts,
        services=services,
        observations=observations,
        evidence=evidence,
        findings=findings,
        transitions=transitions,
    )
    return {
        "domain_schema_version": assessment.domain_schema_version,
        "input_schema_version": _require_version(input_schema_version, "input_schema_version"),
        "report_schema_version": _require_version(report_schema_version, "report_schema_version"),
        "assessment": serialize_entity(assessment),
        "records": records,
        "serialization_schema_version": SERIALIZATION_SCHEMA_VERSION,
    }


def canonical_json(value: Any) -> str:
    """Serialize a supported mapping/entity to deterministic JSON text."""
    return json.dumps(
        _json_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def serialize_json(value: Any) -> str:
    """Compatibility alias for :func:`canonical_json`."""
    return canonical_json(value)


def _require_version(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _parse_datetime(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be an ISO-8601 string")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return parsed


def deserialize_entity(data: dict[str, Any], entity_type: type[T] | str) -> T:
    """Construct one supported domain entity from its serialized mapping."""
    if not isinstance(data, dict):
        raise TypeError("entity data must be a dictionary")
    cls = ENTITY_TYPES.get(entity_type) if isinstance(entity_type, str) else entity_type
    if cls not in SUPPORTED_ENTITIES:
        raise TypeError("entity_type must be a supported security entity type")
    values = dict(data)
    for field_name in ("created_at", "completed_at", "collected_at"):
        if field_name in values and values[field_name] is not None:
            values[field_name] = _parse_datetime(values[field_name], field_name)
    enum_fields = {
        "authentication_mode": AuthenticationMode,
        "confidence": ConfidenceLevel,
        "evidence_type": EvidenceType,
        "evaluation_status": TransitionEvaluationStatus,
        "verification_status": VerificationStatus,
    }
    for field_name, enum_type in enum_fields.items():
        if field_name in values and not isinstance(values[field_name], enum_type):
            values[field_name] = enum_type(values[field_name])
    tuple_fields = {
        "authorization_scope", "tags", "evidence_ids", "subject_asset_ids",
        "supporting_observation_ids", "finding_ids",
    }
    for field_name in tuple_fields:
        if field_name in values and isinstance(values[field_name], list):
            values[field_name] = tuple(values[field_name])
    return cls(**values)


def deserialize_assessment_bundle(
    data: dict[str, Any],
) -> tuple[Assessment, tuple[Asset, ...], tuple[Host, ...], tuple[Service, ...],
           tuple[Observation, ...], tuple[Evidence, ...], tuple[Finding, ...],
           tuple[AttackTransition, ...]]:
    """Deserialize and validate a serialized assessment bundle."""
    if not isinstance(data, dict) or not isinstance(data.get("records"), dict):
        raise TypeError("assessment bundle must contain a records mapping")
    assessment = deserialize_entity(data["assessment"], Assessment)
    records = data["records"]
    result = (
        assessment,
        tuple(deserialize_entity(item, Asset) for item in records.get("assets", [])),
        tuple(deserialize_entity(item, Host) for item in records.get("hosts", [])),
        tuple(deserialize_entity(item, Service) for item in records.get("services", [])),
        tuple(deserialize_entity(item, Observation) for item in records.get("observations", [])),
        tuple(deserialize_entity(item, Evidence) for item in records.get("evidence", [])),
        tuple(deserialize_entity(item, Finding) for item in records.get("findings", [])),
        tuple(deserialize_entity(item, AttackTransition) for item in records.get("transitions", [])),
    )
    validate_security_records(
        assessment=result[0], assets=result[1], hosts=result[2], services=result[3],
        observations=result[4], evidence=result[5], findings=result[6], transitions=result[7],
    )
    return result


def load_assessment_bundle(data: dict[str, Any]) -> LoadedAssessmentBundle:
    """Load, validate, and return a canonical M8 bundle with domain records."""
    if not isinstance(data, dict):
        raise TypeError("assessment bundle must be a dictionary")
    if data.get("serialization_schema_version") != SERIALIZATION_SCHEMA_VERSION:
        raise ValueError(
            "Unsupported serialization_schema_version; expected '1.0'"
        )
    input_version = data.get("input_schema_version")
    if input_version not in SUPPORTED_INPUT_SCHEMA_VERSIONS:
        raise ValueError("Unsupported input_schema_version; expected '1.0' or '1.1'")
    if not isinstance(data.get("domain_schema_version"), str) or not data["domain_schema_version"]:
        raise ValueError("domain_schema_version must be a non-empty string")
    if not isinstance(data.get("report_schema_version"), str) or not data["report_schema_version"]:
        raise ValueError("report_schema_version must be a non-empty string")
    records = deserialize_assessment_bundle(data)
    return LoadedAssessmentBundle(
        assessment=records[0],
        assets=records[1],
        hosts=records[2],
        services=records[3],
        observations=records[4],
        evidence=records[5],
        findings=records[6],
        transitions=records[7],
        serialization_schema_version=data["serialization_schema_version"],
        input_schema_version=input_version,
        domain_schema_version=data["domain_schema_version"],
        report_schema_version=data["report_schema_version"],
    )


def load_assessment_bundle_json(text: str) -> dict[str, Any]:
    """Parse and load canonical M8 JSON text."""
    if not isinstance(text, str):
        raise TypeError("canonical bundle JSON must be a string")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid canonical bundle JSON") from exc
    return load_assessment_bundle(data)


__all__ = [
    "REPORT_SCHEMA_VERSION",
    "SERIALIZATION_SCHEMA_VERSION",
    "canonical_json",
    "LoadedAssessmentBundle",
    "load_assessment_bundle",
    "load_assessment_bundle_json",
    "deserialize_assessment_bundle",
    "deserialize_entity",
    "serialize_assessment_bundle",
    "serialize_entities",
    "serialize_entity",
    "serialize_json",
]
