"""Canonical M13 serialization and deserialization (Section 6)."""
from __future__ import annotations

import base64
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import importlib
import json
from typing import Any, get_type_hints

from ..security_models import FrozenDict
from .canonical import MISSING, canonical_json, canonical_value
from .errors import InvalidCanonicalValueError

SUPPORTED_SCHEMA_VERSIONS = {"m13", "m13.1", "1.0"}


def serialize_model(value: Any) -> str:
    """Serialize any M13 model to a tagged canonical JSON string."""
    return canonical_json(value)


def deserialize_json(data: str) -> Any:
    return json.loads(data)


def _decode(value: Any) -> Any:
    if isinstance(value, list):
        return [_decode(x) for x in value]
    if not isinstance(value, dict):
        return value

    if "$missing" in value:
        if value != {"$missing": True}:
            raise InvalidCanonicalValueError("malformed $missing marker")
        return MISSING

    if "$datetime" in value:
        raw_dt = value["$datetime"].replace("Z", "+00:00")
        dt = datetime.fromisoformat(raw_dt)
        return dt.astimezone(timezone.utc)

    if "$float" in value:
        val = float(value["$float"])
        return val

    if "$bytes" in value:
        return base64.b64decode(value["$bytes"])

    if "$enum" in value:
        module, _, name = value["$enum"].rpartition(".")
        enum_cls = getattr(importlib.import_module(module), name)
        enum_val = value["value"]
        try:
            return enum_cls(enum_val)
        except Exception as exc:
            raise ValueError(f"invalid enum value {enum_val!r} for {enum_cls.__name__}") from exc

    if "$sequence" in value:
        return tuple(_decode(x) for x in value["$sequence"])

    if "$set" in value:
        return frozenset(_decode(x) for x in value["$set"])

    if "$mapping" in value:
        mapping_dict = {_decode(pair[0]): _decode(pair[1]) for pair in value["$mapping"]}
        # MISSING is a serialization sentinel rather than a JSON value and is
        # therefore not accepted by FrozenDict's JSON-only validator.  Keep a
        # mapping containing that sentinel as an ordinary decoded mapping;
        # mappings without it retain the normal immutable representation.
        def contains_missing(item: Any) -> bool:
            if item is MISSING:
                return True
            if isinstance(item, dict):
                return any(contains_missing(k) or contains_missing(v) for k, v in item.items())
            if isinstance(item, (list, tuple, set, frozenset)):
                return any(contains_missing(v) for v in item)
            return False
        return mapping_dict if contains_missing(mapping_dict) else FrozenDict(mapping_dict)

    if "$dataclass" in value:
        module, _, name = value["$dataclass"].rpartition(".")
        cls = getattr(importlib.import_module(module), name)
        field_dict = {k: _decode(v) for k, v in value["fields"]}

        # Check unknown fields according to compatibility rules
        known_field_names = {f.name for f in fields(cls)}
        filtered_fields = {k: v for k, v in field_dict.items() if k in known_field_names}
        return cls(**filtered_fields)

    return {k: _decode(v) for k, v in value.items()}


def deserialize_model(data: str | bytes | dict[str, Any], expected_type: type | None = None) -> Any:
    """Deserialize a canonical JSON model string or envelope."""
    if isinstance(data, (str, bytes)):
        try:
            raw = json.loads(data)
        except Exception as exc:
            raise ValueError(f"malformed JSON: {exc}") from exc
    else:
        raw = data

    # Check if envelope
    if isinstance(raw, dict) and "schema_version" in raw and "model" in raw:
        version = raw["schema_version"]
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported schema version: {version}")
        raw = raw["model"]

    decoded = _decode(raw)

    if expected_type is not None and not isinstance(decoded, expected_type):
        raise TypeError(f"expected {expected_type.__name__}, got {type(decoded).__name__}")

    return decoded


def serialize_envelope(model: Any, *, schema_version: str = "m13.1") -> str:
    """Serialize a model wrapped in a versioned envelope."""
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"unsupported schema version: {schema_version}")
    return canonical_json({"schema_version": schema_version, "model": model})


__all__ = ["serialize_model", "deserialize_json", "deserialize_model", "serialize_envelope"]
