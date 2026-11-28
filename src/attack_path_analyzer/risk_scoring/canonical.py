"""Deterministic canonical values, digests, and identity helpers for M13."""

from __future__ import annotations

import base64
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import math
from collections.abc import Mapping, Set
from typing import Any

from .errors import InvalidCanonicalValueError


MISSING = object()


def _qualified_type(value: Any) -> str:
    cls = type(value)
    return f"{cls.__module__}.{cls.__qualname__}"


def canonical_value(value: Any) -> Any:
    """Return a tagged JSON-compatible canonical representation."""
    if value is MISSING:
        return {"$missing": True}
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, Enum):
        return {"$enum": _qualified_type(value), "value": value.value}
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
            raise InvalidCanonicalValueError("datetime must be timezone-aware UTC")
        normalized = value.astimezone(timezone.utc)
        return {"$datetime": normalized.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
    if isinstance(value, float):
        if not math.isfinite(value):
            raise InvalidCanonicalValueError("non-finite float is not canonical")
        if value == 0.0:
            value = 0.0
        return {"$float": format(value, ".17g")}
    if isinstance(value, bytes):
        return {"$bytes": base64.b64encode(value).decode("ascii")}
    if is_dataclass(value):
        return {
            "$dataclass": _qualified_type(value),
            "fields": [[f.name, canonical_value(getattr(value, f.name))]
                       for f in sorted(fields(value), key=lambda item: item.name)],
        }
    if isinstance(value, Mapping):
        items = []
        for key, item in value.items():
            ck = canonical_value(key)
            cv = canonical_value(item)
            items.append((canonical_json_bytes(ck), [ck, cv]))
        items.sort(key=lambda pair: pair[0])
        return {"$mapping": [pair[1] for pair in items]}
    if isinstance(value, (tuple, list)):
        return {"$sequence": [canonical_value(item) for item in value]}
    if isinstance(value, (set, frozenset, Set)):
        encoded = [canonical_value(item) for item in value]
        encoded.sort(key=canonical_json_bytes)
        return {"$set": encoded}
    raise InvalidCanonicalValueError(f"unsupported canonical value: {type(value).__name__}")


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(canonical_value(value), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def canonical_json(value: Any) -> str:
    return canonical_json_bytes(value).decode("utf-8")


def source_content_digest(record: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json_bytes(record)).hexdigest()


def stable_id(value: Any, *, prefix: str = "m13") -> str:
    return f"{prefix}:{hashlib.sha256(canonical_json_bytes(value)).hexdigest()}"


__all__ = ["MISSING", "canonical_value", "canonical_json", "canonical_json_bytes",
           "source_content_digest", "stable_id"]
