"""Domain vocabulary, enumerations, and core security models for Milestone 8.

This module defines:
- The five M8.1 domain enumerations: EvidenceType, TransitionEvaluationStatus,
  VerificationStatus, ConfidenceLevel, AuthenticationMode.
- The core M8.2 identity and observation models: Assessment, Asset, Host,
  Service, Observation.
- The SecurityRecord protocol.
- The cross-entity referential integrity validator: validate_security_records.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import Enum
import math
import re
from typing import Any, Protocol, runtime_checkable
from uuid import RFC_4122, UUID

from .conditions import (
    evaluate_condition,
    get_condition_identifiers,
    validate_condition_syntax,
)

# ---------------------------------------------------------------------------
# M8.1 Enumerations
# ---------------------------------------------------------------------------


class EvidenceType(str, Enum):
    """Source classification for observations, findings, and attack transitions.

    Distinguishes whether information was directly collected from an environment,
    derived analytically via rules/heuristics, or modeled hypothetically for
    scenario exploration.
    """

    OBSERVED = "observed"
    INFERRED = "inferred"
    MODELED = "modeled"


class TransitionEvaluationStatus(str, Enum):
    """Operational evaluation state of an attack transition's prerequisites.

    Indicates whether the logical or situational conditions governing an attack
    step have been assessed and satisfied under the active assessment context.
    """

    NOT_EVALUATED = "not_evaluated"
    CONDITIONS_SATISFIED = "conditions_satisfied"
    CONDITIONS_NOT_SATISFIED = "conditions_not_satisfied"
    EVALUATION_INCOMPLETE = "evaluation_incomplete"


class VerificationStatus(str, Enum):
    """Formal verification state of a security finding or modeled transition.

    Represents whether an authorized verification process (e.g., active testing
    or operator review) has confirmed or refuted the presence/exploitability
    of a weakness.

    Note:
        Graph reachability, condition satisfaction, and high confidence do
        not automatically alter verification status.
    """

    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    REJECTED = "rejected"


class ConfidenceLevel(str, Enum):
    """Degree of analytical certainty in an observation, finding, or transition.

    Reflects the reliability of the supporting evidence without implying
    active verification.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


class AuthenticationMode(str, Enum):
    """Collection access level used to obtain security observations.

    Identifies whether source observations were gathered from an unauthenticated
    network perspective or using an authenticated system context.
    """

    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Validation Helpers and Immutable Data Structures
# ---------------------------------------------------------------------------


class FrozenDict(dict[str, Any]):
    """An immutable, hashable, JSON-serializable dictionary mapping.

    Provides deep read-only dictionary behavior for application use by
    recursively freezing nested mappings and sequences upon construction,
    rejecting all standard in-place mutation methods, and caching a hash
    over its items.

    Design and Limitations:
        FrozenDict subclasses Python's built-in `dict` to provide seamless,
        zero-dependency compatibility with standard JSON serializers (such as
        `json.dumps()`) and standard mapping interfaces (`collections.abc.Mapping`).

        All normal application construction and mutation paths are safeguarded:
        direct construction recursively freezes all nested dictionaries into
        FrozenDict instances and all nested lists into immutable tuples; in-place
        mutation methods (`__setitem__`, `__delitem__`, `clear`, `pop`, `popitem`,
        `setdefault`, `update`, `__ior__`) unconditionally raise `TypeError`.

        However, because FrozenDict inherits from Python's C-level `dict`,
        explicit base-class invocations (e.g., `dict.__setitem__(fd, key, value)`)
        can bypass Python method overrides. FrozenDict is designed for safe
        defensive encapsulation and runtime immutability in standard application
        workflows, not as a hostile sandbox boundary against deliberate low-level
        reflection.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raw = dict(*args, **kwargs)
        frozen_items: dict[str, Any] = {}
        for k, v in raw.items():
            if not isinstance(k, str):
                raise TypeError(f"FrozenDict keys must be strings, got {type(k).__name__}")
            _require_non_empty_string(k, "FrozenDict key")
            frozen_items[k] = _freeze_json_value(v, f"FrozenDict['{k}']")
        super().__init__(frozen_items)
        self._hash: int | None = None

    def __setitem__(self, key: Any, value: Any) -> None:
        raise TypeError("FrozenDict is immutable")

    def __delitem__(self, key: Any) -> None:
        raise TypeError("FrozenDict is immutable")

    def clear(self) -> None:
        raise TypeError("FrozenDict is immutable")

    def pop(self, *args: Any) -> Any:
        raise TypeError("FrozenDict is immutable")

    def popitem(self) -> Any:
        raise TypeError("FrozenDict is immutable")

    def setdefault(self, *args: Any) -> Any:
        raise TypeError("FrozenDict is immutable")

    def update(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("FrozenDict is immutable")

    def __ior__(self, other: Any) -> Any:
        raise TypeError("FrozenDict is immutable")

    def copy(self) -> FrozenDict:
        return self

    def __hash__(self) -> int:
        if self._hash is None:
            self._hash = hash(tuple(sorted((k, hash(v)) for k, v in self.items())))
        return self._hash

    def __repr__(self) -> str:
        return f"FrozenDict({super().__repr__()})"


def _require_non_empty_string(value: Any, field_name: str) -> str:
    """Validate that value is a non-empty string without leading or trailing whitespace."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if value != value.strip():
        raise ValueError(f"{field_name} must not contain leading or trailing whitespace")
    return value


def _require_uuid4(value: Any, field_name: str) -> str:
    """Validate that value is a valid, 36-character hyphenated UUIDv4 string.

    Enforces:
      - Type must be str (TypeError).
      - No leading or trailing whitespace (ValueError).
      - Conformance to RFC 4122 variant and UUID version 4 (ValueError).
      - Standard 36-character 8-4-4-4-12 hyphenated hexadecimal representation (ValueError).
    """
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if value != value.strip():
        raise ValueError(f"{field_name} must not contain leading or trailing whitespace")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        raise ValueError(f"{field_name} must be a valid UUIDv4 string, got {value!r}")
    if parsed.version != 4:
        raise ValueError(
            f"{field_name} must be a valid UUIDv4 (version 4), got version {parsed.version}"
        )
    if parsed.variant != RFC_4122:
        raise ValueError(f"{field_name} must have RFC 4122 variant")
    if len(value) != 36 or str(parsed) != value.lower():
        raise ValueError(
            f"{field_name} must be a 36-character hyphenated UUID string (8-4-4-4-12), got {value!r}"
        )
    return value


def _require_utc_datetime(value: Any, field_name: str) -> datetime:
    """Validate that value is a timezone-aware UTC datetime."""
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime instance, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{field_name} must be a timezone-aware UTC datetime")
    return value


PROHIBITED_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "BEGIN PGP PRIVATE KEY",
    "PASSWORD=",
    "PASSWORD:",
    "PASSWD=",
    "PASSWD:",
    "TOKEN=",
    "TOKEN:",
    "API_KEY=",
    "API_KEY:",
    "APIKEY=",
    "APIKEY:",
    "SECRET_KEY=",
    "SECRET_KEY:",
    "SECRET=",
    "SECRET:",
    "PRIVATE_KEY=",
    "PRIVATE_KEY:",
    "ACCESS_TOKEN=",
    "ACCESS_TOKEN:",
    "AUTH_TOKEN=",
    "AUTH_TOKEN:",
    "BEARER ",
)

_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"\b(password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token)\s*[:=]",
    re.IGNORECASE,
)
_PRIVATE_KEY_PATTERN = re.compile(
    r"BEGIN\s+[A-Z0-9_-]*\s*PRIVATE KEY",
    re.IGNORECASE,
)
_BEARER_TOKEN_PATTERN = re.compile(
    r"\bbearer\s+[A-Za-z0-9_\-\.=]+",
    re.IGNORECASE,
)


def _require_sha256_digest(value: Any, field_name: str) -> str:
    """Validate that value is a 64-character hexadecimal SHA-256 digest string.

    Supports optional 'sha256:' prefix. Returns normalized lowercase 64-hex string.
    """
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if value != value.strip():
        raise ValueError(f"{field_name} must not contain leading or trailing whitespace")
    raw = value
    if raw.lower().startswith("sha256:"):
        raw = raw[7:]
    if len(raw) != 64:
        raise ValueError(
            f"{field_name} must be a 64-character hexadecimal SHA-256 digest, got length {len(raw)}"
        )
    try:
        int(raw, 16)
    except ValueError:
        raise ValueError(
            f"{field_name} must be a valid hexadecimal string, got {value!r}"
        )
    return raw.lower()


def _check_no_plaintext_secrets(value: str, field_name: str) -> None:
    """Validate that value does not contain plaintext credentials, private keys, or tokens.

    Note on Secret Screening:
        Pattern-based screening is best-effort and heuristic. It cannot and does not
        guarantee detection of every secret, key, or credential. Collectors and operators
        must never intentionally submit plaintext credentials, private keys, or raw tokens
        into assessment models.

    Raises:
        TypeError: If value is not a string.
        ValueError: If a prohibited secret or credential assignment pattern is detected.
            The exception message does NOT expose the secret value.
    """
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    val_upper = value.upper()
    for pattern in PROHIBITED_SECRET_PATTERNS:
        if pattern in val_upper:
            raise ValueError(
                f"{field_name} contains prohibited plaintext secret pattern"
            )
    if (
        _SECRET_ASSIGNMENT_PATTERN.search(value)
        or _PRIVATE_KEY_PATTERN.search(value)
        or _BEARER_TOKEN_PATTERN.search(value)
    ):
        raise ValueError(
            f"{field_name} contains prohibited plaintext secret pattern"
        )


def _check_container_no_plaintext_secrets(value: Any, field_name: str) -> None:
    """Recursively scan container values for prohibited plaintext secret patterns.

    Note on Secret Screening:
        Pattern-based screening is best-effort and heuristic. It cannot and does not
        guarantee detection of every secret, key, or credential. Collectors and operators
        must never intentionally submit plaintext credentials, private keys, or raw tokens
        into assessment models.

    Raises:
        ValueError: If a prohibited secret pattern or credential assignment is found.
            The exception message does NOT expose the secret value.
    """
    if isinstance(value, str):
        _check_no_plaintext_secrets(value, field_name)
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str):
                _check_no_plaintext_secrets(k, f"{field_name} key")
                if k.lower() in (
                    "password",
                    "passwd",
                    "api_key",
                    "apikey",
                    "secret_key",
                    "private_key",
                    "token",
                    "access_token",
                    "auth_token",
                ):
                    if v is not None and v != "":
                        raise ValueError(
                            f"{field_name} contains prohibited plaintext secret pattern"
                        )
            _check_container_no_plaintext_secrets(v, f"{field_name}['{k}']")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _check_container_no_plaintext_secrets(item, f"{field_name}[{idx}]")


def _freeze_json_value(value: Any, path: str = "value") -> Any:
    """Validate that value is JSON-compatible and deeply convert it to an immutable representation.

    Supports:
      - JSON scalars: None, bool, int (excluding bool), float (finite), str.
      - JSON arrays: list, tuple -> converted to tuple of recursively frozen items.
      - JSON objects: Mapping -> keys must be non-empty strings without leading/trailing whitespace;
        converted to FrozenDict of recursively frozen items.

    Rejects:
      - Non-finite floats (NaN, Infinity).
      - Non-string dictionary keys.
      - Unsupported types: set, frozenset, datetime, bytes, custom classes.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"{path} contains non-finite float {value}")
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, FrozenDict):
        return value
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json_value(elem, f"{path}[{idx}]") for idx, elem in enumerate(value))
    if isinstance(value, Mapping):
        return FrozenDict(value)

    raise TypeError(f"{path} contains unsupported non-JSON type: {type(value).__name__}")


# ---------------------------------------------------------------------------
# M8.2 Protocol and Entities
# ---------------------------------------------------------------------------


@runtime_checkable
class SecurityRecord(Protocol):
    """Protocol satisfied by all first-class M8 security domain records."""

    record_id: str
    assessment_id: str
    domain_schema_version: str


ALLOWED_ASSESSMENT_STATUSES = frozenset(
    {"planning", "active", "completed", "archived", "cancelled"}
)
DEFAULT_ASSESSMENT_STATUS = "active"


@dataclass(frozen=True, slots=True)
class Assessment:
    """Represents a top-level security assessment campaign.

    Defines the execution context, authorization scope, operator identity,
    and lifecycle timestamps.
    """

    record_id: str
    name: str
    authorization_scope: tuple[str, ...]
    operator: str
    created_at: datetime
    domain_schema_version: str = "1.0"
    completed_at: datetime | None = None
    status: str = DEFAULT_ASSESSMENT_STATUS
    config: Mapping[str, Any] = field(default_factory=dict)

    @property
    def assessment_id(self) -> str:
        """Alias returning record_id to satisfy SecurityRecord protocol."""
        return self.record_id

    def __post_init__(self) -> None:
        _require_uuid4(self.record_id, "record_id")
        _require_non_empty_string(self.name, "name")
        _check_no_plaintext_secrets(self.name, "name")
        _require_non_empty_string(self.operator, "operator")
        _check_no_plaintext_secrets(self.operator, "operator")
        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")
        _require_non_empty_string(self.status, "status")
        if self.status not in ALLOWED_ASSESSMENT_STATUSES:
            raise ValueError(
                f"status must be one of {sorted(ALLOWED_ASSESSMENT_STATUSES)}, got {self.status!r}"
            )
        _require_utc_datetime(self.created_at, "created_at")

        if not isinstance(self.authorization_scope, (tuple, list)):
            raise TypeError("authorization_scope must be a sequence of strings")
        normalized_scope = tuple(self.authorization_scope)
        if not normalized_scope:
            raise ValueError("authorization_scope must be a non-empty sequence of scope strings")
        for item in normalized_scope:
            _require_non_empty_string(item, "authorization_scope item")
            _check_no_plaintext_secrets(item, "authorization_scope item")
        if normalized_scope != self.authorization_scope:
            object.__setattr__(self, "authorization_scope", normalized_scope)

        if self.completed_at is not None:
            _require_utc_datetime(self.completed_at, "completed_at")
            if self.completed_at < self.created_at:
                raise ValueError("completed_at must be greater than or equal to created_at")

        if not isinstance(self.config, Mapping):
            raise TypeError("config must be a Mapping")
        frozen_config = _freeze_json_value(self.config, "config")
        _check_container_no_plaintext_secrets(frozen_config, "config")
        object.__setattr__(self, "config", frozen_config)


ALLOWED_ASSET_TYPES = frozenset({"host", "service", "subnetwork"})
ALLOWED_CRITICALITIES = frozenset({"low", "medium", "high", "critical"})
DEFAULT_CRITICALITY = "medium"


@dataclass(frozen=True, slots=True)
class Asset:
    """Abstract anchor for addressable entities in the assessment environment."""

    record_id: str
    assessment_id: str
    asset_type: str
    display_name: str
    criticality: str = DEFAULT_CRITICALITY
    domain_schema_version: str = "1.0"
    environment: str = "production"
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_uuid4(self.record_id, "record_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_non_empty_string(self.display_name, "display_name")
        _check_no_plaintext_secrets(self.display_name, "display_name")
        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")
        _require_non_empty_string(self.environment, "environment")
        _check_no_plaintext_secrets(self.environment, "environment")

        if self.asset_type not in ALLOWED_ASSET_TYPES:
            raise ValueError(
                f"asset_type must be one of {sorted(ALLOWED_ASSET_TYPES)}, got {self.asset_type!r}"
            )
        if self.criticality not in ALLOWED_CRITICALITIES:
            raise ValueError(
                f"criticality must be one of {sorted(ALLOWED_CRITICALITIES)}, got {self.criticality!r}"
            )

        if not isinstance(self.tags, (tuple, list)):
            raise TypeError("tags must be a sequence of strings")
        normalized_tags = tuple(self.tags)
        for tag in normalized_tags:
            _require_non_empty_string(tag, "tag")
            _check_no_plaintext_secrets(tag, "tag")
        if normalized_tags != self.tags:
            object.__setattr__(self, "tags", normalized_tags)


ALLOWED_PLATFORM_FAMILIES = frozenset({"windows", "linux", "macos", "embedded", "unknown"})


@dataclass(frozen=True, slots=True)
class Host:
    """Represents a concrete physical or virtual compute system."""

    record_id: str
    assessment_id: str
    asset_id: str
    hostname: str
    platform_family: str = "unknown"
    domain_schema_version: str = "1.0"
    os_summary: str | None = None

    def __post_init__(self) -> None:
        _require_uuid4(self.record_id, "record_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_uuid4(self.asset_id, "asset_id")
        _require_non_empty_string(self.hostname, "hostname")
        _check_no_plaintext_secrets(self.hostname, "hostname")
        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")

        if self.platform_family not in ALLOWED_PLATFORM_FAMILIES:
            raise ValueError(
                f"platform_family must be one of {sorted(ALLOWED_PLATFORM_FAMILIES)}, got {self.platform_family!r}"
            )
        if self.os_summary is not None:
            _require_non_empty_string(self.os_summary, "os_summary")
            _check_no_plaintext_secrets(self.os_summary, "os_summary")


ALLOWED_PROTOCOLS = frozenset({"tcp", "udp"})


@dataclass(frozen=True, slots=True)
class Service:
    """Represents a software daemon or network endpoint listening on a port."""

    record_id: str
    assessment_id: str
    asset_id: str
    host_id: str
    service_name: str
    protocol: str
    port_number: int
    domain_schema_version: str = "1.0"
    product: str | None = None
    version: str | None = None

    def __post_init__(self) -> None:
        _require_uuid4(self.record_id, "record_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_uuid4(self.asset_id, "asset_id")
        _require_uuid4(self.host_id, "host_id")
        _require_non_empty_string(self.service_name, "service_name")
        _check_no_plaintext_secrets(self.service_name, "service_name")
        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")

        if not isinstance(self.protocol, str):
            raise TypeError(f"protocol must be a string, got {type(self.protocol).__name__}")
        if self.protocol != self.protocol.strip():
            raise ValueError("protocol must not contain leading or trailing whitespace")
        norm_proto = self.protocol.lower()
        if norm_proto not in ALLOWED_PROTOCOLS:
            raise ValueError(
                f"protocol must be one of {sorted(ALLOWED_PROTOCOLS)}, got {self.protocol!r}"
            )
        if norm_proto != self.protocol:
            object.__setattr__(self, "protocol", norm_proto)

        if not isinstance(self.port_number, int) or isinstance(self.port_number, bool):
            raise TypeError("port_number must be an integer")
        if not (1 <= self.port_number <= 65535):
            raise ValueError(f"port_number must be between 1 and 65535, got {self.port_number}")

        if self.product is not None:
            _require_non_empty_string(self.product, "product")
            _check_no_plaintext_secrets(self.product, "product")
        if self.version is not None:
            _require_non_empty_string(self.version, "version")
            _check_no_plaintext_secrets(self.version, "version")


@dataclass(frozen=True, slots=True)
class Observation:
    """A statement of factual data collected from a system or network source."""

    observation_id: str
    assessment_id: str
    asset_id: str
    observation_type: str
    observed_value: Any
    provenance_source: str
    collected_at: datetime
    authentication_mode: AuthenticationMode
    confidence: ConfidenceLevel
    evidence_ids: tuple[str, ...] = ()
    domain_schema_version: str = "1.0"

    @property
    def record_id(self) -> str:
        """Alias returning observation_id to satisfy SecurityRecord protocol."""
        return self.observation_id

    def __post_init__(self) -> None:
        _require_uuid4(self.observation_id, "observation_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_uuid4(self.asset_id, "asset_id")
        _require_non_empty_string(self.observation_type, "observation_type")
        _check_no_plaintext_secrets(self.observation_type, "observation_type")
        _require_non_empty_string(self.provenance_source, "provenance_source")
        _check_no_plaintext_secrets(self.provenance_source, "provenance_source")
        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")
        _require_utc_datetime(self.collected_at, "collected_at")

        frozen_obs_val = _freeze_json_value(self.observed_value, "observed_value")
        _check_container_no_plaintext_secrets(frozen_obs_val, "observed_value")
        object.__setattr__(self, "observed_value", frozen_obs_val)

        if isinstance(self.authentication_mode, str) and not isinstance(
            self.authentication_mode, AuthenticationMode
        ):
            object.__setattr__(
                self, "authentication_mode", AuthenticationMode(self.authentication_mode)
            )
        elif not isinstance(self.authentication_mode, AuthenticationMode):
            raise TypeError(
                f"authentication_mode must be an AuthenticationMode instance, got {type(self.authentication_mode).__name__}"
            )

        if isinstance(self.confidence, str) and not isinstance(
            self.confidence, ConfidenceLevel
        ):
            object.__setattr__(self, "confidence", ConfidenceLevel(self.confidence))
        elif not isinstance(self.confidence, ConfidenceLevel):
            raise TypeError(
                f"confidence must be a ConfidenceLevel instance, got {type(self.confidence).__name__}"
            )

        if not isinstance(self.evidence_ids, (tuple, list)):
            raise TypeError("evidence_ids must be a sequence of UUID strings")
        normalized_eids = tuple(self.evidence_ids)
        seen_obs_eids: set[str] = set()
        for eid in normalized_eids:
            _require_uuid4(eid, "evidence_id")
            if eid in seen_obs_eids:
                raise ValueError(f"evidence_ids contains duplicate evidence ID '{eid}'")
            seen_obs_eids.add(eid)
        if normalized_eids != self.evidence_ids:
            object.__setattr__(self, "evidence_ids", normalized_eids)


# ---------------------------------------------------------------------------
# M8.3 Evidence and Finding Models
# ---------------------------------------------------------------------------

ALLOWED_RETENTION_CLASSES = frozenset(
    {"standard", "ephemeral", "permanent", "compliance"}
)
DEFAULT_RETENTION_CLASS = "standard"
MAX_EXCERPT_LENGTH = 4096

ALLOWED_FINDING_TYPES = frozenset(
    {
        "vulnerability",
        "weakness",
        "misconfiguration",
        "exposure",
        "credential_issue",
        "policy_violation",
    }
)
DEFAULT_FINDING_TYPE = "weakness"

ALLOWED_SEVERITIES = frozenset(
    {"low", "medium", "high", "critical", "informational"}
)
DEFAULT_SEVERITY = "medium"


@dataclass(frozen=True, slots=True)
class Evidence:
    """Represents supporting forensic, scanner, or configuration artifacts.

    Evidence is an immutable record of supporting material, not an analytical
    conclusion. It captures provenance, collection timestamps, content reference,
    and a cryptographic SHA-256 digest of the backing artifact.
    """

    evidence_id: str
    assessment_id: str
    source_type: str
    collected_at: datetime
    digest: str
    content_ref: str
    retention_class: str = DEFAULT_RETENTION_CLASS
    excerpt: str | None = None
    domain_schema_version: str = "1.0"

    @property
    def record_id(self) -> str:
        """Alias returning evidence_id to satisfy SecurityRecord protocol."""
        return self.evidence_id

    def __post_init__(self) -> None:
        _require_uuid4(self.evidence_id, "evidence_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_non_empty_string(self.source_type, "source_type")
        _check_no_plaintext_secrets(self.source_type, "source_type")
        _require_utc_datetime(self.collected_at, "collected_at")

        normalized_digest = _require_sha256_digest(self.digest, "digest")
        if normalized_digest != self.digest:
            object.__setattr__(self, "digest", normalized_digest)

        _require_non_empty_string(self.content_ref, "content_ref")
        _check_no_plaintext_secrets(self.content_ref, "content_ref")

        if not isinstance(self.retention_class, str):
            raise TypeError(
                f"retention_class must be a string, got {type(self.retention_class).__name__}"
            )
        if self.retention_class not in ALLOWED_RETENTION_CLASSES:
            raise ValueError(
                f"retention_class must be one of {sorted(ALLOWED_RETENTION_CLASSES)}, got {self.retention_class!r}"
            )

        if self.excerpt is not None:
            if not isinstance(self.excerpt, str):
                raise TypeError(
                    f"excerpt must be a string if provided, got {type(self.excerpt).__name__}"
                )
            _require_non_empty_string(self.excerpt, "excerpt")
            if len(self.excerpt) > MAX_EXCERPT_LENGTH:
                raise ValueError(
                    f"excerpt length ({len(self.excerpt)}) exceeds maximum allowed length of {MAX_EXCERPT_LENGTH}"
                )
            _check_no_plaintext_secrets(self.excerpt, "excerpt")

        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")
        if self.domain_schema_version != "1.0":
            raise ValueError(
                f"domain_schema_version must be '1.0', got {self.domain_schema_version!r}"
            )


@dataclass(frozen=True, slots=True)
class Finding:
    """Represents a discrete security finding, weakness, exposure, or vulnerability.

    Synthesizes observations and references supporting evidence. Evaluates severity,
    confidence, and verification status orthogonally.
    """

    finding_id: str
    assessment_id: str
    subject_asset_ids: tuple[str, ...]
    title: str
    explanation: str
    evidence_type: EvidenceType
    confidence: ConfidenceLevel
    verification_status: VerificationStatus
    created_at: datetime
    supporting_observation_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    severity: str = DEFAULT_SEVERITY
    finding_type: str = DEFAULT_FINDING_TYPE
    domain_schema_version: str = "1.0"

    @property
    def record_id(self) -> str:
        """Alias returning finding_id to satisfy SecurityRecord protocol."""
        return self.finding_id

    def __post_init__(self) -> None:
        _require_uuid4(self.finding_id, "finding_id")
        _require_uuid4(self.assessment_id, "assessment_id")

        if not isinstance(self.subject_asset_ids, (tuple, list)):
            raise TypeError("subject_asset_ids must be a sequence of UUID strings")
        normalized_assets = tuple(self.subject_asset_ids)
        if len(normalized_assets) == 0:
            raise ValueError(
                "subject_asset_ids must not be empty; at least one subject asset ID is required"
            )
        seen_assets: set[str] = set()
        for aid in normalized_assets:
            _require_uuid4(aid, "subject_asset_id")
            if aid in seen_assets:
                raise ValueError(f"subject_asset_ids contains duplicate asset ID '{aid}'")
            seen_assets.add(aid)
        if normalized_assets != self.subject_asset_ids:
            object.__setattr__(self, "subject_asset_ids", normalized_assets)

        _require_non_empty_string(self.title, "title")
        _check_no_plaintext_secrets(self.title, "title")

        _require_non_empty_string(self.explanation, "explanation")
        _check_no_plaintext_secrets(self.explanation, "explanation")

        if isinstance(self.evidence_type, str) and not isinstance(
            self.evidence_type, EvidenceType
        ):
            object.__setattr__(self, "evidence_type", EvidenceType(self.evidence_type))
        elif not isinstance(self.evidence_type, EvidenceType):
            raise TypeError(
                f"evidence_type must be an EvidenceType instance, got {type(self.evidence_type).__name__}"
            )

        if isinstance(self.confidence, str) and not isinstance(
            self.confidence, ConfidenceLevel
        ):
            object.__setattr__(self, "confidence", ConfidenceLevel(self.confidence))
        elif not isinstance(self.confidence, ConfidenceLevel):
            raise TypeError(
                f"confidence must be a ConfidenceLevel instance, got {type(self.confidence).__name__}"
            )

        if isinstance(self.verification_status, str) and not isinstance(
            self.verification_status, VerificationStatus
        ):
            object.__setattr__(
                self, "verification_status", VerificationStatus(self.verification_status)
            )
        elif not isinstance(self.verification_status, VerificationStatus):
            raise TypeError(
                f"verification_status must be a VerificationStatus instance, got {type(self.verification_status).__name__}"
            )

        _require_utc_datetime(self.created_at, "created_at")

        if not isinstance(self.supporting_observation_ids, (tuple, list)):
            raise TypeError("supporting_observation_ids must be a sequence of UUID strings")
        normalized_oids = tuple(self.supporting_observation_ids)
        if len(normalized_oids) == 0:
            raise ValueError(
                "supporting_observation_ids must not be empty; at least one supporting observation ID is required"
            )
        seen_oids: set[str] = set()
        for oid in normalized_oids:
            _require_uuid4(oid, "supporting_observation_id")
            if oid in seen_oids:
                raise ValueError(
                    f"supporting_observation_ids contains duplicate observation ID '{oid}'"
                )
            seen_oids.add(oid)
        if normalized_oids != self.supporting_observation_ids:
            object.__setattr__(self, "supporting_observation_ids", normalized_oids)

        if not isinstance(self.evidence_ids, (tuple, list)):
            raise TypeError("evidence_ids must be a sequence of UUID strings")
        normalized_eids = tuple(self.evidence_ids)
        if len(normalized_eids) == 0:
            raise ValueError(
                "evidence_ids must not be empty; at least one evidence ID is required"
            )
        seen_eids: set[str] = set()
        for eid in normalized_eids:
            _require_uuid4(eid, "evidence_id")
            if eid in seen_eids:
                raise ValueError(f"evidence_ids contains duplicate evidence ID '{eid}'")
            seen_eids.add(eid)
        if normalized_eids != self.evidence_ids:
            object.__setattr__(self, "evidence_ids", normalized_eids)

        if not isinstance(self.severity, str):
            raise TypeError(
                f"severity must be a string, got {type(self.severity).__name__}"
            )
        if self.severity not in ALLOWED_SEVERITIES:
            raise ValueError(
                f"severity must be one of {sorted(ALLOWED_SEVERITIES)}, got {self.severity!r}"
            )

        if not isinstance(self.finding_type, str):
            raise TypeError(
                f"finding_type must be a string, got {type(self.finding_type).__name__}"
            )
        if self.finding_type not in ALLOWED_FINDING_TYPES:
            raise ValueError(
                f"finding_type must be one of {sorted(ALLOWED_FINDING_TYPES)}, got {self.finding_type!r}"
            )

        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")
        if self.domain_schema_version != "1.0":
            raise ValueError(
                f"domain_schema_version must be '1.0', got {self.domain_schema_version!r}"
            )


# ---------------------------------------------------------------------------
# M8.4 AttackTransition Model
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AttackTransition:
    """Represents a modeled directed transition step between two assets.

    Captures potential attacker movement across network or privilege boundaries,
    optionally governed by a Boolean condition formula, weakness tag, and
    supporting findings and evidence.
    """

    transition_id: str
    assessment_id: str
    source_asset_id: str
    target_asset_id: str
    label: str
    condition: str | None = None
    weakness: str | None = None
    evidence_type: EvidenceType = EvidenceType.MODELED
    evaluation_status: TransitionEvaluationStatus = (
        TransitionEvaluationStatus.NOT_EVALUATED
    )
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    finding_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    domain_schema_version: str = "1.0"

    @property
    def record_id(self) -> str:
        """Alias returning transition_id to satisfy SecurityRecord protocol."""
        return self.transition_id

    def __post_init__(self) -> None:
        _require_uuid4(self.transition_id, "transition_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_uuid4(self.source_asset_id, "source_asset_id")
        _require_uuid4(self.target_asset_id, "target_asset_id")

        if self.source_asset_id == self.target_asset_id:
            raise ValueError(
                f"source_asset_id and target_asset_id must be different, got {self.source_asset_id!r}"
            )

        _require_non_empty_string(self.label, "label")
        _check_no_plaintext_secrets(self.label, "label")

        if self.condition is not None:
            _require_non_empty_string(self.condition, "condition")
            _check_no_plaintext_secrets(self.condition, "condition")
            validate_condition_syntax(self.condition)

        if self.weakness is not None:
            _require_non_empty_string(self.weakness, "weakness")
            _check_no_plaintext_secrets(self.weakness, "weakness")

        if isinstance(self.evidence_type, str) and not isinstance(
            self.evidence_type, EvidenceType
        ):
            object.__setattr__(self, "evidence_type", EvidenceType(self.evidence_type))
        elif not isinstance(self.evidence_type, EvidenceType):
            raise TypeError(
                f"evidence_type must be an EvidenceType instance, got {type(self.evidence_type).__name__}"
            )

        if isinstance(self.evaluation_status, str) and not isinstance(
            self.evaluation_status, TransitionEvaluationStatus
        ):
            object.__setattr__(
                self,
                "evaluation_status",
                TransitionEvaluationStatus(self.evaluation_status),
            )
        elif not isinstance(self.evaluation_status, TransitionEvaluationStatus):
            raise TypeError(
                f"evaluation_status must be a TransitionEvaluationStatus instance, got {type(self.evaluation_status).__name__}"
            )

        if isinstance(self.verification_status, str) and not isinstance(
            self.verification_status, VerificationStatus
        ):
            object.__setattr__(
                self,
                "verification_status",
                VerificationStatus(self.verification_status),
            )
        elif not isinstance(self.verification_status, VerificationStatus):
            raise TypeError(
                f"verification_status must be a VerificationStatus instance, got {type(self.verification_status).__name__}"
            )

        if isinstance(self.confidence, str) and not isinstance(
            self.confidence, ConfidenceLevel
        ):
            object.__setattr__(self, "confidence", ConfidenceLevel(self.confidence))
        elif not isinstance(self.confidence, ConfidenceLevel):
            raise TypeError(
                f"confidence must be a ConfidenceLevel instance, got {type(self.confidence).__name__}"
            )

        if not isinstance(self.finding_ids, (tuple, list)):
            raise TypeError("finding_ids must be a sequence of UUID strings")
        normalized_fids = tuple(self.finding_ids)
        seen_fids: set[str] = set()
        for fid in normalized_fids:
            _require_uuid4(fid, "finding_id")
            if fid in seen_fids:
                raise ValueError(f"finding_ids contains duplicate finding ID '{fid}'")
            seen_fids.add(fid)
        if normalized_fids != self.finding_ids:
            object.__setattr__(self, "finding_ids", normalized_fids)

        if not isinstance(self.evidence_ids, (tuple, list)):
            raise TypeError("evidence_ids must be a sequence of UUID strings")
        normalized_eids = tuple(self.evidence_ids)
        seen_eids: set[str] = set()
        for eid in normalized_eids:
            _require_uuid4(eid, "evidence_id")
            if eid in seen_eids:
                raise ValueError(f"evidence_ids contains duplicate evidence ID '{eid}'")
            seen_eids.add(eid)
        if normalized_eids != self.evidence_ids:
            object.__setattr__(self, "evidence_ids", normalized_eids)

        _require_non_empty_string(self.domain_schema_version, "domain_schema_version")
        if self.domain_schema_version != "1.0":
            raise ValueError(
                f"domain_schema_version must be '1.0', got {self.domain_schema_version!r}"
            )



def validate_security_records(
    assessment: Assessment,
    assets: Iterable[Asset] = (),
    hosts: Iterable[Host] = (),
    services: Iterable[Service] = (),
    observations: Iterable[Observation] = (),
    evidence: Iterable[Evidence] = (),
    findings: Iterable[Finding] = (),
    transitions: Iterable[AttackTransition] = (),
) -> None:
    """Validate referential integrity and identity invariants across security entities.

    Enforces:
      - Valid entity instances and non-empty collections where required.
      - Unique record identifiers within and across entity categories (UUIDs cannot collide).
      - Consistent assessment_id ownership across all child records.
      - Host-to-Asset 1-to-1 linkage (host asset_id must reference an Asset with asset_type='host').
      - Service-to-Asset 1-to-1 linkage (service asset_id must reference an Asset with asset_type='service').
      - Service-to-Host foreign key linkage (service host_id must reference an existing Host).
      - Multi-service host registration support (multiple services referencing the same host).
      - Observation-to-Asset foreign key linkage (observation asset_id must reference an existing Asset).
      - Evidence validation and lookup mapping.
      - Observation-to-Evidence linkage (if observation has evidence_ids, each must resolve to an existing Evidence record).
      - Finding-to-Asset linkage (every subject_asset_id must resolve to an existing Asset).
      - Finding-to-Observation linkage (every supporting_observation_id must resolve to an existing Observation).
      - Finding-to-Evidence linkage (every evidence_id must resolve to an existing Evidence record).
      - Prohibits duplicate IDs within finding/observation foreign key collections.
      - Supports multiple observations and findings sharing the same Evidence records.
      - Supports observations existing without findings.
      - Transition-to-Asset foreign key linkage (transition source_asset_id and target_asset_id must resolve to existing Asset records within the same assessment).
      - Transition-to-Finding linkage (if transition has finding_ids, each must resolve to an existing Finding record within the same assessment).
      - Transition-to-Evidence linkage (if transition has evidence_ids, each must resolve to an existing Evidence record within the same assessment).
      - Supports multiple transitions with identical source and target assets (parallel attack transitions).

    Raises:
        TypeError: If an argument or collection element is of invalid type.
        ValueError: If referential integrity, foreign key linkage, or ID uniqueness is violated.
    """
    if not isinstance(assessment, Assessment):
        raise TypeError(
            f"assessment must be an Assessment instance, got {type(assessment).__name__}"
        )

    asm_id = assessment.record_id
    all_record_ids: set[str] = {asm_id}

    # 1. Validate Assets
    asset_map: dict[str, Asset] = {}
    for asset in assets:
        if not isinstance(asset, Asset):
            raise TypeError(
                f"All assets must be Asset instances, got {type(asset).__name__}"
            )
        if asset.record_id in all_record_ids:
            raise ValueError(f"Duplicate record ID encountered: '{asset.record_id}'")
        if asset.assessment_id != asm_id:
            raise ValueError(
                f"Asset '{asset.record_id}' assessment_id '{asset.assessment_id}' does not match assessment '{asm_id}'"
            )
        all_record_ids.add(asset.record_id)
        asset_map[asset.record_id] = asset

    # 2. Validate Hosts
    host_map: dict[str, Host] = {}
    claimed_host_assets: set[str] = set()
    for host in hosts:
        if not isinstance(host, Host):
            raise TypeError(
                f"All hosts must be Host instances, got {type(host).__name__}"
            )
        if host.record_id in all_record_ids:
            raise ValueError(f"Duplicate record ID encountered: '{host.record_id}'")
        if host.assessment_id != asm_id:
            raise ValueError(
                f"Host '{host.record_id}' assessment_id '{host.assessment_id}' does not match assessment '{asm_id}'"
            )
        if host.asset_id not in asset_map:
            raise ValueError(
                f"Host '{host.record_id}' references unknown asset_id '{host.asset_id}'"
            )
        if asset_map[host.asset_id].asset_type != "host":
            raise ValueError(
                f"Host '{host.record_id}' references asset '{host.asset_id}' with invalid asset_type '{asset_map[host.asset_id].asset_type}'; expected 'host'"
            )
        if host.asset_id in claimed_host_assets:
            raise ValueError(
                f"Asset '{host.asset_id}' is already claimed by another Host record"
            )
        claimed_host_assets.add(host.asset_id)
        all_record_ids.add(host.record_id)
        host_map[host.record_id] = host

    # 3. Validate Services
    service_map: dict[str, Service] = {}
    claimed_service_assets: set[str] = set()
    for service in services:
        if not isinstance(service, Service):
            raise TypeError(
                f"All services must be Service instances, got {type(service).__name__}"
            )
        if service.record_id in all_record_ids:
            raise ValueError(f"Duplicate record ID encountered: '{service.record_id}'")
        if service.assessment_id != asm_id:
            raise ValueError(
                f"Service '{service.record_id}' assessment_id '{service.assessment_id}' does not match assessment '{asm_id}'"
            )
        if service.asset_id not in asset_map:
            raise ValueError(
                f"Service '{service.record_id}' references unknown asset_id '{service.asset_id}'"
            )
        if asset_map[service.asset_id].asset_type != "service":
            raise ValueError(
                f"Service '{service.record_id}' references asset '{service.asset_id}' with invalid asset_type '{asset_map[service.asset_id].asset_type}'; expected 'service'"
            )
        if service.asset_id in claimed_service_assets:
            raise ValueError(
                f"Asset '{service.asset_id}' is already claimed by another Service record"
            )
        if service.host_id not in host_map:
            raise ValueError(
                f"Service '{service.record_id}' references unknown host_id '{service.host_id}'"
            )
        claimed_service_assets.add(service.asset_id)
        all_record_ids.add(service.record_id)
        service_map[service.record_id] = service

    # 4. Validate Evidence
    evidence_map: dict[str, Evidence] = {}
    for evi in evidence:
        if not isinstance(evi, Evidence):
            raise TypeError(
                f"All evidence must be Evidence instances, got {type(evi).__name__}"
            )
        if evi.evidence_id in all_record_ids:
            raise ValueError(
                f"Duplicate evidence ID encountered: '{evi.evidence_id}'"
            )
        if evi.assessment_id != asm_id:
            raise ValueError(
                f"Evidence '{evi.evidence_id}' assessment_id '{evi.assessment_id}' does not match assessment '{asm_id}'"
            )
        all_record_ids.add(evi.evidence_id)
        evidence_map[evi.evidence_id] = evi

    # 5. Validate Observations
    observation_map: dict[str, Observation] = {}
    for obs in observations:
        if not isinstance(obs, Observation):
            raise TypeError(
                f"All observations must be Observation instances, got {type(obs).__name__}"
            )
        if obs.observation_id in all_record_ids:
            raise ValueError(
                f"Duplicate observation ID encountered: '{obs.observation_id}'"
            )
        if obs.assessment_id != asm_id:
            raise ValueError(
                f"Observation '{obs.observation_id}' assessment_id '{obs.assessment_id}' does not match assessment '{asm_id}'"
            )
        if obs.asset_id not in asset_map:
            raise ValueError(
                f"Observation '{obs.observation_id}' references unknown asset_id '{obs.asset_id}'"
            )
        for eid in obs.evidence_ids:
            if eid not in evidence_map:
                raise ValueError(
                    f"Observation '{obs.observation_id}' references unknown evidence_id '{eid}'"
                )
        all_record_ids.add(obs.observation_id)
        observation_map[obs.observation_id] = obs

    # 6. Validate Findings
    finding_map: dict[str, Finding] = {}
    for fnd in findings:
        if not isinstance(fnd, Finding):
            raise TypeError(
                f"All findings must be Finding instances, got {type(fnd).__name__}"
            )
        if fnd.finding_id in all_record_ids:
            raise ValueError(
                f"Duplicate finding ID encountered: '{fnd.finding_id}'"
            )
        if fnd.assessment_id != asm_id:
            raise ValueError(
                f"Finding '{fnd.finding_id}' assessment_id '{fnd.assessment_id}' does not match assessment '{asm_id}'"
            )
        if len(fnd.subject_asset_ids) == 0:
            raise ValueError(
                f"Finding '{fnd.finding_id}' must reference at least one subject asset"
            )
        if len(fnd.supporting_observation_ids) == 0:
            raise ValueError(
                f"Finding '{fnd.finding_id}' must reference at least one supporting observation"
            )
        if len(fnd.evidence_ids) == 0:
            raise ValueError(
                f"Finding '{fnd.finding_id}' must reference at least one evidence record"
            )
        for aid in fnd.subject_asset_ids:
            if aid not in asset_map:
                raise ValueError(
                    f"Finding '{fnd.finding_id}' references unknown subject asset_id '{aid}'"
                )
        for oid in fnd.supporting_observation_ids:
            if oid not in observation_map:
                raise ValueError(
                    f"Finding '{fnd.finding_id}' references unknown supporting observation_id '{oid}'"
                )
        for eid in fnd.evidence_ids:
            if eid not in evidence_map:
                raise ValueError(
                    f"Finding '{fnd.finding_id}' references unknown evidence_id '{eid}'"
                )
        all_record_ids.add(fnd.finding_id)
        finding_map[fnd.finding_id] = fnd

    # 7. Validate Transitions
    transition_map: dict[str, AttackTransition] = {}
    for trans in transitions:
        if not isinstance(trans, AttackTransition):
            raise TypeError(
                f"All transitions must be AttackTransition instances, got {type(trans).__name__}"
            )
        if trans.transition_id in all_record_ids:
            raise ValueError(
                f"Duplicate transition ID encountered: '{trans.transition_id}'"
            )
        if trans.assessment_id != asm_id:
            raise ValueError(
                f"AttackTransition '{trans.transition_id}' assessment_id '{trans.assessment_id}' does not match assessment '{asm_id}'"
            )
        if trans.source_asset_id not in asset_map:
            raise ValueError(
                f"AttackTransition '{trans.transition_id}' references unknown source_asset_id '{trans.source_asset_id}'"
            )
        if trans.target_asset_id not in asset_map:
            raise ValueError(
                f"AttackTransition '{trans.transition_id}' references unknown target_asset_id '{trans.target_asset_id}'"
            )
        if asset_map[trans.source_asset_id].assessment_id != asm_id:
            raise ValueError(
                f"AttackTransition '{trans.transition_id}' source_asset_id '{trans.source_asset_id}' belongs to another assessment '{asset_map[trans.source_asset_id].assessment_id}'"
            )
        if asset_map[trans.target_asset_id].assessment_id != asm_id:
            raise ValueError(
                f"AttackTransition '{trans.transition_id}' target_asset_id '{trans.target_asset_id}' belongs to another assessment '{asset_map[trans.target_asset_id].assessment_id}'"
            )
        for fid in trans.finding_ids:
            if fid not in finding_map:
                raise ValueError(
                    f"AttackTransition '{trans.transition_id}' references unknown finding_id '{fid}'"
                )
            if finding_map[fid].assessment_id != asm_id:
                raise ValueError(
                    f"AttackTransition '{trans.transition_id}' finding_id '{fid}' belongs to another assessment '{finding_map[fid].assessment_id}'"
                )
        for eid in trans.evidence_ids:
            if eid not in evidence_map:
                raise ValueError(
                    f"AttackTransition '{trans.transition_id}' references unknown evidence_id '{eid}'"
                )
            if evidence_map[eid].assessment_id != asm_id:
                raise ValueError(
                    f"AttackTransition '{trans.transition_id}' evidence_id '{eid}' belongs to another assessment '{evidence_map[eid].assessment_id}'"
                )
        all_record_ids.add(trans.transition_id)
        transition_map[trans.transition_id] = trans


# ---------------------------------------------------------------------------
# M8.4 Condition Evaluation Adapter
# ---------------------------------------------------------------------------


def evaluate_transition_status(
    transition: AttackTransition,
    context: Mapping[str, bool] | frozenset[str] | set[str] | None = None,
    known_variables: frozenset[str] | set[str] | None = None,
    closed_world: bool = False,
) -> TransitionEvaluationStatus:
    """Evaluate an AttackTransition's condition and return its operational TransitionEvaluationStatus.

    Parameters:
        transition: The AttackTransition entity to evaluate.
        context: Active variable set, variable truth-value mapping, or None.
        known_variables: Optional set of evaluated variable names when context is a set.
        closed_world: When True, assume unmentioned variables evaluate to False.

    Returns:
        The resulting TransitionEvaluationStatus enum member.

    Raises:
        TypeError: If transition is not an AttackTransition, or context/known_variables
                   have unsupported types or invalid element types.
        ValueError: If condition syntax violates M7 grammar or safety bounds.
    """
    if not isinstance(transition, AttackTransition):
        raise TypeError(
            f"transition must be an AttackTransition instance, got {type(transition).__name__}"
        )

    if known_variables is not None:
        if not isinstance(known_variables, (set, frozenset)):
            raise TypeError(
                f"known_variables must be a set, frozenset, or None, got {type(known_variables).__name__}"
            )
        for var in known_variables:
            if not isinstance(var, str):
                raise TypeError(
                    f"known_variables members must be strings, got {type(var).__name__}"
                )

    if context is not None:
        if isinstance(context, Mapping):
            for k, v in context.items():
                if not isinstance(k, str):
                    raise TypeError(
                        f"Context mapping keys must be strings, got {type(k).__name__}"
                    )
                if not isinstance(v, bool):
                    raise TypeError(
                        f"Context mapping values must be bool instances, got {type(v).__name__} for key {k!r}"
                    )
        elif isinstance(context, (set, frozenset)):
            for member in context:
                if not isinstance(member, str):
                    raise TypeError(
                        f"Context set members must be strings, got {type(member).__name__}"
                    )
        else:
            raise TypeError(
                f"context must be a Mapping, set, frozenset, or None, got {type(context).__name__}"
            )

    # 1. Unconditional transition
    if transition.condition is None:
        return TransitionEvaluationStatus.CONDITIONS_SATISFIED

    # 2. Syntax validation and identifier extraction (propagates M7 syntax exceptions)
    validate_condition_syntax(transition.condition)
    required_vars = get_condition_identifiers(transition.condition)

    # 3. If no variables are required (e.g., "True", "False", "True and not False")
    if not required_vars:
        eval_result = evaluate_condition(transition.condition, frozenset())
        if eval_result:
            return TransitionEvaluationStatus.CONDITIONS_SATISFIED
        return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED

    # 4. Context completeness check
    if context is None:
        if closed_world and known_variables is not None:
            missing_vars = required_vars - set(known_variables)
            if missing_vars:
                return TransitionEvaluationStatus.EVALUATION_INCOMPLETE
            eval_result = evaluate_condition(transition.condition, frozenset())
            if eval_result:
                return TransitionEvaluationStatus.CONDITIONS_SATISFIED
            return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
        elif closed_world:
            eval_result = evaluate_condition(transition.condition, frozenset())
            if eval_result:
                return TransitionEvaluationStatus.CONDITIONS_SATISFIED
            return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
        else:
            return TransitionEvaluationStatus.EVALUATION_INCOMPLETE

    if isinstance(context, Mapping):
        missing_vars = required_vars - context.keys()
        if missing_vars and not closed_world:
            return TransitionEvaluationStatus.EVALUATION_INCOMPLETE
        active_set = frozenset(k for k in required_vars if context.get(k) is True)
        eval_result = evaluate_condition(transition.condition, active_set)
        if eval_result:
            return TransitionEvaluationStatus.CONDITIONS_SATISFIED
        return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED

    if isinstance(context, (set, frozenset)):
        if known_variables is not None:
            missing_vars = required_vars - set(known_variables)
            if missing_vars and not closed_world:
                return TransitionEvaluationStatus.EVALUATION_INCOMPLETE
            active_set = frozenset(k for k in required_vars if k in context)
            eval_result = evaluate_condition(transition.condition, active_set)
            if eval_result:
                return TransitionEvaluationStatus.CONDITIONS_SATISFIED
            return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
        else:
            if closed_world:
                active_set = frozenset(context)
                eval_result = evaluate_condition(transition.condition, active_set)
                if eval_result:
                    return TransitionEvaluationStatus.CONDITIONS_SATISFIED
                return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
            else:
                # Open-world: variables in context are True; unmentioned variables are unknown/missing
                missing_vars = required_vars - set(context)
                if missing_vars:
                    return TransitionEvaluationStatus.EVALUATION_INCOMPLETE
                eval_result = evaluate_condition(transition.condition, frozenset(context))
                if eval_result:
                    return TransitionEvaluationStatus.CONDITIONS_SATISFIED
                return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED



def evaluate_transition_condition(
    transition: AttackTransition,
    context: Mapping[str, bool] | frozenset[str] | set[str] | None = None,
    known_variables: frozenset[str] | set[str] | None = None,
    closed_world: bool = False,
) -> AttackTransition:
    """Evaluate an AttackTransition's condition and return an updated transition.

    Uses the existing M7 condition evaluator and AST validator. Determines the
    appropriate TransitionEvaluationStatus without mutating the original instance
    and without altering verification_status, confidence, or evidence_type.

    Parameters:
        transition: The AttackTransition entity to evaluate.
        context: Active variable set, variable truth-value mapping, or None.
        known_variables: Optional set of evaluated variable names when context is a set.
        closed_world: When True, assume unmentioned variables evaluate to False.

    Returns:
        A new AttackTransition instance with updated evaluation_status.

    Raises:
        TypeError: If transition is not an AttackTransition, or context/known_variables
                   have unsupported types.
        ValueError: If condition syntax violates M7 grammar or safety bounds.
    """
    if not isinstance(transition, AttackTransition):
        raise TypeError(
            f"transition must be an AttackTransition instance, got {type(transition).__name__}"
        )

    status = evaluate_transition_status(
        transition=transition,
        context=context,
        known_variables=known_variables,
        closed_world=closed_world,
    )
    return replace(transition, evaluation_status=status)


__all__ = [
    "ALLOWED_ASSESSMENT_STATUSES",
    "ALLOWED_ASSET_TYPES",
    "ALLOWED_CRITICALITIES",
    "ALLOWED_FINDING_TYPES",
    "ALLOWED_PLATFORM_FAMILIES",
    "ALLOWED_PROTOCOLS",
    "ALLOWED_RETENTION_CLASSES",
    "ALLOWED_SEVERITIES",
    "Assessment",
    "Asset",
    "AttackTransition",
    "AuthenticationMode",
    "ConfidenceLevel",
    "DEFAULT_ASSESSMENT_STATUS",
    "DEFAULT_CRITICALITY",
    "DEFAULT_FINDING_TYPE",
    "DEFAULT_RETENTION_CLASS",
    "DEFAULT_SEVERITY",
    "Evidence",
    "EvidenceType",
    "Finding",
    "FrozenDict",
    "Host",
    "MAX_EXCERPT_LENGTH",
    "Observation",
    "PROHIBITED_SECRET_PATTERNS",
    "SecurityRecord",
    "Service",
    "TransitionEvaluationStatus",
    "VerificationStatus",
    "evaluate_transition_condition",
    "evaluate_transition_status",
    "validate_security_records",
]

