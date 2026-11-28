"""Domain models, enumerations, and validation for Milestone 12 attack transitions.

Defines:
- TransitionCategory: supported and modeled transition categories.
- CandidateTransition: intermediate representation for evaluated candidates.
- AssessmentEntryPoint: explicit operator vantage point mapping.
- VariableEvaluationProvenance: audit provenance for condition variables.
- ScenarioCredentialContext & ModeledScenarioTransition: scenario what-if inputs.
- PathValidationError: exception raised on path validation or structural failures.
- PathHop: individual directed hop in an attack path with runtime immutability.
- TraceableAttackPath: continuous, traced path with immutable collections and aggregates.
- derive_path_aggregates: pure functional derivation of path aggregates from representative hops.
- Deterministic pseudo-UUIDv4 generators for transitions and paths.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any
from uuid import RFC_4122, UUID

from ..security_models import (
    AttackTransition,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    FrozenDict,
    TransitionEvaluationStatus,
    VerificationStatus,
)

# ---------------------------------------------------------------------------
# Validation Helpers
# ---------------------------------------------------------------------------

_SECRET_KEY_PARTS = ("password", "passwd", "private_key", "privatekey", "credential", "secret")


def _require_non_empty_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_uuid4(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"{field_name} must be a valid UUID string, got {value!r}") from exc
    if parsed.version != 4 or parsed.variant != RFC_4122:
        raise ValueError(f"{field_name} must be an RFC 4122 version 4 UUID, got {value!r}")
    return value


def _check_no_plaintext_secrets(value: str, field_name: str) -> None:
    lower_val = value.lower()
    for secret_part in _SECRET_KEY_PARTS:
        if secret_part in lower_val and ("=" in lower_val or ":" in lower_val):
            raise ValueError(
                f"{field_name} appears to contain a plaintext secret pattern: {value!r}"
            )


# ---------------------------------------------------------------------------
# Domain Enumerations and Entry-Point Models
# ---------------------------------------------------------------------------


class TransitionCategory(str, Enum):
    """Supported attack transition categories."""

    NETWORK_SERVICE_EXPLOIT = "network_service_exploit"
    MODELED_SCENARIO_TRANSITION = "modeled_scenario_transition"
    UNAUTHENTICATED_SERVICE_EXPOSURE = "unauthenticated_service_exposure"
    CREDENTIAL_AUTHENTICATION = "credential_authentication"
    LOCAL_PRIVILEGE_ESCALATION = "local_privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    ACTIVE_DIRECTORY_TRAVERSAL = "active_directory_traversal"


@dataclass(frozen=True, slots=True)
class AssessmentEntryPoint:
    """Explicit operator-asserted vantage point where discovery/assessment began."""

    entry_point_id: str
    assessment_id: str
    asset_id: str
    label: str
    notes: str | None = None

    def __post_init__(self) -> None:
        _require_uuid4(self.entry_point_id, "entry_point_id")
        _require_uuid4(self.assessment_id, "assessment_id")
        _require_uuid4(self.asset_id, "asset_id")
        _require_non_empty_string(self.label, "label")
        _check_no_plaintext_secrets(self.label, "label")
        if self.notes is not None:
            _require_non_empty_string(self.notes, "notes")
            _check_no_plaintext_secrets(self.notes, "notes")


@dataclass(frozen=True, slots=True)
class VariableEvaluationProvenance:
    """Audit provenance for an individual condition variable evaluated on a transition."""

    variable_name: str
    evaluated_value: bool | None
    source_asset_id: str
    target_asset_id: str
    provenance_category: str
    status: str
    supporting_observation_id: str | None = None
    supporting_evidence_id: str | None = None
    evaluation_notes: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        _require_non_empty_string(self.variable_name, "variable_name")
        _require_uuid4(self.source_asset_id, "source_asset_id")
        _require_uuid4(self.target_asset_id, "target_asset_id")
        _require_non_empty_string(self.provenance_category, "provenance_category")
        _require_non_empty_string(self.status, "status")
        if self.supporting_observation_id is not None:
            _require_uuid4(self.supporting_observation_id, "supporting_observation_id")
        if self.supporting_evidence_id is not None:
            _require_uuid4(self.supporting_evidence_id, "supporting_evidence_id")
        if self.evaluation_notes is not None:
            _check_no_plaintext_secrets(self.evaluation_notes, "evaluation_notes")


@dataclass(frozen=True, slots=True)
class ScenarioCredentialContext:
    """Safe, non-plaintext credential descriptor for modeled scenario transitions."""

    credential_type: str
    scope: str
    username: str | None = None
    notes: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_string(self.credential_type, "credential_type")
        _require_non_empty_string(self.scope, "scope")
        _check_no_plaintext_secrets(self.credential_type, "credential_type")
        _check_no_plaintext_secrets(self.scope, "scope")
        if self.username is not None:
            _require_non_empty_string(self.username, "username")
            _check_no_plaintext_secrets(self.username, "username")
        if self.notes is not None:
            _require_non_empty_string(self.notes, "notes")
            _check_no_plaintext_secrets(self.notes, "notes")


@dataclass(frozen=True, slots=True)
class ModeledScenarioTransition:
    """Hypothetical what-if transition step with frozen capability mappings."""

    source_asset_id: str
    target_asset_id: str
    label: str
    condition: str | None = None
    weakness: str | None = None
    simulated_capabilities: Mapping[str, Any] = field(default_factory=FrozenDict)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM

    def __post_init__(self) -> None:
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
        if self.weakness is not None:
            _require_non_empty_string(self.weakness, "weakness")
            _check_no_plaintext_secrets(self.weakness, "weakness")

        # Freeze simulated capabilities into FrozenDict
        if not isinstance(self.simulated_capabilities, FrozenDict):
            frozen_caps = FrozenDict(self.simulated_capabilities)
            object.__setattr__(self, "simulated_capabilities", frozen_caps)

        if not isinstance(self.confidence, ConfidenceLevel):
            raise TypeError(
                f"confidence must be a ConfidenceLevel instance, got {type(self.confidence).__name__}"
            )


@dataclass(frozen=True, slots=True)
class CandidateTransition:
    """Pre-synthesis candidate attack transition evaluated against eligibility rules."""

    category: TransitionCategory
    source_asset_id: str
    target_asset_id: str
    target_service_asset_id: str | None = None
    target_port: int | None = None
    protocol: str | None = None
    finding_id: str | None = None
    cve_id: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    reachability_class: str = "class_1"
    supporting_observation_ids: tuple[str, ...] = ()
    supporting_evidence_ids: tuple[str, ...] = ()
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    rejection_reason: str | None = None

    def __post_init__(self) -> None:
        _require_uuid4(self.source_asset_id, "source_asset_id")
        _require_uuid4(self.target_asset_id, "target_asset_id")
        if self.target_service_asset_id is not None:
            _require_uuid4(self.target_service_asset_id, "target_service_asset_id")
        if self.finding_id is not None:
            _require_uuid4(self.finding_id, "finding_id")

        if isinstance(self.supporting_observation_ids, (tuple, list)):
            norm_obs = tuple(self.supporting_observation_ids)
            for oid in norm_obs:
                _require_uuid4(oid, "supporting_observation_id")
            object.__setattr__(self, "supporting_observation_ids", norm_obs)
        else:
            raise TypeError("supporting_observation_ids must be a sequence of UUIDs")

        if isinstance(self.supporting_evidence_ids, (tuple, list)):
            norm_evi = tuple(self.supporting_evidence_ids)
            for eid in norm_evi:
                _require_uuid4(eid, "supporting_evidence_id")
            object.__setattr__(self, "supporting_evidence_ids", norm_evi)
        else:
            raise TypeError("supporting_evidence_ids must be a sequence of UUIDs")


# ---------------------------------------------------------------------------
# Path Error and Structural Validation
# ---------------------------------------------------------------------------


class PathValidationError(ValueError):
    """Raised when an attack path fails structural integrity, projection, or chaining validation."""


# ---------------------------------------------------------------------------
# PathHop and TraceableAttackPath Models with Runtime Immutability
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PathHop:
    """An individual hop within a projected attack path with enforced runtime immutability."""

    source_node_id: str
    target_node_id: str
    representative_transition: AttackTransition
    alternative_transitions: tuple[AttackTransition, ...] = ()
    supporting_findings: tuple[Finding, ...] = ()
    supporting_evidence: tuple[Evidence, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_string(self.source_node_id, "source_node_id")
        _require_non_empty_string(self.target_node_id, "target_node_id")
        if self.source_node_id == self.target_node_id:
            raise ValueError(
                f"PathHop source_node_id and target_node_id must be different (acyclic path hop), got {self.source_node_id!r}"
            )
        if not isinstance(self.representative_transition, AttackTransition):
            raise TypeError(
                f"representative_transition must be an AttackTransition instance, got {type(self.representative_transition).__name__}"
            )

        # Defensive collection normalization and runtime immutability enforcement:
        # 1. alternative_transitions
        if isinstance(self.alternative_transitions, (tuple, list)):
            norm_alts = tuple(self.alternative_transitions)
            for item in norm_alts:
                if not isinstance(item, AttackTransition):
                    raise TypeError(
                        f"alternative_transitions elements must be AttackTransition instances, got {type(item).__name__}"
                    )
            object.__setattr__(self, "alternative_transitions", norm_alts)
        else:
            raise TypeError(
                f"alternative_transitions must be a tuple or list of AttackTransition, got {type(self.alternative_transitions).__name__}"
            )

        # 2. supporting_findings
        if isinstance(self.supporting_findings, (tuple, list)):
            norm_findings = tuple(self.supporting_findings)
            for item in norm_findings:
                if not isinstance(item, Finding):
                    raise TypeError(
                        f"supporting_findings elements must be Finding instances, got {type(item).__name__}"
                    )
            object.__setattr__(self, "supporting_findings", norm_findings)
        else:
            raise TypeError(
                f"supporting_findings must be a tuple or list of Finding, got {type(self.supporting_findings).__name__}"
            )

        # 3. supporting_evidence
        if isinstance(self.supporting_evidence, (tuple, list)):
            norm_evidence = tuple(self.supporting_evidence)
            for item in norm_evidence:
                if not isinstance(item, Evidence):
                    raise TypeError(
                        f"supporting_evidence elements must be Evidence instances, got {type(item).__name__}"
                    )
            object.__setattr__(self, "supporting_evidence", norm_evidence)
        else:
            raise TypeError(
                f"supporting_evidence must be a tuple or list of Evidence, got {type(self.supporting_evidence).__name__}"
            )


_CONFIDENCE_ORDINAL: dict[ConfidenceLevel, int] = {
    ConfidenceLevel.LOW: 1,
    ConfidenceLevel.MEDIUM: 2,
    ConfidenceLevel.HIGH: 3,
    ConfidenceLevel.UNKNOWN: 0,
}


def derive_path_aggregates(
    hops: tuple[PathHop, ...],
) -> tuple[
    TransitionEvaluationStatus,
    VerificationStatus,
    ConfidenceLevel,
    bool,
    bool,
    bool,
    bool,
    bool,
]:
    """Authoritative pure functional derivation of path-level aggregates from representative transitions only.

    Returns:
        (evaluation_status, verification_status, overall_confidence,
         is_conditionally_feasible, is_structural_only, is_fully_satisfied,
         all_hops_verified, is_hypothetical)
    """
    if len(hops) == 0:
        raise PathValidationError("Cannot derive aggregates from empty hops tuple")

    rep_transitions = [hop.representative_transition for hop in hops]

    # 1. Evaluation status reduction
    has_not_satisfied = any(
        t.evaluation_status in (
            TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
        )
        for t in rep_transitions
    )
    has_incomplete = any(
        t.evaluation_status in (
            TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
            TransitionEvaluationStatus.NOT_EVALUATED,
        )
        for t in rep_transitions
    )
    all_satisfied = all(
        t.evaluation_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED
        for t in rep_transitions
    )

    if has_not_satisfied:
        eval_status = TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
    elif has_incomplete:
        eval_status = TransitionEvaluationStatus.EVALUATION_INCOMPLETE
    elif all_satisfied:
        eval_status = TransitionEvaluationStatus.CONDITIONS_SATISFIED
    else:
        eval_status = TransitionEvaluationStatus.NOT_EVALUATED

    # 2. Verification status reduction
    has_rejected = any(t.verification_status == VerificationStatus.REJECTED for t in rep_transitions)
    all_verified = all(t.verification_status == VerificationStatus.VERIFIED for t in rep_transitions)

    if has_rejected:
        ver_status = VerificationStatus.REJECTED
    elif all_verified:
        ver_status = VerificationStatus.VERIFIED
    else:
        ver_status = VerificationStatus.UNVERIFIED

    # 3. Overall confidence reduction (minimum confidence along path)
    min_ord = min(_CONFIDENCE_ORDINAL.get(t.confidence, 0) for t in rep_transitions)
    ord_to_conf = {v: k for k, v in _CONFIDENCE_ORDINAL.items()}
    overall_conf = ord_to_conf.get(min_ord, ConfidenceLevel.UNKNOWN)

    # 4. Feasibility and structural flags
    is_conditionally_feasible = (eval_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED)
    is_structural_only = not is_conditionally_feasible
    is_fully_satisfied = is_conditionally_feasible

    # 5. Verification flags
    all_hops_verified = all_verified

    # 6. Hypothetical flag
    is_hypothetical = any(t.evidence_type == EvidenceType.MODELED for t in rep_transitions)

    return (
        eval_status,
        ver_status,
        overall_conf,
        is_conditionally_feasible,
        is_structural_only,
        is_fully_satisfied,
        all_hops_verified,
        is_hypothetical,
    )


@dataclass(frozen=True, slots=True)
class TraceableAttackPath:
    """A fully traced path preserving structural hops, parallel alternatives, and feasibility status."""

    path_id: str
    assessment_id: str
    node_ids: tuple[str, ...]
    hops: tuple[PathHop, ...]

    # Path status fields mapped directly to M8 domain enums:
    evaluation_status: TransitionEvaluationStatus
    verification_status: VerificationStatus
    overall_confidence: ConfidenceLevel

    # Explicit boolean feasibility & verification flags:
    is_structural_only: bool
    is_conditionally_feasible: bool
    is_hypothetical: bool
    all_hops_verified: bool
    path_verified: bool = False  # Strictly False in M12; caller cannot set to True
    is_projection_validated: bool = False  # Diagnostic metadata ONLY; never trusted as proof of validation

    @property
    def is_fully_satisfied(self) -> bool:
        """True if and only if every hop's representative transition is CONDITIONS_SATISFIED."""
        return self.evaluation_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED

    def __post_init__(self) -> None:
        _require_uuid4(self.path_id, "path_id")
        _require_uuid4(self.assessment_id, "assessment_id")

        # Defensive collection normalization and runtime immutability enforcement:
        # 1. node_ids
        if isinstance(self.node_ids, (tuple, list)):
            norm_node_ids = tuple(self.node_ids)
            for nid in norm_node_ids:
                if not isinstance(nid, str):
                    raise TypeError(f"node_ids elements must be str, got {type(nid).__name__}")
                if not nid.strip():
                    raise ValueError("node_ids elements cannot be empty strings")
            object.__setattr__(self, "node_ids", norm_node_ids)
        else:
            raise TypeError(f"node_ids must be a tuple or list of str, got {type(self.node_ids).__name__}")

        # 2. hops
        if isinstance(self.hops, (tuple, list)):
            norm_hops = tuple(self.hops)
            for hop in norm_hops:
                if not isinstance(hop, PathHop):
                    raise TypeError(f"hops elements must be PathHop instances, got {type(hop).__name__}")
            object.__setattr__(self, "hops", norm_hops)
        else:
            raise TypeError(f"hops must be a tuple or list of PathHop, got {type(self.hops).__name__}")

        if len(self.hops) == 0:
            raise PathValidationError("TraceableAttackPath must contain at least one hop")
        if len(self.node_ids) != len(self.hops) + 1:
            raise PathValidationError(
                f"node_ids length ({len(self.node_ids)}) must equal len(hops) + 1 ({len(self.hops) + 1})"
            )

        # Invariant 1: Structural chaining validation across hops (intrinsic checks)
        for i, hop in enumerate(self.hops):
            if hop.source_node_id != self.node_ids[i]:
                raise PathValidationError(
                    f"Hop {i} source_node_id '{hop.source_node_id}' does not match node_ids[{i}] '{self.node_ids[i]}'"
                )
            if hop.target_node_id != self.node_ids[i + 1]:
                raise PathValidationError(
                    f"Hop {i} target_node_id '{hop.target_node_id}' does not match node_ids[{i + 1}] '{self.node_ids[i + 1]}'"
                )
            if i > 0 and hop.source_node_id != self.hops[i - 1].target_node_id:
                raise PathValidationError(
                    f"Broken path chain at hop {i}: source '{hop.source_node_id}' != predecessor target '{self.hops[i - 1].target_node_id}'"
                )

        # Invariant 2: path_verified must be strictly False in M12
        if self.path_verified is not False:
            raise PathValidationError(
                "path_verified must be strictly False in M12; M8 has no path-level verification record "
                "and end-to-end verification cannot be asserted without a future domain extension"
            )

        # Invariant 3: Authoritative derivation check from representative hops
        (
            derived_eval,
            derived_ver,
            derived_conf,
            derived_feasible,
            derived_structural,
            derived_satisfied,
            derived_all_ver,
            derived_hyp,
        ) = derive_path_aggregates(self.hops)

        if self.evaluation_status != derived_eval:
            raise PathValidationError(
                f"evaluation_status ({self.evaluation_status}) does not match representative hops derivation ({derived_eval})"
            )
        if self.verification_status != derived_ver:
            raise PathValidationError(
                f"verification_status ({self.verification_status}) does not match representative hops derivation ({derived_ver})"
            )
        if self.overall_confidence != derived_conf:
            raise PathValidationError(
                f"overall_confidence ({self.overall_confidence}) does not match representative hops derivation ({derived_conf})"
            )
        if self.is_conditionally_feasible != derived_feasible:
            raise PathValidationError(
                f"is_conditionally_feasible ({self.is_conditionally_feasible}) does not match representative hops derivation ({derived_feasible})"
            )
        if self.is_structural_only != derived_structural:
            raise PathValidationError(
                f"is_structural_only ({self.is_structural_only}) must equal not is_conditionally_feasible ({derived_structural})"
            )
        if self.all_hops_verified != derived_all_ver:
            raise PathValidationError(
                f"all_hops_verified ({self.all_hops_verified}) does not match representative hops derivation ({derived_all_ver})"
            )
        if self.is_hypothetical != derived_hyp:
            raise PathValidationError(
                f"is_hypothetical ({self.is_hypothetical}) does not match representative hops derivation ({derived_hyp})"
            )


# ---------------------------------------------------------------------------
# Deterministic UUIDv4 Construction
# ---------------------------------------------------------------------------


def generate_deterministic_transition_uuid(
    assessment_id: str,
    category: TransitionCategory | str,
    source_asset_id: str,
    target_asset_id: str,
    finding_id: str,
) -> str:
    """Generate a deterministic UUIDv4-compliant string using SHA-256 hashing.

    Forces Version 4 and RFC 4122 variant bits to guarantee conformance with
    _require_uuid4() while ensuring 100% repeatability.
    """
    cat_val = category.value if isinstance(category, Enum) else str(category)
    seed = f"{assessment_id}:{cat_val}:{source_asset_id}:{target_asset_id}:{finding_id}"
    digest = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40  # Set UUID Version 4
    digest[8] = (digest[8] & 0x3F) | 0x80  # Set RFC 4122 Variant (10xx)
    return str(UUID(bytes=bytes(digest)))


def generate_deterministic_path_uuid(
    assessment_id: str,
    representative_transition_ids: Sequence[str],
    node_ids: Sequence[str],
) -> str:
    """Generate a deterministic UUIDv4-compliant string for an attack path.

    Uses canonical JSON framing to ensure unambiguous delimiter-free seed encoding.
    """
    payload = json.dumps(
        {
            "assessment_id": assessment_id,
            "representative_transition_ids": list(representative_transition_ids),
            "node_ids": list(node_ids),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    seed = f"path:{payload}"
    digest = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40  # Set UUID Version 4
    digest[8] = (digest[8] & 0x3F) | 0x80  # Set RFC 4122 Variant (10xx)
    return str(UUID(bytes=bytes(digest)))


__all__ = [
    "AssessmentEntryPoint",
    "CandidateTransition",
    "ModeledScenarioTransition",
    "PathHop",
    "PathValidationError",
    "ScenarioCredentialContext",
    "TraceableAttackPath",
    "TransitionCategory",
    "VariableEvaluationProvenance",
    "derive_path_aggregates",
    "generate_deterministic_path_uuid",
    "generate_deterministic_transition_uuid",
]
