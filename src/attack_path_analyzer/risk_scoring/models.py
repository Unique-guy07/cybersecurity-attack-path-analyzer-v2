"""Immutable M13 models and enums."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import math
from typing import Any

from ..security_models import ConfidenceLevel, FrozenDict
from .errors import InvalidAsOfError, InvalidLifecycleError


class RiskDimensionStatus(str, Enum):
    COMPLETE = "complete"
    BOUNDED = "bounded"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"
    INELIGIBLE = "ineligible"
    CONFLICTED = "conflicted"


class RiskScoreStatus(str, Enum):
    COMPLETE = "complete"
    BOUNDED = "bounded"
    INCOMPLETE = "incomplete"
    UNAVAILABLE = "unavailable"
    INELIGIBLE = "ineligible"


class RiskProvenanceCategory(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    MODELED = "modeled"
    UNKNOWN = "unknown"


class RiskView(str, Enum):
    ACCEPTED = "accepted"
    POTENTIAL_UNVERIFIED = "potential_unverified"
    POTENTIAL_INCOMPLETE = "potential_incomplete"
    STRUCTURAL = "structural"
    BLOCKED = "blocked"
    SCENARIO = "scenario"
    REJECTED = "rejected"


class CoverageStatus(str, Enum):
    UNASSESSED = "unassessed"
    ASSESSMENT_INCOMPLETE = "assessment_incomplete"
    ASSESSED_CLEAN = "assessed_clean"
    ASSESSED_WITH_RISK = "assessed_with_risk"


class RiskBand(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    BOUNDED = "bounded"
    INCOMPLETE = "incomplete"
    UNAVAILABLE = "unavailable"
    INELIGIBLE = "ineligible"


VIEW_ORDER = (
    RiskView.ACCEPTED, RiskView.POTENTIAL_UNVERIFIED,
    RiskView.POTENTIAL_INCOMPLETE, RiskView.STRUCTURAL,
    RiskView.BLOCKED, RiskView.SCENARIO, RiskView.REJECTED,
)


def _s(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _tuple_ids(value: Any, name: str, *, sort: bool = True) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (tuple, list, set, frozenset)):
        raise TypeError(f"{name} must be an immutable ID collection")
    result = tuple(_s(item, f"{name} item") for item in value)
    if len(set(result)) != len(result):
        raise ValueError(f"{name} contains duplicate IDs")
    return tuple(sorted(result)) if sort else result


def _finite(value: float | None, name: str) -> float | None:
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)):
        raise ValueError(f"{name} must be finite")
    return float(value)


def _utc(value: datetime, name: str = "as_of") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise InvalidAsOfError(f"{name} must be timezone-aware UTC")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class RiskScoringPolicy:
    policy_version: str
    calculation_version: str
    severity_mapping: FrozenDict = field(default_factory=lambda: FrozenDict({
        "informational": 0.0, "low": 0.25, "medium": 0.5,
        "high": 0.75, "critical": 1.0,
    }))
    criticality_mapping: FrozenDict = field(default_factory=lambda: FrozenDict({
        "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0,
    }))
    exposure_rules: FrozenDict = field(default_factory=lambda: FrozenDict({}))
    risk_bands: FrozenDict = field(default_factory=lambda: FrozenDict({
        "low": (0.0, 25.0), "medium": (25.0, 50.0),
        "high": (50.0, 75.0), "critical": (75.0, 100.0),
    }))
    unknown_confidence_is_rankable: bool = False
    path_length_penalty_lambda: float = 0.0
    freshness_windows: FrozenDict = field(default_factory=lambda: FrozenDict({}))
    conflict_policy: str = "fail_closed"
    required_coverage_observation_types: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _s(self.policy_version, "policy_version")
        _s(self.calculation_version, "calculation_version")
        # Policy mappings are part of the immutable calculation contract.  A
        # frozen dataclass alone does not freeze dictionaries supplied by a
        # caller, so normalize every mapping recursively at construction time.
        for name in (
            "severity_mapping", "criticality_mapping", "exposure_rules",
            "risk_bands", "freshness_windows",
        ):
            value = getattr(self, name)
            if not isinstance(value, FrozenDict):
                value = FrozenDict(value)
            object.__setattr__(self, name, value)
        if not isinstance(self.unknown_confidence_is_rankable, bool):
            raise TypeError("unknown_confidence_is_rankable must be bool")
        if not isinstance(self.path_length_penalty_lambda, (int, float)) or not math.isfinite(float(self.path_length_penalty_lambda)) or self.path_length_penalty_lambda < 0:
            raise ValueError("path_length_penalty_lambda must be finite and non-negative")
        if self.conflict_policy not in {"fail_closed", "freshest_unique", "precedence_unique"}:
            raise ValueError("invalid conflict_policy")
        types = _tuple_ids(self.required_coverage_observation_types, "required_coverage_observation_types")
        object.__setattr__(self, "required_coverage_observation_types", types)


@dataclass(frozen=True, slots=True)
class BusinessImpactInput:
    record_id: str
    assessment_id: str
    subject_kind: str
    subject_id: str
    impact_min: float
    impact_max: float
    created_at: datetime
    source_record_ids: tuple[str, ...] = ()
    rationale_code: str = "unspecified"

    def __post_init__(self) -> None:
        _s(self.record_id, "record_id")
        _s(self.assessment_id, "assessment_id")
        if self.subject_kind not in {"asset", "path"}:
            raise ValueError("subject_kind must be asset or path")
        _s(self.subject_id, "subject_id")
        low, high = _finite(self.impact_min, "impact_min"), _finite(self.impact_max, "impact_max")
        if low is None or high is None or not 0 <= low <= high <= 1:
            raise ValueError("impact bounds must satisfy 0 <= min <= max <= 1")
        object.__setattr__(self, "impact_min", low)
        object.__setattr__(self, "impact_max", high)
        object.__setattr__(self, "created_at", _utc(self.created_at, "created_at"))
        object.__setattr__(self, "source_record_ids", _tuple_ids(self.source_record_ids, "source_record_ids"))
        _s(self.rationale_code, "rationale_code")


@dataclass(frozen=True, slots=True)
class RiskDimension:
    name: str
    min_value: float | None
    max_value: float | None
    status: RiskDimensionStatus
    provenance_category: RiskProvenanceCategory
    source_record_ids: tuple[str, ...] = ()
    source_content_digests: tuple[str, ...] = ()
    explanation: str = "derived"
    uncertainty_flags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _s(self.name, "name")
        minimum, maximum = _finite(self.min_value, "min_value"), _finite(self.max_value, "max_value")
        if minimum is not None and not 0 <= minimum <= 1:
            raise ValueError("min_value must be within [0,1]")
        if maximum is not None and not 0 <= maximum <= 1:
            raise ValueError("max_value must be within [0,1]")
        if minimum is not None and maximum is not None and minimum > maximum:
            raise ValueError("min_value must not exceed max_value")
        status = self.status if isinstance(self.status, RiskDimensionStatus) else RiskDimensionStatus(self.status)
        provenance = self.provenance_category if isinstance(self.provenance_category, RiskProvenanceCategory) else RiskProvenanceCategory(self.provenance_category)
        if status == RiskDimensionStatus.COMPLETE and (minimum is None or maximum is None or minimum != maximum):
            raise ValueError("complete dimension requires equal bounds")
        if status == RiskDimensionStatus.BOUNDED and (minimum is None or maximum is None or minimum >= maximum):
            raise ValueError("bounded dimension requires distinct bounds")
        object.__setattr__(self, "min_value", minimum)
        object.__setattr__(self, "max_value", maximum)
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "provenance_category", provenance)
        object.__setattr__(self, "source_record_ids", _tuple_ids(self.source_record_ids, "source_record_ids"))
        object.__setattr__(self, "source_content_digests", _tuple_ids(self.source_content_digests, "source_content_digests"))
        object.__setattr__(self, "uncertainty_flags", _tuple_ids(self.uncertainty_flags, "uncertainty_flags"))
        _s(self.explanation, "explanation")


@dataclass(frozen=True, slots=True)
class SupportPartitions:
    verified_support_record_ids: tuple[str, ...] = ()
    unverified_support_record_ids: tuple[str, ...] = ()
    rejected_support_record_ids: tuple[str, ...] = ()
    invalid_support_record_ids: tuple[str, ...] = ()
    valid_supporting_observation_ids: tuple[str, ...] = ()
    valid_supporting_evidence_ids: tuple[str, ...] = ()
    has_mixed_verification: bool = False
    supporting_evidence_state: str = "evidence_absent"

    def __post_init__(self) -> None:
        names = ("verified_support_record_ids", "unverified_support_record_ids",
                 "rejected_support_record_ids", "invalid_support_record_ids",
                 "valid_supporting_observation_ids", "valid_supporting_evidence_ids")
        for name in names:
            object.__setattr__(self, name, _tuple_ids(getattr(self, name), name))
        if not isinstance(self.has_mixed_verification, bool):
            raise TypeError("has_mixed_verification must be bool")
        _s(self.supporting_evidence_state, "supporting_evidence_state")
        partitions = [set(getattr(self, name)) for name in names]
        if any(a & b for i, a in enumerate(partitions) for b in partitions[i + 1:]):
            raise ValueError("support partitions must be disjoint")
        expected = bool(self.verified_support_record_ids and self.unverified_support_record_ids)
        if self.has_mixed_verification != expected:
            raise ValueError("has_mixed_verification does not match partitions")


@dataclass(frozen=True, slots=True)
class ExposureResolution:
    status: RiskDimensionStatus
    value_min: float | None = None
    value_max: float | None = None
    matched_observation_ids: tuple[str, ...] = ()
    conflict_observation_ids: tuple[str, ...] = ()
    service_match_asset_id: str | None = None
    explanation: str = ""

    def __post_init__(self):
        object.__setattr__(self, "status", self.status if isinstance(self.status, RiskDimensionStatus) else RiskDimensionStatus(self.status))
        for name in ("value_min", "value_max"):
            value = _finite(getattr(self, name), name)
            if value is not None and not 0 <= value <= 1: raise ValueError(f"{name} must be within [0,1]")
            object.__setattr__(self, name, value)
        object.__setattr__(self, "matched_observation_ids", _tuple_ids(self.matched_observation_ids, "matched_observation_ids"))
        object.__setattr__(self, "conflict_observation_ids", _tuple_ids(self.conflict_observation_ids, "conflict_observation_ids"))


@dataclass(frozen=True, slots=True)
class FeasibilityResult:
    value_min: float | None
    value_max: float | None
    status: RiskScoreStatus
    evaluation_status: Any
    explanation: str = ""

    def __post_init__(self):
        object.__setattr__(self, "value_min", _finite(self.value_min, "value_min"))
        object.__setattr__(self, "value_max", _finite(self.value_max, "value_max"))
        object.__setattr__(self, "status", self.status if isinstance(self.status, RiskScoreStatus) else RiskScoreStatus(self.status))


@dataclass(frozen=True, slots=True)
class ComponentViewResolution:
    requested_view: RiskView
    actual_view: RiskView
    score_id: str
    fallback_reason: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "requested_view", self.requested_view if isinstance(self.requested_view, RiskView) else RiskView(self.requested_view))
        object.__setattr__(self, "actual_view", self.actual_view if isinstance(self.actual_view, RiskView) else RiskView(self.actual_view))
        _s(self.score_id, "score_id")


@dataclass(frozen=True, slots=True)
class RiskScore:
    score_id: str
    assessment_id: str
    subject_type: str
    subject_id: str
    context_asset_id: str | None = None
    original_endpoint_asset_id: str | None = None
    endpoint_role: str | None = None
    projection_granularity: str | None = None
    technical_score_min: float | None = None
    technical_score_max: float | None = None
    technical_score_status: RiskScoreStatus = RiskScoreStatus.UNAVAILABLE
    technical_risk_band: RiskBand = RiskBand.UNAVAILABLE
    business_score_min: float | None = None
    business_score_max: float | None = None
    business_score_status: RiskScoreStatus = RiskScoreStatus.UNAVAILABLE
    business_risk_band: RiskBand = RiskBand.UNAVAILABLE
    score_view: RiskView = RiskView.POTENTIAL_INCOMPLETE
    accepted_eligible: bool = False
    accepted_ineligibility_reason: str | None = None
    contribution_views: tuple[RiskView, ...] = ()
    verification_status: Any = None
    verified_support_record_ids: tuple[str, ...] = ()
    unverified_support_record_ids: tuple[str, ...] = ()
    rejected_support_record_ids: tuple[str, ...] = ()
    invalid_support_record_ids: tuple[str, ...] = ()
    valid_supporting_observation_ids: tuple[str, ...] = ()
    valid_supporting_evidence_ids: tuple[str, ...] = ()
    supporting_evidence_state: str = "evidence_absent"
    has_mixed_verification: bool = False
    confidence: ConfidenceLevel = ConfidenceLevel.UNKNOWN
    route_transition_ids: tuple[str, ...] = ()
    route_finding_ids: tuple[str, ...] = ()
    accepted_route_ids: tuple[str, ...] = ()
    rejected_route_ids: tuple[str, ...] = ()
    numeric_result_kind: str = "unavailable"
    dimensions: tuple[RiskDimension, ...] = ()
    attributed_asset_ids: tuple[str, ...] = ()
    source_record_ids: tuple[str, ...] = ()
    source_content_digests: tuple[str, ...] = ()
    component_score_ids: tuple[str, ...] = ()
    component_score_views: tuple[tuple[str, str, str], ...] = ()
    component_view_fallbacks: tuple[tuple[str, str, str, str], ...] = ()
    path_level_eligibility_reason: str | None = None
    uncertainty_flags: tuple[str, ...] = ()
    explanation: str = "derived"
    as_of: datetime | None = None
    policy_digest: str = ""
    calculation_version: str = ""

    def __post_init__(self) -> None:
        for name in ("score_id", "assessment_id", "subject_type", "subject_id"):
            _s(getattr(self, name), name)
        if self.as_of is not None:
            object.__setattr__(self, "as_of", _utc(self.as_of))
        for name in ("technical_score_min", "technical_score_max", "business_score_min", "business_score_max"):
            object.__setattr__(self, name, _finite(getattr(self, name), name))
        for prefix in ("technical", "business"):
            low, high = getattr(self, f"{prefix}_score_min"), getattr(self, f"{prefix}_score_max")
            if low is not None and high is not None and low > high:
                raise ValueError(f"{prefix} score minimum exceeds maximum")
        for name in ("technical_score_status", "business_score_status"):
            value = getattr(self, name)
            object.__setattr__(self, name, value if isinstance(value, RiskScoreStatus) else RiskScoreStatus(value))
        for name in ("technical_risk_band", "business_risk_band"):
            value = getattr(self, name)
            object.__setattr__(self, name, value if isinstance(value, RiskBand) else RiskBand(value))
        view = self.score_view if isinstance(self.score_view, RiskView) else RiskView(self.score_view)
        object.__setattr__(self, "score_view", view)
        object.__setattr__(self, "contribution_views", tuple(v if isinstance(v, RiskView) else RiskView(v) for v in self.contribution_views))
        if view not in self.contribution_views and self.contribution_views:
            raise ValueError("score view must be a contribution view")
        if self.verification_status is not None:
            from ..security_models import VerificationStatus
            object.__setattr__(self, "verification_status", self.verification_status if isinstance(self.verification_status, VerificationStatus) else VerificationStatus(self.verification_status))
        for name in ("verified_support_record_ids", "unverified_support_record_ids", "rejected_support_record_ids", "invalid_support_record_ids", "valid_supporting_observation_ids", "valid_supporting_evidence_ids", "route_transition_ids", "route_finding_ids", "accepted_route_ids", "rejected_route_ids", "attributed_asset_ids", "source_record_ids", "source_content_digests", "component_score_ids", "uncertainty_flags"):
            object.__setattr__(self, name, _tuple_ids(getattr(self, name), name))
        _s(self.supporting_evidence_state, "supporting_evidence_state")
        _s(self.numeric_result_kind, "numeric_result_kind")
        _s(self.explanation, "explanation")


@dataclass(frozen=True, slots=True)
class ScoredMaxSummary:
    category: str
    view: RiskView
    dimension: str
    minimum: float | None
    maximum: float | None
    score_status: RiskScoreStatus
    tied_score_ids: tuple[str, ...] = ()
    excluded_score_ids: tuple[str, ...] = ()
    diagnostic_score_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _s(self.category, "category")
        object.__setattr__(self, "view", self.view if isinstance(self.view, RiskView) else RiskView(self.view))
        object.__setattr__(self, "score_status", self.score_status if isinstance(self.score_status, RiskScoreStatus) else RiskScoreStatus(self.score_status))
        object.__setattr__(self, "minimum", _finite(self.minimum, "minimum"))
        object.__setattr__(self, "maximum", _finite(self.maximum, "maximum"))
        if self.minimum is not None and self.maximum is not None and not 0 <= self.minimum <= self.maximum <= 100:
            raise ValueError("summary bounds must be within [0,100]")
        for name in ("tied_score_ids", "excluded_score_ids", "diagnostic_score_ids"):
            object.__setattr__(self, name, _tuple_ids(getattr(self, name), name))


@dataclass(frozen=True, slots=True)
class AssetRiskSummary:
    assessment_id: str
    asset_id: str
    asset_content_digest: str
    maxima: tuple[ScoredMaxSummary, ...] = ()
    risk_presence: str = "none"
    coverage_state: CoverageStatus = CoverageStatus.UNASSESSED
    classification: str = "unassessed"
    source_record_ids: tuple[str, ...] = ()
    source_content_digests: tuple[str, ...] = ()
    policy_digest: str = ""
    summary_id: str = ""


@dataclass(frozen=True, slots=True)
class AssessmentRiskSummary:
    assessment_id: str
    summary_id: str
    asset_summaries: tuple[AssetRiskSummary, ...] = ()
    maxima: tuple[ScoredMaxSummary, ...] = ()
    accepted_maxima: tuple[ScoredMaxSummary, ...] = ()
    potential_unverified_maxima: tuple[ScoredMaxSummary, ...] = ()
    potential_incomplete_maxima: tuple[ScoredMaxSummary, ...] = ()
    scenario_maxima: tuple[ScoredMaxSummary, ...] = ()
    structural_maxima: tuple[ScoredMaxSummary, ...] = ()
    blocked_maxima: tuple[ScoredMaxSummary, ...] = ()
    rejected_maxima: tuple[ScoredMaxSummary, ...] = ()
    rejected_counts: FrozenDict = field(default_factory=lambda: FrozenDict({}))
    coverage_counts: FrozenDict = field(default_factory=lambda: FrozenDict({}))
    source_record_ids: tuple[str, ...] = ()
    source_content_digests: tuple[str, ...] = ()
    as_of: datetime | None = None
    policy_digest: str = ""
    calculation_version: str = ""

    def __post_init__(self) -> None:
        _s(self.assessment_id, "assessment_id")
        _s(self.summary_id, "summary_id")
        if self.as_of is not None:
            object.__setattr__(self, "as_of", _utc(self.as_of))
        for name in ("source_record_ids", "source_content_digests"):
            object.__setattr__(self, name, _tuple_ids(getattr(self, name), name))


__all__ = [name for name in globals() if name.startswith("Risk") or name.endswith("Summary") or name in {"BusinessImpactInput", "SupportPartitions", "VIEW_ORDER", "CoverageStatus"}]
