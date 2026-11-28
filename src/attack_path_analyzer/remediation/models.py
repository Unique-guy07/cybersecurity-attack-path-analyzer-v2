"""Immutable M14 enums, domain models, and deterministic identifier helpers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import keyword
import math
import re
from typing import Any
from uuid import RFC_4122, UUID

from ..risk_scoring.canonical import stable_id
from ..risk_scoring.models import (
    AssessmentRiskSummary,
    RiskScore,
    RiskView,
    VIEW_ORDER,
)
from ..security_models import (
    FrozenDict,
    PROHIBITED_SECRET_PATTERNS,
    VerificationStatus,
)
from .errors import (
    CrossAssessmentMitigationError,
    DuplicateActionError,
    DuplicatePathGroupError,
    InvalidMitigationScenarioError,
    InvalidMitigationTargetError,
    MitigationConflictError,
    UnsupportedMitigationScoreError,
)

SIMULATION_DISCLAIMER = (
    "Simulated mitigation analysis only; no real system configuration was changed or verified."
)

_IDENTIFIER_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Exact M13 Revision 7 lifecycle precedence (scoring.py:1856-1874;
# M13_PATH_VIEW_SPECIFICATION_REVISION.md Section 2).
# RiskView.ACCEPTED is handled first only when accepted_eligible=True with finite bounds.
REVISION7_VIEW_PRECEDENCE: tuple[RiskView, ...] = (
    RiskView.REJECTED,
    RiskView.SCENARIO,
    RiskView.BLOCKED,
    RiskView.STRUCTURAL,
    RiskView.POTENTIAL_INCOMPLETE,
    RiskView.POTENTIAL_UNVERIFIED,
)


class MitigationActionType(str, Enum):
    """Supported domain-level defensive mitigation action types."""

    FIREWALL_BLOCK = "firewall_block"
    PATCH_FINDING = "patch_finding"
    DISABLE_SERVICE = "disable_service"
    ISOLATE_ASSET = "isolate_asset"
    CONDITION_OVERRIDE = "condition_override"


class PathMitigationStatus(str, Enum):
    """Per-path outcome classification under a simulated mitigation scenario."""

    ELIMINATED = "eliminated"
    BLOCKED = "blocked"
    REDUCED_RISK = "reduced_risk"
    UNCHANGED = "unchanged"
    NEWLY_DISCOVERED = "newly_discovered"


class TargetReachabilityStatus(str, Enum):
    """Protected-target reachability status independent of single-path identity."""

    STILL_REACHABLE = "still_reachable"
    NO_LONGER_REACHABLE = "no_longer_reachable"
    REACHABILITY_UNKNOWN = "reachability_unknown"


def _check_no_plaintext_secrets(value: str, field_name: str) -> None:
    upper_val = value.upper()
    for pattern in PROHIBITED_SECRET_PATTERNS:
        if pattern in upper_val:
            raise InvalidMitigationScenarioError(
                f"{field_name} contains a prohibited plaintext secret pattern ({pattern.strip()})"
            )


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value.strip():
        raise InvalidMitigationScenarioError(f"{field_name} must be a non-empty string")
    if value != value.strip():
        raise InvalidMitigationScenarioError(
            f"{field_name} must not contain leading or trailing whitespace"
        )
    _check_no_plaintext_secrets(value, field_name)
    return value


def _require_uuid4(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string, got {type(value).__name__}")
    if value != value.strip():
        raise InvalidMitigationScenarioError(
            f"{field_name} must not contain leading or trailing whitespace"
        )
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise InvalidMitigationScenarioError(
            f"{field_name} must be a valid UUIDv4 string, got {value!r}"
        ) from exc
    if parsed.version != 4 or parsed.variant != RFC_4122:
        raise InvalidMitigationScenarioError(
            f"{field_name} must be an RFC 4122 version 4 UUID, got {value!r}"
        )
    if len(value) != 36 or str(parsed) != value.lower():
        raise InvalidMitigationScenarioError(
            f"{field_name} must be a 36-character hyphenated UUIDv4 string, got {value!r}"
        )
    return value


def _require_utc_datetime(value: Any, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime instance, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise InvalidMitigationScenarioError(f"{field_name} must be a timezone-aware UTC datetime")
    return value.astimezone(timezone.utc)


def _normalize_uuid_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (tuple, list, set, frozenset)):
        raise TypeError(f"{field_name} must be a collection of UUIDv4 strings")
    items = tuple(_require_uuid4(item, f"{field_name} item") for item in value)
    if len(set(items)) != len(items):
        raise InvalidMitigationScenarioError(f"{field_name} contains duplicate identifiers")
    return tuple(sorted(items))


def _normalize_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (tuple, list, set, frozenset)):
        raise TypeError(f"{field_name} must be a collection of non-empty strings")
    items = tuple(_require_non_empty_str(item, f"{field_name} item") for item in value)
    if len(set(items)) != len(items):
        raise InvalidMitigationScenarioError(f"{field_name} contains duplicate entries")
    return tuple(sorted(items))


def _normalize_condition_overrides(value: Any) -> FrozenDict:
    if value is None:
        return FrozenDict()
    if not isinstance(value, Mapping):
        raise TypeError("condition_overrides must be a mapping of identifier -> bool")
    normalized: dict[str, bool] = {}
    for key, val in value.items():
        ident = _require_non_empty_str(key, "condition_overrides key")
        if len(ident) > 64 or not _IDENTIFIER_REGEX.match(ident) or keyword.iskeyword(ident):
            raise InvalidMitigationScenarioError(
                f"Invalid condition variable identifier: {ident!r}"
            )
        if not isinstance(val, bool):
            raise TypeError(
                f"condition_overrides[{ident!r}] must be a bool, got {type(val).__name__}"
            )
        normalized[ident] = val
    return FrozenDict(normalized)


def _require_finite_float(value: Any, field_name: str, *, allow_none: bool = False) -> float | None:
    if value is None:
        if allow_none:
            return None
        raise TypeError(f"{field_name} must be a finite float, got None")
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise TypeError(f"{field_name} must be a numeric float, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise InvalidMitigationScenarioError(f"{field_name} must be finite")
    return fval


def is_positive_numeric_risk(score: RiskScore) -> bool:
    """Return True iff score establishes positive numeric risk under M13 Revision 7.

    Matches M13 build_assessment_risk_summary() (aggregation.py:283-288) and
    _compute_maxima_for_bucket() (aggregation.py:71-89).
    """
    if score.score_view == RiskView.ACCEPTED:
        return (
            score.accepted_eligible
            and score.technical_score_min is not None
            and score.technical_score_max is not None
            and score.technical_score_min > 0.0
        )
    if score.score_view == RiskView.POTENTIAL_UNVERIFIED:
        return (
            score.technical_score_min is not None
            and score.technical_score_max is not None
            and score.technical_score_min > 0.0
        )
    return False


def select_dominant_path_score(scores: Sequence[RiskScore]) -> RiskScore:
    """Select the authoritative RiskScore for a logical path using M13 Revision 7 rules.

    Precedence (scoring.py:1856-1874; M13_PATH_VIEW_SPECIFICATION_REVISION.md Section 2):
      1. RiskView.ACCEPTED (only when accepted_eligible=True and finite bounds exist)
      2. RiskView.REJECTED
      3. RiskView.SCENARIO
      4. RiskView.BLOCKED
      5. RiskView.STRUCTURAL
      6. RiskView.POTENTIAL_INCOMPLETE
      7. RiskView.POTENTIAL_UNVERIFIED
    """
    if not scores:
        raise InvalidMitigationScenarioError("Cannot select dominant score from empty collection")

    by_view: dict[RiskView, RiskScore] = {}
    for score in scores:
        if score.score_view in by_view:
            raise DuplicatePathGroupError(
                f"Duplicate score_view {score.score_view.value!r} in logical path group",
                assessment_id=score.assessment_id,
                diagnostic_ids=(score.subject_id,),
            )
        by_view[score.score_view] = score

    accepted = by_view.get(RiskView.ACCEPTED)
    if accepted is not None:
        if (
            not accepted.accepted_eligible
            or accepted.technical_score_min is None
            or accepted.technical_score_max is None
        ):
            raise UnsupportedMitigationScoreError(
                "RiskView.ACCEPTED path score requires accepted_eligible=True and finite bounds",
                assessment_id=accepted.assessment_id,
                diagnostic_ids=(accepted.score_id,),
            )
        return accepted

    for view in REVISION7_VIEW_PRECEDENCE:
        if view in by_view:
            return by_view[view]

    raise UnsupportedMitigationScoreError(
        f"Unsupported score views in path group: {[v.value for v in by_view]}"
    )


@dataclass(frozen=True, slots=True)
class MitigationAction:
    """Immutable domain-level defensive mitigation action."""

    assessment_id: str
    action_type: MitigationActionType
    label: str
    target_asset_ids: tuple[str, ...] = ()
    target_service_ids: tuple[str, ...] = ()
    target_finding_ids: tuple[str, ...] = ()
    target_transition_ids: tuple[str, ...] = ()
    condition_overrides: FrozenDict = field(default_factory=FrozenDict)
    rationale: str = "unspecified"
    action_id: str | None = None

    def canonical_payload(self) -> dict[str, Any]:
        """Return canonical payload excluding action_id for deterministic ID and equality checks."""
        return {
            "assessment_id": self.assessment_id,
            "action_type": self.action_type.value,
            "label": self.label,
            "target_asset_ids": list(self.target_asset_ids),
            "target_service_ids": list(self.target_service_ids),
            "target_finding_ids": list(self.target_finding_ids),
            "target_transition_ids": list(self.target_transition_ids),
            "condition_overrides": dict(sorted(self.condition_overrides.items())),
            "rationale": self.rationale,
        }

    def __post_init__(self) -> None:
        object.__setattr__(self, "assessment_id", _require_uuid4(self.assessment_id, "assessment_id"))

        if isinstance(self.action_type, str) and not isinstance(self.action_type, MitigationActionType):
            try:
                action_type = MitigationActionType(self.action_type)
            except ValueError as exc:
                raise InvalidMitigationTargetError(
                    f"Unsupported action_type: {self.action_type!r}",
                    assessment_id=self.assessment_id,
                ) from exc
        elif isinstance(self.action_type, MitigationActionType):
            action_type = self.action_type
        else:
            raise TypeError(
                f"action_type must be MitigationActionType, got {type(self.action_type).__name__}"
            )
        object.__setattr__(self, "action_type", action_type)

        object.__setattr__(self, "label", _require_non_empty_str(self.label, "label"))
        object.__setattr__(self, "rationale", _require_non_empty_str(self.rationale, "rationale"))

        assets = _normalize_uuid_tuple(self.target_asset_ids, "target_asset_ids")
        services = _normalize_uuid_tuple(self.target_service_ids, "target_service_ids")
        findings = _normalize_uuid_tuple(self.target_finding_ids, "target_finding_ids")
        transitions = _normalize_uuid_tuple(self.target_transition_ids, "target_transition_ids")
        overrides = _normalize_condition_overrides(self.condition_overrides)

        object.__setattr__(self, "target_asset_ids", assets)
        object.__setattr__(self, "target_service_ids", services)
        object.__setattr__(self, "target_finding_ids", findings)
        object.__setattr__(self, "target_transition_ids", transitions)
        object.__setattr__(self, "condition_overrides", overrides)

        self._validate_action_targets(assets, services, findings, transitions, overrides)

        if self.action_id is None:
            derived = stable_id(self.canonical_payload(), prefix="m14-action")
            object.__setattr__(self, "action_id", derived)
        else:
            object.__setattr__(self, "action_id", _require_non_empty_str(self.action_id, "action_id"))

    def _validate_action_targets(
        self,
        assets: tuple[str, ...],
        services: tuple[str, ...],
        findings: tuple[str, ...],
        transitions: tuple[str, ...],
        overrides: FrozenDict,
    ) -> None:
        if self.action_type == MitigationActionType.FIREWALL_BLOCK:
            if not (assets or services or transitions):
                raise InvalidMitigationTargetError(
                    "FIREWALL_BLOCK requires at least one asset, service, or transition target",
                    assessment_id=self.assessment_id,
                )
            if findings or overrides:
                raise InvalidMitigationTargetError(
                    "FIREWALL_BLOCK does not accept target_finding_ids or condition_overrides",
                    assessment_id=self.assessment_id,
                )
        elif self.action_type == MitigationActionType.PATCH_FINDING:
            if not findings:
                raise InvalidMitigationTargetError(
                    "PATCH_FINDING requires non-empty target_finding_ids",
                    assessment_id=self.assessment_id,
                )
            if assets or services or transitions or overrides:
                raise InvalidMitigationTargetError(
                    "PATCH_FINDING only accepts target_finding_ids",
                    assessment_id=self.assessment_id,
                )
        elif self.action_type == MitigationActionType.DISABLE_SERVICE:
            if not services:
                raise InvalidMitigationTargetError(
                    "DISABLE_SERVICE requires non-empty target_service_ids",
                    assessment_id=self.assessment_id,
                )
            if assets or findings or transitions or overrides:
                raise InvalidMitigationTargetError(
                    "DISABLE_SERVICE only accepts target_service_ids",
                    assessment_id=self.assessment_id,
                )
        elif self.action_type == MitigationActionType.ISOLATE_ASSET:
            if not assets:
                raise InvalidMitigationTargetError(
                    "ISOLATE_ASSET requires non-empty target_asset_ids",
                    assessment_id=self.assessment_id,
                )
            if services or findings or transitions or overrides:
                raise InvalidMitigationTargetError(
                    "ISOLATE_ASSET only accepts target_asset_ids",
                    assessment_id=self.assessment_id,
                )
        elif self.action_type == MitigationActionType.CONDITION_OVERRIDE:
            if not overrides:
                raise InvalidMitigationTargetError(
                    "CONDITION_OVERRIDE requires non-empty condition_overrides",
                    assessment_id=self.assessment_id,
                )
            if findings:
                raise InvalidMitigationTargetError(
                    "CONDITION_OVERRIDE does not accept target_finding_ids",
                    assessment_id=self.assessment_id,
                )


def _check_direct_condition_conflicts(actions: Sequence[MitigationAction]) -> None:
    """Reject contradictory condition overrides across CONDITION_OVERRIDE actions."""
    # Map (scope_key) -> {var_name: (bool_val, action_id)}
    # Global overrides (no specific targets) apply across all targets and conflict with any opposite assignment.
    override_actions = [a for a in actions if a.action_type == MitigationActionType.CONDITION_OVERRIDE]
    if len(override_actions) < 2:
        return

    for i, act_a in enumerate(override_actions):
        a_global = not (act_a.target_asset_ids or act_a.target_service_ids or act_a.target_transition_ids)
        for act_b in override_actions[i + 1 :]:
            b_global = not (act_b.target_asset_ids or act_b.target_service_ids or act_b.target_transition_ids)
            overlaps = (
                a_global
                or b_global
                or bool(set(act_a.target_transition_ids) & set(act_b.target_transition_ids))
                or bool(set(act_a.target_asset_ids) & set(act_b.target_asset_ids))
                or bool(set(act_a.target_service_ids) & set(act_b.target_service_ids))
            )
            if not overlaps:
                continue
            for var_name, val_a in act_a.condition_overrides.items():
                if var_name in act_b.condition_overrides and act_b.condition_overrides[var_name] != val_a:
                    raise MitigationConflictError(
                        f"Conflicting condition_overrides for '{var_name}' between actions "
                        f"'{act_a.action_id}' and '{act_b.action_id}'",
                        assessment_id=act_a.assessment_id,
                        diagnostic_ids=(act_a.action_id or "", act_b.action_id or ""),
                    )


@dataclass(frozen=True, slots=True)
class DomainMitigationScenario:
    """Immutable combined scenario containing one or more validated MitigationActions."""

    assessment_id: str
    name: str
    actions: tuple[MitigationAction, ...]
    created_at: datetime
    scenario_id: str | None = None

    def __post_init__(self) -> None:
        asm_id = _require_uuid4(self.assessment_id, "assessment_id")
        object.__setattr__(self, "assessment_id", asm_id)
        object.__setattr__(self, "name", _require_non_empty_str(self.name, "name"))
        utc_dt = _require_utc_datetime(self.created_at, "created_at")
        object.__setattr__(self, "created_at", utc_dt)

        if isinstance(self.actions, (str, bytes)) or not isinstance(self.actions, (tuple, list)):
            raise TypeError("actions must be a tuple or list of MitigationAction instances")
        if len(self.actions) == 0:
            raise InvalidMitigationScenarioError(
                "DomainMitigationScenario requires at least one MitigationAction",
                assessment_id=asm_id,
            )

        deduped: dict[str, MitigationAction] = {}
        for item in self.actions:
            if not isinstance(item, MitigationAction):
                raise TypeError(f"actions items must be MitigationAction, got {type(item).__name__}")
            if item.assessment_id != asm_id:
                raise CrossAssessmentMitigationError(
                    f"Action '{item.action_id}' assessment_id '{item.assessment_id}' does not match '{asm_id}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(item.action_id or "",),
                )
            assert item.action_id is not None
            if item.action_id in deduped:
                existing = deduped[item.action_id]
                if existing.canonical_payload() != item.canonical_payload():
                    raise DuplicateActionError(
                        f"Duplicate action_id '{item.action_id}' refers to conflicting action payloads",
                        assessment_id=asm_id,
                        diagnostic_ids=(item.action_id,),
                    )
            else:
                deduped[item.action_id] = item

        ordered_actions = tuple(
            sorted(deduped.values(), key=lambda a: (a.action_type.value, a.action_id or ""))
        )
        _check_direct_condition_conflicts(ordered_actions)
        object.__setattr__(self, "actions", ordered_actions)

        if self.scenario_id is None:
            payload = {
                "assessment_id": asm_id,
                "name": self.name,
                "created_at": utc_dt.isoformat(),
                "action_ids": [a.action_id for a in ordered_actions],
                "actions": [a.canonical_payload() for a in ordered_actions],
            }
            object.__setattr__(self, "scenario_id", stable_id(payload, prefix="m14-scenario"))
        else:
            object.__setattr__(
                self, "scenario_id", _require_non_empty_str(self.scenario_id, "scenario_id")
            )


@dataclass(frozen=True, slots=True)
class LogicalPathRiskGroup:
    """Single logical attack path grouping all M13 RiskScore records for (assessment_id, path_id)."""

    assessment_id: str
    path_id: str
    dominant_view: RiskView
    dominant_score: RiskScore
    all_scores: tuple[RiskScore, ...]
    has_positive_numeric_risk: bool

    def __post_init__(self) -> None:
        asm_id = _require_uuid4(self.assessment_id, "assessment_id")
        pid = _require_uuid4(self.path_id, "path_id")
        object.__setattr__(self, "assessment_id", asm_id)
        object.__setattr__(self, "path_id", pid)

        if isinstance(self.all_scores, (str, bytes)) or not isinstance(self.all_scores, (tuple, list)):
            raise TypeError("all_scores must be a tuple or list of RiskScore instances")
        if len(self.all_scores) == 0:
            raise InvalidMitigationScenarioError(
                "LogicalPathRiskGroup requires at least one RiskScore",
                assessment_id=asm_id,
                diagnostic_ids=(pid,),
            )

        seen_views: set[RiskView] = set()
        for s in self.all_scores:
            if not isinstance(s, RiskScore):
                raise TypeError(f"all_scores items must be RiskScore, got {type(s).__name__}")
            if s.subject_type != "path":
                raise UnsupportedMitigationScoreError(
                    f"Expected subject_type 'path', got {s.subject_type!r}",
                    assessment_id=asm_id,
                    diagnostic_ids=(s.score_id,),
                )
            if s.assessment_id != asm_id:
                raise CrossAssessmentMitigationError(
                    f"RiskScore '{s.score_id}' assessment_id '{s.assessment_id}' does not match '{asm_id}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(s.score_id,),
                )
            if s.subject_id != pid:
                raise InvalidMitigationScenarioError(
                    f"RiskScore '{s.score_id}' subject_id '{s.subject_id}' does not match path_id '{pid}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(s.score_id,),
                )
            if s.contribution_views and tuple(s.contribution_views) != (s.score_view,):
                raise UnsupportedMitigationScoreError(
                    f"RiskScore '{s.score_id}' has inconsistent contribution_views {s.contribution_views!r}",
                    assessment_id=asm_id,
                    diagnostic_ids=(s.score_id,),
                )
            if s.score_view in seen_views:
                raise DuplicatePathGroupError(
                    f"Duplicate score_view {s.score_view.value!r} for logical path ({asm_id}, {pid})",
                    assessment_id=asm_id,
                    diagnostic_ids=(pid, s.score_id),
                )
            seen_views.add(s.score_view)

        view_rank = {v: idx for idx, v in enumerate(VIEW_ORDER)}
        ordered_scores = tuple(
            sorted(self.all_scores, key=lambda s: (view_rank.get(s.score_view, 99), s.score_id))
        )
        object.__setattr__(self, "all_scores", ordered_scores)

        if not isinstance(self.dominant_score, RiskScore):
            raise TypeError("dominant_score must be a RiskScore instance")
        dom_view = (
            self.dominant_view
            if isinstance(self.dominant_view, RiskView)
            else RiskView(self.dominant_view)
        )
        object.__setattr__(self, "dominant_view", dom_view)

        if self.dominant_score not in ordered_scores:
            raise InvalidMitigationScenarioError(
                "dominant_score must be present in all_scores",
                assessment_id=asm_id,
                diagnostic_ids=(pid,),
            )
        if dom_view != self.dominant_score.score_view:
            raise InvalidMitigationScenarioError(
                "dominant_view must match dominant_score.score_view",
                assessment_id=asm_id,
                diagnostic_ids=(pid,),
            )

        expected_dom = select_dominant_path_score(ordered_scores)
        if self.dominant_score != expected_dom:
            raise InvalidMitigationScenarioError(
                f"dominant_score ({self.dominant_score.score_view.value}) violates M13 Revision 7 "
                f"precedence (expected {expected_dom.score_view.value})",
                assessment_id=asm_id,
                diagnostic_ids=(pid,),
            )

        if not isinstance(self.has_positive_numeric_risk, bool):
            raise TypeError("has_positive_numeric_risk must be a bool")
        expected_pos = is_positive_numeric_risk(self.dominant_score)
        if self.has_positive_numeric_risk != expected_pos:
            raise InvalidMitigationScenarioError(
                f"has_positive_numeric_risk ({self.has_positive_numeric_risk}) does not match "
                f"dominant_score eligibility ({expected_pos})",
                assessment_id=asm_id,
                diagnostic_ids=(pid,),
            )


@dataclass(frozen=True, slots=True)
class PathMitigationOutcome:
    """Per-logical-path outcome comparing baseline and mitigated M13 RiskScore groups."""

    assessment_id: str
    path_id: str
    status: PathMitigationStatus
    baseline_group: LogicalPathRiskGroup | None = None
    mitigated_group: LogicalPathRiskGroup | None = None
    technical_max_delta: float | None = None
    business_max_delta: float | None = None

    def __post_init__(self) -> None:
        asm_id = _require_uuid4(self.assessment_id, "assessment_id")
        pid = _require_uuid4(self.path_id, "path_id")
        object.__setattr__(self, "assessment_id", asm_id)
        object.__setattr__(self, "path_id", pid)

        status = (
            self.status
            if isinstance(self.status, PathMitigationStatus)
            else PathMitigationStatus(self.status)
        )
        object.__setattr__(self, "status", status)

        for label, grp in (("baseline_group", self.baseline_group), ("mitigated_group", self.mitigated_group)):
            if grp is not None:
                if not isinstance(grp, LogicalPathRiskGroup):
                    raise TypeError(f"{label} must be LogicalPathRiskGroup or None")
                if grp.assessment_id != asm_id or grp.path_id != pid:
                    raise CrossAssessmentMitigationError(
                        f"{label} ({grp.assessment_id}, {grp.path_id}) does not match ({asm_id}, {pid})",
                        assessment_id=asm_id,
                        diagnostic_ids=(pid,),
                    )

        if status == PathMitigationStatus.ELIMINATED:
            if self.baseline_group is None or self.mitigated_group is not None:
                raise InvalidMitigationScenarioError(
                    "ELIMINATED outcome requires baseline_group and mitigated_group=None"
                )
        elif status == PathMitigationStatus.NEWLY_DISCOVERED:
            if self.baseline_group is not None or self.mitigated_group is None:
                raise InvalidMitigationScenarioError(
                    "NEWLY_DISCOVERED outcome requires baseline_group=None and mitigated_group"
                )
        else:
            if self.baseline_group is None or self.mitigated_group is None:
                raise InvalidMitigationScenarioError(
                    f"{status.value} outcome requires both baseline_group and mitigated_group"
                )

        object.__setattr__(
            self,
            "technical_max_delta",
            _require_finite_float(self.technical_max_delta, "technical_max_delta", allow_none=True),
        )
        object.__setattr__(
            self,
            "business_max_delta",
            _require_finite_float(self.business_max_delta, "business_max_delta", allow_none=True),
        )


@dataclass(frozen=True, slots=True)
class TargetMitigationOutcome:
    """Protected-target reachability outcome decoupled from single-path identity."""

    target_node_id: str
    target_asset_id: str
    baseline_reachable: bool
    mitigated_status: TargetReachabilityStatus
    surviving_baseline_path_ids: tuple[str, ...] = ()
    newly_discovered_path_ids: tuple[str, ...] = ()
    blocked_path_ids: tuple[str, ...] = ()
    eliminated_baseline_path_ids: tuple[str, ...] = ()
    enumeration_complete: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "target_node_id", _require_non_empty_str(self.target_node_id, "target_node_id"))
        object.__setattr__(self, "target_asset_id", _require_uuid4(self.target_asset_id, "target_asset_id"))
        if not isinstance(self.baseline_reachable, bool):
            raise TypeError("baseline_reachable must be a bool")
        if not isinstance(self.enumeration_complete, bool):
            raise TypeError("enumeration_complete must be a bool")

        m_status = (
            self.mitigated_status
            if isinstance(self.mitigated_status, TargetReachabilityStatus)
            else TargetReachabilityStatus(self.mitigated_status)
        )
        object.__setattr__(self, "mitigated_status", m_status)

        surv = _normalize_uuid_tuple(self.surviving_baseline_path_ids, "surviving_baseline_path_ids")
        newly = _normalize_uuid_tuple(self.newly_discovered_path_ids, "newly_discovered_path_ids")
        blocked = _normalize_uuid_tuple(self.blocked_path_ids, "blocked_path_ids")
        elim = _normalize_uuid_tuple(self.eliminated_baseline_path_ids, "eliminated_baseline_path_ids")

        object.__setattr__(self, "surviving_baseline_path_ids", surv)
        object.__setattr__(self, "newly_discovered_path_ids", newly)
        object.__setattr__(self, "blocked_path_ids", blocked)
        object.__setattr__(self, "eliminated_baseline_path_ids", elim)

        if set(surv) & set(elim):
            raise InvalidMitigationScenarioError(
                "surviving_baseline_path_ids and eliminated_baseline_path_ids must be disjoint"
            )
        if set(blocked) & set(elim):
            raise InvalidMitigationScenarioError(
                "blocked_path_ids and eliminated_baseline_path_ids must be disjoint"
            )
        if set(newly) & (set(elim) | set(surv) | set(blocked)):
            raise InvalidMitigationScenarioError(
                "newly_discovered_path_ids must be disjoint from baseline path IDs"
            )
        if not self.enumeration_complete and m_status == TargetReachabilityStatus.NO_LONGER_REACHABLE:
            raise InvalidMitigationScenarioError(
                "Cannot classify target as NO_LONGER_REACHABLE when path enumeration is incomplete"
            )


@dataclass(frozen=True, slots=True)
class DomainMitigationComparison:
    """Baseline-versus-mitigated domain comparison with M13 summary and target reachability."""

    assessment_id: str
    scenario: DomainMitigationScenario
    baseline_summary: AssessmentRiskSummary
    mitigated_summary: AssessmentRiskSummary
    baseline_path_outcomes: tuple[PathMitigationOutcome, ...] = ()
    newly_discovered_path_outcomes: tuple[PathMitigationOutcome, ...] = ()
    target_outcomes: tuple[TargetMitigationOutcome, ...] = ()
    eliminated_path_ids: tuple[str, ...] = ()
    blocked_path_ids: tuple[str, ...] = ()
    residual_positive_risk_path_ids: tuple[str, ...] = ()
    baseline_enumeration_complete: bool = True
    mitigated_enumeration_complete: bool = True
    warnings: tuple[str, ...] = ()
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    simulation_disclaimer: str = SIMULATION_DISCLAIMER
    comparison_id: str | None = None

    def __post_init__(self) -> None:
        asm_id = _require_uuid4(self.assessment_id, "assessment_id")
        object.__setattr__(self, "assessment_id", asm_id)

        if not isinstance(self.scenario, DomainMitigationScenario):
            raise TypeError("scenario must be a DomainMitigationScenario instance")
        if self.scenario.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                "scenario assessment_id mismatch", assessment_id=asm_id
            )

        for label, summary in (("baseline_summary", self.baseline_summary), ("mitigated_summary", self.mitigated_summary)):
            if not isinstance(summary, AssessmentRiskSummary):
                raise TypeError(f"{label} must be an AssessmentRiskSummary instance")
            if summary.assessment_id != asm_id:
                raise CrossAssessmentMitigationError(
                    f"{label} assessment_id mismatch", assessment_id=asm_id
                )

        if not isinstance(self.baseline_enumeration_complete, bool):
            raise TypeError("baseline_enumeration_complete must be a bool")
        if not isinstance(self.mitigated_enumeration_complete, bool):
            raise TypeError("mitigated_enumeration_complete must be a bool")

        ver = (
            self.verification_status
            if isinstance(self.verification_status, VerificationStatus)
            else VerificationStatus(self.verification_status)
        )
        if ver != VerificationStatus.UNVERIFIED:
            raise InvalidMitigationScenarioError(
                "Simulated mitigation comparison must retain VerificationStatus.UNVERIFIED",
                assessment_id=asm_id,
            )
        object.__setattr__(self, "verification_status", ver)
        object.__setattr__(
            self,
            "simulation_disclaimer",
            _require_non_empty_str(self.simulation_disclaimer, "simulation_disclaimer"),
        )

        for label in ("baseline_path_outcomes", "newly_discovered_path_outcomes"):
            seq = getattr(self, label)
            if isinstance(seq, (str, bytes)) or not isinstance(seq, (tuple, list)):
                raise TypeError(f"{label} must be a tuple or list of PathMitigationOutcome")
            for o in seq:
                if not isinstance(o, PathMitigationOutcome):
                    raise TypeError(f"{label} items must be PathMitigationOutcome")
                if o.assessment_id != asm_id:
                    raise CrossAssessmentMitigationError(
                        f"{label} outcome assessment_id mismatch", assessment_id=asm_id
                    )
            object.__setattr__(self, label, tuple(sorted(seq, key=lambda o: o.path_id)))

        if isinstance(self.target_outcomes, (str, bytes)) or not isinstance(self.target_outcomes, (tuple, list)):
            raise TypeError("target_outcomes must be a tuple or list of TargetMitigationOutcome")
        for to in self.target_outcomes:
            if not isinstance(to, TargetMitigationOutcome):
                raise TypeError("target_outcomes items must be TargetMitigationOutcome")
            if not self.mitigated_enumeration_complete and to.mitigated_status == TargetReachabilityStatus.NO_LONGER_REACHABLE:
                raise InvalidMitigationScenarioError(
                    f"Target '{to.target_node_id}' cannot be NO_LONGER_REACHABLE when mitigated enumeration is incomplete",
                    assessment_id=asm_id,
                )
        object.__setattr__(
            self, "target_outcomes", tuple(sorted(self.target_outcomes, key=lambda t: t.target_node_id))
        )

        object.__setattr__(self, "eliminated_path_ids", _normalize_uuid_tuple(self.eliminated_path_ids, "eliminated_path_ids"))
        object.__setattr__(self, "blocked_path_ids", _normalize_uuid_tuple(self.blocked_path_ids, "blocked_path_ids"))
        object.__setattr__(
            self,
            "residual_positive_risk_path_ids",
            _normalize_uuid_tuple(self.residual_positive_risk_path_ids, "residual_positive_risk_path_ids"),
        )
        object.__setattr__(self, "warnings", _normalize_str_tuple(self.warnings, "warnings"))

        if self.comparison_id is None:
            payload = {
                "assessment_id": asm_id,
                "scenario_id": self.scenario.scenario_id,
                "baseline_summary_id": self.baseline_summary.summary_id,
                "mitigated_summary_id": self.mitigated_summary.summary_id,
                "eliminated_path_ids": list(self.eliminated_path_ids),
                "blocked_path_ids": list(self.blocked_path_ids),
                "residual_positive_risk_path_ids": list(self.residual_positive_risk_path_ids),
                "baseline_enumeration_complete": self.baseline_enumeration_complete,
                "mitigated_enumeration_complete": self.mitigated_enumeration_complete,
                "target_outcomes": [
                    [t.target_node_id, t.mitigated_status.value] for t in self.target_outcomes
                ],
            }
            object.__setattr__(self, "comparison_id", stable_id(payload, prefix="m14-comparison"))
        else:
            object.__setattr__(
                self, "comparison_id", _require_non_empty_str(self.comparison_id, "comparison_id")
            )


@dataclass(frozen=True, slots=True)
class RemediationRecommendation:
    """Deterministic ranked candidate remediation recommendation."""

    rank: int
    action: MitigationAction
    technical_peak_reduction: float
    business_peak_reduction: float
    paths_eliminated_or_blocked: int
    comparison: DomainMitigationComparison
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    simulation_disclaimer: str = SIMULATION_DISCLAIMER
    recommendation_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.rank, int) or isinstance(self.rank, bool) or self.rank < 1:
            raise InvalidMitigationScenarioError("rank must be an integer >= 1")
        if not isinstance(self.action, MitigationAction):
            raise TypeError("action must be a MitigationAction instance")
        if not isinstance(self.comparison, DomainMitigationComparison):
            raise TypeError("comparison must be a DomainMitigationComparison instance")
        if self.action.assessment_id != self.comparison.assessment_id:
            raise CrossAssessmentMitigationError(
                "action assessment_id does not match comparison assessment_id",
                assessment_id=self.comparison.assessment_id,
            )

        tech_red = _require_finite_float(self.technical_peak_reduction, "technical_peak_reduction")
        bus_red = _require_finite_float(self.business_peak_reduction, "business_peak_reduction")
        assert tech_red is not None and bus_red is not None
        if tech_red < 0.0 or bus_red < 0.0:
            raise InvalidMitigationScenarioError("Peak risk reductions must be non-negative")
        object.__setattr__(self, "technical_peak_reduction", tech_red)
        object.__setattr__(self, "business_peak_reduction", bus_red)

        if (
            not isinstance(self.paths_eliminated_or_blocked, int)
            or isinstance(self.paths_eliminated_or_blocked, bool)
            or self.paths_eliminated_or_blocked < 0
        ):
            raise InvalidMitigationScenarioError(
                "paths_eliminated_or_blocked must be a non-negative integer"
            )

        ver = (
            self.verification_status
            if isinstance(self.verification_status, VerificationStatus)
            else VerificationStatus(self.verification_status)
        )
        if ver != VerificationStatus.UNVERIFIED:
            raise InvalidMitigationScenarioError(
                "Simulated recommendation must retain VerificationStatus.UNVERIFIED",
                assessment_id=self.comparison.assessment_id,
            )
        object.__setattr__(self, "verification_status", ver)
        object.__setattr__(
            self,
            "simulation_disclaimer",
            _require_non_empty_str(self.simulation_disclaimer, "simulation_disclaimer"),
        )

        if self.recommendation_id is None:
            payload = {
                "assessment_id": self.comparison.assessment_id,
                "rank": self.rank,
                "action_id": self.action.action_id,
                "comparison_id": self.comparison.comparison_id,
                "technical_peak_reduction": tech_red,
                "business_peak_reduction": bus_red,
                "paths_eliminated_or_blocked": self.paths_eliminated_or_blocked,
            }
            object.__setattr__(
                self, "recommendation_id", stable_id(payload, prefix="m14-recommendation")
            )
        else:
            object.__setattr__(
                self,
                "recommendation_id",
                _require_non_empty_str(self.recommendation_id, "recommendation_id"),
            )


__all__ = [
    "DomainMitigationComparison",
    "DomainMitigationScenario",
    "LogicalPathRiskGroup",
    "MitigationAction",
    "MitigationActionType",
    "PathMitigationOutcome",
    "PathMitigationStatus",
    "REVISION7_VIEW_PRECEDENCE",
    "RemediationRecommendation",
    "SIMULATION_DISCLAIMER",
    "TargetMitigationOutcome",
    "TargetReachabilityStatus",
    "is_positive_numeric_risk",
    "select_dominant_path_score",
]
