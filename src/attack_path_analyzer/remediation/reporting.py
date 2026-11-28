"""Milestone 14 Stage 4: Deterministic stdlib canonical JSON and plain-text reporting."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from enum import Enum
import json
import math
from typing import Any

from ..risk_scoring.canonical import stable_id
from ..risk_scoring.models import (
    AssessmentRiskSummary,
    AssetRiskSummary,
    RiskDimension,
    RiskScore,
    RiskView,
    ScoredMaxSummary,
)
from ..security_models import FrozenDict, VerificationStatus
from .comparator import MitigationDeltaSummary, summarize_mitigation_comparison
from .errors import CrossAssessmentMitigationError, InvalidMitigationScenarioError
from .models import (
    DomainMitigationComparison,
    DomainMitigationScenario,
    LogicalPathRiskGroup,
    MitigationAction,
    PathMitigationOutcome,
    RemediationRecommendation,
    SIMULATION_DISCLAIMER,
    TargetMitigationOutcome,
    TargetReachabilityStatus,
    _require_non_empty_str,
)

REPORT_SCHEMA_VERSION = "m14-report-1.0"
_SEP = "=" * 72
_SUBSEP = "-" * 72


def _normalize_float(value: float | None) -> float | None:
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)):
        raise InvalidMitigationScenarioError(f"Non-finite numeric value cannot be serialized: {value!r}")
    fval = float(value)
    return 0.0 if fval == 0.0 else fval


def _normalize_dt(value: datetime | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise InvalidMitigationScenarioError("Datetime in report must be timezone-aware")
    utc = value.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _to_json_safe(value: Any) -> Any:
    """Convert domain primitives/collections into deterministic stdlib JSON values."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return _normalize_float(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return _normalize_dt(value)
    if isinstance(value, FrozenDict):
        return {
            str(k): _to_json_safe(value[k])
            for k in sorted(value.keys(), key=str)
        }
    if isinstance(value, Mapping):
        return {
            str(k): _to_json_safe(value[k])
            for k in sorted(value.keys(), key=str)
        }
    if isinstance(value, (tuple, list)):
        return [_to_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        rendered = [_to_json_safe(item) for item in value]
        return sorted(rendered, key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":")))
    raise TypeError(f"Unsupported type for M14 JSON reporting: {type(value).__name__}")


def _serialize_action(action: MitigationAction) -> dict[str, Any]:
    return {
        "action_id": action.action_id,
        "action_type": action.action_type.value,
        "assessment_id": action.assessment_id,
        "condition_overrides": _to_json_safe(action.condition_overrides),
        "label": action.label,
        "rationale": action.rationale,
        "target_asset_ids": list(action.target_asset_ids),
        "target_finding_ids": list(action.target_finding_ids),
        "target_service_ids": list(action.target_service_ids),
        "target_transition_ids": list(action.target_transition_ids),
    }


def _serialize_scenario(scenario: DomainMitigationScenario) -> dict[str, Any]:
    return {
        "actions": [_serialize_action(act) for act in scenario.actions],
        "assessment_id": scenario.assessment_id,
        "created_at": _normalize_dt(scenario.created_at),
        "name": scenario.name,
        "scenario_id": scenario.scenario_id,
    }


def _serialize_max_bucket(bucket: ScoredMaxSummary) -> dict[str, Any]:
    return {
        "category": bucket.category,
        "diagnostic_score_ids": list(bucket.diagnostic_score_ids),
        "dimension": bucket.dimension,
        "excluded_score_ids": list(bucket.excluded_score_ids),
        "maximum": _normalize_float(bucket.maximum),
        "minimum": _normalize_float(bucket.minimum),
        "score_status": bucket.score_status.value,
        "tied_score_ids": list(bucket.tied_score_ids),
        "view": bucket.view.value,
    }


def _bucket_sort_key(bucket: ScoredMaxSummary) -> tuple[str, str]:
    return (bucket.view.value, bucket.dimension)


def _serialize_asset_summary(asset_summary: AssetRiskSummary) -> dict[str, Any]:
    return {
        "assessment_id": asset_summary.assessment_id,
        "asset_content_digest": asset_summary.asset_content_digest,
        "asset_id": asset_summary.asset_id,
        "classification": asset_summary.classification,
        "coverage_state": asset_summary.coverage_state.value,
        "maxima": [
            _serialize_max_bucket(b)
            for b in sorted(asset_summary.maxima, key=_bucket_sort_key)
        ],
        "policy_digest": asset_summary.policy_digest,
        "risk_presence": asset_summary.risk_presence,
        "source_content_digests": list(asset_summary.source_content_digests),
        "source_record_ids": list(asset_summary.source_record_ids),
        "summary_id": asset_summary.summary_id,
    }


def _serialize_assessment_summary(summary: AssessmentRiskSummary) -> dict[str, Any]:
    return {
        "accepted_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.accepted_maxima, key=_bucket_sort_key)
        ],
        "as_of": _normalize_dt(summary.as_of),
        "assessment_id": summary.assessment_id,
        "asset_summaries": [
            _serialize_asset_summary(a)
            for a in sorted(summary.asset_summaries, key=lambda a: (a.asset_id, a.summary_id))
        ],
        "blocked_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.blocked_maxima, key=_bucket_sort_key)
        ],
        "calculation_version": summary.calculation_version,
        "coverage_counts": _to_json_safe(summary.coverage_counts),
        "maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.maxima, key=_bucket_sort_key)
        ],
        "policy_digest": summary.policy_digest,
        "potential_incomplete_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.potential_incomplete_maxima, key=_bucket_sort_key)
        ],
        "potential_unverified_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.potential_unverified_maxima, key=_bucket_sort_key)
        ],
        "rejected_counts": _to_json_safe(summary.rejected_counts),
        "rejected_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.rejected_maxima, key=_bucket_sort_key)
        ],
        "scenario_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.scenario_maxima, key=_bucket_sort_key)
        ],
        "source_content_digests": list(summary.source_content_digests),
        "source_record_ids": list(summary.source_record_ids),
        "structural_maxima": [
            _serialize_max_bucket(b)
            for b in sorted(summary.structural_maxima, key=_bucket_sort_key)
        ],
        "summary_id": summary.summary_id,
    }


def _serialize_risk_dimension(dim: RiskDimension) -> dict[str, Any]:
    return {
        "explanation": dim.explanation,
        "max_value": _normalize_float(dim.max_value),
        "min_value": _normalize_float(dim.min_value),
        "name": dim.name,
        "provenance_category": dim.provenance_category.value,
        "source_content_digests": list(dim.source_content_digests),
        "source_record_ids": list(dim.source_record_ids),
        "status": dim.status.value,
        "uncertainty_flags": list(dim.uncertainty_flags),
    }


def _serialize_risk_score(score: RiskScore) -> dict[str, Any]:
    return {
        "accepted_eligible": score.accepted_eligible,
        "accepted_ineligibility_reason": score.accepted_ineligibility_reason,
        "accepted_route_ids": list(score.accepted_route_ids),
        "as_of": _normalize_dt(score.as_of),
        "assessment_id": score.assessment_id,
        "attributed_asset_ids": list(score.attributed_asset_ids),
        "business_risk_band": score.business_risk_band.value,
        "business_score_max": _normalize_float(score.business_score_max),
        "business_score_min": _normalize_float(score.business_score_min),
        "business_score_status": score.business_score_status.value,
        "calculation_version": score.calculation_version,
        "component_score_ids": list(score.component_score_ids),
        "component_score_views": [list(item) for item in sorted(score.component_score_views)],
        "component_view_fallbacks": [list(item) for item in sorted(score.component_view_fallbacks)],
        "confidence": (
            score.confidence.value
            if isinstance(score.confidence, Enum)
            else score.confidence
        ),
        "context_asset_id": score.context_asset_id,
        "contribution_views": sorted(v.value for v in score.contribution_views),
        "dimensions": [
            _serialize_risk_dimension(d)
            for d in sorted(score.dimensions, key=lambda d: d.name)
        ],
        "endpoint_role": score.endpoint_role,
        "explanation": score.explanation,
        "has_mixed_verification": score.has_mixed_verification,
        "invalid_support_record_ids": list(score.invalid_support_record_ids),
        "numeric_result_kind": score.numeric_result_kind,
        "original_endpoint_asset_id": score.original_endpoint_asset_id,
        "path_level_eligibility_reason": score.path_level_eligibility_reason,
        "policy_digest": score.policy_digest,
        "projection_granularity": score.projection_granularity,
        "rejected_route_ids": list(score.rejected_route_ids),
        "rejected_support_record_ids": list(score.rejected_support_record_ids),
        "route_finding_ids": list(score.route_finding_ids),
        "route_transition_ids": list(score.route_transition_ids),
        "score_id": score.score_id,
        "score_view": score.score_view.value,
        "source_content_digests": list(score.source_content_digests),
        "source_record_ids": list(score.source_record_ids),
        "subject_id": score.subject_id,
        "subject_type": score.subject_type,
        "supporting_evidence_state": score.supporting_evidence_state,
        "technical_risk_band": score.technical_risk_band.value,
        "technical_score_max": _normalize_float(score.technical_score_max),
        "technical_score_min": _normalize_float(score.technical_score_min),
        "technical_score_status": score.technical_score_status.value,
        "uncertainty_flags": list(score.uncertainty_flags),
        "unverified_support_record_ids": list(score.unverified_support_record_ids),
        "valid_supporting_evidence_ids": list(score.valid_supporting_evidence_ids),
        "valid_supporting_observation_ids": list(score.valid_supporting_observation_ids),
        "verification_status": (
            score.verification_status.value
            if isinstance(score.verification_status, Enum)
            else score.verification_status
        ),
        "verified_support_record_ids": list(score.verified_support_record_ids),
    }


def _serialize_path_group(group: LogicalPathRiskGroup | None) -> dict[str, Any] | None:
    if group is None:
        return None
    return {
        "all_scores": [_serialize_risk_score(s) for s in group.all_scores],
        "assessment_id": group.assessment_id,
        "dominant_score": _serialize_risk_score(group.dominant_score),
        "dominant_view": group.dominant_view.value,
        "has_positive_numeric_risk": group.has_positive_numeric_risk,
        "path_id": group.path_id,
    }


def _serialize_path_outcome(outcome: PathMitigationOutcome) -> dict[str, Any]:
    return {
        "assessment_id": outcome.assessment_id,
        "baseline_group": _serialize_path_group(outcome.baseline_group),
        "business_max_delta": _normalize_float(outcome.business_max_delta),
        "mitigated_group": _serialize_path_group(outcome.mitigated_group),
        "path_id": outcome.path_id,
        "status": outcome.status.value,
        "technical_max_delta": _normalize_float(outcome.technical_max_delta),
    }


def _serialize_target_outcome(outcome: TargetMitigationOutcome) -> dict[str, Any]:
    return {
        "baseline_reachable": outcome.baseline_reachable,
        "blocked_path_ids": list(outcome.blocked_path_ids),
        "eliminated_baseline_path_ids": list(outcome.eliminated_baseline_path_ids),
        "enumeration_complete": outcome.enumeration_complete,
        "mitigated_status": outcome.mitigated_status.value,
        "newly_discovered_path_ids": list(outcome.newly_discovered_path_ids),
        "surviving_baseline_path_ids": list(outcome.surviving_baseline_path_ids),
        "target_asset_id": outcome.target_asset_id,
        "target_node_id": outcome.target_node_id,
    }


def _serialize_delta_summary(deltas: MitigationDeltaSummary) -> dict[str, Any]:
    return {
        "accepted_business_baseline": _normalize_float(deltas.accepted_business_baseline),
        "accepted_business_delta": _normalize_float(deltas.accepted_business_delta),
        "accepted_business_mitigated": _normalize_float(deltas.accepted_business_mitigated),
        "accepted_business_reduction": _normalize_float(deltas.accepted_business_reduction),
        "accepted_technical_baseline": _normalize_float(deltas.accepted_technical_baseline),
        "accepted_technical_delta": _normalize_float(deltas.accepted_technical_delta),
        "accepted_technical_mitigated": _normalize_float(deltas.accepted_technical_mitigated),
        "accepted_technical_reduction": _normalize_float(deltas.accepted_technical_reduction),
        "assessment_id": deltas.assessment_id,
        "baseline_business_peak": _normalize_float(deltas.baseline_business_peak),
        "baseline_enumeration_complete": deltas.baseline_enumeration_complete,
        "baseline_has_incomplete_positive_risk": deltas.baseline_has_incomplete_positive_risk,
        "baseline_technical_peak": _normalize_float(deltas.baseline_technical_peak),
        "business_incomplete": deltas.business_incomplete,
        "business_peak_reduction": _normalize_float(deltas.business_peak_reduction),
        "business_views_compatible": deltas.business_views_compatible,
        "compared_business_view": (
            deltas.compared_business_view.value if deltas.compared_business_view is not None else None
        ),
        "compared_technical_view": (
            deltas.compared_technical_view.value if deltas.compared_technical_view is not None else None
        ),
        "comparison_id": deltas.comparison_id,
        "mitigated_business_peak": _normalize_float(deltas.mitigated_business_peak),
        "mitigated_enumeration_complete": deltas.mitigated_enumeration_complete,
        "mitigated_has_incomplete_positive_risk": deltas.mitigated_has_incomplete_positive_risk,
        "mitigated_technical_peak": _normalize_float(deltas.mitigated_technical_peak),
        "newly_discovered_path_count": deltas.newly_discovered_path_count,
        "paths_eliminated_or_blocked": deltas.paths_eliminated_or_blocked,
        "potential_unverified_business_baseline": _normalize_float(
            deltas.potential_unverified_business_baseline
        ),
        "potential_unverified_business_delta": _normalize_float(
            deltas.potential_unverified_business_delta
        ),
        "potential_unverified_business_mitigated": _normalize_float(
            deltas.potential_unverified_business_mitigated
        ),
        "potential_unverified_business_reduction": _normalize_float(
            deltas.potential_unverified_business_reduction
        ),
        "potential_unverified_technical_baseline": _normalize_float(
            deltas.potential_unverified_technical_baseline
        ),
        "potential_unverified_technical_delta": _normalize_float(
            deltas.potential_unverified_technical_delta
        ),
        "potential_unverified_technical_mitigated": _normalize_float(
            deltas.potential_unverified_technical_mitigated
        ),
        "potential_unverified_technical_reduction": _normalize_float(
            deltas.potential_unverified_technical_reduction
        ),
        "raw_business_delta": _normalize_float(deltas.raw_business_delta),
        "raw_technical_delta": _normalize_float(deltas.raw_technical_delta),
        "residual_positive_risk_path_count": deltas.residual_positive_risk_path_count,
        "technical_incomplete": deltas.technical_incomplete,
        "technical_peak_reduction": _normalize_float(deltas.technical_peak_reduction),
        "technical_views_compatible": deltas.technical_views_compatible,
        "verification_status": deltas.verification_status.value,
    }


def _serialize_comparison(
    comparison: DomainMitigationComparison,
    deltas: MitigationDeltaSummary,
) -> dict[str, Any]:
    return {
        "assessment_id": comparison.assessment_id,
        "baseline_enumeration_complete": comparison.baseline_enumeration_complete,
        "baseline_path_outcomes": [
            _serialize_path_outcome(o) for o in comparison.baseline_path_outcomes
        ],
        "baseline_summary": _serialize_assessment_summary(comparison.baseline_summary),
        "blocked_path_ids": list(comparison.blocked_path_ids),
        "comparison_id": comparison.comparison_id,
        "delta_summary": _serialize_delta_summary(deltas),
        "eliminated_path_ids": list(comparison.eliminated_path_ids),
        "mitigated_enumeration_complete": comparison.mitigated_enumeration_complete,
        "mitigated_summary": _serialize_assessment_summary(comparison.mitigated_summary),
        "newly_discovered_path_outcomes": [
            _serialize_path_outcome(o) for o in comparison.newly_discovered_path_outcomes
        ],
        "residual_positive_risk_path_ids": list(comparison.residual_positive_risk_path_ids),
        "scenario": _serialize_scenario(comparison.scenario),
        "simulation_disclaimer": comparison.simulation_disclaimer,
        "target_outcomes": [
            _serialize_target_outcome(t) for t in comparison.target_outcomes
        ],
        "verification_status": comparison.verification_status.value,
        "warnings": list(comparison.warnings),
    }


def _serialize_recommendation(rec: RemediationRecommendation) -> dict[str, Any]:
    rec_deltas = summarize_mitigation_comparison(rec.comparison)
    return {
        "action": _serialize_action(rec.action),
        "action_id": rec.action.action_id,
        "business_peak_reduction": _normalize_float(rec.business_peak_reduction),
        "comparison": _serialize_comparison(rec.comparison, rec_deltas),
        "comparison_id": rec.comparison.comparison_id,
        "delta_summary": _serialize_delta_summary(rec_deltas),
        "paths_eliminated_or_blocked": rec.paths_eliminated_or_blocked,
        "rank": rec.rank,
        "recommendation_id": rec.recommendation_id,
        "simulation_disclaimer": rec.simulation_disclaimer,
        "technical_peak_reduction": _normalize_float(rec.technical_peak_reduction),
        "verification_status": rec.verification_status.value,
    }


def _validate_and_resolve_inputs(
    comparison: DomainMitigationComparison | None,
    recommendations: Sequence[RemediationRecommendation],
    delta_summary: MitigationDeltaSummary | None,
    title: str,
) -> tuple[
    str,
    DomainMitigationComparison | None,
    MitigationDeltaSummary | None,
    tuple[RemediationRecommendation, ...],
    str,
]:
    clean_title = _require_non_empty_str(title, "title")

    if comparison is not None and not isinstance(comparison, DomainMitigationComparison):
        raise TypeError(
            f"comparison must be DomainMitigationComparison or None, got {type(comparison).__name__}"
        )

    if isinstance(recommendations, (str, bytes)) or not isinstance(recommendations, Sequence):
        raise TypeError("recommendations must be a sequence of RemediationRecommendation instances")

    recs_tuple = tuple(recommendations)
    for rec in recs_tuple:
        if not isinstance(rec, RemediationRecommendation):
            raise TypeError(
                f"recommendations items must be RemediationRecommendation, got {type(rec).__name__}"
            )
        if rec.verification_status != VerificationStatus.UNVERIFIED:
            raise InvalidMitigationScenarioError(
                "Reported recommendation must retain VerificationStatus.UNVERIFIED",
                assessment_id=rec.comparison.assessment_id,
            )

    if comparison is None and not recs_tuple:
        raise InvalidMitigationScenarioError(
            "At least one of comparison or non-empty recommendations is required for reporting"
        )

    asm_id = (
        comparison.assessment_id
        if comparison is not None
        else recs_tuple[0].comparison.assessment_id
    )

    if comparison is not None and comparison.verification_status != VerificationStatus.UNVERIFIED:
        raise InvalidMitigationScenarioError(
            "Reported comparison must retain VerificationStatus.UNVERIFIED",
            assessment_id=asm_id,
        )

    for rec in recs_tuple:
        if rec.comparison.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                f"Recommendation '{rec.recommendation_id}' assessment_id mismatch",
                assessment_id=asm_id,
                diagnostic_ids=(rec.recommendation_id or "",),
            )

    if delta_summary is not None:
        if not isinstance(delta_summary, MitigationDeltaSummary):
            raise TypeError(
                f"delta_summary must be MitigationDeltaSummary or None, got {type(delta_summary).__name__}"
            )
        if delta_summary.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                "delta_summary assessment_id does not match report assessment_id",
                assessment_id=asm_id,
            )
        if (
            comparison is not None
            and delta_summary.comparison_id
            and comparison.comparison_id
            and delta_summary.comparison_id != comparison.comparison_id
        ):
            raise InvalidMitigationScenarioError(
                "delta_summary comparison_id does not match comparison.comparison_id",
                assessment_id=asm_id,
            )

    resolved_deltas: MitigationDeltaSummary | None
    if delta_summary is not None:
        resolved_deltas = delta_summary
    elif comparison is not None:
        resolved_deltas = summarize_mitigation_comparison(comparison)
    else:
        resolved_deltas = None

    ordered_recs = tuple(sorted(recs_tuple, key=lambda r: (r.rank, r.recommendation_id or "")))
    return asm_id, comparison, resolved_deltas, ordered_recs, clean_title


def _collect_report_warnings(
    resolved_comp: DomainMitigationComparison | None,
    ordered_recs: tuple[RemediationRecommendation, ...],
) -> list[str]:
    warnings_list: list[str] = []
    if resolved_comp is not None:
        warnings_list.extend(resolved_comp.warnings)
    elif ordered_recs:
        seen_w: set[str] = set()
        for rec in ordered_recs:
            for w in rec.comparison.warnings:
                if w not in seen_w:
                    seen_w.add(w)
                    warnings_list.append(w)
    return warnings_list


def _compute_report_id(
    *,
    asm_id: str,
    resolved_comp: DomainMitigationComparison | None,
    ordered_recs: tuple[RemediationRecommendation, ...],
    resolved_deltas: MitigationDeltaSummary | None,
    clean_title: str,
) -> str:
    id_seed = {
        "assessment_id": asm_id,
        "comparison_id": resolved_comp.comparison_id if resolved_comp is not None else None,
        "delta_summary": (
            _serialize_delta_summary(resolved_deltas) if resolved_deltas is not None else None
        ),
        "recommendation_ids": [r.recommendation_id for r in ordered_recs],
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "title": clean_title,
    }
    return stable_id(id_seed, prefix="m14-report")


def _build_report_payload(
    comparison: DomainMitigationComparison | None,
    recommendations: Sequence[RemediationRecommendation],
    *,
    delta_summary: MitigationDeltaSummary | None = None,
    title: str = "M14 Defensive Mitigation Simulation Report",
) -> dict[str, Any]:
    asm_id, resolved_comp, resolved_deltas, ordered_recs, clean_title = _validate_and_resolve_inputs(
        comparison,
        recommendations,
        delta_summary,
        title,
    )

    comp_dict = (
        _serialize_comparison(resolved_comp, resolved_deltas)
        if resolved_comp is not None and resolved_deltas is not None
        else None
    )
    recs_list = [_serialize_recommendation(rec) for rec in ordered_recs]
    warnings_list = _collect_report_warnings(resolved_comp, ordered_recs)
    report_id = _compute_report_id(
        asm_id=asm_id,
        resolved_comp=resolved_comp,
        ordered_recs=ordered_recs,
        resolved_deltas=resolved_deltas,
        clean_title=clean_title,
    )

    return {
        "assessment_id": asm_id,
        "comparison": comp_dict,
        "comparison_id": resolved_comp.comparison_id if resolved_comp is not None else None,
        "delta_summary": (
            _serialize_delta_summary(resolved_deltas) if resolved_deltas is not None else None
        ),
        "enumeration_completeness": {
            "baseline_enumeration_complete": (
                resolved_comp.baseline_enumeration_complete if resolved_comp is not None else None
            ),
            "mitigated_enumeration_complete": (
                resolved_comp.mitigated_enumeration_complete if resolved_comp is not None else None
            ),
        },
        "recommendation_ids": [r.recommendation_id for r in ordered_recs],
        "recommendations": recs_list,
        "report_id": report_id,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "simulation_disclaimer": (
            resolved_comp.simulation_disclaimer
            if resolved_comp is not None
            else SIMULATION_DISCLAIMER
        ),
        "simulation_notice": "No real system configuration was changed or verified.",
        "title": clean_title,
        "verification_status": VerificationStatus.UNVERIFIED.value,
        "warnings": warnings_list,
    }


def render_mitigation_json_report(
    comparison: DomainMitigationComparison | None = None,
    recommendations: Sequence[RemediationRecommendation] = (),
    *,
    delta_summary: MitigationDeltaSummary | None = None,
    title: str = "M14 Defensive Mitigation Simulation Report",
    indent: int | None = 2,
) -> str:
    """Render deterministic canonical JSON report from M14 comparison/recommendations.

    Read-only: never mutates input models or invents/zeros unavailable values.
    """
    if indent is not None and (isinstance(indent, bool) or not isinstance(indent, int) or indent < 0):
        raise ValueError("indent must be a non-negative integer or None")
    payload = _build_report_payload(
        comparison,
        recommendations,
        delta_summary=delta_summary,
        title=title,
    )
    separators = (",", ":") if indent is None else (",", ": ")
    return json.dumps(payload, sort_keys=True, indent=indent, separators=separators, ensure_ascii=True) + "\n"


def _fmt_num(val: float | None) -> str:
    if val is None:
        return "UNAVAILABLE"
    norm = _normalize_float(val)
    assert norm is not None
    return f"{norm:.4g}" if abs(norm - round(norm, 2)) > 1e-9 else f"{norm:.2f}"


def _fmt_bucket_line(bucket: ScoredMaxSummary) -> str:
    min_str = _fmt_num(bucket.minimum)
    max_str = _fmt_num(bucket.maximum)
    bounds = f"{min_str}..{max_str}" if bucket.minimum is not None or bucket.maximum is not None else "UNAVAILABLE"
    excl_str = f" | excluded={len(bucket.excluded_score_ids)}" if bucket.excluded_score_ids else ""
    return f"    - {bucket.view.value}.{bucket.dimension}: {bounds} ({bucket.score_status.value}{excl_str})"


def _append_summary_section(lines: list[str], summary: AssessmentRiskSummary | None) -> None:
    if summary is None:
        lines.append("  UNAVAILABLE (no comparison supplied)")
        return
    lines.append(f"  Summary ID          : {summary.summary_id}")
    lines.append(f"  Calculation Version : {summary.calculation_version or 'UNAVAILABLE'}")
    lines.append(f"  As Of               : {_normalize_dt(summary.as_of) or 'UNAVAILABLE'}")
    buckets = [
        *sorted(summary.accepted_maxima, key=_bucket_sort_key),
        *sorted(summary.potential_unverified_maxima, key=_bucket_sort_key),
        *sorted(summary.potential_incomplete_maxima, key=_bucket_sort_key),
        *sorted(summary.scenario_maxima, key=_bucket_sort_key),
        *sorted(summary.structural_maxima, key=_bucket_sort_key),
        *sorted(summary.blocked_maxima, key=_bucket_sort_key),
        *sorted(summary.rejected_maxima, key=_bucket_sort_key),
    ]
    if not buckets:
        lines.append("  Lifecycle Maxima    : (none recorded)")
    else:
        lines.append("  Lifecycle Maxima    :")
        for b in buckets:
            lines.append(_fmt_bucket_line(b))


def _fmt_group_scores(group: LogicalPathRiskGroup | None) -> str:
    if group is None:
        return "ABSENT"
    s = group.dominant_score
    t_str = (
        f"{_fmt_num(s.technical_score_min)}..{_fmt_num(s.technical_score_max)}"
        if s.technical_score_max is not None
        else f"UNAVAILABLE ({s.technical_score_status.value})"
    )
    b_str = (
        f"{_fmt_num(s.business_score_min)}..{_fmt_num(s.business_score_max)}"
        if s.business_score_max is not None
        else f"UNAVAILABLE ({s.business_score_status.value})"
    )
    return f"view={group.dominant_view.value}, tech={t_str}, bus={b_str}, positive_risk={group.has_positive_numeric_risk}"


def _section_header(num: int, heading: str) -> str:
    return f"\n{_SUBSEP}\n{num}. {heading}\n{_SUBSEP}"


def render_mitigation_text_report(
    comparison: DomainMitigationComparison | None = None,
    recommendations: Sequence[RemediationRecommendation] = (),
    *,
    delta_summary: MitigationDeltaSummary | None = None,
    title: str = "M14 Defensive Mitigation Simulation Report",
) -> str:
    """Render deterministic human-readable plain-text report with 11 structured sections."""
    asm_id, resolved_comp, resolved_deltas, ordered_recs, clean_title = _validate_and_resolve_inputs(
        comparison,
        recommendations,
        delta_summary,
        title,
    )
    report_id = _compute_report_id(
        asm_id=asm_id,
        resolved_comp=resolved_comp,
        ordered_recs=ordered_recs,
        resolved_deltas=resolved_deltas,
        clean_title=clean_title,
    )
    disclaimer = (
        resolved_comp.simulation_disclaimer
        if resolved_comp is not None
        else SIMULATION_DISCLAIMER
    )

    lines: list[str] = [_SEP, clean_title, _SEP]

    # 1. Report identification
    lines.append(_section_header(1, "Report Identification"))
    lines.append(f"  Report ID             : {report_id}")
    lines.append(f"  Schema Version        : {REPORT_SCHEMA_VERSION}")
    lines.append(f"  Assessment ID         : {asm_id}")
    lines.append(
        f"  Comparison ID         : {resolved_comp.comparison_id if resolved_comp is not None else 'UNAVAILABLE (not provided)'}"
    )
    lines.append(f"  Recommendation Count  : {len(ordered_recs)}")

    # 2. Verification status and simulation disclaimer
    lines.append(_section_header(2, "Verification Status and Simulation Disclaimer"))
    lines.append(f"  Verification Status   : {VerificationStatus.UNVERIFIED.value}")
    lines.append(f"  Simulation Disclaimer : {disclaimer}")
    lines.append("  Verification Notice   : No real system configuration was changed or verified.")

    # 3. Scenario and applied hypothetical actions
    lines.append(_section_header(3, "Scenario and Applied Hypothetical Actions"))
    if resolved_comp is None:
        lines.append("  No primary scenario comparison provided (recommendations-only view).")
    else:
        sc = resolved_comp.scenario
        lines.append(f"  Scenario ID           : {sc.scenario_id}")
        lines.append(f"  Scenario Name         : {sc.name}")
        lines.append(f"  Created At (UTC)      : {_normalize_dt(sc.created_at)}")
        lines.append(f"  Hypothetical Actions  : {len(sc.actions)} (simulated, NOT applied)")
        for idx, act in enumerate(sc.actions, start=1):
            lines.append(f"    [{idx}] {act.action_type.value} | {act.label} (id={act.action_id})")
            if act.target_asset_ids:
                lines.append(f"        target_asset_ids      : {', '.join(act.target_asset_ids)}")
            if act.target_service_ids:
                lines.append(f"        target_service_ids    : {', '.join(act.target_service_ids)}")
            if act.target_finding_ids:
                lines.append(f"        target_finding_ids    : {', '.join(act.target_finding_ids)}")
            if act.target_transition_ids:
                lines.append(f"        target_transition_ids : {', '.join(act.target_transition_ids)}")
            if act.condition_overrides:
                ov = ", ".join(f"{k}={act.condition_overrides[k]}" for k in sorted(act.condition_overrides))
                lines.append(f"        condition_overrides   : {ov}")
            lines.append(f"        rationale             : {act.rationale}")

    # 4. Baseline risk summary
    lines.append(_section_header(4, "Baseline Risk Summary"))
    _append_summary_section(lines, resolved_comp.baseline_summary if resolved_comp is not None else None)

    # 5. Mitigated risk summary
    lines.append(_section_header(5, "Mitigated Risk Summary"))
    _append_summary_section(lines, resolved_comp.mitigated_summary if resolved_comp is not None else None)

    # 6. Risk comparison
    lines.append(_section_header(6, "Risk Comparison"))
    if resolved_deltas is None:
        lines.append("  UNAVAILABLE (no primary comparison supplied)")
    else:
        ds = resolved_deltas
        lines.append(f"  Technical Views Compatible     : {ds.technical_views_compatible}")
        lines.append(
            f"  Compared Technical View        : {ds.compared_technical_view.value if ds.compared_technical_view is not None else 'NONE / MULTI-VIEW'}"
        )
        lines.append(f"  Scalar Technical Peak Reduction: {_fmt_num(ds.technical_peak_reduction)}")
        lines.append(
            f"    - ACCEPTED Technical         : base={_fmt_num(ds.accepted_technical_baseline)}, mit={_fmt_num(ds.accepted_technical_mitigated)}, delta={_fmt_num(ds.accepted_technical_delta)}, reduction={_fmt_num(ds.accepted_technical_reduction)}"
        )
        lines.append(
            f"    - POTENTIAL_UNVERIFIED Tech  : base={_fmt_num(ds.potential_unverified_technical_baseline)}, mit={_fmt_num(ds.potential_unverified_technical_mitigated)}, delta={_fmt_num(ds.potential_unverified_technical_delta)}, reduction={_fmt_num(ds.potential_unverified_technical_reduction)}"
        )
        lines.append(f"  Technical Incomplete           : {ds.technical_incomplete}")
        lines.append(f"  Business Views Compatible      : {ds.business_views_compatible}")
        lines.append(
            f"  Compared Business View         : {ds.compared_business_view.value if ds.compared_business_view is not None else 'NONE / MULTI-VIEW'}"
        )
        lines.append(f"  Scalar Business Peak Reduction : {_fmt_num(ds.business_peak_reduction)}")
        lines.append(
            f"    - ACCEPTED Business          : base={_fmt_num(ds.accepted_business_baseline)}, mit={_fmt_num(ds.accepted_business_mitigated)}, delta={_fmt_num(ds.accepted_business_delta)}, reduction={_fmt_num(ds.accepted_business_reduction)}"
        )
        lines.append(
            f"    - POTENTIAL_UNVERIFIED Bus   : base={_fmt_num(ds.potential_unverified_business_baseline)}, mit={_fmt_num(ds.potential_unverified_business_mitigated)}, delta={_fmt_num(ds.potential_unverified_business_delta)}, reduction={_fmt_num(ds.potential_unverified_business_reduction)}"
        )
        lines.append(f"  Business Incomplete            : {ds.business_incomplete}")
        lines.append(f"  Paths Eliminated or Blocked    : {ds.paths_eliminated_or_blocked}")
        lines.append(f"  Newly Discovered Paths         : {ds.newly_discovered_path_count}")
        lines.append(f"  Residual Positive-Risk Paths   : {ds.residual_positive_risk_path_count}")
        if ds.technical_incomplete or ds.business_incomplete:
            lines.append(
                "  NOTE: Risk comparison is INCOMPLETE; unresolved/missing scores prevent claiming confirmed full mitigation."
            )

    # 7. Baseline path outcomes
    lines.append(_section_header(7, "Baseline Path Outcomes"))
    if resolved_comp is None:
        lines.append("  UNAVAILABLE (no primary comparison supplied)")
    elif not resolved_comp.baseline_path_outcomes:
        lines.append("  (none)")
    else:
        for out in resolved_comp.baseline_path_outcomes:
            lines.append(f"  - Path {out.path_id}: status={out.status.value}")
            lines.append(f"      baseline : {_fmt_group_scores(out.baseline_group)}")
            lines.append(f"      mitigated: {_fmt_group_scores(out.mitigated_group)}")

    # 8. Newly discovered paths
    lines.append(_section_header(8, "Newly Discovered Paths"))
    if resolved_comp is None:
        lines.append("  UNAVAILABLE (no primary comparison supplied)")
    elif not resolved_comp.newly_discovered_path_outcomes:
        lines.append("  (none)")
    else:
        for out in resolved_comp.newly_discovered_path_outcomes:
            lines.append(f"  - Path {out.path_id}: status={out.status.value} (separate from baseline identities)")
            lines.append(f"      mitigated: {_fmt_group_scores(out.mitigated_group)}")

    # 9. Protected-target reachability
    lines.append(_section_header(9, "Protected-Target Reachability"))
    if resolved_comp is None:
        lines.append("  UNAVAILABLE (no primary comparison supplied)")
    elif not resolved_comp.target_outcomes:
        lines.append("  (none)")
    else:
        for tgt in resolved_comp.target_outcomes:
            suffix = ""
            if tgt.mitigated_status == TargetReachabilityStatus.REACHABILITY_UNKNOWN:
                suffix = " [UNKNOWN: cannot confirm unreachable]"
            lines.append(
                f"  - Target {tgt.target_node_id} (asset={tgt.target_asset_id}): "
                f"baseline_reachable={tgt.baseline_reachable}, "
                f"mitigated_status={tgt.mitigated_status.value}{suffix}, "
                f"enumeration_complete={tgt.enumeration_complete}"
            )
            lines.append(
                f"      surviving={len(tgt.surviving_baseline_path_ids)}, "
                f"newly_discovered={len(tgt.newly_discovered_path_ids)}, "
                f"blocked={len(tgt.blocked_path_ids)}, "
                f"eliminated={len(tgt.eliminated_baseline_path_ids)}"
            )

    # 10. Remediation recommendations and ranking
    lines.append(_section_header(10, "Remediation Recommendations and Ranking"))
    if not ordered_recs:
        lines.append("  (none)")
    else:
        for rec in ordered_recs:
            r_deltas = summarize_mitigation_comparison(rec.comparison)
            lines.append(
                f"  Rank {rec.rank}: [{rec.action.action_type.value}] {rec.action.label} "
                f"(recommendation_id={rec.recommendation_id}, action_id={rec.action.action_id})"
            )
            lines.append(
                f"      technical_peak_reduction={_fmt_num(rec.technical_peak_reduction)}, "
                f"business_peak_reduction={_fmt_num(rec.business_peak_reduction)}, "
                f"paths_eliminated_or_blocked={rec.paths_eliminated_or_blocked}, "
                f"verification_status={rec.verification_status.value}"
            )
            lines.append(
                f"      incomplete_flags=(technical={r_deltas.technical_incomplete}, business={r_deltas.business_incomplete}), "
                f"enumeration_complete=(base={rec.comparison.baseline_enumeration_complete}, mit={rec.comparison.mitigated_enumeration_complete})"
            )

    # 11. Warnings, uncertainty, and enumeration completeness
    lines.append(_section_header(11, "Warnings, Uncertainty, and Enumeration Completeness"))
    if resolved_comp is not None:
        lines.append(f"  Baseline Enumeration Complete  : {resolved_comp.baseline_enumeration_complete}")
        lines.append(f"  Mitigated Enumeration Complete : {resolved_comp.mitigated_enumeration_complete}")
        if not resolved_comp.baseline_enumeration_complete or not resolved_comp.mitigated_enumeration_complete:
            lines.append(
                "  WARNING: Path enumeration was truncated; mitigation effectiveness and reachability conclusions are incomplete."
            )
    else:
        lines.append("  Baseline Enumeration Complete  : UNAVAILABLE (no primary comparison supplied)")
        lines.append("  Mitigated Enumeration Complete : UNAVAILABLE (no primary comparison supplied)")
        if ordered_recs:
            lines.append("  Recommendation Completeness    :")
            for rec in ordered_recs:
                r_deltas = summarize_mitigation_comparison(rec.comparison)
                lines.append(
                    f"    - Rank {rec.rank}: enumeration_complete=(base={rec.comparison.baseline_enumeration_complete}, "
                    f"mit={rec.comparison.mitigated_enumeration_complete}), "
                    f"incomplete_flags=(technical={r_deltas.technical_incomplete}, business={r_deltas.business_incomplete})"
                )
    if resolved_deltas is not None:
        lines.append(
            f"  Baseline Incomplete Positive   : {resolved_deltas.baseline_has_incomplete_positive_risk}"
        )
        lines.append(
            f"  Mitigated Incomplete Positive  : {resolved_deltas.mitigated_has_incomplete_positive_risk}"
        )
        lines.append(f"  Overall Technical Incomplete   : {resolved_deltas.technical_incomplete}")
        lines.append(f"  Overall Business Incomplete    : {resolved_deltas.business_incomplete}")

    warnings_list = _collect_report_warnings(resolved_comp, ordered_recs)

    if warnings_list:
        lines.append("  Warnings:")
        for w in warnings_list:
            lines.append(f"    [WARNING] {w}")
    else:
        lines.append("  Warnings: (none)")

    lines.append(f"\n  Disclaimer: {disclaimer}")
    lines.append(_SEP)
    return "\n".join(lines) + "\n"


__all__ = [
    "REPORT_SCHEMA_VERSION",
    "render_mitigation_json_report",
    "render_mitigation_text_report",
]
