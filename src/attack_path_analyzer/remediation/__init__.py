"""Milestone 14 Stage 1: Defensive Mitigation Models, Errors, and Logical-Path Grouping."""

from __future__ import annotations

from .errors import (
    CrossAssessmentMitigationError,
    DuplicateActionError,
    DuplicatePathGroupError,
    InvalidMitigationScenarioError,
    InvalidMitigationTargetError,
    MitigationConflictError,
    MitigationError,
    UnsupportedMitigationScoreError,
)
from .comparator import (
    MitigationDeltaSummary,
    extract_summary_positive_peak,
    extract_summary_view_peak,
    summarize_mitigation_comparison,
)
from .grouping import group_path_scores_by_logical_path
from .recommender import (
    generate_candidate_mitigations,
    recommend_remediations,
)
from .reporting import (
    REPORT_SCHEMA_VERSION,
    render_mitigation_json_report,
    render_mitigation_text_report,
)
from .simulator import (
    mitigated_selector,
    simulate_domain_mitigation,
    validate_mitigation_scenario,
)
from .models import (
    DomainMitigationComparison,
    DomainMitigationScenario,
    LogicalPathRiskGroup,
    MitigationAction,
    MitigationActionType,
    PathMitigationOutcome,
    PathMitigationStatus,
    REVISION7_VIEW_PRECEDENCE,
    RemediationRecommendation,
    SIMULATION_DISCLAIMER,
    TargetMitigationOutcome,
    TargetReachabilityStatus,
    is_positive_numeric_risk,
    select_dominant_path_score,
)

__all__ = [
    "CrossAssessmentMitigationError",
    "DomainMitigationComparison",
    "DomainMitigationScenario",
    "DuplicateActionError",
    "DuplicatePathGroupError",
    "InvalidMitigationScenarioError",
    "InvalidMitigationTargetError",
    "LogicalPathRiskGroup",
    "MitigationAction",
    "MitigationActionType",
    "MitigationConflictError",
    "MitigationDeltaSummary",
    "MitigationError",
    "PathMitigationOutcome",
    "PathMitigationStatus",
    "REPORT_SCHEMA_VERSION",
    "REVISION7_VIEW_PRECEDENCE",
    "RemediationRecommendation",
    "SIMULATION_DISCLAIMER",
    "TargetMitigationOutcome",
    "TargetReachabilityStatus",
    "UnsupportedMitigationScoreError",
    "extract_summary_positive_peak",
    "extract_summary_view_peak",
    "generate_candidate_mitigations",
    "group_path_scores_by_logical_path",
    "is_positive_numeric_risk",
    "mitigated_selector",
    "recommend_remediations",
    "render_mitigation_json_report",
    "render_mitigation_text_report",
    "select_dominant_path_score",
    "simulate_domain_mitigation",
    "summarize_mitigation_comparison",
    "validate_mitigation_scenario",
]
