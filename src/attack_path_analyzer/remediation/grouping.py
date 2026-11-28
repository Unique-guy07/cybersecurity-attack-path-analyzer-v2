"""Logical-path RiskScore grouping enforcing M13 Revision 7 non-double-counting."""

from __future__ import annotations

from collections.abc import Iterable

from ..risk_scoring.models import RiskScore, RiskView, VIEW_ORDER
from .errors import (
    CrossAssessmentMitigationError,
    DuplicatePathGroupError,
    UnsupportedMitigationScoreError,
)
from .models import (
    LogicalPathRiskGroup,
    _require_uuid4,
    is_positive_numeric_risk,
    select_dominant_path_score,
)


def group_path_scores_by_logical_path(
    path_scores: Iterable[RiskScore],
    *,
    assessment_id: str,
) -> dict[tuple[str, str], LogicalPathRiskGroup]:
    """Group path-level M13 RiskScore records by (assessment_id, path_id).

    Prevents cross-view double counting by collapsing all RiskScore records for the
    same logical path into one LogicalPathRiskGroup while retaining all original
    scores for auditability.

    Raises:
        TypeError: If path_scores is a string/bytes or contains non-RiskScore items.
        InvalidMitigationScenarioError: If assessment_id or a score's path_id is invalid.
        CrossAssessmentMitigationError: If a score belongs to a different assessment.
        UnsupportedMitigationScoreError: If a score is not a valid path score.
        DuplicatePathGroupError: If duplicate score_view records exist for one logical path.
    """
    asm_id = _require_uuid4(assessment_id, "assessment_id")
    if isinstance(path_scores, (str, bytes)):
        raise TypeError("path_scores must be an iterable of RiskScore instances, not str/bytes")

    buckets: dict[tuple[str, str], dict[RiskView, RiskScore]] = {}
    for score in path_scores:
        if not isinstance(score, RiskScore):
            raise TypeError(f"path_scores items must be RiskScore instances, got {type(score).__name__}")
        if score.subject_type != "path":
            raise UnsupportedMitigationScoreError(
                f"group_path_scores_by_logical_path requires subject_type 'path', got {score.subject_type!r}",
                assessment_id=asm_id,
                diagnostic_ids=(score.score_id,),
            )
        if score.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                f"RiskScore '{score.score_id}' belongs to assessment '{score.assessment_id}', expected '{asm_id}'",
                assessment_id=asm_id,
                diagnostic_ids=(score.score_id,),
            )
        path_id = _require_uuid4(score.subject_id, "score.subject_id")
        if score.contribution_views and tuple(score.contribution_views) != (score.score_view,):
            raise UnsupportedMitigationScoreError(
                f"RiskScore '{score.score_id}' has inconsistent contribution_views {score.contribution_views!r}",
                assessment_id=asm_id,
                diagnostic_ids=(score.score_id,),
            )

        key = (asm_id, path_id)
        view_map = buckets.setdefault(key, {})
        if score.score_view in view_map:
            raise DuplicatePathGroupError(
                f"Duplicate path RiskScore for ({asm_id}, {path_id}, {score.score_view.value})",
                assessment_id=asm_id,
                diagnostic_ids=(path_id, score.score_id),
            )
        view_map[score.score_view] = score

    view_rank = {v: idx for idx, v in enumerate(VIEW_ORDER)}
    result: dict[tuple[str, str], LogicalPathRiskGroup] = {}
    for key in sorted(buckets.keys()):
        view_map = buckets[key]
        ordered_scores = tuple(
            sorted(view_map.values(), key=lambda s: (view_rank.get(s.score_view, 99), s.score_id))
        )
        dominant = select_dominant_path_score(ordered_scores)
        result[key] = LogicalPathRiskGroup(
            assessment_id=key[0],
            path_id=key[1],
            dominant_view=dominant.score_view,
            dominant_score=dominant,
            all_scores=ordered_scores,
            has_positive_numeric_risk=is_positive_numeric_risk(dominant),
        )

    return result


__all__ = ["group_path_scores_by_logical_path"]
