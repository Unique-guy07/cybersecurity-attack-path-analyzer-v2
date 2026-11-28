"""Milestone 14 Stage 3: Comparative delta extraction over DomainMitigationComparison."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..risk_scoring.models import (
    AssessmentRiskSummary,
    RiskScoreStatus,
    RiskView,
    ScoredMaxSummary,
)
from ..security_models import VerificationStatus
from .errors import DuplicatePathGroupError, InvalidMitigationScenarioError
from .models import DomainMitigationComparison, LogicalPathRiskGroup, PathMitigationStatus


def _find_bucket(
    maxima: tuple[ScoredMaxSummary, ...],
    dimension: Literal["technical", "business"],
) -> ScoredMaxSummary | None:
    for item in maxima:
        if item.dimension == dimension:
            return item
    return None


def extract_summary_view_peak(
    summary: AssessmentRiskSummary,
    view: RiskView,
    dimension: Literal["technical", "business"],
) -> tuple[float | None, bool]:
    """Return (peak_max, has_excluded_incomplete) for a single positive lifecycle RiskView.

    Never combines RiskView.ACCEPTED and RiskView.POTENTIAL_UNVERIFIED into a single
    maximum. Only accepts RiskView.ACCEPTED or RiskView.POTENTIAL_UNVERIFIED.
    """
    if not isinstance(summary, AssessmentRiskSummary):
        raise TypeError(
            f"summary must be AssessmentRiskSummary, got {type(summary).__name__}"
        )
    view_enum = view if isinstance(view, RiskView) else RiskView(view)
    if view_enum not in (RiskView.ACCEPTED, RiskView.POTENTIAL_UNVERIFIED):
        raise ValueError(
            f"Positive-risk summary extraction supports only ACCEPTED or POTENTIAL_UNVERIFIED, got {view_enum.value!r}"
        )
    if dimension not in ("technical", "business"):
        raise ValueError(f"dimension must be 'technical' or 'business', got {dimension!r}")

    maxima = (
        summary.accepted_maxima
        if view_enum == RiskView.ACCEPTED
        else summary.potential_unverified_maxima
    )
    bucket = _find_bucket(maxima, dimension)
    if bucket is None:
        return None, False
    return bucket.maximum, bool(bucket.excluded_score_ids)


def extract_summary_positive_peak(
    summary: AssessmentRiskSummary,
    dimension: Literal["technical", "business"],
    *,
    view: RiskView = RiskView.POTENTIAL_UNVERIFIED,
) -> tuple[float | None, bool]:
    """Backward-compatible single-view peak extractor (never merges ACCEPTED and POTENTIAL_UNVERIFIED)."""
    return extract_summary_view_peak(summary, view, dimension)


def _extract_path_only_view_peak(
    groups: list[LogicalPathRiskGroup],
    view: RiskView,
    dimension: Literal["technical", "business"],
) -> tuple[float | None, bool]:
    """Extract (peak_max, has_excluded_incomplete) strictly from path-level RiskScores.

    Uses LogicalPathRiskGroup.dominant_score only and follows M13
    _compute_maxima_for_bucket() semantics (aggregation.py:71-89), never reading
    asset-scoped transition business scores.
    """
    eligible_max: list[float] = []
    has_excluded = False

    for grp in groups:
        if grp.dominant_view != view:
            continue
        s = grp.dominant_score
        val_min = getattr(s, f"{dimension}_score_min")
        val_max = getattr(s, f"{dimension}_score_max")
        if view == RiskView.ACCEPTED:
            if s.accepted_eligible and val_min is not None and val_max is not None:
                eligible_max.append(val_max)
            else:
                has_excluded = True
        else:
            if val_min is not None and val_max is not None:
                eligible_max.append(val_max)
            else:
                has_excluded = True

    return (max(eligible_max) if eligible_max else None), has_excluded


def _is_path_dimension_unresolved(
    group: LogicalPathRiskGroup,
    dimension: Literal["technical", "business"],
) -> bool:
    """Return True when a path's dominant_score lacks resolved numeric bounds for `dimension`."""
    score = group.dominant_score
    val_min = getattr(score, f"{dimension}_score_min")
    val_max = getattr(score, f"{dimension}_score_max")
    status = getattr(score, f"{dimension}_score_status")
    if val_min is None or val_max is None or status in (
        RiskScoreStatus.INCOMPLETE,
        RiskScoreStatus.UNAVAILABLE,
    ):
        return True
    if group.dominant_view == RiskView.ACCEPTED and not score.accepted_eligible:
        return True
    return False


def _collect_unresolved_path_incompleteness(
    comparison: DomainMitigationComparison,
) -> tuple[bool, bool, bool, bool]:
    """Detect unresolved baseline/newly-discovered path evidence per dimension.

    Returns (base_tech_inc, base_bus_inc, new_tech_inc, new_bus_inc).
    Does not invalidate valid reductions in unrelated ACCEPTED/POTENTIAL_UNVERIFIED views,
    nor mark modeled SCENARIO / REJECTED paths as incomplete.
    """
    base_tech_inc = False
    base_bus_inc = False
    for out in comparison.baseline_path_outcomes:
        if out.status == PathMitigationStatus.ELIMINATED:
            continue
        if (
            out.status == PathMitigationStatus.BLOCKED
            and out.mitigated_group is not None
            and out.mitigated_group.dominant_view == RiskView.BLOCKED
        ):
            continue
        grp = out.mitigated_group or out.baseline_group
        if grp is None:
            continue
        if grp.dominant_view in (RiskView.POTENTIAL_INCOMPLETE, RiskView.STRUCTURAL):
            base_tech_inc = base_tech_inc or _is_path_dimension_unresolved(grp, "technical")
            base_bus_inc = base_bus_inc or _is_path_dimension_unresolved(grp, "business")

    new_tech_inc = False
    new_bus_inc = False
    for out in comparison.newly_discovered_path_outcomes:
        grp = out.mitigated_group
        if grp is None:
            continue
        if grp.dominant_view in (
            RiskView.POTENTIAL_INCOMPLETE,
            RiskView.STRUCTURAL,
            RiskView.ACCEPTED,
            RiskView.POTENTIAL_UNVERIFIED,
        ):
            new_tech_inc = new_tech_inc or _is_path_dimension_unresolved(grp, "technical")
            new_bus_inc = new_bus_inc or _is_path_dimension_unresolved(grp, "business")

    return base_tech_inc, base_bus_inc, new_tech_inc, new_bus_inc


def _verify_absent_mitigated_elimination(
    *,
    view: RiskView,
    dimension: Literal["technical", "business"],
    comparison: DomainMitigationComparison,
) -> bool:
    """Verify complete enumeration and path-level elimination for an absent mitigated maximum.

    Returns True only when:
      1. comparison.mitigated_enumeration_complete is True.
      2. At least one baseline_path_outcomes entry exists in `view` with a finite
         baseline `dimension` score (never inferred from transition/asset scores).
      3. Every such baseline path outcome was genuinely ELIMINATED or BLOCKED (with
         mitigated dominant_view == RiskView.BLOCKED).
      4. No newly discovered non-eliminated path has an unavailable/incomplete score in
         `view` or an unblocked incomplete evaluation (POTENTIAL_INCOMPLETE / STRUCTURAL).
    """
    if not comparison.mitigated_enumeration_complete:
        return False

    relevant_outcomes = [
        out
        for out in comparison.baseline_path_outcomes
        if out.baseline_group is not None
        and out.baseline_group.dominant_view == view
        and getattr(out.baseline_group.dominant_score, f"{dimension}_score_max") is not None
    ]
    if not relevant_outcomes:
        return False

    for out in relevant_outcomes:
        if out.status == PathMitigationStatus.ELIMINATED:
            continue
        if (
            out.status == PathMitigationStatus.BLOCKED
            and out.mitigated_group is not None
            and out.mitigated_group.dominant_view == RiskView.BLOCKED
        ):
            continue
        return False

    for out in comparison.newly_discovered_path_outcomes:
        grp = out.mitigated_group
        if grp is None:
            continue
        if grp.dominant_view in (view, RiskView.POTENTIAL_INCOMPLETE, RiskView.STRUCTURAL):
            return False

    return True


def _compute_same_view_delta(
    base_val: float | None,
    base_excl: bool,
    mit_val: float | None,
    mit_excl: bool,
    *,
    view: RiskView,
    dimension: Literal["technical", "business"],
    comparison: DomainMitigationComparison,
) -> tuple[float | None, float, bool]:
    """Compute (raw_delta, non_negative_reduction, mit_incomplete) within one lifecycle view.

    When mit_val is None, requires complete mitigated enumeration and explicit path-level
    elimination evidence before treating the absent maximum as zero.
    """
    if base_val is None:
        return None, 0.0, mit_excl
    if base_excl or mit_excl:
        return None, 0.0, mit_excl
    if mit_val is None:
        if not _verify_absent_mitigated_elimination(
            view=view,
            dimension=dimension,
            comparison=comparison,
        ):
            return None, 0.0, True
        raw = base_val
        return raw, max(0.0, raw), False
    raw = base_val - mit_val
    return raw, max(0.0, raw), False


@dataclass(frozen=True, slots=True)
class _DimensionViewComparison:
    base_peak: float | None
    mit_peak: float | None
    raw_delta: float | None
    peak_reduction: float
    compared_view: RiskView | None
    views_compatible: bool
    base_incomplete: bool
    mit_incomplete: bool
    acc_base: float | None
    acc_mit: float | None
    acc_delta: float | None
    acc_reduction: float
    pu_base: float | None
    pu_mit: float | None
    pu_delta: float | None
    pu_reduction: float


def _compare_lifecycle_views(
    base_acc: tuple[float | None, bool],
    mit_acc: tuple[float | None, bool],
    base_pu: tuple[float | None, bool],
    mit_pu: tuple[float | None, bool],
    *,
    dimension: Literal["technical", "business"],
    comparison: DomainMitigationComparison,
) -> _DimensionViewComparison:
    """Compare baseline and mitigated lifecycle views independently without cross-view subtraction."""
    base_acc_val, base_acc_excl = base_acc
    mit_acc_val, mit_acc_excl = mit_acc
    base_pu_val, base_pu_excl = base_pu
    mit_pu_val, mit_pu_excl = mit_pu

    base_has_acc = base_acc_val is not None or base_acc_excl
    base_has_pu = base_pu_val is not None or base_pu_excl
    mit_has_acc = mit_acc_val is not None or mit_acc_excl
    mit_has_pu = mit_pu_val is not None or mit_pu_excl

    # Case 1: Only ACCEPTED active in baseline
    if base_has_acc and not base_has_pu:
        if mit_has_pu:
            # Genuine cross-view shift (ACCEPTED -> POTENTIAL_UNVERIFIED): incomparable.
            return _DimensionViewComparison(
                base_peak=None,
                mit_peak=None,
                raw_delta=None,
                peak_reduction=0.0,
                compared_view=None,
                views_compatible=False,
                base_incomplete=base_acc_excl,
                mit_incomplete=mit_acc_excl or mit_pu_excl,
                acc_base=base_acc_val,
                acc_mit=mit_acc_val,
                acc_delta=None,
                acc_reduction=0.0,
                pu_base=base_pu_val,
                pu_mit=mit_pu_val,
                pu_delta=None,
                pu_reduction=0.0,
            )
        acc_raw, acc_red, acc_mit_inc = _compute_same_view_delta(
            base_acc_val,
            base_acc_excl,
            mit_acc_val,
            mit_acc_excl,
            view=RiskView.ACCEPTED,
            dimension=dimension,
            comparison=comparison,
        )
        return _DimensionViewComparison(
            base_peak=base_acc_val,
            mit_peak=mit_acc_val,
            raw_delta=acc_raw,
            peak_reduction=acc_red,
            compared_view=RiskView.ACCEPTED,
            views_compatible=True,
            base_incomplete=base_acc_excl,
            mit_incomplete=acc_mit_inc,
            acc_base=base_acc_val,
            acc_mit=mit_acc_val,
            acc_delta=acc_raw,
            acc_reduction=acc_red,
            pu_base=base_pu_val,
            pu_mit=mit_pu_val,
            pu_delta=None,
            pu_reduction=0.0,
        )

    # Case 2: Only POTENTIAL_UNVERIFIED active in baseline
    if base_has_pu and not base_has_acc:
        if mit_has_acc:
            # Genuine cross-view shift (POTENTIAL_UNVERIFIED -> ACCEPTED): incomparable.
            return _DimensionViewComparison(
                base_peak=None,
                mit_peak=None,
                raw_delta=None,
                peak_reduction=0.0,
                compared_view=None,
                views_compatible=False,
                base_incomplete=base_pu_excl,
                mit_incomplete=mit_acc_excl or mit_pu_excl,
                acc_base=base_acc_val,
                acc_mit=mit_acc_val,
                acc_delta=None,
                acc_reduction=0.0,
                pu_base=base_pu_val,
                pu_mit=mit_pu_val,
                pu_delta=None,
                pu_reduction=0.0,
            )
        pu_raw, pu_red, pu_mit_inc = _compute_same_view_delta(
            base_pu_val,
            base_pu_excl,
            mit_pu_val,
            mit_pu_excl,
            view=RiskView.POTENTIAL_UNVERIFIED,
            dimension=dimension,
            comparison=comparison,
        )
        return _DimensionViewComparison(
            base_peak=base_pu_val,
            mit_peak=mit_pu_val,
            raw_delta=pu_raw,
            peak_reduction=pu_red,
            compared_view=RiskView.POTENTIAL_UNVERIFIED,
            views_compatible=True,
            base_incomplete=base_pu_excl,
            mit_incomplete=pu_mit_inc,
            acc_base=base_acc_val,
            acc_mit=mit_acc_val,
            acc_delta=None,
            acc_reduction=0.0,
            pu_base=base_pu_val,
            pu_mit=mit_pu_val,
            pu_delta=pu_raw,
            pu_reduction=pu_red,
        )

    # Case 3: Both ACCEPTED and POTENTIAL_UNVERIFIED coexist in baseline -> compare each independently
    if base_has_acc and base_has_pu:
        acc_raw, acc_red, acc_mit_inc = _compute_same_view_delta(
            base_acc_val,
            base_acc_excl,
            mit_acc_val,
            mit_acc_excl,
            view=RiskView.ACCEPTED,
            dimension=dimension,
            comparison=comparison,
        )
        pu_raw, pu_red, pu_mit_inc = _compute_same_view_delta(
            base_pu_val,
            base_pu_excl,
            mit_pu_val,
            mit_pu_excl,
            view=RiskView.POTENTIAL_UNVERIFIED,
            dimension=dimension,
            comparison=comparison,
        )
        return _DimensionViewComparison(
            base_peak=None,
            mit_peak=None,
            raw_delta=None,
            peak_reduction=max(acc_red, pu_red),
            compared_view=None,
            views_compatible=True,
            base_incomplete=(base_acc_excl or base_pu_excl),
            mit_incomplete=(acc_mit_inc or pu_mit_inc),
            acc_base=base_acc_val,
            acc_mit=mit_acc_val,
            acc_delta=acc_raw,
            acc_reduction=acc_red,
            pu_base=base_pu_val,
            pu_mit=mit_pu_val,
            pu_delta=pu_raw,
            pu_reduction=pu_red,
        )

    # Case 4: Empty baseline positive views
    compatible = not (mit_has_acc and mit_has_pu)
    mit_single = (
        mit_acc_val
        if (mit_has_acc and not mit_has_pu)
        else (mit_pu_val if (mit_has_pu and not mit_has_acc) else None)
    )
    return _DimensionViewComparison(
        base_peak=None,
        mit_peak=mit_single,
        raw_delta=None,
        peak_reduction=0.0,
        compared_view=None,
        views_compatible=compatible,
        base_incomplete=False,
        mit_incomplete=(mit_acc_excl or mit_pu_excl),
        acc_base=base_acc_val,
        acc_mit=mit_acc_val,
        acc_delta=None,
        acc_reduction=0.0,
        pu_base=base_pu_val,
        pu_mit=mit_pu_val,
        pu_delta=None,
        pu_reduction=0.0,
    )


@dataclass(frozen=True, slots=True)
class MitigationDeltaSummary:
    """Deterministic, non-double-counted comparative metrics for a DomainMitigationComparison."""

    assessment_id: str
    comparison_id: str
    baseline_technical_peak: float | None
    mitigated_technical_peak: float | None
    raw_technical_delta: float | None
    technical_peak_reduction: float
    baseline_business_peak: float | None
    mitigated_business_peak: float | None
    raw_business_delta: float | None
    business_peak_reduction: float
    paths_eliminated_or_blocked: int
    newly_discovered_path_count: int
    residual_positive_risk_path_count: int
    mitigated_has_incomplete_positive_risk: bool
    baseline_enumeration_complete: bool
    mitigated_enumeration_complete: bool
    verification_status: VerificationStatus
    compared_technical_view: RiskView | None = None
    compared_business_view: RiskView | None = None
    technical_views_compatible: bool = True
    business_views_compatible: bool = True
    baseline_has_incomplete_positive_risk: bool = False
    technical_incomplete: bool = False
    business_incomplete: bool = False
    accepted_technical_baseline: float | None = None
    accepted_technical_mitigated: float | None = None
    accepted_technical_delta: float | None = None
    accepted_technical_reduction: float = 0.0
    potential_unverified_technical_baseline: float | None = None
    potential_unverified_technical_mitigated: float | None = None
    potential_unverified_technical_delta: float | None = None
    potential_unverified_technical_reduction: float = 0.0
    accepted_business_baseline: float | None = None
    accepted_business_mitigated: float | None = None
    accepted_business_delta: float | None = None
    accepted_business_reduction: float = 0.0
    potential_unverified_business_baseline: float | None = None
    potential_unverified_business_mitigated: float | None = None
    potential_unverified_business_delta: float | None = None
    potential_unverified_business_reduction: float = 0.0

    def __post_init__(self) -> None:
        if self.verification_status != VerificationStatus.UNVERIFIED:
            raise InvalidMitigationScenarioError(
                "MitigationDeltaSummary must retain VerificationStatus.UNVERIFIED",
                assessment_id=self.assessment_id,
            )


def summarize_mitigation_comparison(
    comparison: DomainMitigationComparison,
) -> MitigationDeltaSummary:
    """Extract deterministic non-double-counted comparative deltas from a DomainMitigationComparison.

    Enforces:
      - Independent same-view comparison for ACCEPTED and POTENTIAL_UNVERIFIED (never cross-view).
      - Complete-evidence and path-level elimination gating when mitigated maxima are absent.
      - Conservative zero reduction on baseline or mitigated incompleteness per dimension.
      - Path-only business risk calculation via LogicalPathRiskGroup.dominant_score (never
        asset-level transition business scores).
    """
    if not isinstance(comparison, DomainMitigationComparison):
        raise TypeError(
            f"comparison must be DomainMitigationComparison, got {type(comparison).__name__}"
        )

    seen_base_keys: set[tuple[str, str]] = set()
    for out in comparison.baseline_path_outcomes:
        key = (out.assessment_id, out.path_id)
        if key in seen_base_keys:
            raise DuplicatePathGroupError(
                f"Duplicate baseline_path_outcome for logical path {key}",
                assessment_id=comparison.assessment_id,
                diagnostic_ids=(out.path_id,),
            )
        seen_base_keys.add(key)

    seen_new_keys: set[tuple[str, str]] = set()
    for out in comparison.newly_discovered_path_outcomes:
        key = (out.assessment_id, out.path_id)
        if key in seen_new_keys or key in seen_base_keys:
            raise DuplicatePathGroupError(
                f"Duplicate or colliding newly_discovered_path_outcome for logical path {key}",
                assessment_id=comparison.assessment_id,
                diagnostic_ids=(out.path_id,),
            )
        seen_new_keys.add(key)

    base_path_groups: list[LogicalPathRiskGroup] = [
        out.baseline_group
        for out in comparison.baseline_path_outcomes
        if out.baseline_group is not None
    ]
    mit_path_groups: list[LogicalPathRiskGroup] = [
        out.mitigated_group
        for out in (*comparison.baseline_path_outcomes, *comparison.newly_discovered_path_outcomes)
        if out.status != PathMitigationStatus.ELIMINATED and out.mitigated_group is not None
    ]

    # Technical dimension: per-view summary maxima + path-level technical completeness
    base_acc_tech = extract_summary_view_peak(comparison.baseline_summary, RiskView.ACCEPTED, "technical")
    mit_acc_tech = extract_summary_view_peak(comparison.mitigated_summary, RiskView.ACCEPTED, "technical")
    base_pu_tech = extract_summary_view_peak(comparison.baseline_summary, RiskView.POTENTIAL_UNVERIFIED, "technical")
    mit_pu_tech = extract_summary_view_peak(comparison.mitigated_summary, RiskView.POTENTIAL_UNVERIFIED, "technical")

    base_acc_tech = (
        base_acc_tech[0],
        base_acc_tech[1]
        or any(g.dominant_view == RiskView.ACCEPTED and g.dominant_score.technical_score_max is None for g in base_path_groups),
    )
    mit_acc_tech = (
        mit_acc_tech[0],
        mit_acc_tech[1]
        or any(g.dominant_view == RiskView.ACCEPTED and g.dominant_score.technical_score_max is None for g in mit_path_groups),
    )
    base_pu_tech = (
        base_pu_tech[0],
        base_pu_tech[1]
        or any(g.dominant_view == RiskView.POTENTIAL_UNVERIFIED and g.dominant_score.technical_score_max is None for g in base_path_groups),
    )
    mit_pu_tech = (
        mit_pu_tech[0],
        mit_pu_tech[1]
        or any(g.dominant_view == RiskView.POTENTIAL_UNVERIFIED and g.dominant_score.technical_score_max is None for g in mit_path_groups),
    )

    tech_cmp = _compare_lifecycle_views(
        base_acc_tech,
        mit_acc_tech,
        base_pu_tech,
        mit_pu_tech,
        dimension="technical",
        comparison=comparison,
    )

    # Business dimension: strictly path-level via LogicalPathRiskGroup.dominant_score
    has_path_outcomes = bool(
        comparison.baseline_path_outcomes or comparison.newly_discovered_path_outcomes
    )
    has_base_asset_summaries = any(
        a.source_record_ids for a in comparison.baseline_summary.asset_summaries
    )
    has_mit_asset_summaries = any(
        a.source_record_ids for a in comparison.mitigated_summary.asset_summaries
    )
    if has_path_outcomes:
        base_acc_bus = _extract_path_only_view_peak(base_path_groups, RiskView.ACCEPTED, "business")
        mit_acc_bus = _extract_path_only_view_peak(mit_path_groups, RiskView.ACCEPTED, "business")
        base_pu_bus = _extract_path_only_view_peak(base_path_groups, RiskView.POTENTIAL_UNVERIFIED, "business")
        mit_pu_bus = _extract_path_only_view_peak(mit_path_groups, RiskView.POTENTIAL_UNVERIFIED, "business")
        if not has_base_asset_summaries:
            base_acc_bus = (
                base_acc_bus[0],
                base_acc_bus[1] or extract_summary_view_peak(comparison.baseline_summary, RiskView.ACCEPTED, "business")[1],
            )
            base_pu_bus = (
                base_pu_bus[0],
                base_pu_bus[1] or extract_summary_view_peak(comparison.baseline_summary, RiskView.POTENTIAL_UNVERIFIED, "business")[1],
            )
        if not has_mit_asset_summaries:
            mit_acc_bus = (
                mit_acc_bus[0],
                mit_acc_bus[1] or extract_summary_view_peak(comparison.mitigated_summary, RiskView.ACCEPTED, "business")[1],
            )
            mit_pu_bus = (
                mit_pu_bus[0],
                mit_pu_bus[1] or extract_summary_view_peak(comparison.mitigated_summary, RiskView.POTENTIAL_UNVERIFIED, "business")[1],
            )
    elif has_base_asset_summaries or has_mit_asset_summaries:
        # Summary contains transition/asset scores with zero traced paths; never infer path business risk.
        base_acc_bus = (None, False)
        mit_acc_bus = (None, False)
        base_pu_bus = (None, False)
        mit_pu_bus = (None, False)
    else:
        # Synthetic summary-only comparison fixture with no asset/transition summaries.
        base_acc_bus = extract_summary_view_peak(comparison.baseline_summary, RiskView.ACCEPTED, "business")
        mit_acc_bus = extract_summary_view_peak(comparison.mitigated_summary, RiskView.ACCEPTED, "business")
        base_pu_bus = extract_summary_view_peak(comparison.baseline_summary, RiskView.POTENTIAL_UNVERIFIED, "business")
        mit_pu_bus = extract_summary_view_peak(comparison.mitigated_summary, RiskView.POTENTIAL_UNVERIFIED, "business")

    bus_cmp = _compare_lifecycle_views(
        base_acc_bus,
        mit_acc_bus,
        base_pu_bus,
        mit_pu_bus,
        dimension="business",
        comparison=comparison,
    )

    unique_elim_or_blocked = set(comparison.eliminated_path_ids) | set(comparison.blocked_path_ids)
    unresolved_base_tech, unresolved_base_bus, unresolved_new_tech, unresolved_new_bus = (
        _collect_unresolved_path_incompleteness(comparison)
    )

    return MitigationDeltaSummary(
        assessment_id=comparison.assessment_id,
        comparison_id=comparison.comparison_id or "",
        baseline_technical_peak=tech_cmp.base_peak,
        mitigated_technical_peak=tech_cmp.mit_peak,
        raw_technical_delta=tech_cmp.raw_delta,
        technical_peak_reduction=tech_cmp.peak_reduction,
        baseline_business_peak=bus_cmp.base_peak,
        mitigated_business_peak=bus_cmp.mit_peak,
        raw_business_delta=bus_cmp.raw_delta,
        business_peak_reduction=bus_cmp.peak_reduction,
        paths_eliminated_or_blocked=len(unique_elim_or_blocked),
        newly_discovered_path_count=len(comparison.newly_discovered_path_outcomes),
        residual_positive_risk_path_count=len(comparison.residual_positive_risk_path_ids),
        mitigated_has_incomplete_positive_risk=(tech_cmp.mit_incomplete or bus_cmp.mit_incomplete),
        baseline_enumeration_complete=comparison.baseline_enumeration_complete,
        mitigated_enumeration_complete=comparison.mitigated_enumeration_complete,
        verification_status=comparison.verification_status,
        compared_technical_view=tech_cmp.compared_view,
        compared_business_view=bus_cmp.compared_view,
        technical_views_compatible=tech_cmp.views_compatible,
        business_views_compatible=bus_cmp.views_compatible,
        baseline_has_incomplete_positive_risk=(tech_cmp.base_incomplete or bus_cmp.base_incomplete),
        technical_incomplete=(
            tech_cmp.base_incomplete
            or tech_cmp.mit_incomplete
            or unresolved_base_tech
            or unresolved_new_tech
        ),
        business_incomplete=(
            bus_cmp.base_incomplete
            or bus_cmp.mit_incomplete
            or unresolved_base_bus
            or unresolved_new_bus
        ),
        accepted_technical_baseline=tech_cmp.acc_base,
        accepted_technical_mitigated=tech_cmp.acc_mit,
        accepted_technical_delta=tech_cmp.acc_delta,
        accepted_technical_reduction=tech_cmp.acc_reduction,
        potential_unverified_technical_baseline=tech_cmp.pu_base,
        potential_unverified_technical_mitigated=tech_cmp.pu_mit,
        potential_unverified_technical_delta=tech_cmp.pu_delta,
        potential_unverified_technical_reduction=tech_cmp.pu_reduction,
        accepted_business_baseline=bus_cmp.acc_base,
        accepted_business_mitigated=bus_cmp.acc_mit,
        accepted_business_delta=bus_cmp.acc_delta,
        accepted_business_reduction=bus_cmp.acc_reduction,
        potential_unverified_business_baseline=bus_cmp.pu_base,
        potential_unverified_business_mitigated=bus_cmp.pu_mit,
        potential_unverified_business_delta=bus_cmp.pu_delta,
        potential_unverified_business_reduction=bus_cmp.pu_reduction,
    )


__all__ = [
    "MitigationDeltaSummary",
    "extract_summary_positive_peak",
    "extract_summary_view_peak",
    "summarize_mitigation_comparison",
]
