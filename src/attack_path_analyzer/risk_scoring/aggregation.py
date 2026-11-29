"""Deterministic aggregation and prioritization for M13 scores (Sections 8.4 and 8.5)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from ..security_models import ConfidenceLevel, FrozenDict, VerificationStatus
from .canonical import canonical_json_bytes, source_content_digest, stable_id
from .coverage import (
    evaluate_coverage,
    resolve_observations_completion_proven,
    select_asset_observations,
)
from .errors import (
    CrossAssessmentMappingError,
    CrossAssessmentScoreError,
    DuplicateBusinessImpactError,
    DuplicateIdError,
    InconsistentEndpointMappingError,
    InvalidAsOfError,
)
from .models import (
    AssessmentRiskSummary,
    AssetRiskSummary,
    BusinessImpactInput,
    CoverageStatus,
    RiskBand,
    RiskScore,
    RiskScoreStatus,
    RiskScoringPolicy,
    RiskView,
    ScoredMaxSummary,
    VIEW_ORDER,
)
from .resolver import resolve_transition_endpoint

CONF_RANK = {
    ConfidenceLevel.UNKNOWN: 0,
    ConfidenceLevel.LOW: 1,
    ConfidenceLevel.MEDIUM: 2,
    ConfidenceLevel.HIGH: 3,
}

VERIF_RANK = {
    VerificationStatus.REJECTED: 0,
    VerificationStatus.UNVERIFIED: 1,
    VerificationStatus.VERIFIED: 2,
}


def _utc(value: datetime | None) -> datetime:
    if value is None or value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
        raise InvalidAsOfError("as_of must be timezone-aware UTC")
    return value.astimezone(timezone.utc)


def _compute_maxima_for_bucket(
    scores: Iterable[RiskScore],
    view: RiskView,
    dimension: Literal["technical", "business"],
) -> ScoredMaxSummary:
    """Compute bounded maximum interval for a (view, dimension) bucket (Section 5.5)."""
    eligible: list[RiskScore] = []
    excluded: list[str] = []
    diagnostic: list[str] = []

    for s in scores:
        val_min = getattr(s, f"{dimension}_score_min")
        val_max = getattr(s, f"{dimension}_score_max")

        if s.score_view != view:
            continue

        if view == RiskView.ACCEPTED:
            if s.accepted_eligible and val_min is not None and val_max is not None:
                eligible.append(s)
            else:
                excluded.append(s.score_id)
        elif view == RiskView.REJECTED:
            diagnostic.append(s.score_id)
        elif view in {RiskView.POTENTIAL_INCOMPLETE, RiskView.BLOCKED, RiskView.STRUCTURAL}:
            if val_min is not None and val_max is not None:
                eligible.append(s)
            else:
                diagnostic.append(s.score_id)
        else:
            # POTENTIAL_UNVERIFIED, SCENARIO
            if val_min is not None and val_max is not None:
                eligible.append(s)
            else:
                excluded.append(s.score_id)

    if not eligible:
        return ScoredMaxSummary(
            category="assessment",
            view=view,
            dimension=dimension,
            minimum=None,
            maximum=None,
            score_status=RiskScoreStatus.UNAVAILABLE,
            tied_score_ids=(),
            excluded_score_ids=tuple(sorted(set(excluded))),
            diagnostic_score_ids=tuple(sorted(set(diagnostic))),
        )

    # Maximum interval
    max_u = max(s.technical_score_max if dimension == "technical" else (s.business_score_max or 0.0) for s in eligible)
    max_l = max(s.technical_score_min if dimension == "technical" else (s.business_score_min or 0.0) for s in eligible)

    tied = [
        s.score_id
        for s in eligible
        if (s.technical_score_max if dimension == "technical" else s.business_score_max) == max_u
    ]

    status = RiskScoreStatus.COMPLETE if max_l == max_u else RiskScoreStatus.BOUNDED

    return ScoredMaxSummary(
        category="assessment",
        view=view,
        dimension=dimension,
        minimum=max_l,
        maximum=max_u,
        score_status=status,
        tied_score_ids=tuple(sorted(tied)),
        excluded_score_ids=tuple(sorted(set(excluded))),
        diagnostic_score_ids=tuple(sorted(set(diagnostic))),
    )


def build_assessment_risk_summary(
    bundle: Any = None,
    *,
    projection: Any,
    finding_scores: Iterable[RiskScore] = (),
    transition_scores: Iterable[RiskScore] = (),
    path_scores: Iterable[RiskScore] = (),
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy | None = None,
    as_of: datetime | None = None,
    assessment_id: str | None = None,
    collector_completion_proven: bool | Mapping[str, bool] | None = None,
    required_activity_ids: Sequence[str] = (),
    missing_required_activity_ids: Sequence[str] = (),
    **kwargs,
) -> AssessmentRiskSummary:
    """Build a deterministic AssessmentRiskSummary (Section 8.4)."""
    policy = policy or RiskScoringPolicy("m13-default", "m13-v2")
    as_of = _utc(as_of or datetime.now(timezone.utc))

    # Assessment ID resolution & validation
    if assessment_id is None:
        if bundle is not None:
            assessment = getattr(bundle, "assessment", bundle)
            assessment_id = getattr(assessment, "record_id", getattr(assessment, "assessment_id", None))
        elif projection is not None:
            assessment_id = getattr(projection, "assessment_id", None)

    if not assessment_id:
        raise ValueError("assessment_id, bundle, or projection is required")

    if projection is not None and getattr(projection, "assessment_id", None) != assessment_id:
        raise CrossAssessmentMappingError("projection assessment does not match summary assessment")

    # Business impact duplicate validation
    effective_impacts = list(business_impact or ()) or list(kwargs.get("business_impacts", ()) or ())
    impact_keys = set()
    for imp in effective_impacts:
        if imp.assessment_id != assessment_id:
            raise CrossAssessmentMappingError("business impact assessment does not match summary assessment")
        k = (imp.subject_kind, imp.subject_id)
        if k in impact_keys:
            raise DuplicateBusinessImpactError(f"duplicate business impact key {k}")
        impact_keys.add(k)

    # Internal dual indexing for transition_scores
    endpoint_index: dict[tuple[str, str, str, RiskView], RiskScore] = {}
    target_index: dict[tuple[str, str, RiskView], RiskScore] = {}

    all_transition_scores = list(transition_scores)
    for s in all_transition_scores:
        if s.subject_type != "transition":
            raise InconsistentEndpointMappingError("transition_scores must have subject_type 'transition'")
        if s.assessment_id != assessment_id:
            raise CrossAssessmentScoreError(f"transition score {s.score_id} assessment mismatch")

        # 4-field endpoint key: (transition_id, endpoint_role, context_asset_id, score_view)
        role = s.endpoint_role or "target"
        context_id = s.context_asset_id or ""
        k4 = (s.subject_id, role, context_id, s.score_view)

        if k4 in endpoint_index:
            existing = endpoint_index[k4]
            if existing.score_id != s.score_id:
                raise InconsistentEndpointMappingError(f"conflicting transition score for endpoint {k4}")
            raise DuplicateIdError(f"duplicate transition score for endpoint {k4}")
        endpoint_index[k4] = s

        # 3-field path-facing target index
        if role == "target":
            if projection is not None:
                try:
                    transition = projection.get_transition(s.subject_id)
                    _, _, resolved_target_id, _ = resolve_transition_endpoint(
                        projection, transition, "target"
                    )
                    if resolved_target_id != s.context_asset_id:
                        raise InconsistentEndpointMappingError(
                            f"target score context {s.context_asset_id} does not match projection {resolved_target_id}"
                        )
                except InconsistentEndpointMappingError:
                    raise
                except Exception as exc:
                    raise InconsistentEndpointMappingError(
                        f"transition {s.subject_id} endpoint cannot be validated"
                    ) from exc

            k3 = (s.subject_id, context_id, s.score_view)
            if k3 in target_index:
                existing_target = target_index[k3]
                if existing_target.score_id != s.score_id:
                    raise InconsistentEndpointMappingError(f"conflicting target score for {k3}")
                raise DuplicateIdError(f"duplicate target score for {k3}")
            target_index[k3] = s

    # Index consistency check
    target_from_endpoint = {
        (k[0], k[2], k[3]): s for k, s in endpoint_index.items() if k[1] == "target"
    }
    if target_from_endpoint != target_index:
        raise InconsistentEndpointMappingError("endpoint_index and target_index are inconsistent")

    # Validate finding_scores
    all_finding_scores = list(finding_scores)
    finding_index: dict[tuple[str, str, RiskView], RiskScore] = {}
    for s in all_finding_scores:
        if s.subject_type != "finding":
            raise InconsistentEndpointMappingError("finding_scores must have subject_type 'finding'")
        if s.assessment_id != assessment_id:
            raise CrossAssessmentScoreError(f"finding score {s.score_id} assessment mismatch")
        k_find = (s.subject_id, s.context_asset_id or "", s.score_view)
        if k_find in finding_index:
            if finding_index[k_find].score_id != s.score_id:
                raise InconsistentEndpointMappingError(f"conflicting finding score for {k_find}")
            raise DuplicateIdError(f"duplicate finding score for {k_find}")
        finding_index[k_find] = s

    # Validate path_scores
    all_path_scores = list(path_scores)
    path_index: dict[tuple[str, RiskView], RiskScore] = {}
    for s in all_path_scores:
        if s.subject_type != "path":
            raise InconsistentEndpointMappingError("path_scores must have subject_type 'path'")
        if s.assessment_id != assessment_id:
            raise CrossAssessmentScoreError(f"path score {s.score_id} assessment mismatch")
        k_path = (s.subject_id, s.score_view)
        if k_path in path_index:
            if path_index[k_path].score_id != s.score_id:
                raise InconsistentEndpointMappingError(f"conflicting path score for {k_path}")
            raise DuplicateIdError(f"duplicate path score for {k_path}")
        path_index[k_path] = s

    all_scores = all_transition_scores + all_finding_scores + all_path_scores

    # Compute maxima per view
    view_maxima: dict[RiskView, tuple[ScoredMaxSummary, ...]] = {}
    for v in VIEW_ORDER:
        t_max = _compute_maxima_for_bucket(all_scores, v, "technical")
        b_max = _compute_maxima_for_bucket(all_scores, v, "business")
        view_maxima[v] = (t_max, b_max)

    # Compute asset summaries
    asset_summaries: list[AssetRiskSummary] = []
    proj_assets = getattr(projection, "asset_by_id", {})
    observations = getattr(bundle, "observations", ()) if bundle else ()
    evidence_records = getattr(bundle, "evidence", ()) if bundle else ()
    evidence_by_id: dict[str, Any] = {
        getattr(ev, "evidence_id", getattr(ev, "record_id", "")): ev
        for ev in evidence_records
        if getattr(ev, "evidence_id", getattr(ev, "record_id", ""))
    }
    service_by_asset_id: dict[str, Any] = dict(getattr(projection, "service_by_asset_id", {}) or {})
    if not service_by_asset_id and bundle is not None:
        service_by_asset_id = {
            getattr(s, "asset_id", ""): s
            for s in getattr(bundle, "services", ())
            if getattr(s, "asset_id", "")
        }
    host_by_id: dict[str, Any] = dict(getattr(projection, "host_by_id", {}) or {})
    if not host_by_id and bundle is not None:
        host_by_id = {
            getattr(h, "record_id", ""): h
            for h in getattr(bundle, "hosts", ())
            if getattr(h, "record_id", "")
        }

    bundle_findings = tuple(getattr(bundle, "findings", ()) or ()) if bundle is not None else ()

    for aid, asset in sorted(proj_assets.items(), key=lambda p: p[0]):
        asset_scores = [
            s
            for s in all_scores
            if s.context_asset_id == aid or aid in s.attributed_asset_ids
        ]
        asset_maxima = []
        for v in (RiskView.ACCEPTED, RiskView.POTENTIAL_UNVERIFIED, RiskView.POTENTIAL_INCOMPLETE):
            t_m = _compute_maxima_for_bucket(asset_scores, v, "technical")
            if t_m.minimum is not None:
                asset_maxima.append(t_m)

        has_non_rejected_finding = any(
            aid in getattr(f, "subject_asset_ids", ())
            and getattr(f, "verification_status", None) != VerificationStatus.REJECTED
            for f in bundle_findings
        )
        has_pos_risk = has_non_rejected_finding or any(
            s.score_view in {RiskView.ACCEPTED, RiskView.POTENTIAL_UNVERIFIED, RiskView.POTENTIAL_INCOMPLETE}
            and (
                (s.technical_score_max if s.technical_score_max is not None else (s.technical_score_min or 0.0)) > 0.0
                or (s.business_score_max if s.business_score_max is not None else (s.business_score_min or 0.0)) > 0.0
            )
            for s in asset_scores
        )
        risk_pres = "risk_present" if has_pos_risk else "none"

        svc = service_by_asset_id.get(aid) if getattr(asset, "asset_type", None) == "service" else None
        host = host_by_id.get(getattr(svc, "host_id", None)) if svc is not None else None
        host_asset_id = getattr(host, "asset_id", None) if host is not None else None

        matched_obs = select_asset_observations(
            observations,
            asset_id=aid,
            service=svc,
            host_asset_id=host_asset_id,
        )
        if collector_completion_proven is None:
            asset_completion_proven = resolve_observations_completion_proven(matched_obs, evidence_by_id)
        elif isinstance(collector_completion_proven, Mapping):
            asset_completion_proven = collector_completion_proven.get(aid, False)
        else:
            asset_completion_proven = collector_completion_proven

        # Evaluate coverage
        cov_eval = evaluate_coverage(
            observations=matched_obs,
            required_types=policy.required_coverage_observation_types,
            asset_id=aid,
            collector_completion_proven=asset_completion_proven,
            required_activity_ids=required_activity_ids,
            missing_required_activity_ids=missing_required_activity_ids,
            has_positive_risk_findings=has_pos_risk,
            service=svc,
            host_asset_id=host_asset_id,
        )

        asum_payload = {
            "assessment_id": assessment_id,
            "asset_id": aid,
            "asset_content_digest": source_content_digest(asset),
            "policy_digest": source_content_digest(policy),
            "as_of": as_of.isoformat(),
            "coverage_state": cov_eval.status.value,
            "coverage_inputs": {
                "required_types": list(policy.required_coverage_observation_types),
                "observation_digests": sorted(
                    source_content_digest(o) for o in matched_obs
                ),
            },
            "risk_presence": risk_pres,
            "scores": [s.score_id for s in asset_scores],
            "score_digests": sorted(source_content_digest(s) for s in asset_scores),
        }
        asum_id = stable_id(asum_payload, prefix="m13-asset-summary")

        asset_summaries.append(
            AssetRiskSummary(
                assessment_id=assessment_id,
                asset_id=aid,
                asset_content_digest=source_content_digest(asset),
                maxima=tuple(asset_maxima),
                risk_presence=risk_pres,
                coverage_state=cov_eval.status,
                classification=cov_eval.status.value,
                source_record_ids=tuple(sorted(s.score_id for s in asset_scores)),
                source_content_digests=tuple(sorted(source_content_digest(s) for s in asset_scores)),
                policy_digest=source_content_digest(policy),
                summary_id=asum_id,
            )
        )

    # Build AssessmentRiskSummary
    all_maxima = tuple(m for v in VIEW_ORDER for m in view_maxima[v])

    all_src_ids = set()
    all_src_digests = set()
    for s in all_scores:
        all_src_ids.add(s.score_id)
        all_src_digests.add(source_content_digest(s))

    summary_identity_payload = {
        "assessment_id": assessment_id,
        "calculation_version": policy.calculation_version,
        "policy_digest": source_content_digest(policy),
        "as_of": as_of.isoformat(),
        "score_ids": sorted(all_src_ids),
        "score_digests": sorted(all_src_digests),
        "asset_summary_ids": sorted(a.summary_id for a in asset_summaries),
        "asset_summary_digests": sorted(source_content_digest(a) for a in asset_summaries),
        "business_impact_digests": sorted(source_content_digest(i) for i in effective_impacts),
        "coverage_inputs": {
            "required_types": list(policy.required_coverage_observation_types),
            "observation_digests": sorted(source_content_digest(o) for o in observations),
        },
    }
    summary_id = stable_id(summary_identity_payload, prefix="m13-assessment-summary")

    cov_counts: dict[str, int] = {}
    for asum in asset_summaries:
        st = asum.coverage_state.value
        cov_counts[st] = cov_counts.get(st, 0) + 1

    rej_count = sum(1 for s in all_scores if s.score_view == RiskView.REJECTED)

    return AssessmentRiskSummary(
        assessment_id=assessment_id,
        summary_id=summary_id,
        asset_summaries=tuple(asset_summaries),
        maxima=all_maxima,
        accepted_maxima=view_maxima[RiskView.ACCEPTED],
        potential_unverified_maxima=view_maxima[RiskView.POTENTIAL_UNVERIFIED],
        potential_incomplete_maxima=view_maxima[RiskView.POTENTIAL_INCOMPLETE],
        scenario_maxima=view_maxima[RiskView.SCENARIO],
        structural_maxima=view_maxima[RiskView.STRUCTURAL],
        blocked_maxima=view_maxima[RiskView.BLOCKED],
        rejected_maxima=view_maxima[RiskView.REJECTED],
        rejected_counts=FrozenDict({"rejected_scores": rej_count}),
        coverage_counts=FrozenDict(cov_counts),
        source_record_ids=tuple(sorted(all_src_ids)),
        source_content_digests=tuple(sorted(all_src_digests)),
        as_of=as_of,
        policy_digest=source_content_digest(policy),
        calculation_version=policy.calculation_version,
    )


def prioritize_risks(
    scores: Iterable[RiskScore],
    *,
    view: RiskView = RiskView.ACCEPTED,
    dimension: Literal["technical", "business"] = "technical",
) -> tuple[RiskScore, ...]:
    """Rank risk scores deterministically using the approved policy key (Section 8.5)."""
    view = view if isinstance(view, RiskView) else RiskView(view)

    eligible = []
    for s in scores:
        if s.score_view != view:
            continue
        if tuple(s.contribution_views) != (view,):
            continue
        val_max = getattr(s, f"{dimension}_score_max")
        val_min = getattr(s, f"{dimension}_score_min")
        if val_min is None or val_max is None:
            continue
        if view == RiskView.ACCEPTED and not s.accepted_eligible:
            continue
        eligible.append(s)

    def sort_key(s: RiskScore):
        # State rank
        status = getattr(s, f"{dimension}_score_status")
        state_rank = 2 if status == RiskScoreStatus.COMPLETE else 1 if status == RiskScoreStatus.BOUNDED else 0

        score_max = getattr(s, f"{dimension}_score_max") or 0.0
        conf_rank = CONF_RANK.get(s.confidence, 0)
        verif_rank = VERIF_RANK.get(s.verification_status, 0)

        # Bottleneck: minimum dimension lower bound
        bottleneck = min((d.min_value for d in s.dimensions if d.min_value is not None), default=0.0)
        hop_count = len(s.component_score_ids)

        return (
            -state_rank,
            -score_max,
            -conf_rank,
            -verif_rank,
            -bottleneck,
            hop_count,
            s.score_id,
        )

    return tuple(sorted(eligible, key=sort_key))


__all__ = ["build_assessment_risk_summary", "prioritize_risks"]
