"""M13 deterministic risk scoring APIs implementing the approved specification."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
import math
from typing import Any, Literal

from ..security_models import (
    ConfidenceLevel,
    EvidenceType,
    Finding,
    VerificationStatus,
    TransitionEvaluationStatus,
)
from .canonical import canonical_json_bytes, source_content_digest, stable_id
from .errors import (
    CrossAssessmentMappingError,
    CrossAssessmentScoreError,
    DuplicateBusinessImpactError,
    DuplicateIdError,
    InconsistentEndpointMappingError,
    InvalidAsOfError,
    MissingPathComponentViewError,
    MissingTransitionScoreError,
    UnresolvedSubjectAssetError,
)
from .models import (
    BusinessImpactInput,
    RiskBand,
    RiskDimension,
    RiskDimensionStatus,
    RiskProvenanceCategory,
    RiskScore,
    RiskScoreStatus,
    RiskScoringPolicy,
    RiskView,
    SupportPartitions,
    VIEW_ORDER,
)
from .resolver import (
    resolve_asset_for_node,
    resolve_original_asset_to_projected_node,
    resolve_subject_context,
    resolve_transition_endpoint,
)

CONF_RANK = {
    ConfidenceLevel.UNKNOWN: 0,
    ConfidenceLevel.LOW: 1,
    ConfidenceLevel.MEDIUM: 2,
    ConfidenceLevel.HIGH: 3,
}

CONF_INV = {
    0: ConfidenceLevel.UNKNOWN,
    1: ConfidenceLevel.LOW,
    2: ConfidenceLevel.MEDIUM,
    3: ConfidenceLevel.HIGH,
}

DEFAULT_SEVERITY_MAP = {
    "informational": 0.0,
    "low": 0.25,
    "medium": 0.5,
    "high": 0.75,
    "critical": 1.0,
}

DEFAULT_CRITICALITY_MAP = {
    "low": 0.25,
    "medium": 0.5,
    "high": 0.75,
    "critical": 1.0,
}


def _utc(value: datetime | None) -> datetime:
    if value is None or value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
        raise InvalidAsOfError("as_of must be timezone-aware UTC")
    return value.astimezone(timezone.utc)


def _validate_unique_ids(records: Iterable[Any] | Mapping[str, Any], label: str) -> dict[str, Any]:
    if isinstance(records, Mapping):
        # Even with mapping, check if keys or record IDs have duplicates
        out: dict[str, Any] = {}
        for k, v in records.items():
            rec_id = getattr(v, "record_id", getattr(v, f"{label}_id", k))
            if rec_id in out:
                raise DuplicateIdError(f"duplicate {label} ID supplied: {rec_id}")
            out[rec_id] = v
        return out

    out = {}
    for r in records:
        rec_id = getattr(r, "record_id", getattr(r, f"{label}_id", None))
        if rec_id is None:
            raise ValueError(f"record in {label} collection has no valid ID")
        if rec_id in out:
            raise DuplicateIdError(f"duplicate {label} ID supplied: {rec_id}")
        out[rec_id] = r
    return out


def _band_for_value(value: float | None, policy: RiskScoringPolicy) -> RiskBand:
    if value is None:
        return RiskBand.UNAVAILABLE
    bands = getattr(policy, "risk_bands", None)
    if bands:
        for band_name, (low, high) in bands.items():
            if low <= value < high or (high == 100.0 and value == 100.0):
                try:
                    return RiskBand(band_name)
                except Exception:
                    pass
    if value >= 75.0:
        return RiskBand.CRITICAL
    if value >= 50.0:
        return RiskBand.HIGH
    if value >= 25.0:
        return RiskBand.MEDIUM
    return RiskBand.LOW


def _round_outward(low: float | None, high: float | None) -> tuple[float | None, float | None]:
    if low is None or high is None:
        return low, high
    if not math.isfinite(low) or not math.isfinite(high):
        raise ValueError("score values must be finite")
    r_low = math.floor(low * 100.0) / 100.0
    r_high = math.ceil(high * 100.0) / 100.0
    return max(0.0, r_low), min(100.0, r_high)


def _impact_for(
    impacts: Sequence[BusinessImpactInput] | Iterable[BusinessImpactInput],
    subject_kind: str,
    subject_id: str,
) -> BusinessImpactInput | None:
    matches = [
        x
        for x in (impacts or ())
        if getattr(x, "subject_kind", None) == subject_kind
        and getattr(x, "subject_id", None) == subject_id
    ]
    if len(matches) > 1:
        raise DuplicateBusinessImpactError(
            f"duplicate business impact for {subject_kind}:{subject_id}"
        )
    return matches[0] if matches else None


def _derive_confidence(records: Iterable[Any]) -> ConfidenceLevel:
    """Derive weakest confidence from ConfidenceLevel-bearing records.

    Evidence is deliberately excluded because Evidence has no confidence.
    """
    ranks = []
    for r in records:
        if hasattr(r, "confidence") and isinstance(r.confidence, ConfidenceLevel):
            ranks.append(CONF_RANK[r.confidence])
    return CONF_INV[min(ranks)] if ranks else ConfidenceLevel.UNKNOWN


def _check_support_records(
    assessment_id: str,
    subject_asset_ids: tuple[str, ...],
    obs_ids: Sequence[str],
    ev_ids: Sequence[str],
    observations: Mapping[str, Any],
    evidence: Mapping[str, Any],
    *,
    service_map: Mapping[str, Any] | None = None,
    host_map: Mapping[str, Any] | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Validate supporting observation and evidence IDs.

    Returns (invalid_ids, valid_obs_ids, valid_ev_ids).
    """
    invalid: list[str] = []
    valid_obs: list[str] = []
    valid_ev: list[str] = []

    allowed_asset_ids = set(subject_asset_ids)
    if service_map is not None and host_map is not None:
        svc_by_asset = {
            getattr(s, "asset_id", None): s
            for s in service_map.values()
            if getattr(s, "asset_id", None)
        }
        for aid in subject_asset_ids:
            svc = svc_by_asset.get(aid)
            if svc is not None:
                host = host_map.get(getattr(svc, "host_id", None))
                if host is not None and getattr(host, "asset_id", None):
                    allowed_asset_ids.add(host.asset_id)

    # Check duplicate references inside source record (malformed support)
    seen_obs = set()
    for oid in obs_ids:
        if oid in seen_obs:
            invalid.append(oid)
            continue
        seen_obs.add(oid)
        obs = observations.get(oid)
        if obs is None:
            invalid.append(oid)
        elif getattr(obs, "assessment_id", None) != assessment_id:
            invalid.append(oid)
        elif getattr(obs, "asset_id", None) not in allowed_asset_ids:
            invalid.append(oid)
        else:
            valid_obs.append(oid)

    seen_ev = set()
    for eid in ev_ids:
        if eid in seen_ev:
            invalid.append(eid)
            continue
        seen_ev.add(eid)
        ev = evidence.get(eid)
        if ev is None:
            invalid.append(eid)
        elif getattr(ev, "assessment_id", None) != assessment_id:
            invalid.append(eid)
        else:
            valid_ev.append(eid)

    return tuple(sorted(set(invalid))), tuple(sorted(set(valid_obs))), tuple(sorted(set(valid_ev)))


def _resolve_exposure(
    asset_id: str,
    observations: Mapping[str, Any],
    policy: RiskScoringPolicy,
    as_of: datetime,
    *,
    service: Any | None = None,
    host_asset_id: str | None = None,
) -> RiskDimension:
    """Resolve host/service exposure using attribution, freshness and policy rules."""
    service_mode = service is not None
    observed_asset_id = host_asset_id if service_mode else asset_id
    relevant = [o for o in observations.values()
                if getattr(o, "asset_id", None) == observed_asset_id]

    def payload(o: Any) -> dict[str, Any]:
        value = getattr(o, "observed_value", {})
        return value if isinstance(value, dict) else {}

    def matches(o: Any) -> bool:
        typ = getattr(o, "observation_type", None)
        val = payload(o)
        if service_mode:
            if typ == "port_state":
                return (
                    val.get("protocol") == getattr(service, "protocol", None)
                    and val.get("port") == getattr(service, "port_number", None)
                )
            if typ == "service_endpoint":
                return (
                    val.get("service_name") == getattr(service, "service_name", None)
                    and val.get("port") == getattr(service, "port_number", None)
                )
            return False
        return typ in {"host_reachability", "port_state"}

    relevant = [o for o in relevant if matches(o)]
    def freshness(o: Any) -> tuple[bool, int]:
        typ = str(getattr(o, "observation_type", ""))
        source = str(getattr(o, "provenance_source", ""))
        rules = getattr(policy, "freshness_windows", {})
        window = None
        for key in (f"{typ}:{source}", typ, f"*:{source}", "*"):
            if key in rules:
                window = rules[key]
                break
        if window is None:
            return True, 0
        collected = getattr(o, "collected_at", None)
        if collected is None:
            return False, 3
        age = max(0.0, (as_of - collected).total_seconds())
        return age <= float(window), 0

    fresh = [o for o in relevant if freshness(o)[0]]
    stale_only = bool(relevant) and not fresh
    obs_records = fresh or relevant
    rec_ids = tuple(sorted(getattr(o, "observation_id", o.record_id) for o in obs_records))
    digests = tuple(sorted(source_content_digest(o) for o in obs_records))

    if not obs_records:
        if service_mode:
            return RiskDimension(
                name="exposure", min_value=0.0, max_value=1.0,
                status=RiskDimensionStatus.UNKNOWN,
                provenance_category=RiskProvenanceCategory.OBSERVED,
                explanation="no exact service exposure observation",
                uncertainty_flags=("incomplete",),
            )
        return RiskDimension(
            name="exposure",
            min_value=1.0,
            max_value=1.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.MODELED,
            source_record_ids=(),
            source_content_digests=(),
            explanation="default unconstrained exposure",
        )

    if stale_only:
        return RiskDimension(
            name="exposure", min_value=0.0, max_value=1.0,
            status=RiskDimensionStatus.BOUNDED,
            provenance_category=RiskProvenanceCategory.OBSERVED,
            source_record_ids=rec_ids,
            source_content_digests=digests,
            explanation="only stale exposure observations available",
            uncertainty_flags=("stale", "incomplete"),
        )

    def value_for(o: Any) -> bool | None:
        typ = getattr(o, "observation_type", None)
        state = payload(o).get("state")
        if typ == "host_reachability":
            if state in {"responsive", "up", "reachable"}:
                return True
            if state in {"unresponsive", "down"}:
                return False
            return None
        if typ == "port_state":
            if state == "open":
                return True
            if state == "closed":
                return False
            return None
        if typ == "service_endpoint":
            if state in {"open", "up", "reachable", "available", "listening"}:
                return True
            if state in {"closed", "down", "unavailable"}:
                return False
        return None

    # Resolve duplicate records by configured source precedence and freshness.
    # A disagreement at the selected precedence is never silently collapsed.
    groups: dict[tuple[str, str], list[Any]] = {}
    for o in obs_records:
        typ = str(getattr(o, "observation_type", ""))
        val = payload(o)
        endpoint = (str(val.get("protocol")), str(val.get("port"))) if typ == "port_state" else (str(val.get("service_name")), str(val.get("port"))) if typ == "service_endpoint" else ("host", "host")
        groups.setdefault((typ, "|".join(endpoint)), []).append(o)

    selected: list[Any] = []
    for group in groups.values():
        known = [o for o in group if value_for(o) is not None]
        if not known:
            selected.extend(group)
            continue
        if getattr(policy, "conflict_policy", "fail_closed") == "freshest_unique":
            newest = max(getattr(o, "collected_at", as_of) for o in known)
            winners = [o for o in known if getattr(o, "collected_at", as_of) == newest]
        else:
            def precedence(o: Any) -> int:
                typ = str(getattr(o, "observation_type", ""))
                source = str(getattr(o, "provenance_source", ""))
                rules = getattr(policy, "freshness_windows", {})
                for rank, key in enumerate((f"{typ}:{source}", typ, f"*:{source}", "*")):
                    if key in rules:
                        return rank
                return 4
            best = min(precedence(o) for o in known)
            winners = [o for o in known if precedence(o) == best]
            if getattr(policy, "conflict_policy", "fail_closed") == "precedence_unique":
                newest = max(getattr(o, "collected_at", as_of) for o in winners)
                winners = [o for o in winners if getattr(o, "collected_at", as_of) == newest]
        selected.extend(winners)

    values = [value_for(o) for o in selected]
    is_open = True in values
    is_closed = False in values
    has_unknown = any(v is None for v in values)

    if is_open and not is_closed and not has_unknown:
        return RiskDimension(
            name="exposure",
            min_value=1.0,
            max_value=1.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.OBSERVED,
            source_record_ids=rec_ids,
            source_content_digests=digests,
            explanation="observed responsive exposure",
        )
    if is_closed and not is_open and not has_unknown:
        return RiskDimension(
            name="exposure",
            min_value=0.0,
            max_value=0.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.OBSERVED,
            source_record_ids=rec_ids,
            source_content_digests=digests,
            explanation="observed non-responsive exposure",
        )
    if is_open and is_closed:
        return RiskDimension(
            name="exposure",
            min_value=0.0,
            max_value=1.0,
            status=RiskDimensionStatus.CONFLICTED,
            provenance_category=RiskProvenanceCategory.OBSERVED,
            source_record_ids=rec_ids,
            source_content_digests=digests,
            explanation="conflicting exposure observations",
            uncertainty_flags=("conflicted",),
        )

    # Filtered / unknown
    return RiskDimension(
        name="exposure",
        min_value=0.0,
        max_value=1.0,
        status=RiskDimensionStatus.BOUNDED,
        provenance_category=RiskProvenanceCategory.OBSERVED,
        source_record_ids=rec_ids,
        source_content_digests=digests,
        explanation="indeterminate filtered/unfiltered exposure observation",
        uncertainty_flags=("incomplete",),
    )


def _build_score(
    subject_type: str,
    subject: Any,
    view: RiskView,
    *,
    assessment_id: str,
    context_asset_id: str | None,
    original_endpoint_asset_id: str | None = None,
    endpoint_role: str | None = None,
    projection_granularity: str | None = None,
    dimensions: Sequence[RiskDimension],
    partitions: SupportPartitions,
    confidence: ConfidenceLevel,
    verification_status: VerificationStatus | None,
    accepted_eligible: bool,
    accepted_ineligibility_reason: str | None = None,
    route_transition_ids: tuple[str, ...] = (),
    route_finding_ids: tuple[str, ...] = (),
    accepted_route_ids: tuple[str, ...] = (),
    rejected_route_ids: tuple[str, ...] = (),
    policy: RiskScoringPolicy,
    as_of: datetime,
    source_records: Iterable[Any] = (),
    business_impact: BusinessImpactInput | None = None,
    component_score_ids: tuple[str, ...] = (),
    component_score_views: tuple[tuple[str, str, str], ...] = (),
    component_view_fallbacks: tuple[tuple[str, str, str, str], ...] = (),
    path_level_eligibility_reason: str | None = None,
    length_penalty: float = 1.0,
    explanation: str = "derived",
    diagnostic_only: bool = False,
    extra_uncertainty_flags: Iterable[str] = (),
    extra_source_record_ids: Iterable[str] = (),
) -> RiskScore:
    """Construct an immutable validated RiskScore record."""
    dim_map = {d.name: d for d in dimensions}
    s_dim = dim_map.get("severity")
    a_dim = dim_map.get("criticality")
    e_dim = dim_map.get("exposure")
    f_dim = dim_map.get("feasibility")

    # Technical score calculation
    t_min: float | None = None
    t_max: float | None = None
    t_status = RiskScoreStatus.UNAVAILABLE
    t_kind = "unavailable"

    if s_dim and a_dim and e_dim and f_dim:
        s_low, s_high = s_dim.min_value, s_dim.max_value
        a_low, a_high = a_dim.min_value, a_dim.max_value
        e_low, e_high = e_dim.min_value, e_dim.max_value
        f_low, f_high = f_dim.min_value, f_dim.max_value

        if (
            s_low is not None
            and s_high is not None
            and a_low is not None
            and a_high is not None
            and e_low is not None
            and e_high is not None
            and f_low is not None
            and f_high is not None
        ):
            raw_low = 100.0 * s_low * a_low * e_low * f_low * length_penalty
            raw_high = 100.0 * s_high * a_high * e_high * f_high * length_penalty
            t_min, t_max = _round_outward(raw_low, raw_high)

            if (
                s_dim.status == RiskDimensionStatus.COMPLETE
                and a_dim.status == RiskDimensionStatus.COMPLETE
                and e_dim.status == RiskDimensionStatus.COMPLETE
                and f_dim.status == RiskDimensionStatus.COMPLETE
                and t_min == t_max
            ):
                t_status = RiskScoreStatus.COMPLETE
                t_kind = "complete"
            else:
                t_status = RiskScoreStatus.BOUNDED
                t_kind = "bounded"
        else:
            t_status = RiskScoreStatus.INCOMPLETE
            t_kind = "incomplete"
    else:
        t_status = RiskScoreStatus.INCOMPLETE
        t_kind = "incomplete"

    if diagnostic_only:
        t_min = t_max = None
        if view == RiskView.REJECTED:
            t_status = RiskScoreStatus.INELIGIBLE
            t_band = RiskBand.INELIGIBLE
            t_kind = "ineligible"
        else:
            t_status = RiskScoreStatus.UNAVAILABLE
            t_band = RiskBand.UNAVAILABLE
            t_kind = "unavailable"
    else:
        if view == RiskView.REJECTED:
            t_kind = "ineligible"
        elif not accepted_eligible and view == RiskView.ACCEPTED:
            t_kind = "ineligible"

        t_band = _band_for_value(t_max if t_max is not None else t_min, policy)

    # Business score calculation
    b_min: float | None = None
    b_max: float | None = None
    b_status = RiskScoreStatus.UNAVAILABLE
    b_band = RiskBand.UNAVAILABLE

    if not diagnostic_only and business_impact is not None and t_min is not None and t_max is not None:
        i_low = business_impact.impact_min
        i_high = business_impact.impact_max
        b_raw_low = (t_min * i_low)
        b_raw_high = (t_max * i_high)
        b_min, b_max = _round_outward(b_raw_low, b_raw_high)
        b_status = (
            RiskScoreStatus.COMPLETE
            if (t_status == RiskScoreStatus.COMPLETE and i_low == i_high and b_min == b_max)
            else RiskScoreStatus.BOUNDED
        )
        b_band = _band_for_value(b_max if b_max is not None else b_min, policy)

    all_records = list(source_records)
    if subject not in all_records:
        all_records.append(subject)
    if business_impact is not None and business_impact not in all_records:
        all_records.append(business_impact)

    src_ids = set()
    src_digests = set()
    for r in all_records:
        rid = getattr(r, "record_id", getattr(r, f"{type(r).__name__.lower()}_id", None))
        if rid:
            src_ids.add(str(rid))
        try:
            src_digests.add(source_content_digest(r))
        except Exception:
            pass

    for d in dimensions:
        src_ids.update(d.source_record_ids)
        src_digests.update(d.source_content_digests)
    for extra_id in extra_source_record_ids:
        if extra_id:
            src_ids.add(str(extra_id))

    # Stable ID derivation
    subject_id = getattr(
        subject,
        "record_id",
        getattr(
            subject,
            f"{subject_type}_id",
            getattr(subject, "path_id", str(subject)),
        ),
    )
    score_identity_payload = {
        "calculation_version": policy.calculation_version,
        "policy_digest": source_content_digest(policy),
        "as_of": as_of.isoformat(),
        "subject_type": subject_type,
        "subject_id": subject_id,
        "context_asset_id": context_asset_id,
        "original_endpoint_asset_id": original_endpoint_asset_id,
        "endpoint_role": endpoint_role,
        "projection_granularity": projection_granularity,
        "score_view": view.value,
        "confidence": confidence.value,
        "verification_status": verification_status.value if verification_status else None,
        "route_transition_ids": sorted(route_transition_ids),
        "route_finding_ids": sorted(route_finding_ids),
        "verified_support_record_ids": sorted(partitions.verified_support_record_ids),
        "unverified_support_record_ids": sorted(partitions.unverified_support_record_ids),
        "rejected_support_record_ids": sorted(partitions.rejected_support_record_ids),
        "invalid_support_record_ids": sorted(partitions.invalid_support_record_ids),
        "valid_supporting_observation_ids": sorted(partitions.valid_supporting_observation_ids),
        "valid_supporting_evidence_ids": sorted(partitions.valid_supporting_evidence_ids),
        "supporting_evidence_state": partitions.supporting_evidence_state,
        "has_mixed_verification": partitions.has_mixed_verification,
        "accepted_eligible": accepted_eligible,
        "accepted_ineligibility_reason": accepted_ineligibility_reason,
        "accepted_route_ids": sorted(accepted_route_ids),
        "rejected_route_ids": sorted(rejected_route_ids),
        "dimensions": [
            (d.name, d.min_value, d.max_value, d.status.value,
             d.provenance_category.value, sorted(d.source_record_ids),
             sorted(d.source_content_digests), sorted(d.uncertainty_flags), d.explanation)
            for d in dimensions
        ],
        "impact_digest": source_content_digest(business_impact) if business_impact else None,
        "component_score_ids": sorted(component_score_ids),
        "component_score_views": sorted(component_score_views),
        "component_view_fallbacks": sorted(component_view_fallbacks),
        "path_level_eligibility_reason": path_level_eligibility_reason,
        "length_penalty": length_penalty,
        "source_record_ids": sorted(src_ids),
        # Source-content digests bind the score ID to the specific record content:
        # any mutation to a source record (asset, finding, observation, etc.) will
        # change these digests and therefore produce a different score ID (§6.3).
        "source_content_digests": sorted(src_digests),
    }
    score_id = stable_id(score_identity_payload, prefix="m13-score")

    attributed_assets = [context_asset_id] if context_asset_id else []
    if original_endpoint_asset_id and original_endpoint_asset_id not in attributed_assets:
        attributed_assets.append(original_endpoint_asset_id)

    uncertainty: list[str] = []
    if partitions.invalid_support_record_ids:
        uncertainty.append("invalid_required_support")
    if partitions.has_mixed_verification:
        uncertainty.append("mixed_verification")
    for d in dimensions:
        uncertainty.extend(d.uncertainty_flags)
    for flag in extra_uncertainty_flags:
        if flag:
            uncertainty.append(str(flag))

    return RiskScore(
        score_id=score_id,
        assessment_id=assessment_id,
        subject_type=subject_type,
        subject_id=subject_id,
        context_asset_id=context_asset_id,
        original_endpoint_asset_id=original_endpoint_asset_id,
        endpoint_role=endpoint_role,
        projection_granularity=projection_granularity,
        technical_score_min=t_min,
        technical_score_max=t_max,
        technical_score_status=t_status,
        technical_risk_band=t_band,
        business_score_min=b_min,
        business_score_max=b_max,
        business_score_status=b_status,
        business_risk_band=b_band,
        score_view=view,
        accepted_eligible=accepted_eligible,
        accepted_ineligibility_reason=accepted_ineligibility_reason,
        contribution_views=(view,),
        verification_status=verification_status,
        verified_support_record_ids=partitions.verified_support_record_ids,
        unverified_support_record_ids=partitions.unverified_support_record_ids,
        rejected_support_record_ids=partitions.rejected_support_record_ids,
        invalid_support_record_ids=partitions.invalid_support_record_ids,
        valid_supporting_observation_ids=partitions.valid_supporting_observation_ids,
        valid_supporting_evidence_ids=partitions.valid_supporting_evidence_ids,
        supporting_evidence_state=partitions.supporting_evidence_state,
        has_mixed_verification=partitions.has_mixed_verification,
        confidence=confidence,
        route_transition_ids=tuple(sorted(route_transition_ids)),
        route_finding_ids=tuple(sorted(route_finding_ids)),
        accepted_route_ids=tuple(sorted(accepted_route_ids)),
        rejected_route_ids=tuple(sorted(rejected_route_ids)),
        numeric_result_kind=t_kind,
        dimensions=tuple(sorted(dimensions, key=lambda d: d.name)),
        attributed_asset_ids=tuple(sorted(attributed_assets)),
        source_record_ids=tuple(sorted(src_ids)),
        source_content_digests=tuple(sorted(src_digests)),
        component_score_ids=tuple(sorted(component_score_ids)),
        component_score_views=component_score_views,
        component_view_fallbacks=component_view_fallbacks,
        path_level_eligibility_reason=path_level_eligibility_reason,
        uncertainty_flags=tuple(sorted(set(uncertainty))),
        explanation=explanation,
        as_of=as_of,
        policy_digest=source_content_digest(policy),
        calculation_version=policy.calculation_version,
    )


# ---------------------------------------------------------------------------
# Public API 8.1: score_finding
# ---------------------------------------------------------------------------


def score_finding(
    finding: Finding,
    *,
    assets: Mapping[str, Any] | Sequence[Any],
    hosts: Mapping[str, Any] | Sequence[Any] = (),
    services: Mapping[str, Any] | Sequence[Any] = (),
    observations: Mapping[str, Any] | Sequence[Any],
    evidence: Mapping[str, Any] | Sequence[Any],
    transitions: Mapping[str, Any] | Sequence[Any] = (),
    context_asset_id: str | None = None,
    projection: Any = None,
    finding_feasibility: float | tuple[float, float] | None = None,
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy,
    as_of: datetime,
) -> tuple[RiskScore, ...]:
    """Score a Finding across applicable lifecycle views (Section 8.1)."""
    as_of = _utc(as_of)
    asset_map = _validate_unique_ids(assets, "asset")
    host_map = _validate_unique_ids(hosts, "host")
    service_map = _validate_unique_ids(services, "service")
    obs_map = _validate_unique_ids(observations, "observation")
    ev_map = _validate_unique_ids(evidence, "evidence")
    trans_map = _validate_unique_ids(transitions, "transition")
    impact_list = list(business_impact)

    # Validate duplicate impacts
    impact_keys = set()
    for imp in impact_list:
        k = (imp.subject_kind, imp.subject_id)
        if k in impact_keys:
            raise DuplicateBusinessImpactError(f"duplicate impact for {k}")
        impact_keys.add(k)

    # Resolve context asset
    context_id, resolved_asset = resolve_subject_context(
        finding,
        asset_map,
        host_map,
        service_map,
        context_asset_id=context_asset_id,
        projection=projection,
    )

    assessment_id = getattr(finding, "assessment_id")
    if getattr(resolved_asset, "assessment_id", None) != assessment_id:
        raise CrossAssessmentMappingError("resolved asset assessment does not match finding")

    # Severity & Criticality dimensions
    sev_val = policy.severity_mapping.get(finding.severity, DEFAULT_SEVERITY_MAP.get(finding.severity, 0.5))
    crit_val = policy.criticality_mapping.get(
        resolved_asset.criticality, DEFAULT_CRITICALITY_MAP.get(resolved_asset.criticality, 0.5)
    )

    sev_dim = RiskDimension(
        name="severity",
        min_value=sev_val,
        max_value=sev_val,
        status=RiskDimensionStatus.COMPLETE,
        provenance_category=RiskProvenanceCategory.MODELED,
        source_record_ids=(finding.finding_id,),
        source_content_digests=(source_content_digest(finding),),
        explanation=f"finding severity {finding.severity}",
    )
    crit_dim = RiskDimension(
        name="criticality",
        min_value=crit_val,
        max_value=crit_val,
        status=RiskDimensionStatus.COMPLETE,
        provenance_category=RiskProvenanceCategory.MODELED,
        source_record_ids=(resolved_asset.record_id,),
        source_content_digests=(source_content_digest(resolved_asset),),
        explanation=f"asset criticality {resolved_asset.criticality}",
    )

    exposure_service = None
    exposure_host_asset_id = None
    for subject_id in getattr(finding, "subject_asset_ids", ()):
        candidate = service_map.get(subject_id)
        if candidate is not None:
            exposure_service = candidate
            host = host_map.get(getattr(candidate, "host_id", None))
            exposure_host_asset_id = getattr(host, "asset_id", None) if host is not None else None
            break
    exp_dim = _resolve_exposure(
        context_id, obs_map, policy, as_of,
        service=exposure_service,
        host_asset_id=exposure_host_asset_id,
    )

    # Check finding direct support
    finding_inv, finding_valid_obs, finding_valid_ev = _check_support_records(
        assessment_id,
        finding.subject_asset_ids,
        finding.supporting_observation_ids,
        finding.evidence_ids,
        obs_map,
        ev_map,
        service_map=service_map,
        host_map=host_map,
    )

    finding_has_direct_invalid = bool(finding_inv)
    finding_is_rejected = finding.verification_status == VerificationStatus.REJECTED

    # Find linked transitions
    linked_transitions = [
        t for t in trans_map.values() if finding.finding_id in getattr(t, "finding_ids", ())
    ]

    # Evaluate linked transition routes
    route_evals = []
    for t in linked_transitions:
        t_inv, t_valid_obs, t_valid_ev = _check_support_records(
            assessment_id,
            (t.source_asset_id, t.target_asset_id),
            getattr(t, "supporting_observation_ids", ()),
            getattr(t, "evidence_ids", ()),
            obs_map,
            ev_map,
            service_map=service_map,
            host_map=host_map,
        )
        has_invalid = bool(t_inv) or finding_has_direct_invalid
        route_evals.append({
            "transition": t,
            "has_invalid": has_invalid,
            "invalid_ids": tuple(sorted(set(t_inv + finding_inv))),
            "valid_obs": t_valid_obs,
            "valid_ev": t_valid_ev,
            "is_verified": (
                t.verification_status == VerificationStatus.VERIFIED
                and finding.verification_status == VerificationStatus.VERIFIED
                and not has_invalid
            ),
            "is_unverified": (
                t.verification_status == VerificationStatus.UNVERIFIED
                or finding.verification_status == VerificationStatus.UNVERIFIED
            ) and not has_invalid and t.verification_status != VerificationStatus.REJECTED,
            "is_rejected": t.verification_status == VerificationStatus.REJECTED,
            "status": t.evaluation_status,
        })

    granularity = getattr(projection, "granularity", None)
    gran_str = granularity.value if granularity else None
    impact = _impact_for(impact_list, "asset", context_id)

    # Base records for confidence
    obs_for_conf = [obs_map[oid] for oid in finding_valid_obs if oid in obs_map]
    score_source_records = list(ev_map.values()) + list(host_map.values()) + list(service_map.values())

    scores: list[RiskScore] = []

    # Case 1: Rejected Finding
    if finding_is_rejected:
        # Rejection is terminal. Emits only rejected diagnostic record.
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=0.0,
            status=RiskDimensionStatus.INELIGIBLE,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="finding is rejected",
        )
        partitions = SupportPartitions(
            rejected_support_record_ids=(finding.finding_id,),
            invalid_support_record_ids=finding_inv,
            valid_supporting_observation_ids=finding_valid_obs,
            valid_supporting_evidence_ids=finding_valid_ev,
        )
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.REJECTED,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=finding.confidence,
                verification_status=VerificationStatus.REJECTED,
                accepted_eligible=False,
                accepted_ineligibility_reason="finding_rejected",
                route_finding_ids=(finding.finding_id,),
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + obs_for_conf + score_source_records,
                business_impact=impact,
                explanation="terminal rejection",
            )
        )
        return tuple(scores)

    # Case 2: Finding directly requires invalid support
    if finding_has_direct_invalid:
        # Finding emits ONLY potential_incomplete. No positive views.
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=1.0,
            status=RiskDimensionStatus.UNKNOWN,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="finding directly requires invalid support",
            uncertainty_flags=("incomplete", "invalid_required_support"),
        )
        partitions = SupportPartitions(
            invalid_support_record_ids=finding_inv,
            valid_supporting_observation_ids=finding_valid_obs,
            valid_supporting_evidence_ids=finding_valid_ev,
        )
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.POTENTIAL_INCOMPLETE,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([finding] + obs_for_conf),
                verification_status=finding.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="invalid_required_support",
                route_finding_ids=(finding.finding_id,),
                route_transition_ids=tuple(sorted(t.transition_id for t in linked_transitions)),
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + obs_for_conf + linked_transitions + score_source_records,
                business_impact=impact,
                explanation="incomplete due to invalid direct support",
            )
        )
        return tuple(scores)

    # Case 3: Finding direct support is valid. Evaluate routes.
    valid_verified_routes = [
        r for r in route_evals if r["is_verified"] and r["status"] == TransitionEvaluationStatus.CONDITIONS_SATISFIED
    ]
    valid_unverified_routes = [
        r for r in route_evals if r["is_unverified"] and r["status"] == TransitionEvaluationStatus.CONDITIONS_SATISFIED
    ]
    invalid_routes = [r for r in route_evals if r["has_invalid"]]
    incomplete_eval_routes = [
        r
        for r in route_evals
        if not r["has_invalid"]
        and not r["is_rejected"]
        and r["status"] in {TransitionEvaluationStatus.EVALUATION_INCOMPLETE, TransitionEvaluationStatus.NOT_EVALUATED}
    ]
    blocked_routes = [
        r
        for r in route_evals
        if not r["has_invalid"]
        and not r["is_rejected"]
        and r["status"] == TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
    ]

    # Sub-case 3a: Valid verified satisfied route exists
    if valid_verified_routes:
        v_trans = [r["transition"] for r in valid_verified_routes]
        v_t_ids = tuple(sorted(t.transition_id for t in v_trans))
        v_obs_ids = tuple(sorted(set(finding_valid_obs).union(o for r in valid_verified_routes for o in r["valid_obs"])))
        v_ev_ids = tuple(sorted(set(finding_valid_ev).union(e for r in valid_verified_routes for e in r["valid_ev"])))
        v_obs_records = [obs_map[oid] for oid in v_obs_ids if oid in obs_map]

        feas_dim = RiskDimension(
            name="feasibility",
            min_value=1.0,
            max_value=1.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.MODELED,
            source_record_ids=v_t_ids,
            explanation="verified route conditions satisfied",
        )
        partitions = SupportPartitions(
            verified_support_record_ids=tuple(sorted([finding.finding_id] + list(v_t_ids))),
            unverified_support_record_ids=(),
            rejected_support_record_ids=(),
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=v_obs_ids,
            valid_supporting_evidence_ids=v_ev_ids,
            has_mixed_verification=False,
        )
        conf = _derive_confidence([finding] + v_trans + v_obs_records)
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.ACCEPTED,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=conf,
                verification_status=VerificationStatus.VERIFIED,
                accepted_eligible=True,
                route_finding_ids=(finding.finding_id,),
                route_transition_ids=v_t_ids,
                accepted_route_ids=v_t_ids,
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + v_trans + v_obs_records + score_source_records,
                business_impact=impact,
                explanation="accepted verified route",
            )
        )

    # Sub-case 3b: Potential unverified view
    # Emit only when there are valid unverified routes whose required support closure is valid.
    # A valid verified route that co-exists with invalid/incomplete routes does NOT trigger this
    # view — invalid-support routes belong exclusively in potential_incomplete.
    all_valid_satisfied = valid_verified_routes + valid_unverified_routes
    if valid_unverified_routes:
        pu_trans = [r["transition"] for r in all_valid_satisfied]
        pu_t_ids = tuple(sorted(t.transition_id for t in pu_trans))
        pu_v_ids = tuple(sorted(t.transition_id for t in [r["transition"] for r in valid_verified_routes]))
        pu_u_ids = tuple(sorted(t.transition_id for t in [r["transition"] for r in valid_unverified_routes]))

        # Include finding verification in partitions
        verified_rec_ids = [finding.finding_id] + list(pu_v_ids) if finding.verification_status == VerificationStatus.VERIFIED else list(pu_v_ids)
        unverified_rec_ids = [finding.finding_id] + list(pu_u_ids) if finding.verification_status == VerificationStatus.UNVERIFIED else list(pu_u_ids)

        pu_obs_ids = tuple(sorted(set(finding_valid_obs).union(o for r in all_valid_satisfied for o in r["valid_obs"])))
        pu_ev_ids = tuple(sorted(set(finding_valid_ev).union(e for r in all_valid_satisfied for e in r["valid_ev"])))
        pu_obs_records = [obs_map[oid] for oid in pu_obs_ids if oid in obs_map]

        feas_dim = RiskDimension(
            name="feasibility",
            min_value=1.0,
            max_value=1.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.MODELED,
            source_record_ids=pu_t_ids,
            explanation="satisfied route conditions (potential)",
        )
        has_mixed = bool(verified_rec_ids and unverified_rec_ids)
        partitions = SupportPartitions(
            verified_support_record_ids=tuple(sorted(verified_rec_ids)),
            unverified_support_record_ids=tuple(sorted(unverified_rec_ids)),
            rejected_support_record_ids=(),
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=pu_obs_ids,
            valid_supporting_evidence_ids=pu_ev_ids,
            has_mixed_verification=has_mixed,
        )
        conf = _derive_confidence([finding] + pu_trans + pu_obs_records)
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.POTENTIAL_UNVERIFIED,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=conf,
                verification_status=VerificationStatus.UNVERIFIED,
                accepted_eligible=False,
                accepted_ineligibility_reason="potential_unverified",
                route_finding_ids=(finding.finding_id,),
                route_transition_ids=pu_t_ids,
                accepted_route_ids=pu_v_ids,
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + pu_trans + pu_obs_records + score_source_records,
                business_impact=impact,
                explanation="potential unverified route",
            )
        )

    # Sub-case 3c: Potential incomplete view (for invalid-support routes or incomplete evaluation)
    all_incomplete = invalid_routes + incomplete_eval_routes
    if all_incomplete:
        inc_trans = [r["transition"] for r in all_incomplete]
        inc_t_ids = tuple(sorted(t.transition_id for t in inc_trans))
        inc_inv_ids = tuple(sorted(set(i for r in invalid_routes for i in r["invalid_ids"])))
        inc_v_t_ids = tuple(sorted(t.transition_id for t in inc_trans if t.verification_status == VerificationStatus.VERIFIED))
        inc_u_t_ids = tuple(sorted(t.transition_id for t in inc_trans if t.verification_status == VerificationStatus.UNVERIFIED))

        v_recs = [finding.finding_id] + list(inc_v_t_ids) if finding.verification_status == VerificationStatus.VERIFIED else list(inc_v_t_ids)
        u_recs = [finding.finding_id] + list(inc_u_t_ids) if finding.verification_status == VerificationStatus.UNVERIFIED else list(inc_u_t_ids)

        has_mixed = bool(v_recs and u_recs)
        partitions = SupportPartitions(
            verified_support_record_ids=tuple(sorted(v_recs)),
            unverified_support_record_ids=tuple(sorted(u_recs)),
            rejected_support_record_ids=(),
            invalid_support_record_ids=inc_inv_ids,
            valid_supporting_observation_ids=finding_valid_obs,
            valid_supporting_evidence_ids=finding_valid_ev,
            has_mixed_verification=has_mixed,
        )
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=1.0,
            status=RiskDimensionStatus.BOUNDED,
            provenance_category=RiskProvenanceCategory.MODELED,
            source_record_ids=inc_t_ids,
            explanation="incomplete route evaluation or invalid required support",
            uncertainty_flags=("incomplete", "invalid_required_support") if inc_inv_ids else ("incomplete",),
        )
        conf = _derive_confidence([finding] + inc_trans + obs_for_conf)
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.POTENTIAL_INCOMPLETE,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=conf,
                verification_status=finding.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="invalid_required_support" if inc_inv_ids else "evaluation_incomplete",
                route_finding_ids=(finding.finding_id,),
                route_transition_ids=inc_t_ids,
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + inc_trans + obs_for_conf + score_source_records,
                business_impact=impact,
                explanation="potential incomplete route",
            )
        )

    # Sub-case 3d: Blocked view
    if blocked_routes and not valid_verified_routes and not valid_unverified_routes and not all_incomplete:
        blk_trans = [r["transition"] for r in blocked_routes]
        blk_t_ids = tuple(sorted(t.transition_id for t in blk_trans))
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=0.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.MODELED,
            source_record_ids=blk_t_ids,
            explanation="route conditions not satisfied",
        )
        partitions = SupportPartitions(
            verified_support_record_ids=(finding.finding_id,),
            unverified_support_record_ids=(),
            rejected_support_record_ids=(),
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=finding_valid_obs,
            valid_supporting_evidence_ids=finding_valid_ev,
        )
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.BLOCKED,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([finding] + blk_trans + obs_for_conf),
                verification_status=finding.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="conditions_not_satisfied",
                route_finding_ids=(finding.finding_id,),
                route_transition_ids=blk_t_ids,
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + blk_trans + obs_for_conf + score_source_records,
                business_impact=impact,
                explanation="blocked route",
            )
        )

    # Sub-case 3e: No transitions linked at all (standalone finding)
    if not linked_transitions:
        if finding_feasibility is not None:
            f_min = finding_feasibility if isinstance(finding_feasibility, (int, float)) else finding_feasibility[0]
            f_max = finding_feasibility if isinstance(finding_feasibility, (int, float)) else finding_feasibility[1]
            feas_dim = RiskDimension(
                name="feasibility",
                min_value=float(f_min),
                max_value=float(f_max),
                status=RiskDimensionStatus.COMPLETE if f_min == f_max else RiskDimensionStatus.BOUNDED,
                provenance_category=RiskProvenanceCategory.MODELED,
                explanation="finding feasibility override",
            )
        else:
            feas_dim = RiskDimension(
                name="feasibility",
                min_value=None,
                max_value=None,
                status=RiskDimensionStatus.UNKNOWN,
                provenance_category=RiskProvenanceCategory.MODELED,
                explanation="no transitions linked to finding",
            )

        view = (
            RiskView.ACCEPTED
            if finding.verification_status == VerificationStatus.VERIFIED and finding_feasibility is not None
            else RiskView.POTENTIAL_UNVERIFIED
        )
        # Standalone override does not create reachability evidence
        partitions = SupportPartitions(
            verified_support_record_ids=(finding.finding_id,) if finding.verification_status == VerificationStatus.VERIFIED else (),
            unverified_support_record_ids=(finding.finding_id,) if finding.verification_status == VerificationStatus.UNVERIFIED else (),
            rejected_support_record_ids=(),
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=finding_valid_obs,
            valid_supporting_evidence_ids=finding_valid_ev,
        )
        scores.append(
            _build_score(
                "finding",
                finding,
                view,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([finding] + obs_for_conf),
                verification_status=finding.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="no_valid_reachability_route",
                route_finding_ids=(finding.finding_id,),
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + obs_for_conf + score_source_records,
                business_impact=impact,
                explanation="standalone finding score",
            )
        )

    # Sub-case 3f: Only rejected transitions linked
    rejected_routes = [r for r in route_evals if r["is_rejected"]]
    if rejected_routes and not scores:
        rej_trans = [r["transition"] for r in rejected_routes]
        rej_t_ids = tuple(sorted(t.transition_id for t in rej_trans))
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=0.0,
            status=RiskDimensionStatus.INELIGIBLE,
            provenance_category=RiskProvenanceCategory.MODELED,
            source_record_ids=rej_t_ids,
            explanation="all linked transitions are rejected",
        )
        partitions = SupportPartitions(
            verified_support_record_ids=(finding.finding_id,) if finding.verification_status == VerificationStatus.VERIFIED else (),
            unverified_support_record_ids=(finding.finding_id,) if finding.verification_status == VerificationStatus.UNVERIFIED else (),
            rejected_support_record_ids=rej_t_ids,
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=finding_valid_obs,
            valid_supporting_evidence_ids=finding_valid_ev,
        )
        scores.append(
            _build_score(
                "finding",
                finding,
                RiskView.REJECTED,
                assessment_id=assessment_id,
                context_asset_id=context_id,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([finding] + rej_trans + obs_for_conf),
                verification_status=finding.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="transition_rejected",
                route_finding_ids=(finding.finding_id,),
                route_transition_ids=rej_t_ids,
                policy=policy,
                as_of=as_of,
                source_records=[finding, resolved_asset] + rej_trans + obs_for_conf + score_source_records,
                business_impact=impact,
                explanation="rejected route",
            )
        )

    # Sort emitted records by VIEW_ORDER
    return tuple(sorted(scores, key=lambda s: VIEW_ORDER.index(s.score_view)))


# ---------------------------------------------------------------------------
# Public API 8.2: score_transition
# ---------------------------------------------------------------------------


def score_transition(
    transition: Any,
    *,
    endpoint_role: Literal["source", "target"],
    assets: Mapping[str, Any] | Sequence[Any],
    hosts: Mapping[str, Any] | Sequence[Any],
    services: Mapping[str, Any] | Sequence[Any],
    findings: Mapping[str, Any] | Sequence[Any],
    observations: Mapping[str, Any] | Sequence[Any],
    evidence: Mapping[str, Any] | Sequence[Any],
    projection: Any,
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy,
    as_of: datetime,
) -> tuple[RiskScore, ...]:
    """Score an AttackTransition for a given endpoint role across lifecycle views (Section 8.2)."""
    if endpoint_role not in {"source", "target"}:
        raise ValueError("endpoint_role must be 'source' or 'target'")
    as_of = _utc(as_of)
    asset_map = _validate_unique_ids(assets, "asset")
    host_map = _validate_unique_ids(hosts, "host")
    service_map = _validate_unique_ids(services, "service")
    finding_map = _validate_unique_ids(findings, "finding")
    obs_map = _validate_unique_ids(observations, "observation")
    ev_map = _validate_unique_ids(evidence, "evidence")
    impact_list = list(business_impact)

    # Resolve endpoint
    (
        orig_asset_id,
        node_id,
        context_asset_id,
        resolved_asset,
    ) = resolve_transition_endpoint(projection, transition, endpoint_role)

    assessment_id = getattr(transition, "assessment_id")
    if getattr(resolved_asset, "assessment_id", None) != assessment_id:
        raise CrossAssessmentMappingError("resolved asset assessment does not match transition")

    # Criticality
    crit_val = policy.criticality_mapping.get(
        resolved_asset.criticality, DEFAULT_CRITICALITY_MAP.get(resolved_asset.criticality, 0.5)
    )
    crit_dim = RiskDimension(
        name="criticality",
        min_value=crit_val,
        max_value=crit_val,
        status=RiskDimensionStatus.COMPLETE,
        provenance_category=RiskProvenanceCategory.MODELED,
        source_record_ids=(resolved_asset.record_id,),
        source_content_digests=(source_content_digest(resolved_asset),),
        explanation=f"endpoint asset criticality {resolved_asset.criticality}",
    )

    endpoint_service = service_map.get(orig_asset_id)
    endpoint_host_asset_id = None
    if endpoint_service is not None:
        endpoint_host = host_map.get(getattr(endpoint_service, "host_id", None))
        endpoint_host_asset_id = getattr(endpoint_host, "asset_id", None) if endpoint_host is not None else None
    exp_dim = _resolve_exposure(
        context_asset_id, obs_map, policy, as_of,
        service=endpoint_service,
        host_asset_id=endpoint_host_asset_id,
    )

    # Direct support validation
    t_inv, t_valid_obs, t_valid_ev = _check_support_records(
        assessment_id,
        (transition.source_asset_id, transition.target_asset_id),
        getattr(transition, "supporting_observation_ids", ()),
        getattr(transition, "evidence_ids", ()),
        obs_map,
        ev_map,
        service_map=service_map,
        host_map=host_map,
    )

    # Linked findings
    linked_findings: list[Finding] = []
    finding_inv_ids: list[str] = []
    for fid in getattr(transition, "finding_ids", ()):
        f = finding_map.get(fid)
        if f is None:
            finding_inv_ids.append(fid)
        elif getattr(f, "assessment_id", None) != assessment_id:
            finding_inv_ids.append(fid)
        else:
            linked_findings.append(f)
            # Only accumulate invalid support from non-rejected findings.
            # A rejected finding's invalid support is quarantined: it must not
            # contaminate an independent valid transition route (Section 3.3 / F22).
            if f.verification_status != VerificationStatus.REJECTED:
                f_inv, _, _ = _check_support_records(
                    assessment_id,
                    f.subject_asset_ids,
                    f.supporting_observation_ids,
                    f.evidence_ids,
                    obs_map,
                    ev_map,
                    service_map=service_map,
                    host_map=host_map,
                )
                finding_inv_ids.extend(f_inv)

    all_invalid = tuple(sorted(set(t_inv + tuple(finding_inv_ids))))
    has_invalid_support = bool(all_invalid)
    usable_findings = [
        f for f in linked_findings
        if f.verification_status != VerificationStatus.REJECTED
    ]
    rejected_findings = [
        f for f in linked_findings
        if f.verification_status == VerificationStatus.REJECTED
    ]

    # Highest severity among linked findings
    sev_val = max(
        (policy.severity_mapping.get(f.severity, DEFAULT_SEVERITY_MAP.get(f.severity, 0.5)) for f in usable_findings),
        default=0.5,
    )
    sev_dim = RiskDimension(
        name="severity",
        min_value=sev_val,
        max_value=sev_val,
        status=RiskDimensionStatus.COMPLETE,
        provenance_category=RiskProvenanceCategory.MODELED,
        source_record_ids=tuple(sorted(f.finding_id for f in usable_findings)),
        source_content_digests=tuple(sorted(source_content_digest(f) for f in usable_findings)),
        explanation=f"transition linked severity {sev_val}",
    )

    granularity = getattr(projection, "granularity", None)
    gran_str = granularity.value if granularity else None
    impact = _impact_for(impact_list, "asset", context_asset_id)
    score_source_records = list(ev_map.values()) + list(host_map.values()) + list(service_map.values())

    scores: list[RiskScore] = []

    # Case 1: Rejected transition
    if transition.verification_status == VerificationStatus.REJECTED:
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=0.0,
            status=RiskDimensionStatus.INELIGIBLE,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="transition is rejected",
        )
        partitions = SupportPartitions(
            rejected_support_record_ids=(transition.transition_id,),
            invalid_support_record_ids=all_invalid,
            valid_supporting_observation_ids=t_valid_obs,
            valid_supporting_evidence_ids=t_valid_ev,
        )
        scores.append(
            _build_score(
                "transition",
                transition,
                RiskView.REJECTED,
                assessment_id=assessment_id,
                context_asset_id=context_asset_id,
                original_endpoint_asset_id=orig_asset_id,
                endpoint_role=endpoint_role,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=transition.confidence,
                verification_status=VerificationStatus.REJECTED,
                accepted_eligible=False,
                accepted_ineligibility_reason="transition_rejected",
                route_transition_ids=(transition.transition_id,),
                policy=policy,
                as_of=as_of,
                source_records=[transition, resolved_asset] + score_source_records,
                business_impact=impact,
                explanation="terminal transition rejection",
            )
        )
        return tuple(scores)

    # A rejected Finding is terminal for that Finding, but it is not a veto on
    # an otherwise independent valid Finding.  If every linked Finding is
    # rejected, the transition has no positive support and must remain a
    # rejected diagnostic rather than falling through to potential risk.
    if rejected_findings and not usable_findings:
        feas_dim = RiskDimension(
            name="feasibility", min_value=0.0, max_value=0.0,
            status=RiskDimensionStatus.INELIGIBLE,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="all linked findings are rejected",
        )
        partitions = SupportPartitions(
            rejected_support_record_ids=tuple(sorted(f.finding_id for f in rejected_findings)),
            invalid_support_record_ids=all_invalid,
            valid_supporting_observation_ids=t_valid_obs,
            valid_supporting_evidence_ids=t_valid_ev,
        )
        scores.append(
            _build_score(
                "transition", transition, RiskView.REJECTED,
                assessment_id=assessment_id,
                context_asset_id=context_asset_id,
                original_endpoint_asset_id=orig_asset_id,
                endpoint_role=endpoint_role,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=transition.confidence,
                verification_status=transition.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="finding_rejected",
                route_transition_ids=(transition.transition_id,),
                route_finding_ids=tuple(sorted(f.finding_id for f in rejected_findings)),
                rejected_route_ids=(transition.transition_id,),
                policy=policy,
                as_of=as_of,
                source_records=[transition, resolved_asset] + rejected_findings + score_source_records,
                business_impact=impact,
                explanation="rejected linked finding",
            )
        )
        return tuple(scores)

    # Case 2: Transition has invalid required support (or linked finding has invalid support)
    if has_invalid_support:
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=1.0,
            status=RiskDimensionStatus.UNKNOWN,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="transition requires invalid support",
            uncertainty_flags=("incomplete", "invalid_required_support"),
        )
        partitions = SupportPartitions(
            invalid_support_record_ids=all_invalid,
            valid_supporting_observation_ids=t_valid_obs,
            valid_supporting_evidence_ids=t_valid_ev,
        )
        scores.append(
            _build_score(
                "transition",
                transition,
                RiskView.POTENTIAL_INCOMPLETE,
                assessment_id=assessment_id,
                context_asset_id=context_asset_id,
                original_endpoint_asset_id=orig_asset_id,
                endpoint_role=endpoint_role,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([transition] + linked_findings),
                verification_status=transition.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="invalid_required_support",
                route_transition_ids=(transition.transition_id,),
                policy=policy,
                as_of=as_of,
                source_records=[transition, resolved_asset] + linked_findings + score_source_records,
                business_impact=impact,
                explanation="incomplete due to invalid required support",
            )
        )
        return tuple(scores)

    # Case 3: Transition is verified and conditions satisfied, no rejected finding
    all_findings_verified = bool(usable_findings) and all(
        f.verification_status == VerificationStatus.VERIFIED for f in usable_findings
    )
    is_verified_route = (
        transition.verification_status == VerificationStatus.VERIFIED
        and (all_findings_verified or not usable_findings)
    )

    eval_status = transition.evaluation_status

    if eval_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED:
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=1.0,
            max_value=1.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="transition conditions satisfied",
        )
        if is_verified_route:
            # Emits accepted view
            v_recs = [transition.transition_id] + [f.finding_id for f in usable_findings]
            partitions = SupportPartitions(
                verified_support_record_ids=tuple(sorted(v_recs)),
                unverified_support_record_ids=(),
                rejected_support_record_ids=(),
                invalid_support_record_ids=(),
                valid_supporting_observation_ids=t_valid_obs,
                valid_supporting_evidence_ids=t_valid_ev,
            )
            scores.append(
                _build_score(
                    "transition",
                    transition,
                    RiskView.ACCEPTED,
                    assessment_id=assessment_id,
                    context_asset_id=context_asset_id,
                    original_endpoint_asset_id=orig_asset_id,
                    endpoint_role=endpoint_role,
                    projection_granularity=gran_str,
                    dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                    partitions=partitions,
                    confidence=_derive_confidence([transition] + usable_findings),
                    verification_status=VerificationStatus.VERIFIED,
                    accepted_eligible=True,
                    route_transition_ids=(transition.transition_id,),
                    accepted_route_ids=(transition.transition_id,),
                    policy=policy,
                    as_of=as_of,
                    source_records=[transition, resolved_asset] + usable_findings + score_source_records,
                    business_impact=impact,
                    explanation="accepted verified transition",
                )
            )
        else:
            # Emits potential unverified view
            v_recs = [f.finding_id for f in usable_findings if f.verification_status == VerificationStatus.VERIFIED]
            if transition.verification_status == VerificationStatus.VERIFIED:
                v_recs.append(transition.transition_id)
            u_recs = [f.finding_id for f in usable_findings if f.verification_status == VerificationStatus.UNVERIFIED]
            if transition.verification_status == VerificationStatus.UNVERIFIED:
                u_recs.append(transition.transition_id)

            has_mixed = bool(v_recs and u_recs)
            partitions = SupportPartitions(
                verified_support_record_ids=tuple(sorted(v_recs)),
                unverified_support_record_ids=tuple(sorted(u_recs)),
                rejected_support_record_ids=(),
                invalid_support_record_ids=(),
                valid_supporting_observation_ids=t_valid_obs,
                valid_supporting_evidence_ids=t_valid_ev,
                has_mixed_verification=has_mixed,
            )
            scores.append(
                _build_score(
                    "transition",
                    transition,
                    RiskView.POTENTIAL_UNVERIFIED,
                    assessment_id=assessment_id,
                    context_asset_id=context_asset_id,
                    original_endpoint_asset_id=orig_asset_id,
                    endpoint_role=endpoint_role,
                    projection_granularity=gran_str,
                    dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                    partitions=partitions,
                    confidence=_derive_confidence([transition] + usable_findings),
                    verification_status=VerificationStatus.UNVERIFIED,
                    accepted_eligible=False,
                    accepted_ineligibility_reason="potential_unverified",
                    route_transition_ids=(transition.transition_id,),
                    policy=policy,
                    as_of=as_of,
                    source_records=[transition, resolved_asset] + usable_findings + score_source_records,
                    business_impact=impact,
                    explanation="potential unverified transition",
                )
            )

    elif eval_status == TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED:
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=0.0,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation="transition conditions not satisfied",
        )
        partitions = SupportPartitions(
            verified_support_record_ids=(transition.transition_id,) if transition.verification_status == VerificationStatus.VERIFIED else (),
            unverified_support_record_ids=(transition.transition_id,) if transition.verification_status == VerificationStatus.UNVERIFIED else (),
            rejected_support_record_ids=(),
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=t_valid_obs,
            valid_supporting_evidence_ids=t_valid_ev,
        )
        scores.append(
            _build_score(
                "transition",
                transition,
                RiskView.BLOCKED,
                assessment_id=assessment_id,
                context_asset_id=context_asset_id,
                original_endpoint_asset_id=orig_asset_id,
                endpoint_role=endpoint_role,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([transition] + linked_findings),
                verification_status=transition.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="conditions_not_satisfied",
                route_transition_ids=(transition.transition_id,),
                policy=policy,
                as_of=as_of,
                source_records=[transition, resolved_asset] + linked_findings + score_source_records,
                business_impact=impact,
                explanation="blocked transition",
            )
        )

    else:
        # INCOMPLETE or NOT_EVALUATED
        feas_dim = RiskDimension(
            name="feasibility",
            min_value=0.0,
            max_value=1.0,
            status=RiskDimensionStatus.BOUNDED,
            provenance_category=RiskProvenanceCategory.MODELED,
            explanation=f"transition evaluation status {eval_status}",
            uncertainty_flags=("incomplete",),
        )
        partitions = SupportPartitions(
            verified_support_record_ids=(transition.transition_id,) if transition.verification_status == VerificationStatus.VERIFIED else (),
            unverified_support_record_ids=(transition.transition_id,) if transition.verification_status == VerificationStatus.UNVERIFIED else (),
            rejected_support_record_ids=(),
            invalid_support_record_ids=(),
            valid_supporting_observation_ids=t_valid_obs,
            valid_supporting_evidence_ids=t_valid_ev,
        )
        scores.append(
            _build_score(
                "transition",
                transition,
                RiskView.POTENTIAL_INCOMPLETE,
                assessment_id=assessment_id,
                context_asset_id=context_asset_id,
                original_endpoint_asset_id=orig_asset_id,
                endpoint_role=endpoint_role,
                projection_granularity=gran_str,
                dimensions=(sev_dim, crit_dim, exp_dim, feas_dim),
                partitions=partitions,
                confidence=_derive_confidence([transition] + linked_findings),
                verification_status=transition.verification_status,
                accepted_eligible=False,
                accepted_ineligibility_reason="evaluation_incomplete",
                route_transition_ids=(transition.transition_id,),
                policy=policy,
                as_of=as_of,
                source_records=[transition, resolved_asset] + linked_findings + score_source_records,
                business_impact=impact,
                explanation="incomplete transition evaluation",
            )
        )

    return tuple(sorted(scores, key=lambda s: VIEW_ORDER.index(s.score_view)))


# ---------------------------------------------------------------------------
# Public API 8.3: score_attack_path
# ---------------------------------------------------------------------------


def _validate_path_component_score(
    score: RiskScore,
    *,
    assessment_id: str,
    gran_str: str | None,
    expected_key: tuple[str, str | None, str] | None = None,
) -> None:
    """Validate that a transition component score matches path assessment, endpoint, granularity, and key."""
    if not isinstance(score, RiskScore):
        raise InconsistentEndpointMappingError("transition_scores entries must be RiskScore instances")
    if score.subject_type != "transition":
        raise InconsistentEndpointMappingError("transition_scores must have subject_type 'transition'")
    if score.assessment_id != assessment_id:
        raise CrossAssessmentScoreError(
            f"transition score {score.score_id} assessment does not match path assessment",
            assessment_id=assessment_id,
            diagnostic_ids=(score.score_id,),
        )
    if score.endpoint_role != "target":
        raise InconsistentEndpointMappingError(
            f"transition score {score.score_id} has invalid endpoint_role {score.endpoint_role!r}; expected 'target'",
            assessment_id=assessment_id,
            diagnostic_ids=(score.score_id,),
        )
    if gran_str is not None and score.projection_granularity is not None and score.projection_granularity != gran_str:
        raise InconsistentEndpointMappingError(
            f"transition score {score.score_id} granularity {score.projection_granularity!r} != projection {gran_str!r}",
            assessment_id=assessment_id,
            diagnostic_ids=(score.score_id,),
        )
    if expected_key is not None:
        if not isinstance(expected_key, tuple) or len(expected_key) != 3:
            raise InconsistentEndpointMappingError(f"invalid transition_scores key {expected_key!r}")
        exp_tid, exp_asset, exp_view = expected_key
        if score.subject_id != exp_tid:
            raise InconsistentEndpointMappingError(
                f"transition score {score.score_id} subject_id {score.subject_id!r} != key {exp_tid!r}",
                assessment_id=assessment_id,
                diagnostic_ids=(score.score_id,),
            )
        if score.context_asset_id != exp_asset:
            raise InconsistentEndpointMappingError(
                f"transition score {score.score_id} context_asset_id {score.context_asset_id!r} != key {exp_asset!r}",
                assessment_id=assessment_id,
                diagnostic_ids=(score.score_id,),
            )
        if score.score_view.value != exp_view:
            raise InconsistentEndpointMappingError(
                f"transition score {score.score_id} score_view {score.score_view.value!r} != key {exp_view!r}",
                assessment_id=assessment_id,
                diagnostic_ids=(score.score_id,),
            )


def score_attack_path(
    path: Any,
    *,
    projection: Any,
    transition_scores: Mapping[tuple[str, str, str], RiskScore] | Iterable[RiskScore],
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy | None = None,
    as_of: datetime | None = None,
    **kwargs,
) -> tuple[RiskScore, ...]:
    """Score a TraceableAttackPath across applicable lifecycle views (Section 8.3 / Revision 7)."""
    policy = policy or RiskScoringPolicy("m13-default", "m13-v2")
    as_of = _utc(as_of or datetime.now(timezone.utc))

    assessment_id = getattr(path, "assessment_id")
    if getattr(projection, "assessment_id", None) != assessment_id:
        raise CrossAssessmentMappingError("projection assessment does not match attack path")

    granularity = getattr(projection, "granularity", None)
    gran_str = granularity.value if granularity else None

    # Index and validate transition scores: key = (transition_id, target_asset_id, score_view)
    score_map: dict[tuple[str, str | None, str], RiskScore] = {}
    if isinstance(transition_scores, Mapping):
        for k3, s in transition_scores.items():
            _validate_path_component_score(
                s, assessment_id=assessment_id, gran_str=gran_str, expected_key=k3
            )
            score_map[k3] = s
    else:
        for s in transition_scores:
            _validate_path_component_score(s, assessment_id=assessment_id, gran_str=gran_str)
            k3 = (s.subject_id, s.context_asset_id, s.score_view.value)
            if k3 in score_map:
                if score_map[k3].score_id != s.score_id:
                    raise InconsistentEndpointMappingError(f"conflicting score for key {k3}")
                raise DuplicateIdError(f"duplicate transition score key {k3}")
            score_map[k3] = s

    if not score_map:
        raise MissingPathComponentViewError("path has no transition component scores")

    # Step 2: Select primary lifecycle view from representative states only
    # Precedence: REJECTED > SCENARIO > BLOCKED > STRUCTURAL > POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED
    # Approach B: Numeric aggregation only for all-blocked, all-incomplete, and all-satisfied paths.
    # SCENARIO, STRUCTURAL, mixed BLOCKED, mixed POTENTIAL_INCOMPLETE, and REJECTED are always diagnostic-only.
    rep_transitions = [hop.representative_transition for hop in path.hops]
    has_rejected = any(t.verification_status == VerificationStatus.REJECTED for t in rep_transitions)
    has_modeled = any(t.evidence_type == EvidenceType.MODELED for t in rep_transitions)
    has_blocked = any(t.evaluation_status == TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED for t in rep_transitions)
    all_not_evaluated = all(t.evaluation_status == TransitionEvaluationStatus.NOT_EVALUATED for t in rep_transitions)
    has_incomplete_eval = any(
        t.evaluation_status in (
            TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
            TransitionEvaluationStatus.NOT_EVALUATED,
        )
        for t in rep_transitions
    )
    all_blocked = all(t.evaluation_status == TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED for t in rep_transitions)
    all_incomplete_eval = all(
        t.evaluation_status in (
            TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
            TransitionEvaluationStatus.NOT_EVALUATED,
        )
        for t in rep_transitions
    )

    if has_rejected:
        requested_view = RiskView.REJECTED
        diagnostic_only = True
    elif has_modeled:
        requested_view = RiskView.SCENARIO
        diagnostic_only = True
    elif has_blocked:
        requested_view = RiskView.BLOCKED
        diagnostic_only = not all_blocked
    elif all_not_evaluated:
        requested_view = RiskView.STRUCTURAL
        diagnostic_only = True
    elif has_incomplete_eval:
        requested_view = RiskView.POTENTIAL_INCOMPLETE
        diagnostic_only = not all_incomplete_eval
    else:
        requested_view = RiskView.POTENTIAL_UNVERIFIED
        diagnostic_only = False

    # Step 3: Resolve required component scores (no cross-view fabrication/substitution)
    resolved_targets: list[tuple[Any, Any, str, str]] = []
    for hop in path.hops:
        rep = hop.representative_transition
        rep_id = rep.transition_id
        _, resolved_target_id, _ = resolve_asset_for_node(projection, hop.target_node_id)
        resolved_targets.append((hop, rep, rep_id, resolved_target_id))

    components: list[RiskScore] = []
    component_views: list[tuple[str, str, str]] = []
    fallbacks: list[tuple[str, str, str, str]] = []

    for _, rep, rep_id, resolved_target_id in resolved_targets:
        # Fail closed if any supplied score for this representative/target carries invalid support
        for s in score_map.values():
            if s.subject_id == rep_id and s.context_asset_id in (resolved_target_id, None) and s.invalid_support_record_ids:
                raise MissingPathComponentViewError(
                    "invalid_required_support",
                    assessment_id=assessment_id,
                    diagnostic_ids=(rep_id,),
                )

        if requested_view == RiskView.REJECTED:
            hop_requires_component = rep.verification_status == VerificationStatus.REJECTED
        elif requested_view == RiskView.BLOCKED:
            hop_requires_component = (
                True if not diagnostic_only else rep.evaluation_status == TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
            )
        elif requested_view == RiskView.POTENTIAL_INCOMPLETE:
            hop_requires_component = (
                True
                if not diagnostic_only
                else rep.evaluation_status in (
                    TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
                    TransitionEvaluationStatus.NOT_EVALUATED,
                )
            )
        elif requested_view in (RiskView.STRUCTURAL, RiskView.SCENARIO):
            hop_requires_component = False
        else:
            hop_requires_component = True

        if not hop_requires_component:
            continue

        exact_key = (rep_id, resolved_target_id, requested_view.value)
        matched_score: RiskScore | None = score_map.get(exact_key)
        expected_matched_view = requested_view.value

        if matched_score is None and requested_view == RiskView.POTENTIAL_UNVERIFIED:
            # Sole permitted fallback: verified, non-rejected, non-scenario ACCEPTED score
            fallback_key = (rep_id, resolved_target_id, RiskView.ACCEPTED.value)
            fallback_score = score_map.get(fallback_key)
            if fallback_score is not None:
                if (
                    fallback_score.verification_status == VerificationStatus.VERIFIED
                    and not fallback_score.rejected_support_record_ids
                    and not fallback_score.invalid_support_record_ids
                    and getattr(rep, "evidence_type", None) != EvidenceType.MODELED
                ):
                    matched_score = fallback_score
                    expected_matched_view = RiskView.ACCEPTED.value
                    fallbacks.append((
                        requested_view.value,
                        RiskView.ACCEPTED.value,
                        fallback_score.score_id,
                        "verified_component_evidence",
                    ))
                    component_views.append((
                        fallback_score.score_id,
                        requested_view.value,
                        RiskView.ACCEPTED.value,
                    ))

        if matched_score is None:
            for s in score_map.values():
                if s.subject_id == rep_id and s.invalid_support_record_ids:
                    raise MissingPathComponentViewError(
                        "invalid_required_support",
                        assessment_id=assessment_id,
                        diagnostic_ids=(rep_id,),
                    )
            raise MissingPathComponentViewError(
                f"missing component view for {rep_id} (requested={requested_view.value})",
                assessment_id=assessment_id,
                diagnostic_ids=(rep_id,),
            )

        _validate_path_component_score(
            matched_score,
            assessment_id=assessment_id,
            gran_str=gran_str,
            expected_key=(rep_id, resolved_target_id, expected_matched_view),
        )

        if matched_score.invalid_support_record_ids:
            raise MissingPathComponentViewError(
                "invalid_required_support",
                assessment_id=assessment_id,
                diagnostic_ids=(rep_id,),
            )

        if (matched_score.score_id, requested_view.value, matched_score.score_view.value) not in component_views:
            component_views.append((
                matched_score.score_id,
                requested_view.value,
                matched_score.score_view.value,
            ))
        components.append(matched_score)

    # Step 4: Bottleneck dimension aggregation (numeric views only) and dimension completeness check
    bottleneck_dims: list[RiskDimension] = []
    dim_names = ("severity", "criticality", "exposure", "feasibility")
    extra_flags: list[str] = []

    if not diagnostic_only:
        for dname in dim_names:
            lows = []
            highs = []
            for c in components:
                cd = next((d for d in c.dimensions if d.name == dname), None)
                if cd and cd.min_value is not None and cd.max_value is not None:
                    lows.append(cd.min_value)
                    highs.append(cd.max_value)
            if len(lows) == len(components):
                b_low = min(lows)
                b_high = min(highs)
                b_status = RiskDimensionStatus.COMPLETE if b_low == b_high else RiskDimensionStatus.BOUNDED
                bottleneck_dims.append(
                    RiskDimension(
                        name=dname,
                        min_value=b_low,
                        max_value=b_high,
                        status=b_status,
                        provenance_category=RiskProvenanceCategory.MODELED,
                        source_record_ids=tuple(sorted(c.score_id for c in components)),
                        explanation=f"bottleneck path {dname}",
                    )
                )

        if requested_view == RiskView.POTENTIAL_UNVERIFIED:
            dims_complete = all(
                (cd := next((d for d in c.dimensions if d.name == dname), None)) is not None
                and cd.min_value is not None
                and cd.max_value is not None
                and cd.status == RiskDimensionStatus.COMPLETE
                for c in components
                for dname in dim_names
            )
            if not dims_complete:
                extra_flags.append("incomplete_dimensions")

    # Path length penalty factor
    hop_count = len(path.hops)
    length_penalty = 1.0 / (1.0 + policy.path_length_penalty_lambda * max(0, hop_count - 1))

    # Path-level impact (MUST be path-scoped, never from asset)
    path_impact = _impact_for(business_impact, "path", path.path_id)

    # Support partitions & confidence
    verified_ids = tuple(sorted(set(x for c in components for x in c.verified_support_record_ids)))
    unverified_ids = tuple(sorted(set(x for c in components for x in c.unverified_support_record_ids)))
    rejected_ids = tuple(sorted(set(x for c in components for x in c.rejected_support_record_ids)))
    valid_obs = tuple(sorted(set(x for c in components for x in c.valid_supporting_observation_ids)))
    valid_ev = tuple(sorted(set(x for c in components for x in c.valid_supporting_evidence_ids)))

    has_mixed = bool(verified_ids and unverified_ids)
    partitions = SupportPartitions(
        verified_support_record_ids=verified_ids,
        unverified_support_record_ids=unverified_ids,
        rejected_support_record_ids=rejected_ids,
        invalid_support_record_ids=(),
        valid_supporting_observation_ids=valid_obs,
        valid_supporting_evidence_ids=valid_ev,
        has_mixed_verification=has_mixed,
    )

    granularity = getattr(projection, "granularity", None)
    gran_str = granularity.value if granularity else None

    path_conf = _derive_confidence(components) if components else path.overall_confidence

    if requested_view == RiskView.REJECTED:
        path_ver_status = VerificationStatus.REJECTED
    elif requested_view in (RiskView.BLOCKED, RiskView.STRUCTURAL):
        path_ver_status = path.verification_status
    else:
        path_ver_status = VerificationStatus.UNVERIFIED

    rep_ids = tuple(sorted(rep.transition_id for _, rep, _, _ in resolved_targets))
    rejected_alt_ids = tuple(sorted({
        alt.transition_id
        for hop in path.hops
        for alt in hop.alternative_transitions
        if alt.verification_status == VerificationStatus.REJECTED
    }))

    for _, rep, _, _ in resolved_targets:
        extra_flags.append(
            f"path_state:{rep.transition_id}:{rep.evaluation_status.value}:"
            f"{rep.verification_status.value}:{rep.evidence_type.value}"
        )
    if diagnostic_only:
        extra_flags.append("diagnostic_only")

    mode_label = "diagnostic_only" if diagnostic_only else "numeric_bottleneck"
    explanation = f"path {requested_view.value} ({mode_label})"

    path_score = _build_score(
        "path",
        path,
        requested_view,
        assessment_id=assessment_id,
        context_asset_id=None,
        projection_granularity=gran_str,
        dimensions=bottleneck_dims,
        partitions=partitions,
        confidence=path_conf,
        verification_status=path_ver_status,
        accepted_eligible=False,
        accepted_ineligibility_reason="path_verified_false",
        route_transition_ids=rep_ids,
        rejected_route_ids=rejected_alt_ids,
        policy=policy,
        as_of=as_of,
        source_records=list(components) + [path],
        business_impact=path_impact,
        component_score_ids=tuple(sorted(c.score_id for c in components)),
        component_score_views=tuple(sorted(component_views)),
        component_view_fallbacks=tuple(sorted(fallbacks)),
        path_level_eligibility_reason="path_verified_false",
        length_penalty=length_penalty,
        explanation=explanation,
        diagnostic_only=diagnostic_only,
        extra_uncertainty_flags=extra_flags,
        extra_source_record_ids=(path.path_id,) + rep_ids,
    )

    return (path_score,)


__all__ = ["score_finding", "score_transition", "score_attack_path"]
