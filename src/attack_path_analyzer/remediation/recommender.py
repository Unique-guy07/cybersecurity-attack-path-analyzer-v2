"""Milestone 14 Stage 3: Deterministic candidate generation and remediation ranking."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from ..attack_transitions.models import TraceableAttackPath
from ..conditions import get_condition_identifiers
from ..graph_projection import GraphProjection
from ..risk_scoring.models import (
    BusinessImpactInput,
    RiskScore,
    RiskScoringPolicy,
    RiskView,
)
from ..security_models import (
    Asset,
    AttackTransition,
    Finding,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from ..security_serialization import LoadedAssessmentBundle
from .comparator import summarize_mitigation_comparison
from .errors import (
    CrossAssessmentMitigationError,
    DuplicateActionError,
    InvalidMitigationScenarioError,
)
from .grouping import group_path_scores_by_logical_path
from .models import (
    DomainMitigationScenario,
    MitigationAction,
    MitigationActionType,
    RemediationRecommendation,
    SIMULATION_DISCLAIMER,
    _require_utc_datetime,
)
from .simulator import (
    _collect_protected_and_entry_assets,
    _service_linked_transitions,
    simulate_domain_mitigation,
)


def _iter_hop_transitions(path: TraceableAttackPath) -> tuple[AttackTransition, ...]:
    items: list[AttackTransition] = []
    for hop in path.hops:
        items.append(hop.representative_transition)
        items.extend(hop.alternative_transitions)
    return tuple(items)


def _select_firewall_candidate(
    trans: AttackTransition,
    *,
    asm_id: str,
    asset_by_id: Mapping[str, Asset],
    service_by_asset_id: Mapping[str, Service],
    finding_by_id: Mapping[str, Finding],
    entry_assets: set[str],
) -> MitigationAction | None:
    """Select the modeled firewall target by inspecting both transition endpoints.

    Targeting rules:
      1. If exactly one endpoint is a Service asset, generate a service-specific
         FIREWALL_BLOCK(target_service_ids=...) rather than a host-wide asset block.
      2. If both endpoints are Service assets, prefer the endpoint referenced by linked
         findings' subject_asset_ids, falling back to the target service.
      3. If neither endpoint is a Service asset, prefer the finding-attributed non-entry
         endpoint, falling back to the non-entry target asset (or source if target is entry).
    """
    src_svc = service_by_asset_id.get(trans.source_asset_id)
    tgt_svc = service_by_asset_id.get(trans.target_asset_id)

    finding_subjects = {
        aid
        for fid in trans.finding_ids
        if fid in finding_by_id
        for aid in finding_by_id[fid].subject_asset_ids
    }

    chosen_svc: Service | None = None
    if tgt_svc is not None and src_svc is None:
        chosen_svc = tgt_svc
    elif src_svc is not None and tgt_svc is None:
        chosen_svc = src_svc
    elif src_svc is not None and tgt_svc is not None:
        if trans.source_asset_id in finding_subjects and trans.target_asset_id not in finding_subjects:
            chosen_svc = src_svc
        else:
            chosen_svc = tgt_svc

    if chosen_svc is not None:
        return MitigationAction(
            assessment_id=asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label=f"Firewall block service {chosen_svc.service_name} ({chosen_svc.protocol}/{chosen_svc.port_number})",
            target_service_ids=(chosen_svc.record_id,),
            rationale=f"Block network access involving service {chosen_svc.record_id}",
        )

    chosen_asset_id: str | None = None
    if (
        trans.source_asset_id in finding_subjects
        and trans.target_asset_id not in finding_subjects
        and trans.source_asset_id not in entry_assets
        and trans.source_asset_id in asset_by_id
    ):
        chosen_asset_id = trans.source_asset_id
    elif trans.target_asset_id in asset_by_id and trans.target_asset_id not in entry_assets:
        chosen_asset_id = trans.target_asset_id
    elif trans.source_asset_id in asset_by_id and trans.source_asset_id not in entry_assets:
        chosen_asset_id = trans.source_asset_id
    elif trans.target_asset_id in asset_by_id:
        chosen_asset_id = trans.target_asset_id

    if chosen_asset_id is None:
        return None
    asset = asset_by_id[chosen_asset_id]
    return MitigationAction(
        assessment_id=asm_id,
        action_type=MitigationActionType.FIREWALL_BLOCK,
        label=f"Firewall block traffic for {asset.display_name}",
        target_asset_ids=(asset.record_id,),
        rationale=f"Block network transitions on asset {asset.record_id}",
    )


def generate_candidate_mitigations(
    bundle: LoadedAssessmentBundle,
    paths: Sequence[TraceableAttackPath],
    path_scores: Sequence[RiskScore],
    *,
    projection: GraphProjection | None = None,
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
) -> tuple[MitigationAction, ...]:
    """Deterministically generate valid candidate MitigationActions from paths and findings.

    Eligibility & generation rules:
      - Paths classified as RiskView.REJECTED or RiskView.BLOCKED are skipped;
        RiskView.SCENARIO (modeled) paths remain eligible so candidate mitigations for
        modeled attack chains can still be evaluated and ranked by path elimination.
      - PATCH_FINDING for unique finding IDs on non-rejected, non-blocked hop transitions
        (including parallel alternative_transitions).
      - FIREWALL_BLOCK inspecting both transition endpoints when condition models
        ``firewall_blocked``, preferring service-specific actions over host-wide actions.
      - DISABLE_SERVICE for services directly referenced as transition endpoints.
      - ISOLATE_ASSET for intermediate (non-entry, non-target) assets along paths.
      - CONDITION_OVERRIDE is intentionally NOT auto-generated: safe override polarity for
        arbitrary condition variables cannot be inferred without risking empirical
        contradictions or fabricated security assumptions. Callers requiring custom
        condition overrides must pass them explicitly via ``candidate_actions``.
    """
    if not isinstance(bundle, LoadedAssessmentBundle):
        raise TypeError(
            f"bundle must be LoadedAssessmentBundle, got {type(bundle).__name__}"
        )
    if projection is not None and not isinstance(projection, GraphProjection):
        raise TypeError(
            f"projection must be GraphProjection or None, got {type(projection).__name__}"
        )

    asm_id = bundle.assessment.record_id
    if projection is not None and projection.assessment_id is not None and projection.assessment_id != asm_id:
        raise CrossAssessmentMitigationError(
            f"Projection assessment_id '{projection.assessment_id}' does not match bundle '{asm_id}'",
            assessment_id=asm_id,
        )

    if isinstance(paths, (str, bytes)):
        raise TypeError("paths must be a sequence of TraceableAttackPath instances")
    for p in paths:
        if not isinstance(p, TraceableAttackPath):
            raise TypeError(f"paths items must be TraceableAttackPath, got {type(p).__name__}")
        if p.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                f"Path '{p.path_id}' assessment_id '{p.assessment_id}' does not match '{asm_id}'",
                assessment_id=asm_id,
                diagnostic_ids=(p.path_id,),
            )

    grouped = group_path_scores_by_logical_path(path_scores, assessment_id=asm_id)
    for p in paths:
        if (asm_id, p.path_id) not in grouped:
            raise InvalidMitigationScenarioError(
                f"Missing M13 RiskScore for path '{p.path_id}'",
                assessment_id=asm_id,
                diagnostic_ids=(p.path_id,),
            )

    asset_by_id = {a.record_id: a for a in bundle.assets}
    finding_by_id = {f.record_id: f for f in bundle.findings}
    service_by_asset_id = {s.asset_id: s for s in bundle.services}

    if projection is not None:
        entry_assets, target_assets = _collect_protected_and_entry_assets(
            bundle, projection, entry_point_ids=entry_point_ids, target_ids=target_ids
        )
    else:
        entry_assets = {a.record_id for a in bundle.assets if "entry_point" in a.tags}
        target_assets = {a.record_id for a in bundle.assets if "protected_target" in a.tags}
        if entry_point_ids is not None:
            entry_assets.update(entry_point_ids)
        if target_ids is not None:
            target_assets.update(target_ids)

    candidates: dict[str, MitigationAction] = {}

    def _register(action: MitigationAction | None) -> None:
        if action is None:
            return
        assert action.action_id is not None
        candidates.setdefault(action.action_id, action)

    for path in paths:
        grp = grouped[(asm_id, path.path_id)]
        if grp.dominant_view in (RiskView.REJECTED, RiskView.BLOCKED):
            continue

        for trans in _iter_hop_transitions(path):
            if (
                trans.verification_status == VerificationStatus.REJECTED
                or trans.evaluation_status == TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
            ):
                continue

            cond_idents = (
                get_condition_identifiers(trans.condition)
                if trans.condition is not None
                else frozenset()
            )

            # 1. PATCH_FINDING candidates
            for fid in trans.finding_ids:
                if fid in finding_by_id:
                    finding = finding_by_id[fid]
                    _register(
                        MitigationAction(
                            assessment_id=asm_id,
                            action_type=MitigationActionType.PATCH_FINDING,
                            label=f"Patch finding: {finding.title}",
                            target_finding_ids=(fid,),
                            rationale=f"Mitigate vulnerability finding {fid}",
                        )
                    )

            # 2. FIREWALL_BLOCK candidates (inspecting both endpoints)
            if "firewall_blocked" in cond_idents:
                _register(
                    _select_firewall_candidate(
                        trans,
                        asm_id=asm_id,
                        asset_by_id=asset_by_id,
                        service_by_asset_id=service_by_asset_id,
                        finding_by_id=finding_by_id,
                        entry_assets=entry_assets,
                    )
                )

            # 3. DISABLE_SERVICE candidates (only when transition directly references service.asset_id)
            for endpoint_asset_id in (trans.source_asset_id, trans.target_asset_id):
                svc = service_by_asset_id.get(endpoint_asset_id)
                if svc is not None and _service_linked_transitions(bundle.transitions, svc.asset_id):
                    _register(
                        MitigationAction(
                            assessment_id=asm_id,
                            action_type=MitigationActionType.DISABLE_SERVICE,
                            label=f"Disable service {svc.service_name} ({svc.protocol}/{svc.port_number})",
                            target_service_ids=(svc.record_id,),
                            rationale=f"Disable service {svc.record_id} directly linked to transition endpoints",
                        )
                    )

        # 4. ISOLATE_ASSET candidates for intermediate (non-entry, non-target) assets
        for node_id in path.node_ids:
            if projection is not None and projection.graph.has_node(node_id):
                asset_id = projection.get_asset(node_id).record_id
            else:
                asset_id = node_id
            if asset_id in entry_assets or asset_id in target_assets:
                continue
            asset = asset_by_id.get(asset_id)
            if asset is None:
                continue
            _register(
                MitigationAction(
                    assessment_id=asm_id,
                    action_type=MitigationActionType.ISOLATE_ASSET,
                    label=f"Isolate intermediate asset {asset.display_name}",
                    target_asset_ids=(asset_id,),
                    rationale=f"Isolate intermediate asset {asset_id} along attack path",
                )
            )

    return tuple(
        sorted(
            candidates.values(),
            key=lambda a: (a.action_type.value, a.action_id or ""),
        )
    )


def recommend_remediations(
    *,
    bundle: LoadedAssessmentBundle,
    projection: GraphProjection,
    baseline_paths: Sequence[TraceableAttackPath],
    baseline_finding_scores: Sequence[RiskScore] = (),
    baseline_transition_scores: Sequence[RiskScore] = (),
    baseline_path_scores: Sequence[RiskScore] = (),
    candidate_actions: Sequence[MitigationAction] | None = None,
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
    max_paths: int | None = 100,
    max_depth: int | None = None,
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy | None = None,
    as_of: datetime | None = None,
    baseline_context: Mapping[str, Any] | None = None,
    empirical_facts: Mapping[str, Any] | None = None,
) -> tuple[RemediationRecommendation, ...]:
    """Simulate and deterministically rank candidate mitigations without double counting.

    Deterministic ranking policy (Revision 3 Section 9):
      1. Technical risk reduction (descending)
      2. Business risk reduction (descending)
      3. Unique logical paths eliminated or blocked (descending)
      4. Action type (ascending)
      5. Stable action ID (ascending)
    """
    if not isinstance(bundle, LoadedAssessmentBundle):
        raise TypeError(
            f"bundle must be LoadedAssessmentBundle, got {type(bundle).__name__}"
        )
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be GraphProjection, got {type(projection).__name__}")

    active_policy = policy or RiskScoringPolicy("m13-default", "m13-v2")
    if active_policy.calculation_version != "m13-v2":
        raise InvalidMitigationScenarioError(
            f"M14 requires M13 'm13-v2' calculation_version, got {active_policy.calculation_version!r}",
            assessment_id=bundle.assessment.record_id,
        )
    active_as_of = _require_utc_datetime(
        as_of if as_of is not None else datetime.now(timezone.utc),
        "as_of",
    )

    asm_id = bundle.assessment.record_id
    if projection.assessment_id is not None and projection.assessment_id != asm_id:
        raise CrossAssessmentMitigationError(
            f"Projection assessment_id '{projection.assessment_id}' does not match bundle '{asm_id}'",
            assessment_id=asm_id,
        )

    if candidate_actions is None:
        effective_actions = generate_candidate_mitigations(
            bundle,
            baseline_paths,
            baseline_path_scores,
            projection=projection,
            entry_point_ids=entry_point_ids,
            target_ids=target_ids,
        )
    else:
        if isinstance(candidate_actions, (str, bytes)) or not isinstance(candidate_actions, Sequence):
            raise TypeError("candidate_actions must be a sequence of MitigationAction instances")
        deduped: dict[str, MitigationAction] = {}
        for act in candidate_actions:
            if not isinstance(act, MitigationAction):
                raise TypeError(
                    f"candidate_actions items must be MitigationAction, got {type(act).__name__}"
                )
            if act.assessment_id != asm_id:
                raise CrossAssessmentMitigationError(
                    f"Candidate action '{act.action_id}' assessment_id mismatch",
                    assessment_id=asm_id,
                    diagnostic_ids=(act.action_id or "",),
                )
            assert act.action_id is not None
            if act.action_id in deduped:
                if deduped[act.action_id].canonical_payload() != act.canonical_payload():
                    raise DuplicateActionError(
                        f"Duplicate action_id '{act.action_id}' refers to conflicting action payloads",
                        assessment_id=asm_id,
                        diagnostic_ids=(act.action_id,),
                    )
            else:
                deduped[act.action_id] = act
        effective_actions = tuple(
            sorted(deduped.values(), key=lambda a: (a.action_type.value, a.action_id or ""))
        )

    if not effective_actions:
        return ()

    evaluated: list[tuple[tuple[float, float, int, str, str], MitigationAction, float, float, int, Any]] = []
    for action in effective_actions:
        scenario = DomainMitigationScenario(
            assessment_id=asm_id,
            name=f"Candidate: {action.label}",
            actions=(action,),
            created_at=active_as_of,
        )
        comparison = simulate_domain_mitigation(
            scenario,
            bundle=bundle,
            projection=projection,
            baseline_paths=baseline_paths,
            baseline_finding_scores=baseline_finding_scores,
            baseline_transition_scores=baseline_transition_scores,
            baseline_path_scores=baseline_path_scores,
            entry_point_ids=entry_point_ids,
            target_ids=target_ids,
            max_paths=max_paths,
            max_depth=max_depth,
            business_impact=business_impact,
            policy=active_policy,
            as_of=active_as_of,
            baseline_context=baseline_context,
            empirical_facts=empirical_facts,
        )
        deltas = summarize_mitigation_comparison(comparison)
        sort_key = (
            -deltas.technical_peak_reduction,
            -deltas.business_peak_reduction,
            -deltas.paths_eliminated_or_blocked,
            action.action_type.value,
            action.action_id or "",
        )
        evaluated.append(
            (
                sort_key,
                action,
                deltas.technical_peak_reduction,
                deltas.business_peak_reduction,
                deltas.paths_eliminated_or_blocked,
                comparison,
            )
        )

    evaluated.sort(key=lambda item: item[0])

    recommendations: list[RemediationRecommendation] = []
    for rank_idx, (_, action, tech_red, bus_red, path_count, comparison) in enumerate(
        evaluated, start=1
    ):
        recommendations.append(
            RemediationRecommendation(
                rank=rank_idx,
                action=action,
                technical_peak_reduction=tech_red,
                business_peak_reduction=bus_red,
                paths_eliminated_or_blocked=path_count,
                comparison=comparison,
                verification_status=VerificationStatus.UNVERIFIED,
                simulation_disclaimer=SIMULATION_DISCLAIMER,
            )
        )

    return tuple(recommendations)


__all__ = [
    "generate_candidate_mitigations",
    "recommend_remediations",
]
