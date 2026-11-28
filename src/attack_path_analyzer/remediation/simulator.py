"""Milestone 14 Stage 2: Non-destructive domain mitigation simulator."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from ..attack_transitions.condition_builder import EvaluationConflictError
from ..attack_transitions.evaluator import evaluate_transition
from ..attack_transitions.models import TraceableAttackPath
from ..attack_transitions.path_tracer import PathTracer
from ..conditions import get_condition_identifiers
from ..graph_projection import GraphProjection, ProjectionGranularity
from ..risk_scoring.aggregation import build_assessment_risk_summary
from ..risk_scoring.models import (
    BusinessImpactInput,
    RiskScore,
    RiskScoringPolicy,
    RiskView,
)
from ..risk_scoring.scoring import score_attack_path, score_transition
from ..security_models import (
    AttackTransition,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from ..security_serialization import LoadedAssessmentBundle
from ..traversal import find_simple_paths
from .errors import (
    CrossAssessmentMitigationError,
    InvalidMitigationScenarioError,
    InvalidMitigationTargetError,
    MitigationConflictError,
)
from .grouping import group_path_scores_by_logical_path
from .models import (
    DomainMitigationComparison,
    DomainMitigationScenario,
    LogicalPathRiskGroup,
    MitigationAction,
    MitigationActionType,
    PathMitigationOutcome,
    PathMitigationStatus,
    SIMULATION_DISCLAIMER,
    TargetMitigationOutcome,
    TargetReachabilityStatus,
    _require_utc_datetime,
)

_EVAL_PRIORITY = {
    TransitionEvaluationStatus.CONDITIONS_SATISFIED: 0,
    TransitionEvaluationStatus.EVALUATION_INCOMPLETE: 1,
    TransitionEvaluationStatus.NOT_EVALUATED: 1,
    TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED: 2,
}


def mitigated_selector(
    candidates: tuple[AttackTransition, ...],
    context: Mapping[str, Any] | None = None,
) -> AttackTransition:
    """Deterministic RepresentativeTransitionSelector promoting unblocked transitions.

    Ranking hierarchy:
      1. Evaluation feasibility: CONDITIONS_SATISFIED (0) < incomplete/not_evaluated (1)
         < CONDITIONS_NOT_SATISFIED (2), so unblocked parallel alternatives are
         promoted when a previously representative transition becomes blocked.
      2. Unconditional transitions (condition is None) preferred over conditional ones.
      3. Alphabetical by label, then transition_id.
    """
    if not candidates:
        raise ValueError("candidates tuple cannot be empty.")

    def _sort_key(t: AttackTransition) -> tuple[int, int, str, str]:
        eval_rank = _EVAL_PRIORITY.get(t.evaluation_status, 1)
        has_condition = 0 if t.condition is None else 1
        return (eval_rank, has_condition, t.label, t.transition_id)

    return sorted(candidates, key=_sort_key)[0]


def _collect_protected_and_entry_assets(
    bundle: LoadedAssessmentBundle,
    projection: GraphProjection,
    *,
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
) -> tuple[set[str], set[str]]:
    """Return (entry_asset_ids, protected_target_asset_ids) across assets and graph nodes."""
    entry_assets: set[str] = set()
    target_assets: set[str] = set()

    for asset in bundle.assets:
        if "entry_point" in asset.tags:
            entry_assets.add(asset.record_id)
        if "protected_target" in asset.tags:
            target_assets.add(asset.record_id)

    graph = projection.graph
    for nid in graph.node_ids():
        node = graph.get_node(nid)
        asset_id = projection.get_asset(nid).record_id
        if node.is_entry_point:
            entry_assets.add(asset_id)
        if node.is_protected_target:
            target_assets.add(asset_id)

    if entry_point_ids is not None:
        for nid in entry_point_ids:
            if graph.has_node(nid):
                entry_assets.add(projection.get_asset(nid).record_id)
            else:
                entry_assets.add(nid)

    if target_ids is not None:
        for nid in target_ids:
            if graph.has_node(nid):
                target_assets.add(projection.get_asset(nid).record_id)
            else:
                target_assets.add(nid)

    return entry_assets, target_assets


def _service_linked_transitions(
    transitions: Sequence[AttackTransition],
    service_asset_id: str,
) -> list[AttackTransition]:
    """Return transitions directly referencing service_asset_id as source or target endpoint."""
    return [
        t
        for t in transitions
        if t.source_asset_id == service_asset_id or t.target_asset_id == service_asset_id
    ]


def _resolve_action_condition_targets(
    action: MitigationAction,
    transitions: Sequence[AttackTransition],
    service_by_id: Mapping[str, Any],
) -> list[AttackTransition]:
    """Resolve transitions targeted by a condition-modifying MitigationAction."""
    if action.action_type == MitigationActionType.PATCH_FINDING:
        finding_set = set(action.target_finding_ids)
        return [t for t in transitions if set(t.finding_ids) & finding_set]

    asset_targets = set(action.target_asset_ids)
    for sid in action.target_service_ids:
        asset_targets.add(service_by_id[sid].asset_id)
    trans_targets = set(action.target_transition_ids)

    if action.action_type == MitigationActionType.CONDITION_OVERRIDE and not (
        asset_targets or trans_targets
    ):
        return list(transitions)

    return [
        t
        for t in transitions
        if t.transition_id in trans_targets
        or t.source_asset_id in asset_targets
        or t.target_asset_id in asset_targets
    ]


def validate_mitigation_scenario(
    scenario: DomainMitigationScenario,
    bundle: LoadedAssessmentBundle,
    projection: GraphProjection,
    *,
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Validate a DomainMitigationScenario against a bundle and GraphProjection.

    Raises:
        TypeError: If arguments have invalid types.
        CrossAssessmentMitigationError: If assessment IDs do not match.
        InvalidMitigationTargetError: If referenced targets are missing, unsupported,
            or attempt to isolate entry points or protected targets.
        MitigationConflictError: If actions contain contradictory condition overrides.

    Returns:
        Sorted tuple of diagnostic warning strings (for example, conditionless transitions
        unaffected by variable-based mitigations).
    """
    if not isinstance(scenario, DomainMitigationScenario):
        raise TypeError(
            f"scenario must be DomainMitigationScenario, got {type(scenario).__name__}"
        )
    if not isinstance(bundle, LoadedAssessmentBundle):
        raise TypeError(
            f"bundle must be LoadedAssessmentBundle, got {type(bundle).__name__}"
        )
    if not isinstance(projection, GraphProjection):
        raise TypeError(f"projection must be GraphProjection, got {type(projection).__name__}")

    asm_id = bundle.assessment.record_id
    if scenario.assessment_id != asm_id:
        raise CrossAssessmentMitigationError(
            f"Scenario assessment_id '{scenario.assessment_id}' does not match bundle '{asm_id}'",
            assessment_id=asm_id,
        )
    if projection.assessment_id is not None and projection.assessment_id != asm_id:
        raise CrossAssessmentMitigationError(
            f"Projection assessment_id '{projection.assessment_id}' does not match bundle '{asm_id}'",
            assessment_id=asm_id,
        )

    asset_by_id = {a.record_id: a for a in bundle.assets}
    service_by_id = {s.record_id: s for s in bundle.services}
    finding_by_id = {f.record_id: f for f in bundle.findings}
    transition_by_id = {t.transition_id: t for t in bundle.transitions}

    entry_assets, target_assets = _collect_protected_and_entry_assets(
        bundle, projection, entry_point_ids=entry_point_ids, target_ids=target_ids
    )

    warnings: list[str] = []
    merged_overrides: dict[str, dict[str, bool]] = {}

    for action in scenario.actions:
        if action.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                f"Action '{action.action_id}' assessment_id mismatch",
                assessment_id=asm_id,
                diagnostic_ids=(action.action_id or "",),
            )

        for aid in action.target_asset_ids:
            if aid not in asset_by_id:
                raise InvalidMitigationTargetError(
                    f"Unknown target asset_id '{aid}' in action '{action.action_id}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(aid,),
                )
        for sid in action.target_service_ids:
            if sid not in service_by_id:
                raise InvalidMitigationTargetError(
                    f"Unknown target service_id '{sid}' in action '{action.action_id}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(sid,),
                )
        for fid in action.target_finding_ids:
            if fid not in finding_by_id:
                raise InvalidMitigationTargetError(
                    f"Unknown target finding_id '{fid}' in action '{action.action_id}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(fid,),
                )
        for tid in action.target_transition_ids:
            if tid not in transition_by_id:
                raise InvalidMitigationTargetError(
                    f"Unknown target transition_id '{tid}' in action '{action.action_id}'",
                    assessment_id=asm_id,
                    diagnostic_ids=(tid,),
                )

        if action.action_type == MitigationActionType.ISOLATE_ASSET:
            for aid in action.target_asset_ids:
                if aid in entry_assets:
                    raise InvalidMitigationTargetError(
                        f"ISOLATE_ASSET cannot disable entry point asset '{aid}'",
                        assessment_id=asm_id,
                        diagnostic_ids=(aid,),
                    )
                if aid in target_assets:
                    raise InvalidMitigationTargetError(
                        f"ISOLATE_ASSET cannot disable protected target asset '{aid}'",
                        assessment_id=asm_id,
                        diagnostic_ids=(aid,),
                    )

        elif action.action_type == MitigationActionType.DISABLE_SERVICE:
            for sid in action.target_service_ids:
                svc = service_by_id[sid]
                linked = _service_linked_transitions(bundle.transitions, svc.asset_id)
                if not linked:
                    raise InvalidMitigationTargetError(
                        f"DISABLE_SERVICE target '{sid}' (asset '{svc.asset_id}') has no directly "
                        "linked service-endpoint transitions; host-wide fallback is prohibited",
                        assessment_id=asm_id,
                        diagnostic_ids=(sid, svc.asset_id),
                    )

        elif action.action_type in (
            MitigationActionType.FIREWALL_BLOCK,
            MitigationActionType.PATCH_FINDING,
            MitigationActionType.CONDITION_OVERRIDE,
        ):
            matched = _resolve_action_condition_targets(
                action, bundle.transitions, service_by_id
            )
            if action.action_type == MitigationActionType.FIREWALL_BLOCK:
                action_vars: dict[str, bool] = {"firewall_blocked": True}
            elif action.action_type == MitigationActionType.PATCH_FINDING:
                action_vars = {"exploit_mitigated": True}
            else:
                action_vars = dict(action.condition_overrides)

            for trans in matched:
                cond_idents = (
                    get_condition_identifiers(trans.condition)
                    if trans.condition is not None
                    else frozenset()
                )
                t_overrides = merged_overrides.setdefault(trans.transition_id, {})
                for var_name, val in action_vars.items():
                    if var_name in t_overrides and t_overrides[var_name] != val:
                        raise MitigationConflictError(
                            f"Conflicting overrides for '{var_name}' on transition '{trans.transition_id}'",
                            assessment_id=asm_id,
                            diagnostic_ids=(trans.transition_id, action.action_id or ""),
                        )
                    t_overrides[var_name] = val

                    if action.action_type in (
                        MitigationActionType.FIREWALL_BLOCK,
                        MitigationActionType.PATCH_FINDING,
                    ) and var_name not in cond_idents:
                        warnings.append(
                            f"Action '{action.action_id}' ({action.action_type.value}) matched transition "
                            f"'{trans.transition_id}', whose condition does not reference '{var_name}'; "
                            "transition evaluation left unaffected."
                        )

    return tuple(sorted(set(warnings)))


def _apply_mitigation_actions(
    scenario: DomainMitigationScenario,
    bundle: LoadedAssessmentBundle,
    *,
    baseline_context: Mapping[str, Any] | None = None,
    empirical_facts: Mapping[str, Any] | None = None,
) -> tuple[AttackTransition, ...]:
    """Apply combined scenario actions to a fresh copy of baseline transitions."""
    asm_id = bundle.assessment.record_id
    service_by_id = {s.record_id: s for s in bundle.services}

    disabled_transition_ids: set[str] = set()
    per_transition_overrides: dict[str, dict[str, bool]] = {}

    for action in scenario.actions:
        if action.action_type == MitigationActionType.DISABLE_SERVICE:
            for sid in action.target_service_ids:
                svc = service_by_id[sid]
                for trans in _service_linked_transitions(bundle.transitions, svc.asset_id):
                    disabled_transition_ids.add(trans.transition_id)
        elif action.action_type == MitigationActionType.ISOLATE_ASSET:
            isolated = set(action.target_asset_ids)
            for trans in bundle.transitions:
                if trans.source_asset_id in isolated or trans.target_asset_id in isolated:
                    disabled_transition_ids.add(trans.transition_id)
        else:
            matched = _resolve_action_condition_targets(
                action, bundle.transitions, service_by_id
            )
            if action.action_type == MitigationActionType.FIREWALL_BLOCK:
                action_vars: dict[str, bool] = {"firewall_blocked": True}
            elif action.action_type == MitigationActionType.PATCH_FINDING:
                action_vars = {"exploit_mitigated": True}
            else:
                action_vars = dict(action.condition_overrides)

            for trans in matched:
                t_overrides = per_transition_overrides.setdefault(trans.transition_id, {})
                for var_name, val in action_vars.items():
                    if var_name in t_overrides and t_overrides[var_name] != val:
                        raise MitigationConflictError(
                            f"Conflicting overrides for '{var_name}' on transition '{trans.transition_id}'",
                            assessment_id=asm_id,
                            diagnostic_ids=(trans.transition_id, action.action_id or ""),
                        )
                    t_overrides[var_name] = val

    mitigated_transitions: list[AttackTransition] = []
    for trans in sorted(bundle.transitions, key=lambda t: t.transition_id):
        if trans.transition_id in disabled_transition_ids:
            continue

        overrides = per_transition_overrides.get(trans.transition_id)
        if not overrides:
            mitigated_transitions.append(trans)
            continue

        cond_idents = (
            get_condition_identifiers(trans.condition)
            if trans.condition is not None
            else frozenset()
        )
        # Only re-evaluate variable-based actions when the condition references the variable
        # or when CONDITION_OVERRIDE explicitly targets the transition (so conflict check runs).
        has_applicable_var = any(k in cond_idents for k in overrides)
        has_explicit_override = any(
            a.action_type == MitigationActionType.CONDITION_OVERRIDE
            and trans.transition_id in {t.transition_id for t in _resolve_action_condition_targets(a, (trans,), service_by_id)}
            for a in scenario.actions
        )

        if not has_applicable_var and not has_explicit_override:
            mitigated_transitions.append(trans)
            continue

        eval_ctx: dict[str, Any] = dict(baseline_context) if baseline_context else {}
        eval_ctx.update(overrides)
        try:
            updated = evaluate_transition(
                trans,
                context=eval_ctx,
                closed_world=False,
                empirical_facts=empirical_facts,
            )
        except EvaluationConflictError as exc:
            raise MitigationConflictError(
                str(exc),
                assessment_id=asm_id,
                diagnostic_ids=(trans.transition_id,),
            ) from exc
        mitigated_transitions.append(updated)

    return tuple(mitigated_transitions)


def _check_enumeration_completeness(
    projection: GraphProjection,
    *,
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
    max_paths: int | None = 100,
    max_depth: int | None = None,
) -> tuple[bool, dict[str, bool], tuple[str, ...]]:
    """Detect per-target and overall path enumeration truncation using traversal.find_simple_paths."""
    graph = projection.graph
    all_nodes = sorted(graph.node_ids())

    entries = (
        [nid for nid in all_nodes if graph.get_node(nid).is_entry_point]
        if entry_point_ids is None
        else list(entry_point_ids)
    )
    targets = (
        [nid for nid in all_nodes if graph.get_node(nid).is_protected_target]
        if target_ids is None
        else list(target_ids)
    )

    overall_complete = True
    per_target_complete: dict[str, bool] = {tgt: True for tgt in targets}
    warnings: list[str] = []

    for tgt in targets:
        for src in entries:
            if not graph.has_node(src) or not graph.has_node(tgt):
                continue
            res = find_simple_paths(
                graph,
                src,
                tgt,
                max_paths=max_paths,
                max_depth=max_depth,
                ignore_conditions=True,
            )
            if res.truncated:
                overall_complete = False
                per_target_complete[tgt] = False
                if res.warning:
                    warnings.append(f"[{src} -> {tgt}] {res.warning}")

    return overall_complete, per_target_complete, tuple(sorted(set(warnings)))


def _is_effectively_reachable_path(path: TraceableAttackPath) -> bool:
    """Return True if path is not blocked or rejected."""
    return (
        path.evaluation_status != TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
        and path.verification_status != VerificationStatus.REJECTED
    )


def _score_delta(
    base_group: LogicalPathRiskGroup,
    mit_group: LogicalPathRiskGroup | None,
    dimension: str,
) -> float | None:
    """Compute difference between two already-computed M13 numeric maxima without fabricating values."""
    if not base_group.has_positive_numeric_risk:
        return None
    field = f"{dimension}_score_max"
    base_val = getattr(base_group.dominant_score, field)
    if base_val is None:
        return None
    if mit_group is None:
        return base_val
    mit_val = getattr(mit_group.dominant_score, field)
    if mit_val is None:
        return None
    return base_val - mit_val


def simulate_domain_mitigation(
    scenario: DomainMitigationScenario,
    *,
    bundle: LoadedAssessmentBundle,
    projection: GraphProjection,
    baseline_paths: Sequence[TraceableAttackPath],
    baseline_finding_scores: Sequence[RiskScore] = (),
    baseline_transition_scores: Sequence[RiskScore] = (),
    baseline_path_scores: Sequence[RiskScore] = (),
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
    max_paths: int | None = 100,
    max_depth: int | None = None,
    business_impact: Sequence[BusinessImpactInput] = (),
    policy: RiskScoringPolicy | None = None,
    as_of: datetime | None = None,
    baseline_context: Mapping[str, Any] | None = None,
    empirical_facts: Mapping[str, Any] | None = None,
) -> DomainMitigationComparison:
    """Simulate a DomainMitigationScenario non-destructively using M12 PathTracer and M13 m13-v2."""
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

    if max_paths is not None and (not isinstance(max_paths, int) or isinstance(max_paths, bool) or max_paths <= 0):
        raise InvalidMitigationScenarioError("max_paths must be a positive integer or None")
    if max_depth is not None and (not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0):
        raise InvalidMitigationScenarioError("max_depth must be a non-negative integer or None")

    # 1. Validate scenario & targets (fail-closed)
    validation_warnings = validate_mitigation_scenario(
        scenario,
        bundle,
        projection,
        entry_point_ids=entry_point_ids,
        target_ids=target_ids,
    )
    asm_id = bundle.assessment.record_id

    for path in baseline_paths:
        if not isinstance(path, TraceableAttackPath):
            raise TypeError(f"baseline_paths must contain TraceableAttackPath, got {type(path).__name__}")
        if path.assessment_id != asm_id:
            raise CrossAssessmentMitigationError(
                f"Baseline path '{path.path_id}' assessment_id mismatch",
                assessment_id=asm_id,
                diagnostic_ids=(path.path_id,),
            )

    baseline_groups = group_path_scores_by_logical_path(
        baseline_path_scores, assessment_id=asm_id
    )
    for path in baseline_paths:
        if (asm_id, path.path_id) not in baseline_groups:
            raise InvalidMitigationScenarioError(
                f"Missing baseline M13 RiskScore for path '{path.path_id}'",
                assessment_id=asm_id,
                diagnostic_ids=(path.path_id,),
            )

    # 2. Apply scenario actions without mutating baseline bundle/transitions
    mitigated_transitions = _apply_mitigation_actions(
        scenario,
        bundle,
        baseline_context=baseline_context,
        empirical_facts=empirical_facts,
    )
    mitigated_bundle = replace(bundle, transitions=mitigated_transitions)

    # 3. Build mitigated GraphProjection promoting unblocked alternatives
    mitigated_projection = GraphProjection.project(
        assessment=mitigated_bundle.assessment,
        assets=mitigated_bundle.assets,
        hosts=mitigated_bundle.hosts,
        services=mitigated_bundle.services,
        observations=mitigated_bundle.observations,
        evidence=mitigated_bundle.evidence,
        findings=mitigated_bundle.findings,
        transitions=mitigated_bundle.transitions,
        granularity=projection.granularity,
        selection_policy=mitigated_selector,
        include_rejected=projection.include_rejected,
        allow_host_self_loops=projection.allow_host_self_loops,
    )

    # 4. Re-trace paths via M12 PathTracer and check truncation independently
    mitigated_paths = PathTracer.trace_paths(
        mitigated_projection,
        entry_point_ids=entry_point_ids,
        target_ids=target_ids,
        max_paths=max_paths,
        max_depth=max_depth,
        assessment_id=asm_id,
    )

    base_complete, _, base_trunc_warnings = _check_enumeration_completeness(
        projection,
        entry_point_ids=entry_point_ids,
        target_ids=target_ids,
        max_paths=max_paths,
        max_depth=max_depth,
    )
    mit_complete, mit_target_complete, mit_trunc_warnings = _check_enumeration_completeness(
        mitigated_projection,
        entry_point_ids=entry_point_ids,
        target_ids=target_ids,
        max_paths=max_paths,
        max_depth=max_depth,
    )

    # 5. Re-score mitigated transitions and paths via M13 m13-v2
    mitigated_transition_scores: list[RiskScore] = []
    for trans in mitigated_transitions:
        if trans.verification_status == VerificationStatus.REJECTED and not mitigated_projection.include_rejected:
            continue
        t_scores = score_transition(
            trans,
            endpoint_role="target",
            assets=mitigated_bundle.assets,
            hosts=mitigated_bundle.hosts,
            services=mitigated_bundle.services,
            findings=mitigated_bundle.findings,
            observations=mitigated_bundle.observations,
            evidence=mitigated_bundle.evidence,
            projection=mitigated_projection,
            business_impact=business_impact,
            policy=active_policy,
            as_of=active_as_of,
        )
        mitigated_transition_scores.extend(t_scores)

    mitigated_path_scores: list[RiskScore] = []
    for path in mitigated_paths:
        p_scores = score_attack_path(
            path,
            projection=mitigated_projection,
            transition_scores=mitigated_transition_scores,
            business_impact=business_impact,
            policy=active_policy,
            as_of=active_as_of,
        )
        mitigated_path_scores.extend(p_scores)

    baseline_summary = build_assessment_risk_summary(
        bundle,
        projection=projection,
        finding_scores=baseline_finding_scores,
        transition_scores=baseline_transition_scores,
        path_scores=baseline_path_scores,
        business_impact=business_impact,
        policy=active_policy,
        as_of=active_as_of,
        assessment_id=asm_id,
    )
    mitigated_summary = build_assessment_risk_summary(
        mitigated_bundle,
        projection=mitigated_projection,
        finding_scores=baseline_finding_scores,
        transition_scores=mitigated_transition_scores,
        path_scores=mitigated_path_scores,
        business_impact=business_impact,
        policy=active_policy,
        as_of=active_as_of,
        assessment_id=asm_id,
    )

    mitigated_groups = group_path_scores_by_logical_path(
        mitigated_path_scores, assessment_id=asm_id
    )

    # 6. Build separate baseline vs newly-discovered path outcomes
    baseline_outcomes: list[PathMitigationOutcome] = []
    eliminated_ids: list[str] = []
    blocked_ids: list[str] = []
    residual_positive_ids: list[str] = []

    for (_, pid), base_grp in sorted(baseline_groups.items()):
        mit_grp = mitigated_groups.get((asm_id, pid))
        if mit_grp is None:
            eliminated_ids.append(pid)
            baseline_outcomes.append(
                PathMitigationOutcome(
                    assessment_id=asm_id,
                    path_id=pid,
                    status=PathMitigationStatus.ELIMINATED,
                    baseline_group=base_grp,
                    mitigated_group=None,
                    technical_max_delta=_score_delta(base_grp, None, "technical"),
                    business_max_delta=_score_delta(base_grp, None, "business"),
                )
            )
            continue

        tech_delta = _score_delta(base_grp, mit_grp, "technical")
        bus_delta = _score_delta(base_grp, mit_grp, "business")
        if mit_grp.dominant_view == RiskView.BLOCKED:
            status = PathMitigationStatus.BLOCKED
            blocked_ids.append(pid)
        elif tech_delta is not None and tech_delta > 0.0:
            status = PathMitigationStatus.REDUCED_RISK
        else:
            status = PathMitigationStatus.UNCHANGED

        if mit_grp.has_positive_numeric_risk:
            residual_positive_ids.append(pid)

        baseline_outcomes.append(
            PathMitigationOutcome(
                assessment_id=asm_id,
                path_id=pid,
                status=status,
                baseline_group=base_grp,
                mitigated_group=mit_grp,
                technical_max_delta=tech_delta,
                business_max_delta=bus_delta,
            )
        )

    newly_discovered_outcomes: list[PathMitigationOutcome] = []
    for (_, pid), mit_grp in sorted(mitigated_groups.items()):
        if (asm_id, pid) not in baseline_groups:
            if mit_grp.has_positive_numeric_risk:
                residual_positive_ids.append(pid)
            newly_discovered_outcomes.append(
                PathMitigationOutcome(
                    assessment_id=asm_id,
                    path_id=pid,
                    status=PathMitigationStatus.NEWLY_DISCOVERED,
                    baseline_group=None,
                    mitigated_group=mit_grp,
                    technical_max_delta=None,
                    business_max_delta=None,
                )
            )

    # 7. Separate target-level reachability outcomes
    baseline_path_ids = {p.path_id for p in baseline_paths}
    mitigated_by_id = {p.path_id: p for p in mitigated_paths}
    graph = projection.graph
    target_nodes = (
        sorted(nid for nid in graph.node_ids() if graph.get_node(nid).is_protected_target)
        if target_ids is None
        else sorted(set(target_ids))
    )

    target_outcomes: list[TargetMitigationOutcome] = []
    for tgt_node in target_nodes:
        if not graph.has_node(tgt_node):
            continue
        tgt_asset_id = projection.get_asset(tgt_node).record_id
        base_to_tgt = [p for p in baseline_paths if p.node_ids[-1] == tgt_node]
        mit_to_tgt = [p for p in mitigated_paths if p.node_ids[-1] == tgt_node]

        base_reachable = any(_is_effectively_reachable_path(p) for p in base_to_tgt)
        surv_base_ids: list[str] = []
        new_ids: list[str] = []
        tgt_blocked_ids: list[str] = []
        tgt_elim_ids: list[str] = []

        for bp in base_to_tgt:
            if bp.path_id not in mitigated_by_id:
                tgt_elim_ids.append(bp.path_id)

        for mp in mit_to_tgt:
            is_base = mp.path_id in baseline_path_ids
            if not _is_effectively_reachable_path(mp):
                if is_base:
                    tgt_blocked_ids.append(mp.path_id)
                else:
                    # Newly discovered blocked/rejected path still tracked separately
                    tgt_blocked_ids.append(mp.path_id)
            else:
                if is_base:
                    surv_base_ids.append(mp.path_id)
                else:
                    new_ids.append(mp.path_id)

        tgt_enum_complete = mit_target_complete.get(tgt_node, mit_complete)
        if surv_base_ids or new_ids:
            tgt_status = TargetReachabilityStatus.STILL_REACHABLE
        elif tgt_enum_complete:
            tgt_status = TargetReachabilityStatus.NO_LONGER_REACHABLE
        else:
            tgt_status = TargetReachabilityStatus.REACHABILITY_UNKNOWN

        target_outcomes.append(
            TargetMitigationOutcome(
                target_node_id=tgt_node,
                target_asset_id=tgt_asset_id,
                baseline_reachable=base_reachable,
                mitigated_status=tgt_status,
                surviving_baseline_path_ids=tuple(sorted(set(surv_base_ids))),
                newly_discovered_path_ids=tuple(sorted(set(new_ids))),
                blocked_path_ids=tuple(sorted(set(tgt_blocked_ids))),
                eliminated_baseline_path_ids=tuple(sorted(set(tgt_elim_ids))),
                enumeration_complete=tgt_enum_complete,
            )
        )

    all_warnings: list[str] = list(validation_warnings)
    if not base_complete:
        all_warnings.append(
            "Baseline path enumeration was truncated; complete baseline path/risk coverage cannot be established."
        )
        all_warnings.extend(base_trunc_warnings)
    if not mit_complete:
        all_warnings.append(
            "Mitigated path enumeration was truncated; complete path elimination or risk reduction cannot be claimed."
        )
        all_warnings.extend(mit_trunc_warnings)

    return DomainMitigationComparison(
        assessment_id=asm_id,
        scenario=scenario,
        baseline_summary=baseline_summary,
        mitigated_summary=mitigated_summary,
        baseline_path_outcomes=tuple(baseline_outcomes),
        newly_discovered_path_outcomes=tuple(newly_discovered_outcomes),
        target_outcomes=tuple(target_outcomes),
        eliminated_path_ids=tuple(sorted(set(eliminated_ids))),
        blocked_path_ids=tuple(sorted(set(blocked_ids))),
        residual_positive_risk_path_ids=tuple(sorted(set(residual_positive_ids))),
        baseline_enumeration_complete=base_complete,
        mitigated_enumeration_complete=mit_complete,
        warnings=tuple(sorted(set(all_warnings))),
        verification_status=VerificationStatus.UNVERIFIED,
        simulation_disclaimer=SIMULATION_DISCLAIMER,
    )


__all__ = [
    "mitigated_selector",
    "simulate_domain_mitigation",
    "validate_mitigation_scenario",
]
