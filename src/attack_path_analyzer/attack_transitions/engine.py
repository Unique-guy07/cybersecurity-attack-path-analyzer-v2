"""M12 Pipeline Integration: Attack Transition Builder Engine.

Provides the top-level orchestration entry point ``run_attack_transition_builder``,
which bridges M9 discovery observations, M10 host assessment records, and M11
vulnerability findings with M8 security records, graph projection, and path tracing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from ..graph_projection import GraphProjection, ProjectionGranularity
from ..multigraph import MultiDirectedGraph
from ..pipeline import AnalysisConfiguration
from ..security_models import (
    Assessment,
    Asset,
    AttackTransition,
    Evidence,
    Finding,
    Host,
    Observation,
    Service,
    validate_security_records,
)
from ..security_serialization import (
    LoadedAssessmentBundle,
    load_assessment_bundle,
)
from .condition_builder import build_initial_variable_provenance
from .evaluator import evaluate_transition
from .models import (
    AssessmentEntryPoint,
    CandidateTransition,
    ModeledScenarioTransition,
    PathHop,
    TraceableAttackPath,
    VariableEvaluationProvenance,
)
from .path_tracer import PathTracer, filter_feasible_paths
from .synthesizer import (
    discover_candidate_transitions,
    synthesize_transitions,
)


@dataclass(frozen=True, slots=True)
class TransitionBuilderResult:
    """Immutable result of executing the Attack Transition Builder and path tracing.

    Attributes:
        assessment: The root security assessment record.
        bundle: The enriched LoadedAssessmentBundle containing newly synthesized transitions.
        projection: The constructed GraphProjection.
        multigraph: The multigraph representation retaining parallel transitions.
        candidates: Discovered eligible candidate transitions.
        rejected_candidates: Discovered ineligible candidate transitions with rejection reasons.
        transitions: All transitions (existing + newly synthesized and evaluated).
        paths: All traceable attack paths discovered by PathTracer.
        feasible_paths: Subset of paths whose conditions are fully satisfied.
        variable_provenance: Traceable evaluation provenance for all condition variables.
    """

    assessment: Assessment
    bundle: LoadedAssessmentBundle
    projection: GraphProjection
    multigraph: MultiDirectedGraph
    candidates: tuple[CandidateTransition, ...]
    rejected_candidates: tuple[CandidateTransition, ...]
    transitions: tuple[AttackTransition, ...]
    paths: tuple[TraceableAttackPath, ...] = ()
    feasible_paths: tuple[TraceableAttackPath, ...] = ()
    variable_provenance: tuple[VariableEvaluationProvenance, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.assessment, Assessment):
            raise TypeError(f"assessment must be an Assessment, got {type(self.assessment).__name__}")
        if not isinstance(self.bundle, LoadedAssessmentBundle):
            raise TypeError(f"bundle must be a LoadedAssessmentBundle, got {type(self.bundle).__name__}")
        if not isinstance(self.projection, GraphProjection):
            raise TypeError(f"projection must be a GraphProjection, got {type(self.projection).__name__}")
        if not isinstance(self.multigraph, MultiDirectedGraph):
            raise TypeError(f"multigraph must be a MultiDirectedGraph, got {type(self.multigraph).__name__}")
        if not isinstance(self.candidates, tuple):
            raise TypeError("candidates must be a tuple")
        if not isinstance(self.rejected_candidates, tuple):
            raise TypeError("rejected_candidates must be a tuple")
        if not isinstance(self.transitions, tuple):
            raise TypeError("transitions must be a tuple")
        if not isinstance(self.paths, tuple):
            raise TypeError("paths must be a tuple")
        if not isinstance(self.feasible_paths, tuple):
            raise TypeError("feasible_paths must be a tuple")
        if not isinstance(self.variable_provenance, tuple):
            raise TypeError("variable_provenance must be a tuple")


def run_attack_transition_builder(
    bundle: LoadedAssessmentBundle | dict[str, Any],
    *,
    entry_points: Sequence[AssessmentEntryPoint] = (),
    modeled_scenarios: Sequence[ModeledScenarioTransition] = (),
    scenario_context: Mapping[str, Any] | None = None,
    granularity: ProjectionGranularity = ProjectionGranularity.HOST,
    config: AnalysisConfiguration | None = None,
    allow_host_self_loops: bool = False,
    include_rejected: bool = False,
    entry_point_ids: Sequence[str] | None = None,
    target_ids: Sequence[str] | None = None,
    extra_findings: Sequence[Finding] = (),
    extra_observations: Sequence[Observation] = (),
    extra_evidence: Sequence[Evidence] = (),
) -> TransitionBuilderResult:
    """Primary execution entry point for Milestone 12 attack transition synthesis and path tracing.

    Steps:
    1. Ingest and validate security records from bundle and optional extra parameters.
    2. Discover candidate transitions via strict M9/M11 eligibility rules and Class 1-4 reachability.
    3. Synthesize AttackTransition records and initial provenance (Stage A).
    4. Perform Stage B open-world baseline evaluation, or Stage C scenario evaluation if scenario_context is provided.
    5. Construct GraphProjection from assessment records and all transitions.
    6. Trace structural attack paths between entry points and targets via PathTracer.
    7. Filter feasible paths and derive aggregates.
    8. Package and return TransitionBuilderResult with complete determinism.
    """
    # 1. Ingest bundle
    if isinstance(bundle, LoadedAssessmentBundle):
        loaded_bundle = bundle
    elif isinstance(bundle, dict):
        if "serialization_schema_version" in bundle:
            loaded_bundle = load_assessment_bundle(bundle)
        else:
            # Flexible dict representation
            assessment = bundle["assessment"]
            assets = tuple(bundle.get("assets", ()))
            hosts = tuple(bundle.get("hosts", ()))
            services = tuple(bundle.get("services", ()))
            observations = tuple(bundle.get("observations", ()))
            evidence = tuple(bundle.get("evidence", ()))
            findings = tuple(bundle.get("findings", ()))
            transitions = tuple(bundle.get("transitions", ()))

            validate_security_records(
                assessment=assessment,
                assets=assets,
                hosts=hosts,
                services=services,
                observations=observations,
                evidence=evidence,
                findings=findings,
                transitions=transitions,
            )
            loaded_bundle = LoadedAssessmentBundle(
                assessment=assessment,
                assets=assets,
                hosts=hosts,
                services=services,
                observations=observations,
                evidence=evidence,
                findings=findings,
                transitions=transitions,
                serialization_schema_version="1.0",
                input_schema_version=bundle.get("input_schema_version", "1.0"),
                domain_schema_version=assessment.domain_schema_version,
                report_schema_version=bundle.get("report_schema_version", "1.0"),
            )
    else:
        raise TypeError(f"bundle must be a LoadedAssessmentBundle or dict, got {type(bundle).__name__}")

    if not isinstance(granularity, ProjectionGranularity):
        raise TypeError(f"granularity must be a ProjectionGranularity enum, got {type(granularity).__name__}")
    if config is not None and not isinstance(config, AnalysisConfiguration):
        raise TypeError(f"config must be an AnalysisConfiguration instance, got {type(config).__name__}")
    if scenario_context is not None and not isinstance(scenario_context, Mapping):
        raise TypeError(f"scenario_context must be a Mapping or None, got {type(scenario_context).__name__}")

    # Merge optional extra records defensively
    assessment = loaded_bundle.assessment
    assets = loaded_bundle.assets
    hosts = loaded_bundle.hosts
    services = loaded_bundle.services
    observations = tuple(loaded_bundle.observations) + tuple(extra_observations)
    evidence = tuple(loaded_bundle.evidence) + tuple(extra_evidence)
    findings = tuple(loaded_bundle.findings) + tuple(extra_findings)
    existing_transitions = loaded_bundle.transitions

    # 2. Discover candidates
    candidates, rejected_candidates = discover_candidate_transitions(
        assessment=assessment,
        assets=assets,
        hosts=hosts,
        services=services,
        observations=observations,
        evidence=evidence,
        findings=findings,
        entry_points=entry_points,
    )

    # 3. Synthesize transitions (Stage A)
    services_map = {s.asset_id: s for s in services}
    synthesized_transitions = synthesize_transitions(
        assessment=assessment,
        candidates=candidates,
        modeled_scenarios=modeled_scenarios,
        services_by_asset_id=services_map,
    )

    initial_provenance: list[VariableEvaluationProvenance] = []
    for cand in candidates:
        if cand.rejection_reason is None:
            initial_provenance.extend(
                build_initial_variable_provenance(
                    cand,
                    supporting_observation_id=cand.supporting_observation_ids[0] if cand.supporting_observation_ids else None,
                    supporting_evidence_id=cand.supporting_evidence_ids[0] if cand.supporting_evidence_ids else None,
                )
            )

    # 4. Evaluate transitions (Stage B or Stage C)
    evaluated_transitions: list[AttackTransition] = []
    all_provenance: list[VariableEvaluationProvenance] = list(initial_provenance)

    is_scenario = scenario_context is not None
    for trans in synthesized_transitions:
        eval_t = evaluate_transition(
            trans,
            context=scenario_context,
            closed_world=False,
        )
        evaluated_transitions.append(eval_t)

    if is_scenario and scenario_context is not None:
        for trans in evaluated_transitions:
            if trans.condition:
                for var_name, var_val in scenario_context.items():
                    if var_name in trans.condition:
                        all_provenance.append(
                            VariableEvaluationProvenance(
                                variable_name=var_name,
                                evaluated_value=bool(var_val) if isinstance(var_val, bool) else None,
                                source_asset_id=trans.source_asset_id,
                                target_asset_id=trans.target_asset_id,
                                provenance_category="ASSERTED",
                                status="SATISFIED" if var_val else "NOT_SATISFIED",
                                evaluation_notes=f"Stage C scenario assertion {var_name}={var_val}",
                            )
                        )

    # Combine existing transitions with new evaluated transitions
    combined_transitions = tuple(
        sorted(
            tuple(existing_transitions) + tuple(evaluated_transitions),
            key=lambda t: t.transition_id,
        )
    )

    # Re-assemble enriched LoadedAssessmentBundle
    enriched_bundle = LoadedAssessmentBundle(
        assessment=assessment,
        assets=assets,
        hosts=hosts,
        services=services,
        observations=observations,
        evidence=evidence,
        findings=findings,
        transitions=combined_transitions,
        serialization_schema_version=loaded_bundle.serialization_schema_version,
        input_schema_version=loaded_bundle.input_schema_version,
        domain_schema_version=loaded_bundle.domain_schema_version,
        report_schema_version=loaded_bundle.report_schema_version,
    )

    # 5. Construct GraphProjection
    projection = GraphProjection.project(
        assessment=assessment,
        assets=assets,
        hosts=hosts,
        services=services,
        observations=observations,
        evidence=evidence,
        findings=findings,
        transitions=combined_transitions,
        granularity=granularity,
        allow_host_self_loops=allow_host_self_loops,
        include_rejected=include_rejected,
    )
    multigraph = projection.to_multigraph()

    # 6. Trace paths
    resolved_entry_points: list[str] | None = None
    if entry_point_ids is not None:
        resolved_entry_points = list(entry_point_ids)
    elif entry_points:
        ep_set: set[str] = set()
        for ep in entry_points:
            node_id = projection.get_node_id(ep.asset_id)
            if node_id is not None and projection.graph.has_node(node_id):
                ep_set.add(node_id)
        # Also include any graph nodes natively tagged as entry points
        for nid in projection.graph.node_ids():
            if projection.graph.get_node(nid).is_entry_point:
                ep_set.add(nid)
        if ep_set:
            resolved_entry_points = sorted(ep_set)

    resolved_targets: list[str] | None = None
    if target_ids is not None:
        resolved_targets = list(target_ids)

    max_paths = config.max_paths if config is not None else 100
    max_depth = config.max_depth if config is not None else None
    eval_context = config.context if config is not None else None

    traced_paths = PathTracer.trace_paths(
        projection,
        assessment_id=assessment.record_id,
        entry_point_ids=resolved_entry_points,
        target_ids=resolved_targets,
        max_paths=max_paths,
        max_depth=max_depth,
        context=eval_context,
    )

    # 7. Filter feasible paths
    feasible_paths = filter_feasible_paths(traced_paths, projection)

    # Sort provenance deterministically
    sorted_provenance = tuple(
        sorted(
            all_provenance,
            key=lambda p: (
                p.variable_name,
                p.source_asset_id,
                p.target_asset_id,
                p.provenance_category,
                p.status,
            ),
        )
    )

    return TransitionBuilderResult(
        assessment=assessment,
        bundle=enriched_bundle,
        projection=projection,
        multigraph=multigraph,
        candidates=candidates,
        rejected_candidates=rejected_candidates,
        transitions=combined_transitions,
        paths=traced_paths,
        feasible_paths=feasible_paths,
        variable_provenance=sorted_provenance,
    )


__all__ = [
    "TransitionBuilderResult",
    "run_attack_transition_builder",
]
