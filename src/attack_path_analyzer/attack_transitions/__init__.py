"""Milestone 12: Attack Transition Builder and Real-World Evidence Integration.

Provides:
- Transition synthesis from M9 discovery, M10 host assessment, and M11 vulnerability findings.
- Reachability classification (Class 1-4) and candidate eligibility.
- Fail-closed condition evaluation across three stages (Synthesis, Baseline Open-World, Scenario).
- PathTracer, PathHop, and TraceableAttackPath with runtime immutability and projection validation.
- Path aggregate derivation and feasibility filtering.
- Public pipeline acceptance validation and canonical bundle export.
"""

from __future__ import annotations

from .condition_builder import (
    EvaluationConflictError,
    build_initial_variable_provenance,
    build_network_exploit_condition,
    check_scenario_conflicts,
)
from .eligibility import (
    classify_reachability,
    extract_cve_id,
    extract_cvss_attack_vector,
    extract_cvss_score,
    find_target_port_state,
)
from .engine import (
    TransitionBuilderResult,
    run_attack_transition_builder,
)
from .evaluator import (
    evaluate_3valued_ast,
    evaluate_transition,
    evaluate_transition_condition,
)
from .models import (
    AssessmentEntryPoint,
    CandidateTransition,
    ModeledScenarioTransition,
    PathHop,
    PathValidationError,
    ScenarioCredentialContext,
    TraceableAttackPath,
    TransitionCategory,
    VariableEvaluationProvenance,
    derive_path_aggregates,
    generate_deterministic_path_uuid,
    generate_deterministic_transition_uuid,
)
from .path_tracer import (
    PathTracer,
    deserialize_attack_path,
    export_assessment_bundle,
    filter_feasible_paths,
    resolve_projected_endpoints,
    serialize_attack_path,
    validate_path_for_pipeline_acceptance,
    validate_path_structural_integrity,
)
from .synthesizer import (
    discover_candidate_transitions,
    synthesize_transitions,
)

__all__ = [
    "AssessmentEntryPoint",
    "CandidateTransition",
    "EvaluationConflictError",
    "ModeledScenarioTransition",
    "PathHop",
    "PathTracer",
    "PathValidationError",
    "ScenarioCredentialContext",
    "TraceableAttackPath",
    "TransitionBuilderResult",
    "TransitionCategory",
    "VariableEvaluationProvenance",
    "build_initial_variable_provenance",
    "build_network_exploit_condition",
    "check_scenario_conflicts",
    "classify_reachability",
    "deserialize_attack_path",
    "derive_path_aggregates",
    "discover_candidate_transitions",
    "evaluate_3valued_ast",
    "evaluate_transition",
    "evaluate_transition_condition",
    "export_assessment_bundle",
    "extract_cve_id",
    "extract_cvss_attack_vector",
    "extract_cvss_score",
    "filter_feasible_paths",
    "find_target_port_state",
    "generate_deterministic_path_uuid",
    "generate_deterministic_transition_uuid",
    "resolve_projected_endpoints",
    "run_attack_transition_builder",
    "serialize_attack_path",
    "synthesize_transitions",
    "validate_path_for_pipeline_acceptance",
    "validate_path_structural_integrity",
]
