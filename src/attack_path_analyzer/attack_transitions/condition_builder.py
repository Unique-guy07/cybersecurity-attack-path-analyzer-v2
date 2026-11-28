"""Fail-closed condition generation and variable provenance binding for Milestone 12.

Defines:
- Standard condition templates for attack transitions.
- VariableEvaluationProvenance binding.
- EvaluationConflictError: raised when scenario inputs contradict empirical facts.
- Conflict detection between scenario inputs and observed baseline data.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from .models import (
    CandidateTransition,
    VariableEvaluationProvenance,
)

DEFAULT_NETWORK_EXPLOIT_CONDITION = "network_reachable and not firewall_blocked and not exploit_mitigated"


class EvaluationConflictError(ValueError):
    """Raised when an asserted scenario context directly contradicts empirical observations."""


def build_network_exploit_condition() -> str:
    """Return the approved automatic NETWORK_SERVICE_EXPLOIT propositional logic condition."""
    return DEFAULT_NETWORK_EXPLOIT_CONDITION


def build_initial_variable_provenance(
    candidate: CandidateTransition,
    *,
    supporting_observation_id: str | None = None,
    supporting_evidence_id: str | None = None,
) -> tuple[VariableEvaluationProvenance, ...]:
    """Generate immutable variable provenance records for a newly synthesized transition (Stage A)."""
    now = datetime.now(timezone.utc)

    # 1. network_reachable:
    # Class 1: Explicit operator-provided AssessmentEntryPoint mapping supported by an M9 open-port observation;
    # inferred, pair-specific relationship (evaluated as True / SATISFIED; not independently verified by M9 scanner-origin).
    # Class 3: Same-subnet inference; strictly LOW confidence; must not independently establish network_reachable = true
    # (evaluated as None / INCOMPLETE; not verified reachability).
    prov_reachable = VariableEvaluationProvenance(
        variable_name="network_reachable",
        evaluated_value=True if candidate.reachability_class == "class_1" else None,
        source_asset_id=candidate.source_asset_id,
        target_asset_id=candidate.target_asset_id,
        provenance_category="INFERRED",
        status="SATISFIED" if candidate.reachability_class == "class_1" else "INCOMPLETE",
        supporting_observation_id=supporting_observation_id,
        supporting_evidence_id=supporting_evidence_id,
        evaluation_notes=f"Reachability classified as {candidate.reachability_class}",
        timestamp=now,
    )

    # 2. firewall_blocked (unobserved by M9/M10 -> Unknown / None)
    prov_firewall = VariableEvaluationProvenance(
        variable_name="firewall_blocked",
        evaluated_value=None,
        source_asset_id=candidate.source_asset_id,
        target_asset_id=candidate.target_asset_id,
        provenance_category="UNKNOWN",
        status="INCOMPLETE",
        evaluation_notes="Defensive firewall telemetry not collected; evaluates fail-closed to Unknown",
        timestamp=now,
    )

    # 3. exploit_mitigated (unobserved by M9/M10 -> Unknown / None)
    prov_mitigated = VariableEvaluationProvenance(
        variable_name="exploit_mitigated",
        evaluated_value=None,
        source_asset_id=candidate.source_asset_id,
        target_asset_id=candidate.target_asset_id,
        provenance_category="UNKNOWN",
        status="INCOMPLETE",
        evaluation_notes="Defensive host mitigation telemetry not collected; evaluates fail-closed to Unknown",
        timestamp=now,
    )

    return (prov_reachable, prov_firewall, prov_mitigated)


def check_scenario_conflicts(
    scenario_context: Mapping[str, Any],
    empirical_facts: Mapping[str, Any],
) -> None:
    """Detect and reject scenario assertions that contradict empirical observations.

    Raises:
        EvaluationConflictError: If a scenario value directly contradicts an observed fact.
    """
    for var_name, scenario_val in scenario_context.items():
        if var_name in empirical_facts:
            observed_val = empirical_facts[var_name]
            if observed_val is not None and scenario_val != observed_val:
                raise EvaluationConflictError(
                    f"Scenario context assertion '{var_name}={scenario_val}' contradicts "
                    f"empirical observation '{var_name}={observed_val}'"
                )
