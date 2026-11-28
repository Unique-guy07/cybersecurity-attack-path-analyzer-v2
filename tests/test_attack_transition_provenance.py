"""Unit tests for condition variable provenance and conflict detection (Phase 3).

Covers:
- T-16: Immutable provenance tracking for condition variable evaluation.
- T-17: Provenance conflict rejection (scenario contradicts empirical observation).
"""

from __future__ import annotations

from datetime import datetime, timezone
import unittest

from attack_path_analyzer.attack_transitions.condition_builder import (
    EvaluationConflictError,
    build_initial_variable_provenance,
    check_scenario_conflicts,
)
from attack_path_analyzer.attack_transitions.evaluator import (
    evaluate_transition_condition,
)
from attack_path_analyzer.attack_transitions.models import (
    CandidateTransition,
    TransitionCategory,
    VariableEvaluationProvenance,
)
from attack_path_analyzer.security_models import (
    AttackTransition,
    ConfidenceLevel,
    EvidenceType,
    TransitionEvaluationStatus,
    VerificationStatus,
)

ASM_ID = "00000000-0000-4000-8000-000000000001"
AST_HOST1 = "00000000-0000-4000-8000-000000000010"
AST_HOST2 = "00000000-0000-4000-8000-000000000011"
TRANS_ID = "00000000-0000-4000-8000-000000000070"


class TestAttackTransitionProvenance(unittest.TestCase):
    """Test suite covering VariableEvaluationProvenance and conflict handling."""

    def test_t16_immutable_provenance_tracking(self) -> None:
        """T-16: Generates immutable VariableEvaluationProvenance with valid references."""
        cand = CandidateTransition(
            category=TransitionCategory.NETWORK_SERVICE_EXPLOIT,
            source_asset_id=AST_HOST1,
            target_asset_id=AST_HOST2,
            reachability_class="class_1",
            confidence=ConfidenceLevel.MEDIUM,
        )
        provs = build_initial_variable_provenance(
            cand,
            supporting_observation_id="00000000-0000-4000-8000-000000000040",
            supporting_evidence_id="00000000-0000-4000-8000-000000000050",
        )
        self.assertEqual(len(provs), 3)

        # 1. network_reachable
        reach = provs[0]
        self.assertEqual(reach.variable_name, "network_reachable")
        self.assertEqual(reach.evaluated_value, True)
        self.assertEqual(reach.provenance_category, "INFERRED")
        self.assertEqual(reach.status, "SATISFIED")
        self.assertEqual(reach.supporting_observation_id, "00000000-0000-4000-8000-000000000040")

        # 2. firewall_blocked
        fw = provs[1]
        self.assertEqual(fw.variable_name, "firewall_blocked")
        self.assertIsNone(fw.evaluated_value)
        self.assertEqual(fw.provenance_category, "UNKNOWN")
        self.assertEqual(fw.status, "INCOMPLETE")

        # 3. exploit_mitigated
        mit = provs[2]
        self.assertEqual(mit.variable_name, "exploit_mitigated")
        self.assertIsNone(mit.evaluated_value)
        self.assertEqual(mit.provenance_category, "UNKNOWN")
        self.assertEqual(mit.status, "INCOMPLETE")

    def test_t17_provenance_conflict_rejection(self) -> None:
        """T-17: Scenario asserting a value contradicting empirical observation raises EvaluationConflictError."""
        # Empirical fact observed by scanner: port is closed (port_open = False)
        empirical_facts = {"port_open": False, "service_running": False}

        # Scenario attempting to assert port is open
        scenario_context = {"port_open": True, "network_reachable": True}

        with self.assertRaises(EvaluationConflictError):
            check_scenario_conflicts(scenario_context, empirical_facts)

    def test_evaluator_rejects_conflicting_scenario(self) -> None:
        """Evaluator raises EvaluationConflictError when scenario context conflicts with empirical facts."""
        trans = AttackTransition(
            transition_id=TRANS_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1,
            target_asset_id=AST_HOST2,
            label="Test Exploit",
            condition="port_open and network_reachable",
            evidence_type=EvidenceType.INFERRED,
            evaluation_status=TransitionEvaluationStatus.NOT_EVALUATED,
            verification_status=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.MEDIUM,
        )
        scenario_ctx = {"port_open": True}
        empirical_facts = {"port_open": False}

        with self.assertRaises(EvaluationConflictError):
            evaluate_transition_condition(
                trans,
                context=scenario_ctx,
                empirical_facts=empirical_facts,
            )


if __name__ == "__main__":
    unittest.main()
