"""Unit tests for Stage B and Stage C condition evaluation (Phase 3).

Covers:
- T-11: Stage B open-world evaluation with missing firewall (EVALUATION_INCOMPLETE).
- T-12: Stage B open-world evaluation with missing mitigation (EVALUATION_INCOMPLETE).
- T-13: Stage C scenario evaluation satisfaction (CONDITIONS_SATISFIED).
- T-14: Explicit closed-world evaluation (CONDITIONS_NOT_SATISFIED).
- T-15: Condition satisfaction leaves verification_status strictly UNVERIFIED.
"""

from __future__ import annotations

import unittest

from attack_path_analyzer.attack_transitions.evaluator import (
    evaluate_3valued_ast,
    evaluate_transition,
    evaluate_transition_condition,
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


def _make_transition(condition: str | None = "network_reachable and not firewall_blocked and not exploit_mitigated") -> AttackTransition:
    return AttackTransition(
        transition_id=TRANS_ID,
        assessment_id=ASM_ID,
        source_asset_id=AST_HOST1,
        target_asset_id=AST_HOST2,
        label="Test Exploit Transition",
        condition=condition,
        evidence_type=EvidenceType.INFERRED,
        evaluation_status=TransitionEvaluationStatus.NOT_EVALUATED,
        verification_status=VerificationStatus.UNVERIFIED,
        confidence=ConfidenceLevel.MEDIUM,
    )


class TestAttackTransitionConditions(unittest.TestCase):
    """Test suite covering open-world (Stage B) and scenario (Stage C) condition evaluation."""

    def test_t11_stage_b_missing_firewall_evaluates_incomplete(self) -> None:
        """T-11: Stage B open-world evaluation with missing firewall_blocked evaluates to EVALUATION_INCOMPLETE."""
        trans = _make_transition()
        # In open-world baseline, network_reachable may be True (Class 1), but firewall_blocked is unobserved (None)
        ctx = {"network_reachable": True, "exploit_mitigated": False}
        status = evaluate_transition_condition(trans, context=ctx, closed_world=False)
        self.assertEqual(status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

    def test_t12_stage_b_missing_mitigation_evaluates_incomplete(self) -> None:
        """T-12: Stage B open-world evaluation with missing exploit_mitigated evaluates to EVALUATION_INCOMPLETE."""
        trans = _make_transition()
        ctx = {"network_reachable": True, "firewall_blocked": False}
        status = evaluate_transition_condition(trans, context=ctx, closed_world=False)
        self.assertEqual(status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

    def test_t13_stage_c_scenario_evaluation_satisfaction(self) -> None:
        """T-13: Stage C scenario context asserting all variables evaluates to CONDITIONS_SATISFIED."""
        trans = _make_transition()
        ctx = {
            "network_reachable": True,
            "firewall_blocked": False,
            "exploit_mitigated": False,
        }
        status = evaluate_transition_condition(trans, context=ctx, closed_world=False)
        self.assertEqual(status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

    def test_t14_explicit_closed_world_evaluation(self) -> None:
        """T-14: Explicit closed-world evaluation (closed_world=True) with missing variables evaluates to CONDITIONS_NOT_SATISFIED."""
        trans = _make_transition()
        # Missing network_reachable defaults to False under closed-world, making conjunction False
        ctx = {"firewall_blocked": False, "exploit_mitigated": False}
        status = evaluate_transition_condition(trans, context=ctx, closed_world=True)
        self.assertEqual(status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

    def test_t15_condition_satisfaction_leaves_transition_unverified(self) -> None:
        """T-15: Satisfying transition condition mutates evaluation_status but leaves verification_status UNVERIFIED."""
        trans = _make_transition()
        ctx = {
            "network_reachable": True,
            "firewall_blocked": False,
            "exploit_mitigated": False,
        }
        updated = evaluate_transition(trans, context=ctx, closed_world=False)
        self.assertEqual(updated.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertEqual(updated.verification_status, VerificationStatus.UNVERIFIED)

    def test_blocking_scenario_evaluation(self) -> None:
        """Stage C scenario where defense blocks step (firewall_blocked=True) evaluates to CONDITIONS_NOT_SATISFIED."""
        trans = _make_transition()
        ctx = {
            "network_reachable": True,
            "firewall_blocked": True,
            "exploit_mitigated": False,
        }
        status = evaluate_transition_condition(trans, context=ctx, closed_world=False)
        self.assertEqual(status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

    def test_3valued_logic_operators(self) -> None:
        """Verify 3-valued Kleene logic rules for negation, conjunction, and disjunction."""
        # Negation: not None -> None
        self.assertIsNone(evaluate_3valued_ast("not x", {}))
        # Conjunction: False and None -> False
        self.assertFalse(evaluate_3valued_ast("x and y", {"x": False}))
        # Conjunction: True and None -> None
        self.assertIsNone(evaluate_3valued_ast("x and y", {"x": True}))
        # Disjunction: True or None -> True
        self.assertTrue(evaluate_3valued_ast("x or y", {"x": True}))
        # Disjunction: False or None -> None
        self.assertIsNone(evaluate_3valued_ast("x or y", {"x": False}))


if __name__ == "__main__":
    unittest.main()
