"""Unit tests for PathHop, TraceableAttackPath, runtime immutability, and aggregation.

Covers T-30 to T-36, T-40 to T-58, and path structural validation.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
import unittest
from uuid import UUID

from attack_path_analyzer.attack_transitions.models import (
    PathHop,
    PathValidationError,
    TraceableAttackPath,
    derive_path_aggregates,
    generate_deterministic_path_uuid,
    generate_deterministic_transition_uuid,
)
from attack_path_analyzer.attack_transitions.path_tracer import (
    PathTracer,
    deserialize_attack_path,
    export_assessment_bundle,
    filter_feasible_paths,
    resolve_projected_endpoints,
    serialize_attack_path,
    validate_path_for_pipeline_acceptance,
    validate_path_structural_integrity,
)
from attack_path_analyzer.graph_projection import (
    GraphProjection,
    ProjectionGranularity,
)
from attack_path_analyzer.multigraph import MultiDirectedGraph
from attack_path_analyzer.security_models import (
    Assessment,
    Asset,
    AttackTransition,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    Host,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from attack_path_analyzer.security_serialization import LoadedAssessmentBundle

ASM_ID = "00000000-0000-4000-8000-000000000001"
AST_HOST1 = "00000000-0000-4000-8000-000000000010"
AST_HOST2 = "00000000-0000-4000-8000-000000000011"
AST_HOST3 = "00000000-0000-4000-8000-000000000012"
PATH_ID_1 = "00000000-0000-4000-8000-000000000099"
DIGEST_1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _make_transition(
    trans_id: str,
    source: str = AST_HOST1,
    target: str = AST_HOST2,
    eval_status: TransitionEvaluationStatus = TransitionEvaluationStatus.CONDITIONS_SATISFIED,
    ver_status: VerificationStatus = VerificationStatus.UNVERIFIED,
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
    evidence_type: EvidenceType = EvidenceType.INFERRED,
) -> AttackTransition:
    return AttackTransition(
        transition_id=trans_id,
        assessment_id=ASM_ID,
        source_asset_id=source,
        target_asset_id=target,
        label=f"Transition {trans_id}",
        condition="network_reachable and not firewall_blocked",
        evidence_type=evidence_type,
        evaluation_status=eval_status,
        verification_status=ver_status,
        confidence=confidence,
    )


def _make_finding(finding_id: str) -> Finding:
    return Finding(
        finding_id=finding_id,
        assessment_id=ASM_ID,
        subject_asset_ids=(AST_HOST2,),
        title="Test finding",
        explanation="Test finding explanation",
        evidence_type=EvidenceType.INFERRED,
        confidence=ConfidenceLevel.HIGH,
        verification_status=VerificationStatus.UNVERIFIED,
        created_at=datetime.now(timezone.utc),
        supporting_observation_ids=("00000000-0000-4000-8000-000000000040",),
        evidence_ids=("00000000-0000-4000-8000-000000000050",),
        severity="high",
        finding_type="vulnerability",
    )


def _make_evidence(evidence_id: str) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        assessment_id=ASM_ID,
        source_type="nvd_json",
        collected_at=datetime.now(timezone.utc),
        digest=DIGEST_1,
        content_ref="cve:2026-0001",
    )


class TestPathHopImmutability(unittest.TestCase):
    """Test suite covering PathHop collection normalization and runtime immutability (T-41 - T-51)."""

    def setUp(self) -> None:
        self.t1 = _make_transition("00000000-0000-4000-8000-000000000071")
        self.t2 = _make_transition("00000000-0000-4000-8000-000000000072")
        self.f1 = _make_finding("00000000-0000-4000-8000-000000000061")
        self.e1 = _make_evidence("00000000-0000-4000-8000-000000000051")

    def test_t41_alternative_transitions_mutable_list_normalization(self) -> None:
        """T-41: Mutable list passed to alternative_transitions is normalized to immutable tuple."""
        alt_list = [self.t2]
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            alternative_transitions=alt_list,
        )
        self.assertIsInstance(hop.alternative_transitions, tuple)
        self.assertEqual(hop.alternative_transitions, (self.t2,))

    def test_t42_alternative_transitions_mutation_immunity(self) -> None:
        """T-42: Mutating source list post-construction does not alter alternative_transitions."""
        alt_list = [self.t2]
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            alternative_transitions=alt_list,
        )
        t3 = _make_transition("00000000-0000-4000-8000-000000000073")
        alt_list.append(t3)
        self.assertEqual(len(hop.alternative_transitions), 1)
        self.assertEqual(hop.alternative_transitions, (self.t2,))

    def test_t43_alternative_transitions_invalid_element_rejection(self) -> None:
        """T-43: Invalid object in alternative_transitions raises TypeError."""
        with self.assertRaises(TypeError):
            PathHop(
                source_node_id=AST_HOST1,
                target_node_id=AST_HOST2,
                representative_transition=self.t1,
                alternative_transitions=["invalid_string"],  # type: ignore[arg-type]
            )

    def test_t44_supporting_findings_mutable_list_normalization(self) -> None:
        """T-44: Mutable list passed to supporting_findings is normalized to immutable tuple."""
        findings_list = [self.f1]
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            supporting_findings=findings_list,
        )
        self.assertIsInstance(hop.supporting_findings, tuple)
        self.assertEqual(hop.supporting_findings, (self.f1,))

    def test_t45_supporting_findings_mutation_immunity(self) -> None:
        """T-45: Mutating source findings list post-construction does not alter hop."""
        findings_list = [self.f1]
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            supporting_findings=findings_list,
        )
        findings_list.pop()
        self.assertEqual(len(hop.supporting_findings), 1)
        self.assertEqual(hop.supporting_findings, (self.f1,))

    def test_t46_supporting_findings_invalid_element_rejection(self) -> None:
        """T-46: Invalid object in supporting_findings raises TypeError."""
        with self.assertRaises(TypeError):
            PathHop(
                source_node_id=AST_HOST1,
                target_node_id=AST_HOST2,
                representative_transition=self.t1,
                supporting_findings=[{"invalid": "dict"}],  # type: ignore[arg-type]
            )

    def test_t47_supporting_evidence_mutable_list_normalization(self) -> None:
        """T-47: Mutable list passed to supporting_evidence is normalized to immutable tuple."""
        evidence_list = [self.e1]
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            supporting_evidence=evidence_list,
        )
        self.assertIsInstance(hop.supporting_evidence, tuple)
        self.assertEqual(hop.supporting_evidence, (self.e1,))

    def test_t48_supporting_evidence_mutation_immunity(self) -> None:
        """T-48: Mutating source evidence list post-construction does not alter hop."""
        evidence_list = [self.e1]
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            supporting_evidence=evidence_list,
        )
        evidence_list.clear()
        self.assertEqual(len(hop.supporting_evidence), 1)
        self.assertEqual(hop.supporting_evidence, (self.e1,))

    def test_t49_supporting_evidence_invalid_element_rejection(self) -> None:
        """T-49: Invalid object in supporting_evidence raises TypeError."""
        with self.assertRaises(TypeError):
            PathHop(
                source_node_id=AST_HOST1,
                target_node_id=AST_HOST2,
                representative_transition=self.t1,
                supporting_evidence=[12345],  # type: ignore[arg-type]
            )

    def test_t50_all_stored_collection_fields_are_tuples(self) -> None:
        """T-50: All collection fields are confirmed as tuple instances on valid PathHop."""
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
            alternative_transitions=[self.t2],
            supporting_findings=[self.f1],
            supporting_evidence=[self.e1],
        )
        self.assertIsInstance(hop.alternative_transitions, tuple)
        self.assertIsInstance(hop.supporting_findings, tuple)
        self.assertIsInstance(hop.supporting_evidence, tuple)

    def test_t51_path_hop_frozen_field_reassignment_rejection(self) -> None:
        """T-51: Attempt to reassign attributes on PathHop raises FrozenInstanceError / AttributeError."""
        hop = PathHop(
            source_node_id=AST_HOST1,
            target_node_id=AST_HOST2,
            representative_transition=self.t1,
        )
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            hop.source_node_id = "new_node"  # type: ignore[misc]

    def test_self_loop_rejection_in_path_hop(self) -> None:
        """Self-loops in PathHop (source == target) raise ValueError."""
        with self.assertRaises(ValueError):
            PathHop(
                source_node_id=AST_HOST1,
                target_node_id=AST_HOST1,
                representative_transition=self.t1,
            )


class TestTraceableAttackPathImmutabilityAndValidation(unittest.TestCase):
    """Test suite covering TraceableAttackPath immutability, aggregates, and validation (T-40, T-52 - T-58)."""

    def setUp(self) -> None:
        self.t1 = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2)
        self.t2 = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST2, AST_HOST3)
        self.hop1 = PathHop(source_node_id=AST_HOST1, target_node_id=AST_HOST2, representative_transition=self.t1)
        self.hop2 = PathHop(source_node_id=AST_HOST2, target_node_id=AST_HOST3, representative_transition=self.t2)

    def test_t40_path_verified_true_rejection(self) -> None:
        """T-40: Attempt to construct path with path_verified=True raises PathValidationError."""
        with self.assertRaises(PathValidationError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=(AST_HOST1, AST_HOST2),
                hops=(self.hop1,),
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.HIGH,
                is_structural_only=False,
                is_conditionally_feasible=True,
                is_hypothetical=False,
                all_hops_verified=False,
                path_verified=True,  # Prohibited!
            )

    def test_t52_node_ids_list_normalization(self) -> None:
        """T-52: Mutable list passed to node_ids is normalized to immutable tuple."""
        nodes_list = [AST_HOST1, AST_HOST2]
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=nodes_list,
            hops=(self.hop1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            path_verified=False,
        )
        self.assertIsInstance(path.node_ids, tuple)
        self.assertEqual(path.node_ids, (AST_HOST1, AST_HOST2))

    def test_t53_node_ids_mutation_immunity(self) -> None:
        """T-53: Mutating source node_ids list post-construction does not alter path."""
        nodes_list = [AST_HOST1, AST_HOST2]
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=nodes_list,
            hops=(self.hop1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            path_verified=False,
        )
        nodes_list.append(AST_HOST3)
        self.assertEqual(len(path.node_ids), 2)
        self.assertEqual(path.node_ids, (AST_HOST1, AST_HOST2))

    def test_t54_node_ids_invalid_element_rejection(self) -> None:
        """T-54: Invalid element in node_ids raises TypeError or ValueError."""
        with self.assertRaises(TypeError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=[AST_HOST1, 12345],  # type: ignore[list-item]
                hops=(self.hop1,),
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.HIGH,
                is_structural_only=False,
                is_conditionally_feasible=True,
                is_hypothetical=False,
                all_hops_verified=False,
            )
        with self.assertRaises(ValueError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=[AST_HOST1, ""],
                hops=(self.hop1,),
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.HIGH,
                is_structural_only=False,
                is_conditionally_feasible=True,
                is_hypothetical=False,
                all_hops_verified=False,
            )

    def test_t55_hops_list_normalization(self) -> None:
        """T-55: Mutable list passed to hops is normalized to immutable tuple."""
        hops_list = [self.hop1]
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=hops_list,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        self.assertIsInstance(path.hops, tuple)
        self.assertEqual(path.hops, (self.hop1,))

    def test_t56_hops_mutation_immunity(self) -> None:
        """T-56: Mutating source hops list post-construction does not alter path."""
        hops_list = [self.hop1]
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=hops_list,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        hops_list.pop()
        self.assertEqual(len(path.hops), 1)
        self.assertEqual(path.hops, (self.hop1,))

    def test_t57_hops_invalid_element_rejection(self) -> None:
        """T-57: Invalid element in hops raises TypeError."""
        with self.assertRaises(TypeError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=(AST_HOST1, AST_HOST2),
                hops=["not_a_hop"],  # type: ignore[list-item]
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.HIGH,
                is_structural_only=False,
                is_conditionally_feasible=True,
                is_hypothetical=False,
                all_hops_verified=False,
            )

    def test_t58_traceable_attack_path_frozen_field_reassignment_rejection(self) -> None:
        """T-58: Field reassignment on TraceableAttackPath raises FrozenInstanceError / AttributeError."""
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(self.hop1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            path.path_id = "new_id"  # type: ignore[misc]

    def test_t36_empty_path_rejection(self) -> None:
        """T-36: Empty hops sequence raises PathValidationError."""
        with self.assertRaises(PathValidationError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=(AST_HOST1,),
                hops=(),
                evaluation_status=TransitionEvaluationStatus.NOT_EVALUATED,
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.UNKNOWN,
                is_structural_only=True,
                is_conditionally_feasible=False,
                is_hypothetical=False,
                all_hops_verified=False,
            )

    def test_t69_broken_consecutive_chaining_rejection(self) -> None:
        """T-69: Broken chaining between consecutive hops raises PathValidationError."""
        broken_hop2 = PathHop(
            source_node_id=AST_HOST1,  # Should be AST_HOST2!
            target_node_id=AST_HOST3,
            representative_transition=self.t2,
        )
        with self.assertRaises(PathValidationError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=(AST_HOST1, AST_HOST2, AST_HOST3),
                hops=(self.hop1, broken_hop2),
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.HIGH,
                is_structural_only=False,
                is_conditionally_feasible=True,
                is_hypothetical=False,
                all_hops_verified=False,
            )

    def test_aggregate_mismatch_rejection(self) -> None:
        """Supplying contradictory aggregates raises PathValidationError."""
        with self.assertRaises(PathValidationError):
            TraceableAttackPath(
                path_id=PATH_ID_1,
                assessment_id=ASM_ID,
                node_ids=(AST_HOST1, AST_HOST2),
                hops=(self.hop1,),
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,  # Mismatch!
                verification_status=VerificationStatus.UNVERIFIED,
                overall_confidence=ConfidenceLevel.HIGH,
                is_structural_only=True,
                is_conditionally_feasible=False,
                is_hypothetical=False,
                all_hops_verified=False,
            )


class TestPathAggregates(unittest.TestCase):
    """Test suite covering derive_path_aggregates behavior across all combinations (T-30 - T-35)."""

    def test_t30_conditionally_feasible_path_aggregation(self) -> None:
        """T-30: All hops satisfied -> CONDITIONS_SATISFIED, feasible=True, structural_only=False."""
        t1 = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2,
                              eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        t2 = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST2, AST_HOST3,
                              eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        h1 = PathHop(AST_HOST1, AST_HOST2, t1)
        h2 = PathHop(AST_HOST2, AST_HOST3, t2)
        aggs = derive_path_aggregates((h1, h2))
        self.assertEqual(aggs[0], TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertTrue(aggs[3])   # is_conditionally_feasible
        self.assertFalse(aggs[4])  # is_structural_only
        self.assertTrue(aggs[5])   # is_fully_satisfied

    def test_t31_incomplete_structural_path_aggregation(self) -> None:
        """T-31: Hop 1 satisfied, Hop 2 incomplete -> EVALUATION_INCOMPLETE, feasible=False, structural_only=True."""
        t1 = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2,
                              eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        t2 = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST2, AST_HOST3,
                              eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE)
        h1 = PathHop(AST_HOST1, AST_HOST2, t1)
        h2 = PathHop(AST_HOST2, AST_HOST3, t2)
        aggs = derive_path_aggregates((h1, h2))
        self.assertEqual(aggs[0], TransitionEvaluationStatus.EVALUATION_INCOMPLETE)
        self.assertFalse(aggs[3])  # is_conditionally_feasible
        self.assertTrue(aggs[4])   # is_structural_only

    def test_t32_blocked_structural_path_aggregation(self) -> None:
        """T-32: Hop 1 satisfied, Hop 2 not satisfied -> CONDITIONS_NOT_SATISFIED, feasible=False, structural_only=True."""
        t1 = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2,
                              eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        t2 = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST2, AST_HOST3,
                              eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)
        h1 = PathHop(AST_HOST1, AST_HOST2, t1)
        h2 = PathHop(AST_HOST2, AST_HOST3, t2)
        aggs = derive_path_aggregates((h1, h2))
        self.assertEqual(aggs[0], TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)
        self.assertFalse(aggs[3])  # is_conditionally_feasible
        self.assertTrue(aggs[4])   # is_structural_only

    def test_t33_decoupling_all_hops_verified_from_path_verified(self) -> None:
        """T-33: All hops verified -> all_hops_verified=True, verification_status=VERIFIED, but path_verified is False."""
        t1 = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2,
                              ver_status=VerificationStatus.VERIFIED)
        t2 = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST2, AST_HOST3,
                              ver_status=VerificationStatus.VERIFIED)
        h1 = PathHop(AST_HOST1, AST_HOST2, t1)
        h2 = PathHop(AST_HOST2, AST_HOST3, t2)
        aggs = derive_path_aggregates((h1, h2))
        self.assertEqual(aggs[1], VerificationStatus.VERIFIED)
        self.assertTrue(aggs[6])  # all_hops_verified

        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2, AST_HOST3),
            hops=(h1, h2),
            evaluation_status=aggs[0],
            verification_status=aggs[1],
            overall_confidence=aggs[2],
            is_conditionally_feasible=aggs[3],
            is_structural_only=aggs[4],
            all_hops_verified=aggs[6],
            is_hypothetical=aggs[7],
            path_verified=False,  # Strictly False
        )
        self.assertTrue(path.all_hops_verified)
        self.assertFalse(path.path_verified)

    def test_t34_parallel_alternative_isolation_in_aggregation(self) -> None:
        """T-34: Parallel alternative transitions do not influence path aggregation."""
        rep = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2,
                               eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                               evidence_type=EvidenceType.INFERRED)
        alt = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST1, AST_HOST2,
                               eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
                               evidence_type=EvidenceType.MODELED)
        h1 = PathHop(AST_HOST1, AST_HOST2, representative_transition=rep, alternative_transitions=(alt,))
        aggs = derive_path_aggregates((h1,))
        self.assertEqual(aggs[0], TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertFalse(aggs[7])  # is_hypothetical is False because rep is INFERRED

    def test_t35_class_3_inferred_hop_path_confidence_is_low(self) -> None:
        """T-35: Path containing Class 3 hop (LOW confidence) reduces overall_confidence to LOW."""
        t1 = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2,
                              confidence=ConfidenceLevel.HIGH)
        t2 = _make_transition("00000000-0000-4000-8000-000000000072", AST_HOST2, AST_HOST3,
                              confidence=ConfidenceLevel.LOW)
        h1 = PathHop(AST_HOST1, AST_HOST2, t1)
        h2 = PathHop(AST_HOST2, AST_HOST3, t2)
        aggs = derive_path_aggregates((h1, h2))
        self.assertEqual(aggs[2], ConfidenceLevel.LOW)


class TestDeterministicUUIDs(unittest.TestCase):
    """Test suite covering deterministic transition and path UUID generation (T-39)."""

    def test_t39_deterministic_transition_id_repeatability(self) -> None:
        """T-39: Deterministic transition UUID produces identical string on repeated calls."""
        u1 = generate_deterministic_transition_uuid(
            ASM_ID, "network_service_exploit", AST_HOST1, AST_HOST2, "00000000-0000-4000-8000-000000000060"
        )
        u2 = generate_deterministic_transition_uuid(
            ASM_ID, "network_service_exploit", AST_HOST1, AST_HOST2, "00000000-0000-4000-8000-000000000060"
        )
        self.assertEqual(u1, u2)
        parsed = UUID(u1)
        self.assertEqual(parsed.version, 4)

    def test_deterministic_path_uuid_repeatability_and_different_order(self) -> None:
        """Deterministic path UUID is repeatable and distinguishes order."""
        t1 = "00000000-0000-4000-8000-000000000071"
        t2 = "00000000-0000-4000-8000-000000000072"
        p1 = generate_deterministic_path_uuid(ASM_ID, [t1, t2], [AST_HOST1, AST_HOST2, AST_HOST3])
        p2 = generate_deterministic_path_uuid(ASM_ID, [t1, t2], [AST_HOST1, AST_HOST2, AST_HOST3])
        self.assertEqual(p1, p2)
        parsed = UUID(p1)
        self.assertEqual(parsed.version, 4)

        # Different transition order produces different path UUID
        p_rev = generate_deterministic_path_uuid(ASM_ID, [t2, t1], [AST_HOST1, AST_HOST2, AST_HOST3])
        self.assertNotEqual(p1, p_rev)

        # Different assessment produces different path UUID
        p_diff_asm = generate_deterministic_path_uuid("00000000-0000-4000-8000-000000000002", [t1, t2], [AST_HOST1, AST_HOST2, AST_HOST3])
        self.assertNotEqual(p1, p_diff_asm)


class TestPublicValidationBoundaries(unittest.TestCase):
    """Test suite covering public API acceptance boundaries, projection validation, and serialization."""

    def setUp(self) -> None:
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="Tracer Test Assessment",
            authorization_scope=("10.0.0.0/16",),
            operator="sec_team",
            created_at=datetime.now(timezone.utc),
        )
        self.host1_asset = Asset(record_id=AST_HOST1, assessment_id=ASM_ID, asset_type="host", display_name="Host 1", tags=("entry_point",))
        self.host1 = Host(record_id="00000000-0000-4000-8000-000000000030", assessment_id=ASM_ID, asset_id=AST_HOST1, hostname="host1")

        self.host2_asset = Asset(record_id=AST_HOST2, assessment_id=ASM_ID, asset_type="host", display_name="Host 2", tags=("protected_target",))
        self.host2 = Host(record_id="00000000-0000-4000-8000-000000000031", assessment_id=ASM_ID, asset_id=AST_HOST2, hostname="host2")

        self.svc1_asset = Asset(record_id="00000000-0000-4000-8000-000000000021", assessment_id=ASM_ID, asset_type="service", display_name="Service 1")
        self.svc1 = Service(
            record_id="00000000-0000-4000-8000-000000000041",
            assessment_id=ASM_ID,
            asset_id=self.svc1_asset.record_id,
            host_id=self.host1.record_id,
            service_name="http",
            protocol="tcp",
            port_number=80,
        )

        self.svc2_asset = Asset(record_id="00000000-0000-4000-8000-000000000022", assessment_id=ASM_ID, asset_type="service", display_name="Service 2")
        self.svc2 = Service(
            record_id="00000000-0000-4000-8000-000000000042",
            assessment_id=ASM_ID,
            asset_id=self.svc2_asset.record_id,
            host_id=self.host2.record_id,
            service_name="db",
            protocol="tcp",
            port_number=3306,
        )

        self.t1 = _make_transition(
            "00000000-0000-4000-8000-000000000071",
            source=AST_HOST1,
            target=AST_HOST2,
            eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )
        self.t_service = _make_transition(
            "00000000-0000-4000-8000-000000000075",
            source=self.svc1_asset.record_id,
            target=self.svc2_asset.record_id,
            eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )

        self.proj_host = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset, self.svc1_asset, self.svc2_asset),
            hosts=(self.host1, self.host2),
            services=(self.svc1, self.svc2),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        self.proj_service = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset, self.svc1_asset, self.svc2_asset),
            hosts=(self.host1, self.host2),
            services=(self.svc1, self.svc2),
            transitions=(self.t_service,),
            granularity=ProjectionGranularity.SERVICE,
        )

    def test_t62_direct_path_construction_default_validation_flag(self) -> None:
        """T-62: Directly instantiated TraceableAttackPath has is_projection_validated=False by default."""
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        self.assertFalse(path.is_projection_validated)

    def test_t63_direct_path_construction_with_validation_flag_true(self) -> None:
        """T-63: Directly instantiated TraceableAttackPath passing is_projection_validated=True sets metadata only."""
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            is_projection_validated=True,  # Forged marker!
        )
        self.assertTrue(path.is_projection_validated)

    def test_t59_forged_path_rejected_by_filter_feasible_paths(self) -> None:
        """T-59: Forged path with is_projection_validated=True but invalid endpoints is rejected by filter_feasible_paths."""
        from attack_path_analyzer.attack_transitions.path_tracer import filter_feasible_paths
        # Create hop with endpoints that do NOT match t1's actual target AST_HOST2
        t_mismatch = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2)
        h_forged = PathHop(AST_HOST1, AST_HOST3, t_mismatch)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST3),
            hops=(h_forged,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            is_projection_validated=True,  # Forged!
        )
        with self.assertRaises(PathValidationError):
            filter_feasible_paths((path,), self.proj_host)

    def test_t60_forged_path_rejected_by_serialize_attack_path(self) -> None:
        """T-60: Forged path with is_projection_validated=True but invalid endpoints is rejected by serialize_attack_path."""
        from attack_path_analyzer.attack_transitions.path_tracer import serialize_attack_path
        t_mismatch = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2)
        h_forged = PathHop(AST_HOST1, AST_HOST3, t_mismatch)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST3),
            hops=(h_forged,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            is_projection_validated=True,
        )
        with self.assertRaises(PathValidationError):
            serialize_attack_path(path, self.proj_host)

    def test_t61_forged_path_rejected_by_export_assessment_bundle(self) -> None:
        """T-61: Bundle export rejects forged path with PathValidationError before writing output."""
        from attack_path_analyzer.attack_transitions.path_tracer import export_assessment_bundle
        t_mismatch = _make_transition("00000000-0000-4000-8000-000000000071", AST_HOST1, AST_HOST2)
        h_forged = PathHop(AST_HOST1, AST_HOST3, t_mismatch)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST3),
            hops=(h_forged,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            is_projection_validated=True,
        )
        bundle_dict = {
            "assessment": self.assessment,
            "assets": (self.host1_asset, self.host2_asset),
            "hosts": (self.host1, self.host2),
            "services": (),
            "observations": (),
            "evidence": (),
            "findings": (),
            "transitions": (self.t1,),
        }
        with self.assertRaises(PathValidationError):
            export_assessment_bundle(bundle_dict, (path,), self.proj_host)

    def test_t64_factory_acceptance_of_correctly_projected_path(self) -> None:
        """T-64: PathTracer.create_validated_path validates against projection and marks is_projection_validated=True."""
        from attack_path_analyzer.attack_transitions.path_tracer import PathTracer, filter_feasible_paths
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path = PathTracer.create_validated_path(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            projection=self.proj_host,
        )
        self.assertTrue(path.is_projection_validated)
        self.assertTrue(path.is_conditionally_feasible)

        # Accepted by public pipeline filter
        feasible = filter_feasible_paths((path,), self.proj_host)
        self.assertEqual(len(feasible), 1)

    def test_t65_path_tracer_trace_paths_produces_validated_paths(self) -> None:
        """T-65: PathTracer.trace_paths() traverses graph and returns validated paths."""
        from attack_path_analyzer.attack_transitions.path_tracer import PathTracer, serialize_attack_path
        paths = PathTracer.trace_paths(self.proj_host)
        self.assertEqual(len(paths), 1)
        p = paths[0]
        self.assertTrue(p.is_projection_validated)
        self.assertEqual(p.node_ids, (AST_HOST1, AST_HOST2))

        # Successfully serializes
        serialized = serialize_attack_path(p, self.proj_host)
        self.assertEqual(serialized["path_id"], p.path_id)
        self.assertEqual(serialized["hops"][0]["source_node_id"], AST_HOST1)

    def test_t67_valid_host_projection_endpoint_resolution_and_validation(self) -> None:
        """T-67: Service transitions resolved under HOST granularity map to parent host node IDs."""
        from attack_path_analyzer.attack_transitions.path_tracer import resolve_projected_endpoints, PathTracer
        # t_service connects svc1_asset to svc2_asset; under HOST projection, endpoints are host1 and host2
        src, tgt = resolve_projected_endpoints(
            self.t_service,
            ProjectionGranularity.HOST,
            self.proj_host.asset_by_id,
            self.proj_host.host_by_id,
            self.proj_host.service_by_asset_id,
        )
        self.assertEqual(src, AST_HOST1)
        self.assertEqual(tgt, AST_HOST2)

    def test_t68_valid_service_projection_endpoint_resolution_and_validation(self) -> None:
        """T-68: Service transitions resolved under SERVICE granularity preserve distinct service node IDs."""
        from attack_path_analyzer.attack_transitions.path_tracer import resolve_projected_endpoints
        src, tgt = resolve_projected_endpoints(
            self.t_service,
            ProjectionGranularity.SERVICE,
            self.proj_service.asset_by_id,
            self.proj_service.host_by_id,
            self.proj_service.service_by_asset_id,
        )
        self.assertEqual(src, self.svc1_asset.record_id)
        self.assertEqual(tgt, self.svc2_asset.record_id)

    def test_t70_host_projection_invalid_endpoint_rejection(self) -> None:
        """T-70: Transition mapped to wrong host node under HOST projection raises PathValidationError."""
        from attack_path_analyzer.attack_transitions.path_tracer import validate_path_structural_integrity
        # If hop claims it connects host1 to host3 (while t1 actually connects host1 to host2):
        h_wrong2 = PathHop(AST_HOST1, AST_HOST3, self.t1)
        with self.assertRaises(PathValidationError):
            validate_path_structural_integrity(
                node_ids=(AST_HOST1, AST_HOST3),
                hops=(h_wrong2,),
                granularity=ProjectionGranularity.HOST,
                asset_by_id=self.proj_host.asset_by_id,
                host_by_id=self.proj_host.host_by_id,
                service_by_asset_id=self.proj_host.service_by_asset_id,
            )

    def test_t71_service_projection_invalid_endpoint_rejection(self) -> None:
        """T-71: Transition between service assets mapped to host nodes under SERVICE projection raises PathValidationError."""
        from attack_path_analyzer.attack_transitions.path_tracer import validate_path_structural_integrity
        # t_service connects svc1 to svc2. Under SERVICE projection, hop endpoints MUST be (svc1, svc2), NOT (host1, host2)!
        h_wrong_granularity = PathHop(AST_HOST1, AST_HOST2, self.t_service)
        with self.assertRaises(PathValidationError):
            validate_path_structural_integrity(
                node_ids=(AST_HOST1, AST_HOST2),
                hops=(h_wrong_granularity,),
                granularity=ProjectionGranularity.SERVICE,
                asset_by_id=self.proj_service.asset_by_id,
                host_by_id=self.proj_service.host_by_id,
                service_by_asset_id=self.proj_service.service_by_asset_id,
            )

    def test_round_trip_path_serialization_deserialization(self) -> None:
        """Round trip: Path serialized via serialize_attack_path and restored via deserialize_attack_path."""
        from attack_path_analyzer.attack_transitions.path_tracer import (
            PathTracer,
            deserialize_attack_path,
            serialize_attack_path,
        )
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path = PathTracer.create_validated_path(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            projection=self.proj_host,
        )
        serialized = serialize_attack_path(path, self.proj_host)
        restored = deserialize_attack_path(serialized, self.proj_host)
        self.assertEqual(restored.path_id, path.path_id)
        self.assertEqual(restored.node_ids, path.node_ids)
        self.assertEqual(restored.evaluation_status, path.evaluation_status)
        self.assertEqual(restored.is_conditionally_feasible, path.is_conditionally_feasible)

    def test_t29_path_aggregation_with_included_rejected_transition(self) -> None:
        """T-29: Rejected transition with include_rejected=True projects edge; path verification_status is REJECTED, all_hops_verified=False."""
        from attack_path_analyzer.attack_transitions.path_tracer import PathTracer
        t_rej = AttackTransition(
            transition_id="00000000-0000-4000-8000-000000000078",
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1,
            target_asset_id=AST_HOST2,
            label="Refuted Step",
            verification_status=VerificationStatus.REJECTED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )
        proj_rej = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(t_rej,),
            include_rejected=True,
        )
        paths = PathTracer.trace_paths(proj_rej)
        self.assertEqual(len(paths), 1)
        p = paths[0]
        self.assertEqual(p.verification_status, VerificationStatus.REJECTED)
        self.assertFalse(p.all_hops_verified)



class TestExactGraphTransitionMembership(unittest.TestCase):
    """Targeted negative and positive tests covering exact transition graph membership (Correction 2).

    Covers:
      1. Representative transition exists in active graph.
      2. Representative transition has valid endpoints but is absent from graph.
      3. Alternative transition exists in active graph.
      4. Alternative transition has valid endpoints but is absent from graph.
      5. Excluded transition.
      6. Rejected transition.
      7. Self-loop removed during projection.
      8. Simple DirectedGraph collision (suppressed transition used as representative).
      9. MultiDirectedGraph parallel transitions with distinct identities.
      10. Wrong projection granularity.
      11. Stale projection (modified post-projection).
      12. Assessment mismatch.
    """

    def setUp(self) -> None:
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="Membership Test Assessment",
            authorization_scope=("10.0.0.0/16",),
            operator="sec_team",
            created_at=datetime.now(timezone.utc),
        )
        self.host1_asset = Asset(record_id=AST_HOST1, assessment_id=ASM_ID, asset_type="host", display_name="Host 1", tags=("entry_point",))
        self.host1 = Host(record_id="00000000-0000-4000-8000-000000000030", assessment_id=ASM_ID, asset_id=AST_HOST1, hostname="host1")

        self.host2_asset = Asset(record_id=AST_HOST2, assessment_id=ASM_ID, asset_type="host", display_name="Host 2", tags=("protected_target",))
        self.host2 = Host(record_id="00000000-0000-4000-8000-000000000031", assessment_id=ASM_ID, asset_id=AST_HOST2, hostname="host2")

        self.host3_asset = Asset(record_id=AST_HOST3, assessment_id=ASM_ID, asset_type="host", display_name="Host 3")
        self.host3 = Host(record_id="00000000-0000-4000-8000-000000000032", assessment_id=ASM_ID, asset_id=AST_HOST3, hostname="host3")

        self.svc1_asset = Asset(record_id="00000000-0000-4000-8000-000000000021", assessment_id=ASM_ID, asset_type="service", display_name="Service 1")
        self.svc1 = Service(
            record_id="00000000-0000-4000-8000-000000000041",
            assessment_id=ASM_ID,
            asset_id=self.svc1_asset.record_id,
            host_id=self.host1.record_id,
            service_name="http",
            protocol="tcp",
            port_number=80,
        )

        self.svc2_asset = Asset(record_id="00000000-0000-4000-8000-000000000022", assessment_id=ASM_ID, asset_type="service", display_name="Service 2")
        self.svc2 = Service(
            record_id="00000000-0000-4000-8000-000000000042",
            assessment_id=ASM_ID,
            asset_id=self.svc2_asset.record_id,
            host_id=self.host2.record_id,
            service_name="db",
            protocol="tcp",
            port_number=3306,
        )

        # Intra-host service on host1
        self.svc3_asset = Asset(record_id="00000000-0000-4000-8000-000000000023", assessment_id=ASM_ID, asset_type="service", display_name="Service 3")
        self.svc3 = Service(
            record_id="00000000-0000-4000-8000-000000000043",
            assessment_id=ASM_ID,
            asset_id=self.svc3_asset.record_id,
            host_id=self.host1.record_id,
            service_name="internal_agent",
            protocol="tcp",
            port_number=9000,
        )

        self.t1 = _make_transition(
            "00000000-0000-4000-8000-000000000071",
            source=AST_HOST1,
            target=AST_HOST2,
        )
        self.t2 = _make_transition(
            "00000000-0000-4000-8000-000000000072",
            source=AST_HOST1,
            target=AST_HOST2,
        )
        self.t_service = _make_transition(
            "00000000-0000-4000-8000-000000000075",
            source=self.svc1_asset.record_id,
            target=self.svc2_asset.record_id,
        )
        # Self-loop transition between services on same host1
        self.t_loop = _make_transition(
            "00000000-0000-4000-8000-000000000076",
            source=self.svc1_asset.record_id,
            target=self.svc3_asset.record_id,
        )

    def test_01_representative_transition_exists_in_active_graph(self) -> None:
        """1. Representative transition exists in the active graph and passes validation."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        validate_path_for_pipeline_acceptance(path, proj)
        rep = proj.get_representative_transition(AST_HOST1, AST_HOST2)
        self.assertIsNotNone(rep)
        self.assertEqual(rep.transition_id, self.t1.transition_id)

    def test_02_representative_transition_has_valid_endpoints_but_absent_from_graph(self) -> None:
        """2. Representative transition has valid endpoints but was never added to the graph projection."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(),
            granularity=ProjectionGranularity.HOST,
        )
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path, proj)
        self.assertIn("does not exist in active projected graph", str(ctx.exception))

    def test_03_alternative_transition_exists_in_active_graph(self) -> None:
        """3. Alternative transition exists in active graph as a valid collision-suppressed transition."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1, self.t2),
            granularity=ProjectionGranularity.HOST,
        )
        collision = proj.get_collision(AST_HOST1, AST_HOST2)
        self.assertIsNotNone(collision)
        self.assertIn(self.t2.transition_id, collision.suppressed_transition_ids)

        h1 = PathHop(AST_HOST1, AST_HOST2, representative_transition=self.t1, alternative_transitions=(self.t2,))
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        validate_path_for_pipeline_acceptance(path, proj)

    def test_04_alternative_transition_has_valid_endpoints_but_absent_from_graph(self) -> None:
        """4. Alternative transition has valid endpoints but is absent from the projected graph."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        h1 = PathHop(AST_HOST1, AST_HOST2, representative_transition=self.t1, alternative_transitions=(self.t2,))
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path, proj)
        self.assertIn("does not exist in active projection", str(ctx.exception))

    def test_05_excluded_transition(self) -> None:
        """5. Transition omitted entirely during projection is rejected during path validation."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset, self.host3_asset),
            hosts=(self.host1, self.host2, self.host3),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        t_omitted = _make_transition("00000000-0000-4000-8000-000000000073", source=AST_HOST2, target=AST_HOST3)
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        h2 = PathHop(AST_HOST2, AST_HOST3, t_omitted)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2, AST_HOST3),
            hops=(h1, h2),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path, proj)
        self.assertIn("does not exist in active projected graph", str(ctx.exception))

    def test_06_rejected_transition(self) -> None:
        """6. Rejected transition is excluded when include_rejected=False and rejected by path validation."""
        t_rej = _make_transition(
            "00000000-0000-4000-8000-000000000074",
            source=AST_HOST1,
            target=AST_HOST2,
            ver_status=VerificationStatus.REJECTED,
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(t_rej,),
            include_rejected=False,
            granularity=ProjectionGranularity.HOST,
        )
        h1 = PathHop(AST_HOST1, AST_HOST2, t_rej)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.REJECTED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path, proj)
        self.assertTrue(
            "does not exist in active projected graph" in str(ctx.exception)
            or "rejected and excluded" in str(ctx.exception)
        )

    def test_07_self_loop_removed_during_projection(self) -> None:
        """7. Collapsed intra-host self-loop transition is excluded and rejected by path validation."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset, self.svc1_asset, self.svc3_asset),
            hosts=(self.host1, self.host2),
            services=(self.svc1, self.svc3),
            transitions=(self.t_loop,),
            allow_host_self_loops=False,
            granularity=ProjectionGranularity.HOST,
        )
        self.assertEqual(len(proj.self_loops), 1)
        self.assertFalse(proj.graph.has_edge(AST_HOST1, AST_HOST1))

        h_wrong = PathHop(AST_HOST1, AST_HOST2, self.t_loop)
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_structural_integrity(
                node_ids=(AST_HOST1, AST_HOST2),
                hops=(h_wrong,),
                granularity=proj.granularity,
                asset_by_id=proj.asset_by_id,
                host_by_id=proj.host_by_id,
                service_by_asset_id=proj.service_by_asset_id,
                graph=proj.graph,
                projection=proj,
            )
        self.assertIn("do not match hop endpoints", str(ctx.exception))

    def test_08_simple_directed_graph_collision(self) -> None:
        """8. Simple DirectedGraph collision selects one representative; suppressed transition cannot be representative."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1, self.t2),
            granularity=ProjectionGranularity.HOST,
        )
        h_suppressed_as_rep = PathHop(AST_HOST1, AST_HOST2, representative_transition=self.t2)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h_suppressed_as_rep,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path, proj)
        self.assertIn("was not selected as representative", str(ctx.exception))

    def test_09_multigraph_parallel_transitions_with_distinct_identities(self) -> None:
        """9. MultiDirectedGraph preserves both parallel edges with distinct keyed identities."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1, self.t2),
            granularity=ProjectionGranularity.HOST,
        )
        multigraph = proj.to_multigraph()
        self.assertTrue(multigraph.has_edge(AST_HOST1, AST_HOST2, key=self.t1.transition_id))
        self.assertTrue(multigraph.has_edge(AST_HOST1, AST_HOST2, key=self.t2.transition_id))
        self.assertFalse(multigraph.has_edge(AST_HOST1, AST_HOST2, key="unknown-key-uuid"))

    def test_10_wrong_projection_granularity(self) -> None:
        """10. Path built for SERVICE projection fails validation against HOST projection and vice versa."""
        proj_host = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset, self.svc1_asset, self.svc2_asset),
            hosts=(self.host1, self.host2),
            services=(self.svc1, self.svc2),
            transitions=(self.t_service,),
            granularity=ProjectionGranularity.HOST,
        )
        proj_service = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset, self.svc1_asset, self.svc2_asset),
            hosts=(self.host1, self.host2),
            services=(self.svc1, self.svc2),
            transitions=(self.t_service,),
            granularity=ProjectionGranularity.SERVICE,
        )

        h_svc = PathHop(self.svc1_asset.record_id, self.svc2_asset.record_id, self.t_service)
        service_path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(self.svc1_asset.record_id, self.svc2_asset.record_id),
            hops=(h_svc,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        validate_path_for_pipeline_acceptance(service_path, proj_service)

        with self.assertRaises(PathValidationError):
            validate_path_for_pipeline_acceptance(service_path, proj_host)

    def test_11_stale_projection_modified_post_projection(self) -> None:
        """11. Modified / stale transition in a hop raises PathValidationError."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        t1_tampered = replace(self.t1, condition="tampered_condition_expr")
        h1_stale = PathHop(AST_HOST1, AST_HOST2, t1_tampered)
        path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1_stale,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path, proj)
        self.assertIn("is stale or modified compared to active projection", str(ctx.exception))

    def test_12_assessment_mismatch(self) -> None:
        """12. Path assessment_id mismatching projection assessment_id raises PathValidationError."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        h1 = PathHop(AST_HOST1, AST_HOST2, self.t1)
        path_mismatched_asm = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id="00000000-0000-4000-8000-000000000999",
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(h1,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
        )
        with self.assertRaises(PathValidationError) as ctx:
            validate_path_for_pipeline_acceptance(path_mismatched_asm, proj)
        self.assertIn("does not match projection assessment_id", str(ctx.exception))


class TestAssessmentBundleExport(unittest.TestCase):
    """Targeted tests for export_assessment_bundle supporting LoadedAssessmentBundle and dict inputs (Correction 3)."""

    def setUp(self) -> None:
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="Bundle Export Test Assessment",
            authorization_scope=("10.0.0.0/16",),
            operator="sec_team",
            created_at=datetime.now(timezone.utc),
        )
        self.host1_asset = Asset(record_id=AST_HOST1, assessment_id=ASM_ID, asset_type="host", display_name="Host 1", tags=("entry_point",))
        self.host1 = Host(record_id="00000000-0000-4000-8000-000000000030", assessment_id=ASM_ID, asset_id=AST_HOST1, hostname="host1")

        self.host2_asset = Asset(record_id=AST_HOST2, assessment_id=ASM_ID, asset_type="host", display_name="Host 2", tags=("protected_target",))
        self.host2 = Host(record_id="00000000-0000-4000-8000-000000000031", assessment_id=ASM_ID, asset_id=AST_HOST2, hostname="host2")

        self.t1 = _make_transition(
            "00000000-0000-4000-8000-000000000071",
            source=AST_HOST1,
            target=AST_HOST2,
        )
        self.proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(self.t1,),
            granularity=ProjectionGranularity.HOST,
        )
        self.valid_path = PathTracer.create_validated_path(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST2),
            hops=(PathHop(AST_HOST1, AST_HOST2, self.t1),),
            projection=self.proj,
        )

    def test_export_with_loaded_assessment_bundle(self) -> None:
        """LoadedAssessmentBundle instance exports correctly and is enriched with validated attack paths."""
        bundle = LoadedAssessmentBundle(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            services=(),
            observations=(),
            evidence=(),
            findings=(),
            transitions=(self.t1,),
            serialization_schema_version="1.0.0",
            input_schema_version="1.0.0",
            domain_schema_version="1.0.0",
            report_schema_version="1.0.0",
        )
        exported = export_assessment_bundle(bundle, (self.valid_path,), self.proj)
        self.assertIsInstance(exported, dict)
        self.assertEqual(exported["assessment"]["record_id"], ASM_ID)
        self.assertEqual(len(exported["attack_paths"]), 1)
        self.assertEqual(exported["attack_paths"][0]["path_id"], PATH_ID_1)

    def test_export_with_dictionary(self) -> None:
        """Dictionary bundle input exports correctly and is enriched with validated attack paths."""
        bundle_dict = {
            "assessment": self.assessment,
            "assets": (self.host1_asset, self.host2_asset),
            "hosts": (self.host1, self.host2),
            "services": (),
            "observations": (),
            "evidence": (),
            "findings": (),
            "transitions": (self.t1,),
        }
        exported = export_assessment_bundle(bundle_dict, (self.valid_path,), self.proj)
        self.assertIsInstance(exported, dict)
        self.assertEqual(exported["assessment"]["record_id"], ASM_ID)
        self.assertEqual(len(exported["attack_paths"]), 1)
        self.assertEqual(exported["attack_paths"][0]["path_id"], PATH_ID_1)

    def test_export_rejects_invalid_path(self) -> None:
        """Invalid path in bundle export raises PathValidationError."""
        t_foreign = _make_transition("00000000-0000-4000-8000-000000000088", source=AST_HOST1, target=AST_HOST3)
        h_invalid = PathHop(AST_HOST1, AST_HOST3, t_foreign)
        invalid_path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST3),
            hops=(h_invalid,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            is_projection_validated=False,
        )
        bundle_dict = {
            "assessment": self.assessment,
            "assets": (self.host1_asset, self.host2_asset),
            "hosts": (self.host1, self.host2),
            "services": (),
            "observations": (),
            "evidence": (),
            "findings": (),
            "transitions": (self.t1,),
        }
        with self.assertRaises(PathValidationError):
            export_assessment_bundle(bundle_dict, (invalid_path,), self.proj)

    def test_export_rejects_forged_validation_markers(self) -> None:
        """Forged validation marker (is_projection_validated=True on invalid path) does NOT bypass validation."""
        t_foreign = _make_transition("00000000-0000-4000-8000-000000000088", source=AST_HOST1, target=AST_HOST3)
        h_invalid = PathHop(AST_HOST1, AST_HOST3, t_foreign)
        forged_path = TraceableAttackPath(
            path_id=PATH_ID_1,
            assessment_id=ASM_ID,
            node_ids=(AST_HOST1, AST_HOST3),
            hops=(h_invalid,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            is_projection_validated=True,
        )
        bundle_dict = {
            "assessment": self.assessment,
            "assets": (self.host1_asset, self.host2_asset),
            "hosts": (self.host1, self.host2),
            "services": (),
            "observations": (),
            "evidence": (),
            "findings": (),
            "transitions": (self.t1,),
        }
        with self.assertRaises(PathValidationError):
            export_assessment_bundle(bundle_dict, (forged_path,), self.proj)

    def test_export_rejects_assessment_mismatch(self) -> None:
        """Assessment mismatch between bundle and projection or path raises PathValidationError."""
        foreign_asm = Assessment(
            record_id="00000000-0000-4000-8000-000000000888",
            name="Foreign Assessment",
            authorization_scope=("10.0.0.0/16",),
            operator="other_team",
            created_at=datetime.now(timezone.utc),
        )
        bundle_mismatched = {
            "assessment": foreign_asm,
            "assets": (),
            "hosts": (),
            "services": (),
            "observations": (),
            "evidence": (),
            "findings": (),
            "transitions": (),
        }
        with self.assertRaises(PathValidationError) as ctx:
            export_assessment_bundle(bundle_mismatched, (self.valid_path,), self.proj)
        self.assertIn("does not match projection assessment_id", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
