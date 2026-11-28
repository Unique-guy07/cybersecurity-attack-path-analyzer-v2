"""Unit tests for graph projection, collision handling, and multigraph integration (Phase 3).

Covers:
- T-24: Simple graph collision handling (ProjectionCollision recorded, representative selected).
- T-25: Multigraph parallel transition preservation (to_multigraph).
- T-26: Intra-host self-loop handling (allow_host_self_loops=False collapses to ProjectionSelfLoop).
- T-27: SERVICE granularity projection (service nodes retained).
- T-28: Excluded rejected transitions (include_rejected=False).
- GraphProjection property accessors: asset_by_id, host_by_id, service_by_asset_id.
"""

from __future__ import annotations

from datetime import datetime, timezone
import unittest

from attack_path_analyzer.graph_projection import (
    GraphProjection,
    ProjectionCollision,
    ProjectionGranularity,
    ProjectionSelfLoop,
)
from attack_path_analyzer.security_models import (
    Assessment,
    Asset,
    AttackTransition,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    Host,
    Observation,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)

ASM_ID = "00000000-0000-4000-8000-000000000001"
AST_HOST1_ID = "00000000-0000-4000-8000-000000000010"
AST_HOST2_ID = "00000000-0000-4000-8000-000000000011"
AST_SVC1_ID = "00000000-0000-4000-8000-000000000020"
AST_SVC2_ID = "00000000-0000-4000-8000-000000000021"

HOST1_ID = "00000000-0000-4000-8000-000000000030"
HOST2_ID = "00000000-0000-4000-8000-000000000031"
SVC1_ID = "00000000-0000-4000-8000-000000000040"
SVC2_ID = "00000000-0000-4000-8000-000000000041"

TRANS1_ID = "00000000-0000-4000-8000-000000000071"
TRANS2_ID = "00000000-0000-4000-8000-000000000072"
TRANS3_ID = "00000000-0000-4000-8000-000000000073"


def _make_assessment() -> Assessment:
    return Assessment(
        record_id=ASM_ID,
        name="Projection Test Assessment",
        authorization_scope=("10.0.0.0/16",),
        operator="sec_team",
        created_at=datetime.now(timezone.utc),
    )


class TestAttackTransitionProjection(unittest.TestCase):
    """Test suite covering GraphProjection integration with transitions."""

    def setUp(self) -> None:
        self.assessment = _make_assessment()

        # Host 1 & Host 2
        self.host1_asset = Asset(record_id=AST_HOST1_ID, assessment_id=ASM_ID, asset_type="host", display_name="Host 1", tags=("entry_point",))
        self.host1 = Host(record_id=HOST1_ID, assessment_id=ASM_ID, asset_id=AST_HOST1_ID, hostname="host1")

        self.host2_asset = Asset(record_id=AST_HOST2_ID, assessment_id=ASM_ID, asset_type="host", display_name="Host 2", tags=("protected_target",))
        self.host2 = Host(record_id=HOST2_ID, assessment_id=ASM_ID, asset_id=AST_HOST2_ID, hostname="host2")

        # Services on Host 1
        self.svc1_asset = Asset(record_id=AST_SVC1_ID, assessment_id=ASM_ID, asset_type="service", display_name="Service 1")
        self.svc1 = Service(record_id=SVC1_ID, assessment_id=ASM_ID, asset_id=AST_SVC1_ID, host_id=HOST1_ID, service_name="http", protocol="tcp", port_number=80)

        self.svc2_asset = Asset(record_id=AST_SVC2_ID, assessment_id=ASM_ID, asset_type="service", display_name="Service 2")
        self.svc2 = Service(record_id=SVC2_ID, assessment_id=ASM_ID, asset_id=AST_SVC2_ID, host_id=HOST1_ID, service_name="ssh", protocol="tcp", port_number=22)

    def test_t24_simple_graph_collision_handling(self) -> None:
        """T-24: Parallel transitions between identical endpoints project into DirectedGraph with collision recording."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Transition A",
            condition="cond_a",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Transition B",
            condition=None,  # Unconditional should be preferred by default selector!
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(t1, t2),
        )
        # Collision must be recorded
        self.assertEqual(len(proj.collisions), 1)
        collision = proj.collisions[0]
        self.assertEqual(collision.source_node_id, AST_HOST1_ID)
        self.assertEqual(collision.target_node_id, AST_HOST2_ID)
        # Unconditional t2 selected over conditional t1
        self.assertEqual(collision.selected_transition_id, TRANS2_ID)
        # Simple DirectedGraph has exactly 1 edge between endpoints
        self.assertTrue(proj.graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))
        self.assertEqual(proj.graph.edge_count, 1)

    def test_t25_multigraph_parallel_transition_preservation(self) -> None:
        """T-25: Parallel transitions projected into MultiDirectedGraph preserve all transitions without loss."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Transition 1",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Transition 2",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(t1, t2),
        )
        multigraph = proj.to_multigraph()
        self.assertEqual(multigraph.edge_count, 2)
        self.assertTrue(multigraph.has_edge(AST_HOST1_ID, AST_HOST2_ID, TRANS1_ID))
        self.assertTrue(multigraph.has_edge(AST_HOST1_ID, AST_HOST2_ID, TRANS2_ID))

    def test_t26_intra_host_self_loop_handling(self) -> None:
        """T-26: Intra-host service transition collapses to self-loop under HOST granularity and is excluded."""
        t_intra = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="Intra-host svc1 to svc2",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.svc1_asset, self.svc2_asset),
            hosts=(self.host1,),
            services=(self.svc1, self.svc2),
            transitions=(t_intra,),
            granularity=ProjectionGranularity.HOST,
            allow_host_self_loops=False,
        )
        # Recorded in self_loops
        self.assertEqual(len(proj.self_loops), 1)
        self.assertEqual(proj.self_loops[0].host_node_id, AST_HOST1_ID)
        # Excluded from graph
        self.assertFalse(proj.graph.has_edge(AST_HOST1_ID, AST_HOST1_ID))
        self.assertEqual(proj.graph.edge_count, 0)

    def test_t27_service_granularity_projection(self) -> None:
        """T-27: Intra-host service transition under SERVICE granularity connects service nodes directly."""
        t_intra = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="Intra-host svc1 to svc2",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.svc1_asset, self.svc2_asset),
            hosts=(self.host1,),
            services=(self.svc1, self.svc2),
            transitions=(t_intra,),
            granularity=ProjectionGranularity.SERVICE,
        )
        # Retains direct service-to-service edge
        self.assertTrue(proj.graph.has_edge(AST_SVC1_ID, AST_SVC2_ID))
        self.assertEqual(proj.graph.edge_count, 1)

    def test_t28_excluded_rejected_transitions(self) -> None:
        """T-28: Rejected transition is excluded from graph projection when include_rejected=False."""
        t_rej = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Refuted Attack Step",
            verification_status=VerificationStatus.REJECTED,
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.host2_asset),
            hosts=(self.host1, self.host2),
            transitions=(t_rej,),
            include_rejected=False,
        )
        self.assertFalse(proj.graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))
        self.assertEqual(proj.graph.edge_count, 0)

    def test_graph_projection_property_accessors(self) -> None:
        """Verify GraphProjection exposes asset_by_id, host_by_id, service_by_asset_id properties."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=(self.host1_asset, self.svc1_asset),
            hosts=(self.host1,),
            services=(self.svc1,),
        )
        self.assertIn(AST_HOST1_ID, proj.asset_by_id)
        self.assertIn(HOST1_ID, proj.host_by_id)
        self.assertIn(AST_SVC1_ID, proj.service_by_asset_id)


if __name__ == "__main__":
    unittest.main()
