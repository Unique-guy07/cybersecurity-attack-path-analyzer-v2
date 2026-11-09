"""End-to-end M8 graph projection integration coverage."""

from __future__ import annotations

import unittest

from src.attack_path_analyzer import (
    GraphProjection,
    ProjectionGranularity,
    VerificationStatus,
)
from tests.test_graph_projection import (
    AST_HOST1_ID,
    AST_HOST2_ID,
    AST_SVC1_ID,
    AST_SVC2_ID,
    ASM_ID,
    GraphProjectionBaseTest,
    TRANS1_ID,
    TRANS2_ID,
)
from src.attack_path_analyzer import AttackTransition


class ProjectionIntegrationTests(GraphProjectionBaseTest):
    def test_simple_and_multigraph_preserve_their_distinct_contracts(self) -> None:
        t1 = AttackTransition(TRANS1_ID, ASM_ID, AST_SVC1_ID, AST_HOST2_ID, "A")
        t2 = AttackTransition(TRANS2_ID, ASM_ID, AST_SVC2_ID, AST_HOST2_ID, "B")
        projection = GraphProjection.project(
            self.assessment,
            assets=[self.asset_host1, self.asset_host2, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1, self.host2],
            services=[self.service1, self.service2],
            transitions=[t1, t2],
        )
        self.assertEqual(projection.graph.edge_count, 1)
        self.assertEqual(projection.to_multigraph().edge_count, 2)

    def test_service_projection_keeps_service_endpoints(self) -> None:
        transition = AttackTransition(
            TRANS1_ID, ASM_ID, AST_SVC1_ID, AST_SVC2_ID, "service pivot"
        )
        projection = GraphProjection.project(
            self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[transition],
            granularity=ProjectionGranularity.SERVICE,
        )
        edge = projection.to_multigraph().get_edge(TRANS1_ID)
        self.assertEqual((edge.source, edge.target), (AST_SVC1_ID, AST_SVC2_ID))

    def test_rejected_transition_is_retained_as_metadata(self) -> None:
        transition = AttackTransition(
            TRANS1_ID,
            ASM_ID,
            AST_HOST1_ID,
            AST_HOST2_ID,
            "rejected",
            verification_status=VerificationStatus.REJECTED,
        )
        projection = GraphProjection.project(
            self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[transition],
        )
        self.assertEqual(projection.to_multigraph().edge_count, 0)
        self.assertEqual(projection.get_transition(TRANS1_ID), transition)


if __name__ == "__main__":
    unittest.main()
