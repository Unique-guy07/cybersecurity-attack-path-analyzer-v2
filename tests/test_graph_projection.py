"""Unit and integration tests for Milestone 8.5.1: GraphProjection and Entity Mapping.

Covers:
  - Category A: Basic mapping (HOST granularity, multiple hosts, standalone assets, node fields)
  - Category B: Service mapping (HOST vs SERVICE granularity, service endpoint resolution)
  - Category C: Transition projection (condition, weakness, label, endpoint mapping)
  - Category D: Intra-host self-loop behavior (detection, warning, exclusion, allow_host_self_loops)
  - Category E: Rejected-transition filtering (default exclusion, include_rejected=True, metadata retention)
  - Category F: Metadata and lookup methods (get_asset, get_node_id, get_transition, etc.)
  - Category G: Validation and error handling (missing backing records, invalid types, selection_policy deferred)
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from typing import Any, Mapping
import unittest

from src.attack_path_analyzer import (
    Assessment,
    Asset,
    AttackTransition,
    AuthenticationMode,
    ConfidenceLevel,
    DirectedGraph,
    Evidence,
    EvidenceType,
    Finding,
    GraphProjection,
    Host,
    Node,
    Observation,
    ProjectionCollision,
    ProjectionGranularity,
    ProjectionSelfLoop,
    RepresentativeTransitionSelector,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
    default_neutral_selector,
)

# Standard deterministic UUIDv4 fixtures for testing
ASM_ID = "00000000-0000-4000-8000-000000000001"
ASM_ID_OTHER = "00000000-0000-4000-8000-000000000099"

AST_HOST1_ID = "00000000-0000-4000-8000-000000000010"
AST_HOST2_ID = "00000000-0000-4000-8000-000000000011"
AST_HOST3_ID = "00000000-0000-4000-8000-000000000012"
AST_SUBNET_ID = "00000000-0000-4000-8000-000000000013"

AST_SVC1_ID = "00000000-0000-4000-8000-000000000020"
AST_SVC2_ID = "00000000-0000-4000-8000-000000000021"
AST_SVC3_ID = "00000000-0000-4000-8000-000000000022"

HOST1_ID = "00000000-0000-4000-8000-000000000030"
HOST2_ID = "00000000-0000-4000-8000-000000000031"
HOST3_ID = "00000000-0000-4000-8000-000000000032"

SVC1_ID = "00000000-0000-4000-8000-000000000040"
SVC2_ID = "00000000-0000-4000-8000-000000000041"
SVC3_ID = "00000000-0000-4000-8000-000000000042"

OBS1_ID = "00000000-0000-4000-8000-000000000050"
EV1_ID = "00000000-0000-4000-8000-000000000060"
FND1_ID = "00000000-0000-4000-8000-000000000070"

TRANS1_ID = "00000000-0000-4000-8000-000000000080"
TRANS2_ID = "00000000-0000-4000-8000-000000000081"
TRANS3_ID = "00000000-0000-4000-8000-000000000082"
TRANS4_ID = "00000000-0000-4000-8000-000000000083"

DIGEST_1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class GraphProjectionBaseTest(unittest.TestCase):
    """Common fixture setup for GraphProjection tests."""

    def setUp(self) -> None:
        self.now = datetime(2026, 11, 9, 10, 0, 0, tzinfo=timezone.utc)
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="DMZ Production Assessment",
            authorization_scope=("10.0.0.0/24",),
            operator="sec_team",
            created_at=self.now,
        )

        # Host 1 and Host 2
        self.asset_host1 = Asset(
            record_id=AST_HOST1_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Workstation 1",
            criticality="medium",
            tags=("entry_point",),
        )
        self.host1 = Host(
            record_id=HOST1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST1_ID,
            hostname="ws1.corp.local",
            platform_family="windows",
        )

        self.asset_host2 = Asset(
            record_id=AST_HOST2_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Database Server",
            criticality="critical",
            tags=("protected_target",),
        )
        self.host2 = Host(
            record_id=HOST2_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST2_ID,
            hostname="db01.corp.local",
            platform_family="linux",
        )

        # Standalone Subnetwork Asset
        self.asset_subnet = Asset(
            record_id=AST_SUBNET_ID,
            assessment_id=ASM_ID,
            asset_type="subnetwork",
            display_name="Corporate DMZ",
            criticality="low",
        )

        # Services on Host 1
        self.asset_svc1 = Asset(
            record_id=AST_SVC1_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="SSH Service",
        )
        self.service1 = Service(
            record_id=SVC1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC1_ID,
            host_id=HOST1_ID,
            service_name="sshd",
            protocol="tcp",
            port_number=22,
        )

        self.asset_svc2 = Asset(
            record_id=AST_SVC2_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="Local Web API",
        )
        self.service2 = Service(
            record_id=SVC2_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC2_ID,
            host_id=HOST1_ID,
            service_name="httpd",
            protocol="tcp",
            port_number=8080,
        )

        # Service on Host 2
        self.asset_svc3 = Asset(
            record_id=AST_SVC3_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="PostgreSQL Daemon",
        )
        self.service3 = Service(
            record_id=SVC3_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC3_ID,
            host_id=HOST2_ID,
            service_name="postgresql",
            protocol="tcp",
            port_number=5432,
        )

        # Evidence, Observation, Finding
        self.evidence1 = Evidence(
            evidence_id=EV1_ID,
            assessment_id=ASM_ID,
            source_type="nmap",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="evidence/nmap_scan.xml",
        )
        self.observation1 = Observation(
            observation_id=OBS1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST1_ID,
            observation_type="port_scan",
            observed_value={"port": 22},
            provenance_source="nmap",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=(EV1_ID,),
        )
        self.finding1 = Finding(
            finding_id=FND1_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST1_ID,),
            title="Exposed Remote Management Port",
            explanation="SSH port 22 is open to external network",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )


class BasicMappingTests(GraphProjectionBaseTest):
    """Category A: Basic mapping of assets to graph nodes."""

    def test_single_host_projection(self) -> None:
        """Single host-backed asset is correctly mapped to a Node with proper attributes."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1],
            hosts=[self.host1],
        )
        graph = proj.graph
        self.assertEqual(graph.vertex_count, 1)
        self.assertTrue(graph.has_node(AST_HOST1_ID))
        node = graph.get_node(AST_HOST1_ID)
        self.assertEqual(node.id, AST_HOST1_ID)
        self.assertEqual(node.label, "ws1.corp.local")
        self.assertEqual(node.node_type, "host")
        self.assertTrue(node.is_entry_point)
        self.assertFalse(node.is_protected_target)
        self.assertEqual(node.sensitivity, "normal")  # criticality medium -> normal

    def test_multiple_hosts_projection(self) -> None:
        """Multiple host assets are mapped and sensitivities match criticality."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
        )
        graph = proj.graph
        self.assertEqual(graph.vertex_count, 2)
        node1 = graph.get_node(AST_HOST1_ID)
        node2 = graph.get_node(AST_HOST2_ID)
        self.assertEqual(node1.label, "ws1.corp.local")
        self.assertEqual(node2.label, "db01.corp.local")
        self.assertFalse(node1.is_protected_target)
        self.assertTrue(node2.is_protected_target)
        self.assertEqual(node2.sensitivity, "critical")

    def test_standalone_asset_projection(self) -> None:
        """Standalone assets (e.g. subnetwork) without Host/Service become individual nodes."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_subnet],
            hosts=[self.host1],
        )
        graph = proj.graph
        self.assertEqual(graph.vertex_count, 2)
        self.assertTrue(graph.has_node(AST_SUBNET_ID))
        node_subnet = graph.get_node(AST_SUBNET_ID)
        self.assertEqual(node_subnet.id, AST_SUBNET_ID)
        self.assertEqual(node_subnet.label, "Corporate DMZ")
        self.assertEqual(node_subnet.node_type, "subnetwork")
        self.assertEqual(node_subnet.sensitivity, "low")

    def test_criticality_sensitivity_mappings(self) -> None:
        """All supported Asset criticality levels map cleanly to Node sensitivity."""
        criticalities = [
            ("low", "low"),
            ("medium", "normal"),
            ("high", "high"),
            ("critical", "critical"),
        ]
        for crit, expected_sens in criticalities:
            ast = Asset(
                record_id=AST_HOST3_ID,
                assessment_id=ASM_ID,
                asset_type="host",
                display_name=f"Host-{crit}",
                criticality=crit,
            )
            hst = Host(
                record_id=HOST3_ID,
                assessment_id=ASM_ID,
                asset_id=AST_HOST3_ID,
                hostname=f"host-{crit}.corp",
            )
            proj = GraphProjection.project(
                assessment=self.assessment,
                assets=[ast],
                hosts=[hst],
            )
            node = proj.graph.get_node(AST_HOST3_ID)
            self.assertEqual(node.sensitivity, expected_sens)


class ServiceMappingTests(GraphProjectionBaseTest):
    """Category B: Service mapping and granularity differences."""

    def test_service_not_a_node_in_host_granularity(self) -> None:
        """Under HOST granularity, services do not create separate graph nodes."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            granularity=ProjectionGranularity.HOST,
        )
        graph = proj.graph
        self.assertEqual(graph.vertex_count, 1)
        self.assertTrue(graph.has_node(AST_HOST1_ID))
        self.assertFalse(graph.has_node(AST_SVC1_ID))
        self.assertFalse(graph.has_node(AST_SVC2_ID))
        # get_node_id returns None for services not projected as nodes
        self.assertIsNone(proj.get_node_id(AST_SVC1_ID))
        self.assertIsNone(proj.get_node_id(AST_SVC2_ID))

    def test_service_granularity_creates_distinct_service_nodes(self) -> None:
        """Under SERVICE granularity, every service becomes its own distinct graph node."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            granularity=ProjectionGranularity.SERVICE,
        )
        graph = proj.graph
        self.assertEqual(graph.vertex_count, 3)
        self.assertTrue(graph.has_node(AST_HOST1_ID))
        self.assertTrue(graph.has_node(AST_SVC1_ID))
        self.assertTrue(graph.has_node(AST_SVC2_ID))

        node_svc1 = graph.get_node(AST_SVC1_ID)
        self.assertEqual(node_svc1.label, "sshd")
        self.assertEqual(node_svc1.node_type, "service")

        node_svc2 = graph.get_node(AST_SVC2_ID)
        self.assertEqual(node_svc2.label, "httpd")
        self.assertEqual(node_svc2.node_type, "service")

        self.assertEqual(proj.get_node_id(AST_SVC1_ID), AST_SVC1_ID)
        self.assertEqual(proj.get_node_id(AST_SVC2_ID), AST_SVC2_ID)

    def test_service_to_service_transition_in_service_granularity(self) -> None:
        """In SERVICE granularity, transitions between services connect service nodes directly."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="Internal RPC call",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[trans],
            granularity=ProjectionGranularity.SERVICE,
        )
        graph = proj.graph
        self.assertEqual(graph.edge_count, 1)
        self.assertTrue(graph.has_edge(AST_SVC1_ID, AST_SVC2_ID))
        edge = graph.get_edge(AST_SVC1_ID, AST_SVC2_ID)
        self.assertEqual(edge.source, AST_SVC1_ID)
        self.assertEqual(edge.target, AST_SVC2_ID)
        self.assertEqual(edge.label, "Internal RPC call")
        self.assertEqual(len(proj.self_loops), 0)
        self.assertEqual(len(proj.warnings), 0)


class TransitionProjectionTests(GraphProjectionBaseTest):
    """Category C: Transition projection, endpoint resolution, and edge attributes."""

    def test_host_to_host_transition(self) -> None:
        """Direct transition between two hosts maps to an Edge with all attributes."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="SMB Exploit",
            condition="smb_signing_disabled and creds_valid",
            weakness="CWE-287",
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            observations=[self.observation1],
            evidence=[self.evidence1],
            findings=[self.finding1],
            transitions=[trans],
        )
        graph = proj.graph
        self.assertEqual(graph.edge_count, 1)
        self.assertTrue(graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))
        edge = graph.get_edge(AST_HOST1_ID, AST_HOST2_ID)
        self.assertEqual(edge.source, AST_HOST1_ID)
        self.assertEqual(edge.target, AST_HOST2_ID)
        self.assertEqual(edge.condition, "smb_signing_disabled and creds_valid")
        self.assertEqual(edge.weakness, "CWE-287")
        self.assertEqual(edge.label, "SMB Exploit")

    def test_service_endpoint_resolution_in_host_granularity(self) -> None:
        """Transition targeting a Service asset resolves to the parent Host node in HOST mode."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_SVC3_ID,  # Service on Host 2
            label="Exploit PostgreSQL",
            weakness="CWE-89",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2, self.asset_svc3],
            hosts=[self.host1, self.host2],
            services=[self.service3],
            transitions=[trans],
            granularity=ProjectionGranularity.HOST,
        )
        graph = proj.graph
        self.assertEqual(graph.edge_count, 1)
        self.assertTrue(graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))
        edge = graph.get_edge(AST_HOST1_ID, AST_HOST2_ID)
        self.assertEqual(edge.source, AST_HOST1_ID)
        self.assertEqual(edge.target, AST_HOST2_ID)
        self.assertEqual(edge.weakness, "CWE-89")
        self.assertEqual(edge.label, "Exploit PostgreSQL")

    def test_service_source_endpoint_resolution_in_host_granularity(self) -> None:
        """Transition originating from a Service resolves to the parent Host node in HOST mode."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,  # Service on Host 1
            target_asset_id=AST_HOST2_ID,
            label="Outbound Pivot",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2, self.asset_svc1],
            hosts=[self.host1, self.host2],
            services=[self.service1],
            transitions=[trans],
            granularity=ProjectionGranularity.HOST,
        )
        graph = proj.graph
        self.assertEqual(graph.edge_count, 1)
        self.assertTrue(graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))


class SelfLoopHandlingTests(GraphProjectionBaseTest):
    """Category D: Intra-host transitions collapsing to self-loops under HOST granularity."""

    def test_intra_host_transition_collapses_and_excluded_by_default(self) -> None:
        """Two services on the same host collapse to a self-loop and are excluded by default."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="Local Privilege Escalation",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[trans],
            granularity=ProjectionGranularity.HOST,
            allow_host_self_loops=False,
        )
        # Graph should contain the host node but ZERO edges
        self.assertEqual(proj.graph.vertex_count, 1)
        self.assertEqual(proj.graph.edge_count, 0)
        self.assertFalse(proj.graph.has_edge(AST_HOST1_ID, AST_HOST1_ID))

        # Structured ProjectionSelfLoop record is populated
        self.assertEqual(len(proj.self_loops), 1)
        self_loop = proj.self_loops[0]
        self.assertEqual(self_loop.host_node_id, AST_HOST1_ID)
        self.assertEqual(self_loop.transition_id, TRANS1_ID)
        self.assertEqual(self_loop.source_asset_id, AST_SVC1_ID)
        self.assertEqual(self_loop.target_asset_id, AST_SVC2_ID)
        self.assertEqual(self_loop.source_service_id, SVC1_ID)
        self.assertEqual(self_loop.target_service_id, SVC2_ID)
        self.assertIn("Collapsed intra-host", self_loop.reason)

        # Deterministic warning string
        self.assertEqual(len(proj.warnings), 1)
        self.assertIn("Intra-host transition", proj.warnings[0])
        self.assertIn("ws1.corp.local", proj.warnings[0])
        self.assertIn("excluded from simple DirectedGraph", proj.warnings[0])

        # Transition remains fully queryable in metadata
        self.assertEqual(proj.get_transition(TRANS1_ID).label, "Local Privilege Escalation")

    def test_allow_host_self_loops_true(self) -> None:
        """When allow_host_self_loops=True, collapsed self-loop is inserted into DirectedGraph."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="Local Privilege Escalation",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[trans],
            granularity=ProjectionGranularity.HOST,
            allow_host_self_loops=True,
        )
        self.assertEqual(proj.graph.edge_count, 1)
        self.assertTrue(proj.graph.has_edge(AST_HOST1_ID, AST_HOST1_ID))
        self.assertEqual(len(proj.self_loops), 1)
        self.assertEqual(len(proj.warnings), 1)
        self.assertIn("included in simple DirectedGraph", proj.warnings[0])


class RejectedTransitionFilteringTests(GraphProjectionBaseTest):
    """Category E: Rejected-transition filtering and metadata retention."""

    def test_rejected_transition_excluded_by_default(self) -> None:
        """Transitions with verification_status=REJECTED are excluded by default."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Disproved Exploit Vector",
            verification_status=VerificationStatus.REJECTED,
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[trans],
            include_rejected=False,
        )
        self.assertEqual(proj.graph.edge_count, 0)
        self.assertEqual(len(proj.warnings), 1)
        self.assertIn("Excluded rejected transition", proj.warnings[0])
        self.assertIn(TRANS1_ID, proj.warnings[0])

        # Metadata retention: transition is preserved and queryable
        retained = proj.get_transition(TRANS1_ID)
        self.assertEqual(retained.verification_status, VerificationStatus.REJECTED)
        self.assertEqual(retained.label, "Disproved Exploit Vector")

    def test_rejected_transition_included_when_flag_true(self) -> None:
        """When include_rejected=True, rejected transitions are included in DirectedGraph."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Disproved Exploit Vector",
            verification_status=VerificationStatus.REJECTED,
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[trans],
            include_rejected=True,
        )
        self.assertEqual(proj.graph.edge_count, 1)
        self.assertTrue(proj.graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))
        self.assertEqual(len(proj.warnings), 0)


class MetadataAndLookupTests(GraphProjectionBaseTest):
    """Category F: Complete metadata preservation and public query methods."""

    def test_lookup_methods(self) -> None:
        """Verify get_asset, get_node_id, get_service_for_asset, get_host_for_asset."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2, self.asset_svc1, self.asset_subnet],
            hosts=[self.host1, self.host2],
            services=[self.service1],
        )
        # get_asset
        self.assertEqual(proj.get_asset(AST_HOST1_ID).display_name, "Workstation 1")
        self.assertEqual(proj.get_asset(AST_SUBNET_ID).display_name, "Corporate DMZ")
        with self.assertRaises(KeyError):
            proj.get_asset("unknown-node-id")

        # get_node_id
        self.assertEqual(proj.get_node_id(AST_HOST1_ID), AST_HOST1_ID)
        self.assertEqual(proj.get_node_id(AST_SUBNET_ID), AST_SUBNET_ID)
        self.assertIsNone(proj.get_node_id(AST_SVC1_ID))  # service is not a node in HOST mode
        self.assertIsNone(proj.get_node_id("non-existent-asset-id"))

        # get_service_for_asset
        self.assertEqual(proj.get_service_for_asset(AST_SVC1_ID), self.service1)
        self.assertIsNone(proj.get_service_for_asset(AST_HOST1_ID))

        # get_host_for_asset
        self.assertEqual(proj.get_host_for_asset(AST_HOST1_ID), self.host1)
        self.assertIsNone(proj.get_host_for_asset(AST_SVC1_ID))

    def test_transition_findings_and_evidence_preservation(self) -> None:
        """Findings and Evidence associated with transitions are retrievable by transition_id."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="SSH Access",
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            observations=[self.observation1],
            evidence=[self.evidence1],
            findings=[self.finding1],
            transitions=[trans],
        )
        findings = proj.get_findings_for_transition(TRANS1_ID)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].finding_id, FND1_ID)

        evidence = proj.get_evidence_for_transition(TRANS1_ID)
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].evidence_id, EV1_ID)

        with self.assertRaises(KeyError):
            proj.get_findings_for_transition("unknown-trans-id")
        with self.assertRaises(KeyError):
            proj.get_evidence_for_transition("unknown-trans-id")

    def test_get_transitions_between(self) -> None:
        """get_transitions_between returns all transitions mapping to an endpoint pair."""
        trans1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Transition 1",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[trans1],
        )
        between = proj.get_transitions_between(AST_HOST1_ID, AST_HOST2_ID)
        self.assertEqual(len(between), 1)
        self.assertEqual(between[0].transition_id, TRANS1_ID)
        # Empty pair returns empty tuple
        self.assertEqual(proj.get_transitions_between(AST_HOST2_ID, AST_HOST1_ID), ())


class ValidationAndErrorHandlingTests(GraphProjectionBaseTest):
    """Category G: Validation of domain inputs, missing references, and option types."""

    def test_missing_host_record_raises_value_error(self) -> None:
        """Host-backed asset without a corresponding Host record raises ValueError."""
        with self.assertRaises(ValueError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1],
                hosts=[],  # Missing host1
            )
        self.assertIn("has no corresponding Host record", str(ctx.exception))

    def test_missing_service_record_raises_value_error(self) -> None:
        """Service-backed asset without a corresponding Service record raises ValueError."""
        with self.assertRaises(ValueError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_svc1],
                hosts=[self.host1],
                services=[],  # Missing service1
            )
        self.assertIn("has no corresponding Service record", str(ctx.exception))

    def test_unknown_source_asset_raises_value_error(self) -> None:
        """Transition referencing unknown source_asset_id fails validation."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id="00000000-0000-4000-8000-000000000999",
            target_asset_id=AST_HOST2_ID,
            label="Invalid Source",
        )
        with self.assertRaises(ValueError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                hosts=[self.host1, self.host2],
                transitions=[trans],
            )
        self.assertIn("unknown source_asset_id", str(ctx.exception))

    def test_cross_assessment_asset_raises_value_error(self) -> None:
        """Asset belonging to another assessment fails referential validation."""
        foreign_asset = Asset(
            record_id="00000000-0000-4000-8000-000000000999",
            assessment_id=ASM_ID_OTHER,
            asset_type="host",
            display_name="Foreign Host",
        )
        with self.assertRaises(ValueError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1, foreign_asset],
                hosts=[self.host1],
            )
        self.assertIn("does not match assessment", str(ctx.exception))

    def test_invalid_granularity_raises_error(self) -> None:
        """Unsupported granularity raises ValueError or TypeError."""
        with self.assertRaises(ValueError):
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1],
                hosts=[self.host1],
                granularity="unsupported_mode",  # type: ignore[arg-type]
            )
        with self.assertRaises(TypeError):
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1],
                hosts=[self.host1],
                granularity=123,  # type: ignore[arg-type]
            )

    def test_non_callable_selection_policy_raises_type_error(self) -> None:
        """Passing a non-callable selection_policy raises TypeError."""
        with self.assertRaises(TypeError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1],
                hosts=[self.host1],
                selection_policy="not_callable",  # type: ignore[arg-type]
            )
        self.assertIn("selection_policy must be callable", str(ctx.exception))

    def test_boolean_flags_type_validation(self) -> None:
        """include_rejected and allow_host_self_loops reject non-bool types."""
        with self.assertRaises(TypeError):
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1],
                hosts=[self.host1],
                include_rejected="yes",  # type: ignore[arg-type]
            )
        with self.assertRaises(TypeError):
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1],
                hosts=[self.host1],
                allow_host_self_loops=1,  # type: ignore[arg-type]
            )


class ProjectionCollisionModelTests(unittest.TestCase):
    """Category H: ProjectionCollision dataclass immutability, fields, and validation."""

    def test_valid_collision_instantiation(self) -> None:
        """Valid inputs create a frozen ProjectionCollision with normalized candidate IDs."""
        collision = ProjectionCollision(
            source_node_id="node_a",
            target_node_id="node_b",
            selected_transition_id="t1",
            transition_ids=("t2", "t1"),
        )
        self.assertEqual(collision.source_node_id, "node_a")
        self.assertEqual(collision.target_node_id, "node_b")
        self.assertEqual(collision.selected_transition_id, "t1")
        # Candidate IDs must be normalized to sorted tuple
        self.assertEqual(collision.transition_ids, ("t1", "t2"))
        self.assertEqual(collision.suppressed_transition_ids, ("t2",))

    def test_valid_list_input_accepted_and_normalized(self) -> None:
        """Valid list input is accepted and normalized to a sorted immutable tuple."""
        collision = ProjectionCollision(
            source_node_id="node_a",
            target_node_id="node_b",
            selected_transition_id="t1",
            transition_ids=["t2", "t1"],
        )
        self.assertIsInstance(collision.transition_ids, tuple)
        self.assertEqual(collision.transition_ids, ("t1", "t2"))
        self.assertEqual(collision.suppressed_transition_ids, ("t2",))

    def test_collision_immutability_and_slots(self) -> None:
        """ProjectionCollision is frozen, slotted, and cannot be modified."""
        collision = ProjectionCollision(
            source_node_id="node_a",
            target_node_id="node_b",
            selected_transition_id="t1",
            transition_ids=("t1", "t2"),
        )
        with self.assertRaises(FrozenInstanceError):
            collision.source_node_id = "node_c"  # type: ignore[misc]
        self.assertTrue(hasattr(collision, "__slots__"))
        self.assertIn("source_node_id", collision.__slots__)
        self.assertIn("target_node_id", collision.__slots__)
        self.assertIn("selected_transition_id", collision.__slots__)
        self.assertIn("transition_ids", collision.__slots__)
        self.assertFalse(hasattr(collision, "__dict__"))

    def test_integer_source_node_id_rejected(self) -> None:
        """Integer source_node_id is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id=123,  # type: ignore[arg-type]
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", "t2"),
            )
        self.assertIn("source_node_id must be a string", str(ctx.exception))

    def test_integer_target_node_id_rejected(self) -> None:
        """Integer target_node_id is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id=456,  # type: ignore[arg-type]
                selected_transition_id="t1",
                transition_ids=("t1", "t2"),
            )
        self.assertIn("target_node_id must be a string", str(ctx.exception))

    def test_empty_source_node_id_rejected(self) -> None:
        """Empty source_node_id is rejected with ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", "t2"),
            )
        self.assertIn("source_node_id cannot be empty", str(ctx.exception))

    def test_empty_target_node_id_rejected(self) -> None:
        """Empty target_node_id is rejected with ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="",
                selected_transition_id="t1",
                transition_ids=("t1", "t2"),
            )
        self.assertIn("target_node_id cannot be empty", str(ctx.exception))

    def test_integer_selected_transition_id_rejected(self) -> None:
        """Integer selected_transition_id is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id=789,  # type: ignore[arg-type]
                transition_ids=("t1", "t2"),
            )
        self.assertIn("selected_transition_id must be a string", str(ctx.exception))

    def test_empty_selected_transition_id_rejected(self) -> None:
        """Empty selected_transition_id is rejected with ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="",
                transition_ids=("t1", "t2"),
            )
        self.assertIn("selected_transition_id cannot be empty", str(ctx.exception))

    def test_integer_candidate_transition_id_rejected(self) -> None:
        """Integer candidate transition ID in transition_ids is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", 999),  # type: ignore[arg-type]
            )
        self.assertIn("All candidate transition IDs must be strings", str(ctx.exception))

    def test_none_candidate_id_rejected(self) -> None:
        """None candidate ID in transition_ids is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", None),  # type: ignore[arg-type]
            )
        self.assertIn("All candidate transition IDs must be strings", str(ctx.exception))

    def test_empty_candidate_id_rejected(self) -> None:
        """Empty string candidate ID in transition_ids is rejected with ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", ""),
            )
        self.assertIn("Candidate transition ID cannot be empty", str(ctx.exception))

    def test_mixed_string_integer_candidate_ids_rejected(self) -> None:
        """Mixed string and integer candidate IDs are rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", 42, "t2"),  # type: ignore[arg-type]
            )
        self.assertIn("All candidate transition IDs must be strings", str(ctx.exception))

    def test_unhashable_candidate_id_rejected(self) -> None:
        """Unhashable candidate ID (e.g. list) is rejected with TypeError before hashing."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", ["unhashable"]),  # type: ignore[arg-type]
            )
        self.assertIn("All candidate transition IDs must be strings", str(ctx.exception))

    def test_string_used_as_entire_collection_rejected(self) -> None:
        """String passed as the entire transition_ids collection is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids="t1t2",  # type: ignore[arg-type]
            )
        self.assertIn("transition_ids must be a tuple or list", str(ctx.exception))

    def test_bytes_used_as_entire_collection_rejected(self) -> None:
        """Bytes passed as the entire transition_ids collection is rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=b"t1t2",  # type: ignore[arg-type]
            )
        self.assertIn("transition_ids must be a tuple or list", str(ctx.exception))

    def test_unsupported_container_type_rejected(self) -> None:
        """Unsupported container types (e.g. set, dict, iterator) are rejected with TypeError."""
        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids={"t1", "t2"},  # type: ignore[arg-type]
            )
        self.assertIn("transition_ids must be a tuple or list", str(ctx.exception))

        with self.assertRaises(TypeError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=iter(["t1", "t2"]),  # type: ignore[arg-type]
            )
        self.assertIn("transition_ids must be a tuple or list", str(ctx.exception))

    def test_collision_requires_at_least_two_candidates(self) -> None:
        """Fewer than 2 candidates raises ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1",),
            )
        self.assertIn("at least two candidate transitions", str(ctx.exception))

    def test_duplicate_transition_ids_rejected(self) -> None:
        """Duplicate candidate IDs are explicitly rejected with ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", "t2", "t1"),
            )
        self.assertIn("cannot contain duplicate transition IDs", str(ctx.exception))

    def test_duplicate_transition_ids_rejected_even_when_selected_is_valid(self) -> None:
        """Duplicate candidate IDs are rejected even when the selected ID is in the set."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t1",
                transition_ids=("t1", "t1"),
            )
        self.assertIn("cannot contain duplicate transition IDs", str(ctx.exception))

    def test_collision_selected_must_be_in_candidates(self) -> None:
        """selected_transition_id not in transition_ids raises ValueError."""
        with self.assertRaises(ValueError) as ctx:
            ProjectionCollision(
                source_node_id="node_a",
                target_node_id="node_b",
                selected_transition_id="t3",
                transition_ids=("t1", "t2"),
            )
        self.assertIn("must be one of the candidate", str(ctx.exception))

    def test_candidate_sorting_remains_deterministic(self) -> None:
        """Input candidate order is normalized into a deterministically sorted tuple."""
        c1 = ProjectionCollision(
            source_node_id="node_a",
            target_node_id="node_b",
            selected_transition_id="t1",
            transition_ids=("t3", "t1", "t2"),
        )
        c2 = ProjectionCollision(
            source_node_id="node_a",
            target_node_id="node_b",
            selected_transition_id="t1",
            transition_ids=("t2", "t3", "t1"),
        )
        self.assertEqual(c1.transition_ids, ("t1", "t2", "t3"))
        self.assertEqual(c2.transition_ids, ("t1", "t2", "t3"))
        self.assertEqual(c1.suppressed_transition_ids, ("t2", "t3"))
        self.assertEqual(c2.suppressed_transition_ids, ("t2", "t3"))

    def test_existing_valid_collision_compatibility(self) -> None:
        """Existing valid collision records construct and access cleanly."""
        col = ProjectionCollision(
            source_node_id="src",
            target_node_id="tgt",
            selected_transition_id="t2",
            transition_ids=("t1", "t2"),
        )
        self.assertEqual(col.source_node_id, "src")
        self.assertEqual(col.target_node_id, "tgt")
        self.assertEqual(col.selected_transition_id, "t2")
        self.assertEqual(col.transition_ids, ("t1", "t2"))
        self.assertEqual(col.suppressed_transition_ids, ("t1",))

    def test_suppressed_transition_ids_multiple(self) -> None:
        """Verify suppressed_transition_ids returns all non-selected candidates."""
        collision = ProjectionCollision(
            source_node_id="node_a",
            target_node_id="node_b",
            selected_transition_id="t2",
            transition_ids=("t3", "t1", "t2", "t4"),
        )
        self.assertEqual(collision.transition_ids, ("t1", "t2", "t3", "t4"))
        self.assertEqual(collision.suppressed_transition_ids, ("t1", "t3", "t4"))


class RepresentativeTransitionSelectorTests(GraphProjectionBaseTest):
    """Category I: Representative transition selector protocol and default behavior."""

    def test_selector_protocol_runtime_checkable(self) -> None:
        """RepresentativeTransitionSelector is runtime_checkable."""
        self.assertTrue(isinstance(default_neutral_selector, RepresentativeTransitionSelector))

        def custom_policy(candidates: tuple[AttackTransition, ...], context: Mapping[str, Any]) -> AttackTransition:
            return candidates[0]

        self.assertTrue(isinstance(custom_policy, RepresentativeTransitionSelector))

    def test_default_selector_empty_candidates_raises(self) -> None:
        """Passing empty candidates to default_neutral_selector raises ValueError."""
        with self.assertRaises(ValueError):
            default_neutral_selector(())

    def test_default_selector_single_candidate(self) -> None:
        """Single candidate is returned directly."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector A",
        )
        selected = default_neutral_selector((t1,))
        self.assertEqual(selected, t1)

    def test_default_selector_prefers_unconditional_over_conditional(self) -> None:
        """Unconditional transition is selected over conditional transition regardless of label."""
        t_cond = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="A_Exploit",
            condition="port_open",
        )
        t_uncond = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Z_Exploit",
            condition=None,
        )
        # Even though t_cond has earlier label "A_Exploit", t_uncond wins because condition is None
        selected = default_neutral_selector((t_cond, t_uncond))
        self.assertEqual(selected.transition_id, TRANS2_ID)

        # Reverse input order produces the identical result
        selected_rev = default_neutral_selector((t_uncond, t_cond))
        self.assertEqual(selected_rev.transition_id, TRANS2_ID)

    def test_default_selector_tie_break_by_label_ascending(self) -> None:
        """When both are unconditional (or both conditional), lowest label wins."""
        t1 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Bravo Vector",
            condition=None,
        )
        t2 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Alpha Vector",
            condition=None,
        )
        selected = default_neutral_selector((t1, t2))
        self.assertEqual(selected.transition_id, TRANS1_ID)
        self.assertEqual(selected.label, "Alpha Vector")

    def test_default_selector_tie_break_by_transition_id_ascending(self) -> None:
        """When condition and label are identical, lowest transition_id wins."""
        t1 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit",
            condition="auth_required",
        )
        t2 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit",
            condition="auth_required",
        )
        selected = default_neutral_selector((t1, t2))
        self.assertEqual(selected.transition_id, TRANS1_ID)


class CollisionHandlingIntegrationTests(GraphProjectionBaseTest):
    """Category J: Parallel-edge collision detection and resolution in GraphProjection.project."""

    def test_two_parallel_transitions_host_to_host(self) -> None:
        """Two parallel transitions between hosts result in one graph edge and a ProjectionCollision."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector A (Conditional)",
            condition="auth_bypass",
            weakness="CWE-287",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector B (Unconditional)",
            condition=None,
            weakness="CWE-79",
        )
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t1, t2],
        )

        # Graph has exactly 1 edge between AST_HOST1_ID and AST_HOST2_ID
        self.assertEqual(proj.graph.edge_count, 1)
        self.assertTrue(proj.graph.has_edge(AST_HOST1_ID, AST_HOST2_ID))
        edge = proj.graph.get_edge(AST_HOST1_ID, AST_HOST2_ID)
        # Unconditional t2 was selected
        self.assertEqual(edge.label, "Vector B (Unconditional)")
        self.assertIsNone(edge.condition)
        self.assertEqual(edge.weakness, "CWE-79")

        # Collision record is recorded
        self.assertEqual(len(proj.collisions), 1)
        col = proj.collisions[0]
        self.assertEqual(col.source_node_id, AST_HOST1_ID)
        self.assertEqual(col.target_node_id, AST_HOST2_ID)
        self.assertEqual(col.selected_transition_id, TRANS2_ID)
        self.assertEqual(col.transition_ids, (TRANS1_ID, TRANS2_ID))
        self.assertEqual(col.suppressed_transition_ids, (TRANS1_ID,))

        # Warning is emitted
        self.assertEqual(len(proj.warnings), 1)
        self.assertIn("Parallel transitions collapsed", proj.warnings[0])
        self.assertIn(TRANS2_ID, proj.warnings[0])
        self.assertIn(TRANS1_ID, proj.warnings[0])

        # Representative lookup
        rep = proj.get_representative_transition(AST_HOST1_ID, AST_HOST2_ID)
        self.assertIsNotNone(rep)
        self.assertEqual(rep.transition_id, TRANS2_ID)

        # Query all transitions between endpoints
        all_trans = proj.get_transitions_between(AST_HOST1_ID, AST_HOST2_ID)
        self.assertEqual(len(all_trans), 2)
        self.assertEqual({t.transition_id for t in all_trans}, {TRANS1_ID, TRANS2_ID})

    def test_three_parallel_transitions_order_independence(self) -> None:
        """Order of transitions in input iterable does not affect collision outcome."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Zeta",
            condition="c1",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Beta",
            condition=None,
        )
        t3 = AttackTransition(
            transition_id=TRANS3_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Alpha",
            condition=None,
        )

        # Order 1: t1, t2, t3
        proj1 = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t1, t2, t3],
        )
        # Order 2: t3, t1, t2
        proj2 = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t3, t1, t2],
        )

        # Between t2 (unconditional "Beta") and t3 (unconditional "Alpha"), t3 wins on label
        self.assertEqual(proj1.collisions[0].selected_transition_id, TRANS3_ID)
        self.assertEqual(proj2.collisions[0].selected_transition_id, TRANS3_ID)
        self.assertEqual(proj1.collisions[0].transition_ids, (TRANS1_ID, TRANS2_ID, TRANS3_ID))
        self.assertEqual(proj2.collisions[0].transition_ids, (TRANS1_ID, TRANS2_ID, TRANS3_ID))
        self.assertEqual(proj1.collisions[0].suppressed_transition_ids, (TRANS1_ID, TRANS2_ID))
        self.assertEqual(proj2.collisions[0].suppressed_transition_ids, (TRANS1_ID, TRANS2_ID))
        self.assertEqual(proj1.warnings, proj2.warnings)

    def test_service_endpoint_collapse_causes_collision(self) -> None:
        """Transitions originating from different services on Host 1 to Host 2 collide under HOST granularity."""
        # t1: Service 1 (on Host 1) -> Host 2
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_HOST2_ID,
            label="SSH Pivot",
            condition=None,
        )
        # t2: Service 2 (on Host 1) -> Host 2
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC2_ID,
            target_asset_id=AST_HOST2_ID,
            label="HTTP Pivot",
            condition=None,
        )

        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1, self.host2],
            services=[self.service1, self.service2],
            transitions=[t1, t2],
            granularity=ProjectionGranularity.HOST,
        )

        # Under HOST mode, both resolve to (AST_HOST1_ID, AST_HOST2_ID) -> collision!
        self.assertEqual(proj.graph.edge_count, 1)
        self.assertEqual(len(proj.collisions), 1)
        col = proj.collisions[0]
        self.assertEqual(col.source_node_id, AST_HOST1_ID)
        self.assertEqual(col.target_node_id, AST_HOST2_ID)
        # "HTTP Pivot" < "SSH Pivot"
        self.assertEqual(col.selected_transition_id, TRANS2_ID)

    def test_custom_selection_policy(self) -> None:
        """A custom selection_policy can select according to custom criteria."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit A",
            weakness="CWE-89",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit B",
            weakness="CWE-78",
        )

        received_context: dict[str, Any] = {}

        def custom_policy(candidates: tuple[AttackTransition, ...], ctx: Mapping[str, Any]) -> AttackTransition:
            received_context.update(ctx)
            # Custom policy prefers CWE-78 over CWE-89
            for c in candidates:
                if c.weakness == "CWE-78":
                    return c
            return candidates[0]

        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t1, t2],
            selection_policy=custom_policy,
        )

        self.assertEqual(proj.collisions[0].selected_transition_id, TRANS2_ID)
        self.assertEqual(received_context["source_node_id"], AST_HOST1_ID)
        self.assertEqual(received_context["target_node_id"], AST_HOST2_ID)
        self.assertEqual(received_context["granularity"], ProjectionGranularity.HOST)
        self.assertEqual(proj.selection_policy, custom_policy)

    def test_custom_selection_policy_invalid_return_raises(self) -> None:
        """Custom policy returning an object not in candidates raises ValueError."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit A",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit B",
        )
        rogue_transition = AttackTransition(
            transition_id=TRANS3_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Rogue",
        )

        def invalid_policy(candidates: tuple[AttackTransition, ...], ctx: Mapping[str, Any]) -> AttackTransition:
            return rogue_transition

        with self.assertRaises(ValueError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                hosts=[self.host1, self.host2],
                transitions=[t1, t2],
                selection_policy=invalid_policy,
            )
        self.assertIn("not an existing candidate instance from the collision group", str(ctx.exception))

    def test_custom_selection_policy_equal_constructed_object_rejected(self) -> None:
        """A newly constructed but equal AttackTransition is rejected via identity check."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit A",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit B",
        )

        def clone_policy(candidates: tuple[AttackTransition, ...], ctx: Mapping[str, Any]) -> AttackTransition:
            # Construct a brand-new instance with identical attributes to candidates[0]
            c = candidates[0]
            return AttackTransition(
                transition_id=c.transition_id,
                assessment_id=c.assessment_id,
                source_asset_id=c.source_asset_id,
                target_asset_id=c.target_asset_id,
                label=c.label,
                condition=c.condition,
                weakness=c.weakness,
            )

        with self.assertRaises(ValueError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                hosts=[self.host1, self.host2],
                transitions=[t1, t2],
                selection_policy=clone_policy,
            )
        self.assertIn("not an existing candidate instance from the collision group", str(ctx.exception))

    def test_selector_cannot_modify_candidate_transitions(self) -> None:
        """Candidate transitions are frozen dataclasses and cannot be modified by a selector."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit A",
        )
        with self.assertRaises(FrozenInstanceError):
            t1.label = "Modified Label"  # type: ignore[misc]

    def test_custom_selector_runtime_exception_wrapped(self) -> None:
        """Exceptions raised inside custom selection_policy are wrapped in RuntimeError."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit A",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit B",
        )

        def failing_policy(candidates: tuple[AttackTransition, ...], ctx: Mapping[str, Any]) -> AttackTransition:
            raise KeyError("custom failure inside selector")

        with self.assertRaises(RuntimeError) as ctx:
            GraphProjection.project(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                hosts=[self.host1, self.host2],
                transitions=[t1, t2],
                selection_policy=failing_policy,
            )
        self.assertIn("Selection policy failed for endpoints", str(ctx.exception))
        self.assertIn("custom failure inside selector", str(ctx.exception))

    def test_parallel_self_loops_when_allowed(self) -> None:
        """When allow_host_self_loops=True, parallel self-loops produce a collision in DirectedGraph."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="PrivEsc A",
            condition=None,
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC2_ID,
            target_asset_id=AST_SVC1_ID,
            label="PrivEsc B",
            condition="token_stolen",
        )

        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[t1, t2],
            granularity=ProjectionGranularity.HOST,
            allow_host_self_loops=True,
        )

        # Both collapsed to (AST_HOST1_ID, AST_HOST1_ID)
        self.assertEqual(len(proj.self_loops), 2)
        # Because allow_host_self_loops=True, both are eligible, so a collision is resolved!
        self.assertEqual(len(proj.collisions), 1)
        col = proj.collisions[0]
        self.assertEqual(col.source_node_id, AST_HOST1_ID)
        self.assertEqual(col.target_node_id, AST_HOST1_ID)
        # Unconditional t1 selected
        self.assertEqual(col.selected_transition_id, TRANS1_ID)
        self.assertEqual(proj.graph.edge_count, 1)

    def test_rejected_transitions_do_not_cause_collisions_by_default(self) -> None:
        """When include_rejected=False, rejected transitions do not participate in collisions."""
        t_valid = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Valid Vector",
            verification_status=VerificationStatus.VERIFIED,
        )
        t_rejected = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Rejected Vector",
            verification_status=VerificationStatus.REJECTED,
        )

        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t_valid, t_rejected],
            include_rejected=False,
        )

        # Only t_valid is added; NO collision
        self.assertEqual(proj.graph.edge_count, 1)
        self.assertEqual(len(proj.collisions), 0)
        self.assertEqual(proj.get_representative_transition(AST_HOST1_ID, AST_HOST2_ID).transition_id, TRANS1_ID)
        # But both are recorded in metadata
        self.assertEqual(len(proj.get_transitions_between(AST_HOST1_ID, AST_HOST2_ID)), 2)

    def test_to_multigraph_preserves_parallel_transitions_and_metadata(self) -> None:
        """Multigraph projection retains every eligible parallel transition."""
        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector A",
            condition="auth_bypass",
            weakness="CWE-287",
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector B",
            condition=None,
            weakness="CWE-79",
        )
        projection = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t1, t2],
        )

        multigraph = projection.to_multigraph()
        self.assertEqual(multigraph.edge_count, 2)
        self.assertEqual(
            tuple(edge.key for edge in multigraph.edges_between(AST_HOST1_ID, AST_HOST2_ID)),
            (TRANS1_ID, TRANS2_ID),
        )
        self.assertEqual(multigraph.get_edge(TRANS1_ID).condition, "auth_bypass")
        self.assertEqual(multigraph.get_edge(TRANS2_ID).weakness, "CWE-79")
        self.assertEqual(projection.graph.edge_count, 1)

    def test_to_multigraph_filters_rejected_transitions(self) -> None:
        """The multigraph applies include_rejected without changing transition metadata."""
        valid = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Valid",
            verification_status=VerificationStatus.VERIFIED,
        )
        rejected = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Rejected",
            verification_status=VerificationStatus.REJECTED,
        )
        base = dict(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[valid, rejected],
        )
        excluded = GraphProjection.project(**base).to_multigraph()
        included = GraphProjection.project(**base, include_rejected=True).to_multigraph()
        self.assertEqual(tuple(edge.key for edge in excluded.edges()), (TRANS1_ID,))
        self.assertEqual(
            tuple(edge.key for edge in included.edges()),
            (TRANS1_ID, TRANS2_ID),
        )
        self.assertEqual(
            GraphProjection.project(**base).get_transition(TRANS2_ID).verification_status,
            VerificationStatus.REJECTED,
        )

    def test_to_multigraph_respects_self_loop_policy_and_granularity(self) -> None:
        """HOST self-loop filtering and SERVICE endpoint identity are preserved."""
        loop = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_SVC1_ID,
            target_asset_id=AST_SVC2_ID,
            label="Local pivot",
        )
        host_projection = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[loop],
            allow_host_self_loops=False,
        )
        self.assertEqual(host_projection.to_multigraph().edge_count, 0)

        allowed_projection = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[loop],
            allow_host_self_loops=True,
        )
        self.assertEqual(allowed_projection.to_multigraph().edge_count, 1)
        self.assertEqual(
            allowed_projection.to_multigraph().get_edge(TRANS1_ID).source,
            AST_HOST1_ID,
        )

        service_projection = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_svc1, self.asset_svc2],
            hosts=[self.host1],
            services=[self.service1, self.service2],
            transitions=[loop],
            granularity=ProjectionGranularity.SERVICE,
        )
        service_edge = service_projection.to_multigraph().get_edge(TRANS1_ID)
        self.assertEqual((service_edge.source, service_edge.target), (AST_SVC1_ID, AST_SVC2_ID))

    def test_falsey_callable_selector_is_retained(self) -> None:
        """A valid callable selector whose __bool__() returns False is retained by project()."""
        class FalseySelector:
            def __call__(self, candidates: tuple[AttackTransition, ...], ctx: Mapping[str, Any]) -> AttackTransition:
                return candidates[0]

            def __bool__(self) -> bool:
                return False

        selector = FalseySelector()
        self.assertTrue(callable(selector))
        self.assertFalse(bool(selector))

        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1],
            hosts=[self.host1],
            selection_policy=selector,
        )
        self.assertIs(proj.selection_policy, selector)

    def test_falsey_callable_selector_is_invoked_on_collision(self) -> None:
        """A falsey callable selector is invoked during parallel collisions."""
        class FalseyReverseSelector:
            def __init__(self) -> None:
                self.invoked = False

            def __call__(self, candidates: tuple[AttackTransition, ...], ctx: Mapping[str, Any]) -> AttackTransition:
                self.invoked = True
                # Select the last candidate instead of the first
                return candidates[-1]

            def __bool__(self) -> bool:
                return False

        selector = FalseyReverseSelector()

        t1 = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector A (Unconditional)",
            condition=None,
        )
        t2 = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Vector B (Unconditional)",
            condition=None,
        )

        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1, self.host2],
            transitions=[t1, t2],
            selection_policy=selector,
        )

        self.assertTrue(selector.invoked)
        self.assertIs(proj.selection_policy, selector)
        # FalseyReverseSelector picked candidates[-1] (t2), whereas default_neutral_selector would pick t1
        self.assertEqual(proj.collisions[0].selected_transition_id, TRANS2_ID)
        self.assertEqual(proj.get_representative_transition(AST_HOST1_ID, AST_HOST2_ID).transition_id, TRANS2_ID)

    def test_explicit_none_selection_policy_selects_default_neutral_selector(self) -> None:
        """Explicitly passing selection_policy=None retains default_neutral_selector."""
        proj = GraphProjection.project(
            assessment=self.assessment,
            assets=[self.asset_host1],
            hosts=[self.host1],
            selection_policy=None,
        )
        self.assertIs(proj.selection_policy, default_neutral_selector)


if __name__ == "__main__":
    unittest.main()
