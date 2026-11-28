"""Milestone 12 Pipeline Integration & Orchestration Tests (T-37, T-38, T-66).

Validates end-to-end execution of `run_attack_transition_builder`:
- T-37: End-to-end builder execution with M9 + M11 inputs.
- T-38: End-to-end builder with scenario context (Stage C evaluation and feasibility filtering).
- T-66: End-to-end pipeline execution determinism across consecutive runs.
- Rejection of invalid inputs and edge cases.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest
from typing import Any

from attack_path_analyzer import (
    Assessment,
    Asset,
    AssessmentEntryPoint,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    Host,
    LoadedAssessmentBundle,
    ModeledScenarioTransition,
    Observation,
    ProjectionGranularity,
    Service,
    TraceableAttackPath,
    TransitionBuilderResult,
    TransitionCategory,
    TransitionEvaluationStatus,
    VerificationStatus,
    export_assessment_bundle,
    filter_feasible_paths,
    run_attack_transition_builder,
    serialize_attack_path,
)

ASM_ID = "00000000-0000-4000-8000-000000000001"
AST_HOST1 = "00000000-0000-4000-8000-000000000010"
AST_HOST2 = "00000000-0000-4000-8000-000000000020"
AST_SVC2 = "00000000-0000-4000-8000-000000000021"
AST_HOST3 = "00000000-0000-4000-8000-000000000030"
AST_SVC3 = "00000000-0000-4000-8000-000000000031"
DIGEST_1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TestAttackTransitionIntegration(unittest.TestCase):
    """End-to-end integration and determinism test suite for Milestone 12."""

    def setUp(self) -> None:
        now = datetime.now(timezone.utc)
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="Enterprise Security Assessment M12",
            authorization_scope=("10.0.0.0/16",),
            operator="sec_team",
            created_at=now,
        )

        # Asset 1: Attacker Workstation / Entry Point
        self.host1_asset = Asset(
            record_id=AST_HOST1,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="External Kali Attacker",
            criticality="low",
            tags=("entry_point",),
        )
        self.host1 = Host(
            record_id="00000000-0000-4000-8000-000000000110",
            assessment_id=ASM_ID,
            asset_id=AST_HOST1,
            hostname="attacker.external",
        )

        # Asset 2: Web Server in DMZ
        self.host2_asset = Asset(
            record_id=AST_HOST2,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="DMZ Web Server",
            criticality="medium",
        )
        self.host2 = Host(
            record_id="00000000-0000-4000-8000-000000000120",
            assessment_id=ASM_ID,
            asset_id=AST_HOST2,
            hostname="web.dmz",
        )
        self.svc2_asset = Asset(
            record_id=AST_SVC2,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="Nginx HTTP",
            criticality="medium",
        )
        self.svc2 = Service(
            record_id="00000000-0000-4000-8000-000000000121",
            assessment_id=ASM_ID,
            asset_id=AST_SVC2,
            host_id=self.host2.record_id,
            service_name="nginx",
            protocol="tcp",
            port_number=80,
        )

        # Asset 3: Protected Core Database Server
        self.host3_asset = Asset(
            record_id=AST_HOST3,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Core Database Server",
            criticality="critical",
            tags=("protected_target",),
        )
        self.host3 = Host(
            record_id="00000000-0000-4000-8000-000000000130",
            assessment_id=ASM_ID,
            asset_id=AST_HOST3,
            hostname="db.internal",
        )
        self.svc3_asset = Asset(
            record_id=AST_SVC3,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="PostgreSQL Database",
            criticality="critical",
        )
        self.svc3 = Service(
            record_id="00000000-0000-4000-8000-000000000131",
            assessment_id=ASM_ID,
            asset_id=AST_SVC3,
            host_id=self.host3.record_id,
            service_name="postgresql",
            protocol="tcp",
            port_number=5432,
        )

        # Observations:
        # 1. IP discovery: Host 2 and Host 3 are on same internal subnet 10.0.1.0/24
        self.obs_ip2 = Observation(
            observation_id="00000000-0000-4000-8000-000000000201",
            assessment_id=ASM_ID,
            asset_id=AST_HOST2,
            observation_type="network_interface",
            observed_value={"ipv4_addresses": ["10.0.1.10/24"]},
            provenance_source="nmap",
            collected_at=now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.obs_ip3 = Observation(
            observation_id="00000000-0000-4000-8000-000000000202",
            assessment_id=ASM_ID,
            asset_id=AST_HOST3,
            observation_type="network_interface",
            observed_value={"ipv4_addresses": ["10.0.1.20/24"]},
            provenance_source="nmap",
            collected_at=now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        # 2. Port states: Port 80 open on Svc 2, Port 5432 open on Svc 3
        self.obs_port2 = Observation(
            observation_id="00000000-0000-4000-8000-000000000203",
            assessment_id=ASM_ID,
            asset_id=AST_SVC2,
            observation_type="port_state",
            observed_value={"address": "10.0.1.10", "protocol": "tcp", "port": 80, "state": "open"},
            provenance_source="nmap",
            collected_at=now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.obs_port3 = Observation(
            observation_id="00000000-0000-4000-8000-000000000204",
            assessment_id=ASM_ID,
            asset_id=AST_SVC3,
            observation_type="port_state",
            observed_value={"address": "10.0.1.20", "protocol": "tcp", "port": 5432, "state": "open"},
            provenance_source="nmap",
            collected_at=now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )

        # Evidence records
        self.ev1 = Evidence(
            evidence_id="00000000-0000-4000-8000-000000000301",
            assessment_id=ASM_ID,
            source_type="vulnerability_advisory_json",
            collected_at=now,
            digest=DIGEST_1,
            content_ref="nvd:cve:CVE-2023-8888",
            excerpt=json.dumps({"cve_id": "CVE-2023-8888", "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_v3_score": 8.0}),
        )
        self.ev2 = Evidence(
            evidence_id="00000000-0000-4000-8000-000000000302",
            assessment_id=ASM_ID,
            source_type="vulnerability_advisory_json",
            collected_at=now,
            digest=DIGEST_1,
            content_ref="nvd:cve:CVE-2023-9999",
            excerpt=json.dumps({"cve_id": "CVE-2023-9999", "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_v3_score": 9.0}),
        )

        # Vulnerability Findings (M11)
        # Finding 1 on Svc 2: CVE-2023-8888, AV:N, score 8.0, confirmed
        self.f1 = Finding(
            finding_id="00000000-0000-4000-8000-000000000401",
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_SVC2,),
            title="CVE-2023-8888",
            explanation="CVSS v3.1 Base Score: 8.0 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=now,
            supporting_observation_ids=(self.obs_port2.observation_id,),
            evidence_ids=(self.ev1.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )
        # Finding 2 on Svc 3: CVE-2023-9999, AV:N, score 9.0, confirmed
        self.f2 = Finding(
            finding_id="00000000-0000-4000-8000-000000000402",
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_SVC3,),
            title="CVE-2023-9999",
            explanation="CVSS v3.1 Base Score: 9.0 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=now,
            supporting_observation_ids=(self.obs_port3.observation_id,),
            evidence_ids=(self.ev2.evidence_id,),
            severity="critical",
            finding_type="vulnerability",
        )

        # Operator Entry Point: Host 1 has direct external access to Svc 2 (Class 1)
        self.entry_point = AssessmentEntryPoint(
            entry_point_id="00000000-0000-4000-8000-000000000501",
            assessment_id=ASM_ID,
            asset_id=AST_HOST1,
            label="Internet Attacker Pivot Point",
        )

        self.bundle = LoadedAssessmentBundle(
            assessment=self.assessment,
            assets=(
                self.host1_asset,
                self.host2_asset,
                self.svc2_asset,
                self.host3_asset,
                self.svc3_asset,
            ),
            hosts=(self.host1, self.host2, self.host3),
            services=(self.svc2, self.svc3),
            observations=(
                self.obs_ip2,
                self.obs_ip3,
                self.obs_port2,
                self.obs_port3,
            ),
            evidence=(self.ev1, self.ev2),
            findings=(self.f1, self.f2),
            transitions=(),
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version="1.0",
            report_schema_version="1.0",
        )

    def test_t37_end_to_end_builder_execution_with_m9_m11_inputs(self) -> None:
        """T-37: End-to-end execution discovers candidates, synthesizes transitions, projects graph, traces paths."""
        res = run_attack_transition_builder(
            self.bundle,
            entry_points=(self.entry_point,),
            granularity=ProjectionGranularity.HOST,
        )

        self.assertIsInstance(res, TransitionBuilderResult)
        self.assertIsInstance(res.bundle, LoadedAssessmentBundle)
        self.assertEqual(res.assessment.record_id, ASM_ID)

        # Candidate discovery:
        # Hop 1: Host 1 -> Svc 2 (Class 1 reachability via AssessmentEntryPoint)
        # Hop 2: Host 2 -> Svc 3 (Class 3 reachability via same subnet 10.0.1.0/24)
        self.assertGreaterEqual(len(res.candidates), 2)
        trans_h1_h2 = [c for c in res.candidates if c.source_asset_id == AST_HOST1 and c.target_asset_id == AST_SVC2]
        trans_h2_h3 = [c for c in res.candidates if c.source_asset_id == AST_HOST2 and c.target_asset_id == AST_SVC3]
        self.assertEqual(len(trans_h1_h2), 1)
        self.assertEqual(len(trans_h2_h3), 1)

        # Synthesized transitions
        self.assertEqual(len(res.transitions), len(res.candidates))
        for t in res.transitions:
            # Under baseline execution without scenario_context: Stage B open-world baseline
            # Missing defensive variables evaluate to UNKNOWN -> EVALUATION_INCOMPLETE
            self.assertEqual(t.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)
            self.assertEqual(t.verification_status, VerificationStatus.UNVERIFIED)

        # Graph Projection contains edges
        self.assertTrue(res.projection.graph.has_node(AST_HOST1))
        self.assertTrue(res.projection.graph.has_node(AST_HOST2))
        self.assertTrue(res.projection.graph.has_node(AST_HOST3))
        self.assertTrue(res.projection.graph.has_edge(AST_HOST1, AST_HOST2))
        self.assertTrue(res.projection.graph.has_edge(AST_HOST2, AST_HOST3))

        # Path Tracing: 2-hop attack path from Host 1 to Host 3
        self.assertGreaterEqual(len(res.paths), 1)
        path = res.paths[0]
        self.assertEqual(path.node_ids, (AST_HOST1, AST_HOST2, AST_HOST3))
        self.assertEqual(len(path.hops), 2)
        self.assertTrue(path.is_projection_validated)
        self.assertFalse(path.path_verified)
        self.assertFalse(path.all_hops_verified)

        # In baseline open-world, path is structural-only, not feasible
        self.assertTrue(path.is_structural_only)
        self.assertFalse(path.is_conditionally_feasible)
        self.assertEqual(len(res.feasible_paths), 0)

        # Serialization & export
        serialized_path = serialize_attack_path(path, res.projection)
        self.assertEqual(serialized_path["path_id"], path.path_id)
        bundle_export = export_assessment_bundle(res.bundle, res.paths, res.projection)
        self.assertIn("attack_paths", bundle_export)
        self.assertEqual(len(bundle_export["attack_paths"]), len(res.paths))

    def test_t38_end_to_end_builder_with_scenario_context(self) -> None:
        """T-38: End-to-end execution under Stage C scenario context satisfies conditions and yields feasible paths."""
        # Scenario context satisfying all defensive variables:
        scenario_context = {
            "network_reachable": True,
            "firewall_blocked": False,
            "exploit_mitigated": False,
        }

        res = run_attack_transition_builder(
            self.bundle,
            entry_points=(self.entry_point,),
            scenario_context=scenario_context,
            granularity=ProjectionGranularity.HOST,
        )

        # Transitions evaluated in Stage C
        for t in res.transitions:
            self.assertEqual(t.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # Paths should now be conditionally feasible!
        self.assertGreaterEqual(len(res.paths), 1)
        path = res.paths[0]
        self.assertEqual(path.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertTrue(path.is_conditionally_feasible)
        self.assertFalse(path.is_structural_only)

        # filter_feasible_paths includes this path
        self.assertEqual(len(res.feasible_paths), len(res.paths))
        self.assertEqual(res.feasible_paths[0].path_id, path.path_id)

    def test_t66_end_to_end_pipeline_determinism(self) -> None:
        """T-66: Executing run_attack_transition_builder twice on identical inputs produces identical results."""
        res1 = run_attack_transition_builder(
            self.bundle,
            entry_points=(self.entry_point,),
            granularity=ProjectionGranularity.HOST,
        )
        res2 = run_attack_transition_builder(
            self.bundle,
            entry_points=(self.entry_point,),
            granularity=ProjectionGranularity.HOST,
        )

        # Candidate counts and attributes
        self.assertEqual(len(res1.candidates), len(res2.candidates))
        for c1, c2 in zip(res1.candidates, res2.candidates):
            self.assertEqual(c1.category, c2.category)
            self.assertEqual(c1.source_asset_id, c2.source_asset_id)
            self.assertEqual(c1.target_asset_id, c2.target_asset_id)
            self.assertEqual(c1.finding_id, c2.finding_id)

        # Transitions counts and UUIDs
        self.assertEqual(len(res1.transitions), len(res2.transitions))
        for t1, t2 in zip(res1.transitions, res2.transitions):
            self.assertEqual(t1.transition_id, t2.transition_id)
            self.assertEqual(t1.evaluation_status, t2.evaluation_status)
            self.assertEqual(t1.verification_status, t2.verification_status)
            self.assertEqual(t1.condition, t2.condition)

        # Paths counts and UUIDs
        self.assertEqual(len(res1.paths), len(res2.paths))
        for p1, p2 in zip(res1.paths, res2.paths):
            self.assertEqual(p1.path_id, p2.path_id)
            self.assertEqual(p1.node_ids, p2.node_ids)
            self.assertEqual(p1.evaluation_status, p2.evaluation_status)
            self.assertEqual(p1.is_conditionally_feasible, p2.is_conditionally_feasible)
            self.assertEqual(p1.is_projection_validated, p2.is_projection_validated)

        # Provenance counts and records
        self.assertEqual(len(res1.variable_provenance), len(res2.variable_provenance))
        for pr1, pr2 in zip(res1.variable_provenance, res2.variable_provenance):
            self.assertEqual(pr1.variable_name, pr2.variable_name)
            self.assertEqual(pr1.source_asset_id, pr2.source_asset_id)
            self.assertEqual(pr1.target_asset_id, pr2.target_asset_id)
            self.assertEqual(pr1.provenance_category, pr2.provenance_category)
            self.assertEqual(pr1.status, pr2.status)
            self.assertEqual(pr1.evaluated_value, pr2.evaluated_value)

    def test_pipeline_with_modeled_scenario_transition(self) -> None:
        """ModeledScenarioTransition is integrated into pipeline and projects edge with is_hypothetical=True."""
        modeled = ModeledScenarioTransition(
            source_asset_id=AST_HOST1,
            target_asset_id=AST_HOST3,
            label="Direct Out-of-band Physical Link",
            condition=None,
            weakness=None,
            simulated_capabilities={"physical_access_granted": True},
        )

        res = run_attack_transition_builder(
            self.bundle,
            modeled_scenarios=(modeled,),
            granularity=ProjectionGranularity.HOST,
        )

        # Transition was synthesized
        hypo_trans = [t for t in res.transitions if t.label == "Direct Out-of-band Physical Link"]
        self.assertEqual(len(hypo_trans), 1)
        self.assertEqual(hypo_trans[0].evidence_type, EvidenceType.MODELED)

        # Path was traced through the modeled link
        direct_paths = [p for p in res.paths if p.node_ids == (AST_HOST1, AST_HOST3)]
        self.assertEqual(len(direct_paths), 1)
        self.assertTrue(direct_paths[0].is_hypothetical)

    def test_input_validation_rejections(self) -> None:
        """Malformed or invalid arguments to run_attack_transition_builder raise appropriate errors."""
        # Invalid bundle type
        with self.assertRaises(TypeError):
            run_attack_transition_builder("not_a_bundle")  # type: ignore[arg-type]

        # Invalid granularity
        with self.assertRaises(TypeError):
            run_attack_transition_builder(self.bundle, granularity="HOST")  # type: ignore[arg-type]

        # Invalid config
        with self.assertRaises(TypeError):
            run_attack_transition_builder(self.bundle, config=123)  # type: ignore[arg-type]

        # Invalid scenario context
        with self.assertRaises(TypeError):
            run_attack_transition_builder(self.bundle, scenario_context="invalid")  # type: ignore[arg-type]

    def test_pipeline_rejects_transitions_from_rejected_findings(self) -> None:
        """Pipeline must never synthesize transitions or paths from REJECTED vulnerability findings."""
        now = datetime.now(timezone.utc)
        f1_rejected = Finding(
            finding_id="00000000-0000-4000-8000-000000000491",
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_SVC2,),
            title="CVE-2023-8888 (Refuted)",
            explanation="CVSS v3.1 Base Score: 8.0 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.REJECTED,
            created_at=now,
            supporting_observation_ids=(self.obs_port2.observation_id,),
            evidence_ids=(self.ev1.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )
        bundle_rejected = LoadedAssessmentBundle(
            assessment=self.assessment,
            assets=self.bundle.assets,
            hosts=self.bundle.hosts,
            services=self.bundle.services,
            observations=self.bundle.observations,
            evidence=self.bundle.evidence,
            findings=(f1_rejected,),
            transitions=(),
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version="1.0",
            report_schema_version="1.0",
        )
        res = run_attack_transition_builder(
            bundle_rejected,
            entry_points=(self.entry_point,),
            granularity=ProjectionGranularity.HOST,
        )
        self.assertEqual(len(res.transitions), 0, "No transitions may be synthesized from rejected findings")
        self.assertEqual(len(res.paths), 0, "No attack paths may be traced from rejected findings")
        self.assertEqual(len(res.feasible_paths), 0)
        rej_matches = [r for r in res.rejected_candidates if r.finding_id == f1_rejected.finding_id]
        self.assertGreaterEqual(len(rej_matches), 1)
        self.assertTrue(all(r.rejection_reason == "rejected_vulnerability_finding" for r in rej_matches))
        attacker_rej = [r for r in rej_matches if r.source_asset_id == AST_HOST1]
        self.assertEqual(len(attacker_rej), 1)
        self.assertEqual(attacker_rej[0].rejection_reason, "rejected_vulnerability_finding")


if __name__ == "__main__":
    unittest.main()
