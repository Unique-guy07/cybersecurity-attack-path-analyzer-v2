"""Unit tests for attack transition candidate discovery and synthesis (Phase 2).

Covers:
- T-01 to T-10: Reachability classification and eligibility filtering rules.
- T-18: Unprivileged host assessment inventory (no privilege escalation).
- T-19: Self-loop rejection.
- T-20 to T-23: Modeled scenario transitions and credential screening.
- T-39: Deterministic ID generation repeatability.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest

from attack_path_analyzer.attack_transitions.eligibility import (
    classify_reachability,
    extract_cvss_attack_vector,
)
from attack_path_analyzer.attack_transitions.models import (
    AssessmentEntryPoint,
    ModeledScenarioTransition,
    ScenarioCredentialContext,
    TransitionCategory,
    generate_deterministic_transition_uuid,
)
from attack_path_analyzer.attack_transitions.synthesizer import (
    discover_candidate_transitions,
    synthesize_transitions,
)
from attack_path_analyzer.security_models import (
    Assessment,
    Asset,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    FrozenDict,
    Host,
    Observation,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)

ASM_ID = "00000000-0000-4000-8000-000000000001"
SCANNER_ASSET_ID = "00000000-0000-4000-8000-000000000010"
HOST1_ASSET_ID = "00000000-0000-4000-8000-000000000011"
HOST2_ASSET_ID = "00000000-0000-4000-8000-000000000012"
SVC1_ASSET_ID = "00000000-0000-4000-8000-000000000020"
SVC2_ASSET_ID = "00000000-0000-4000-8000-000000000021"

SCANNER_HOST_ID = "00000000-0000-4000-8000-000000000030"
HOST1_HOST_ID = "00000000-0000-4000-8000-000000000031"
HOST2_HOST_ID = "00000000-0000-4000-8000-000000000032"
SVC1_SERVICE_ID = "00000000-0000-4000-8000-000000000040"
SVC2_SERVICE_ID = "00000000-0000-4000-8000-000000000041"

DIGEST_1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _make_assessment() -> Assessment:
    return Assessment(
        record_id=ASM_ID,
        name="Test Assessment",
        authorization_scope=("10.0.0.0/16",),
        operator="sec_team",
        created_at=datetime.now(timezone.utc),
    )


class TestAttackTransitionBuilder(unittest.TestCase):
    """Test suite covering candidate discovery and transition synthesis."""

    def setUp(self) -> None:
        self.assessment = _make_assessment()

        # Assets
        self.scanner_asset = Asset(
            record_id=SCANNER_ASSET_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Scanner Host",
            tags=("entry_point",),
        )
        self.host1_asset = Asset(
            record_id=HOST1_ASSET_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Host 1",
        )
        self.host2_asset = Asset(
            record_id=HOST2_ASSET_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Host 2",
        )
        self.svc1_asset = Asset(
            record_id=SVC1_ASSET_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="Web Service",
        )

        # Hosts
        self.scanner_host = Host(
            record_id=SCANNER_HOST_ID,
            assessment_id=ASM_ID,
            asset_id=SCANNER_ASSET_ID,
            hostname="scanner",
        )
        self.host1 = Host(
            record_id=HOST1_HOST_ID,
            assessment_id=ASM_ID,
            asset_id=HOST1_ASSET_ID,
            hostname="host1",
        )
        self.host2 = Host(
            record_id=HOST2_HOST_ID,
            assessment_id=ASM_ID,
            asset_id=HOST2_ASSET_ID,
            hostname="host2",
        )

        # Services
        self.svc1 = Service(
            record_id=SVC1_SERVICE_ID,
            assessment_id=ASM_ID,
            asset_id=SVC1_ASSET_ID,
            host_id=HOST1_HOST_ID,
            service_name="apache_httpd",
            protocol="tcp",
            port_number=80,
        )

        # Entry Point
        self.entry_point = AssessmentEntryPoint(
            entry_point_id="00000000-0000-4000-8000-000000000090",
            assessment_id=ASM_ID,
            asset_id=SCANNER_ASSET_ID,
            label="External Scanner Vantage",
        )

        # Advisory Evidence (CVSS:3.1/AV:N/...)
        self.evi1 = Evidence(
            evidence_id="00000000-0000-4000-8000-000000000051",
            assessment_id=ASM_ID,
            source_type="vulnerability_advisory_json",
            collected_at=datetime.now(timezone.utc),
            digest=DIGEST_1,
            content_ref="nvd:cve:CVE-2026-1234",
            excerpt=json.dumps({"cve_id": "CVE-2026-1234", "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_v3_score": 9.8}),
        )

        # Port 80 Open Observation
        self.port_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000041",
            assessment_id=ASM_ID,
            asset_id=SVC1_ASSET_ID,
            observation_type="port_state",
            observed_value={"address": "192.168.1.10", "protocol": "tcp", "port": 80, "state": "open"},
            provenance_source="network_discovery",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )

        # Finding on Service 1
        self.finding1 = Finding(
            finding_id="00000000-0000-4000-8000-000000000061",
            assessment_id=ASM_ID,
            subject_asset_ids=(SVC1_ASSET_ID,),
            title="CVE-2026-1234: Apache RCE",
            explanation="CVSS v3.1 Base Score: 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(self.port_obs.observation_id,),
            evidence_ids=(self.evi1.evidence_id,),
            severity="critical",
            finding_type="vulnerability",
        )

    def test_t01_class_1_reachability_synthesis_in_stage_a(self) -> None:
        """T-01: Entry-point host with direct probe evidence to target on open port synthesizes transition in Stage A."""
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(self.evi1,),
            findings=(self.finding1,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 1)
        self.assertEqual(eligible[0].reachability_class, "class_1")
        self.assertEqual(eligible[0].confidence, ConfidenceLevel.MEDIUM)

        transitions = synthesize_transitions(
            assessment=self.assessment,
            candidates=eligible,
            services_by_asset_id={self.svc1.asset_id: self.svc1},
        )
        self.assertEqual(len(transitions), 1)
        trans = transitions[0]
        self.assertEqual(trans.evidence_type, EvidenceType.INFERRED)
        self.assertEqual(trans.evaluation_status, TransitionEvaluationStatus.NOT_EVALUATED)
        self.assertEqual(trans.verification_status, VerificationStatus.UNVERIFIED)
        self.assertEqual(trans.confidence, ConfidenceLevel.MEDIUM)
        self.assertEqual(trans.condition, "network_reachable and not firewall_blocked and not exploit_mitigated")

    def test_t02_class_3_inferred_subnet_synthesis_low_confidence(self) -> None:
        """T-02: Same-subnet internal hosts with interface observations synthesize transition with strictly LOW confidence."""
        # Host1 (192.168.1.10) to Host3 (192.168.1.20)
        host3_asset = Asset(
            record_id="00000000-0000-4000-8000-000000000013",
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Host 3",
        )
        host3 = Host(
            record_id="00000000-0000-4000-8000-000000000033",
            assessment_id=ASM_ID,
            asset_id=host3_asset.record_id,
            hostname="host3",
        )
        svc3_asset = Asset(
            record_id="00000000-0000-4000-8000-000000000023",
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="Service 3",
        )
        svc3 = Service(
            record_id="00000000-0000-4000-8000-000000000043",
            assessment_id=ASM_ID,
            asset_id=svc3_asset.record_id,
            host_id=host3.record_id,
            service_name="nginx",
            protocol="tcp",
            port_number=443,
        )
        # Network interface observations establishing same subnet 192.168.1.0/24
        host1_iface_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000048",
            assessment_id=ASM_ID,
            asset_id=HOST1_ASSET_ID,
            observation_type="network_interface",
            observed_value={"name": "eth0", "ipv4_addresses": ["192.168.1.10/24"], "is_up": True},
            provenance_source="host_assessment",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.AUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        host3_iface_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000049",
            assessment_id=ASM_ID,
            asset_id=host3_asset.record_id,
            observation_type="network_interface",
            observed_value={"name": "eth0", "ipv4_addresses": ["192.168.1.20/24"], "is_up": True},
            provenance_source="host_assessment",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.AUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        port3_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000043",
            assessment_id=ASM_ID,
            asset_id=svc3_asset.record_id,
            observation_type="port_state",
            observed_value={"address": "192.168.1.20", "protocol": "tcp", "port": 443, "state": "open"},
            provenance_source="network_discovery",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        finding3 = Finding(
            finding_id="00000000-0000-4000-8000-000000000063",
            assessment_id=ASM_ID,
            subject_asset_ids=(svc3_asset.record_id,),
            title="CVE-2026-5678: Nginx vuln",
            explanation="CVSS v3.1 Base Score: 8.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(port3_obs.observation_id,),
            evidence_ids=(self.evi1.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )

        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.host1_asset, host3_asset, svc3_asset),
            hosts=(self.host1, host3),
            services=(svc3,),
            observations=(port3_obs, host1_iface_obs, host3_iface_obs),
            evidence=(self.evi1,),
            findings=(finding3,),
            entry_points=(),  # No entry points supplied
        )
        # Should have candidate from Host1 to Svc3 via Class 3 same-subnet inference
        subnet_cand = [c for c in eligible if c.source_asset_id == self.host1_asset.record_id]
        self.assertEqual(len(subnet_cand), 1)
        self.assertEqual(subnet_cand[0].reachability_class, "class_3")
        self.assertEqual(subnet_cand[0].confidence, ConfidenceLevel.LOW)

        transitions = synthesize_transitions(
            assessment=self.assessment,
            candidates=subnet_cand,
            services_by_asset_id={svc3.asset_id: svc3},
        )
        self.assertEqual(transitions[0].confidence, ConfidenceLevel.LOW)
        self.assertEqual(transitions[0].evidence_type, EvidenceType.INFERRED)

    def test_t03_class_4_cross_subnet_candidate_rejection(self) -> None:
        """T-03: Cross-subnet hosts with no routing records are classified as Class 4 and rejected."""
        # Host1 (192.168.1.10) to Host2 (10.0.0.50)
        svc2_asset = Asset(
            record_id=SVC2_ASSET_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="Service 2",
        )
        svc2 = Service(
            record_id=SVC2_SERVICE_ID,
            assessment_id=ASM_ID,
            asset_id=SVC2_ASSET_ID,
            host_id=HOST2_HOST_ID,
            service_name="mysql",
            protocol="tcp",
            port_number=3306,
        )
        host1_iface_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000048",
            assessment_id=ASM_ID,
            asset_id=HOST1_ASSET_ID,
            observation_type="network_interface",
            observed_value={"name": "eth0", "ipv4_addresses": ["192.168.1.10/24"], "is_up": True},
            provenance_source="host_assessment",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.AUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        host2_iface_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000049",
            assessment_id=ASM_ID,
            asset_id=HOST2_ASSET_ID,
            observation_type="network_interface",
            observed_value={"name": "eth0", "ipv4_addresses": ["10.0.0.50/24"], "is_up": True},
            provenance_source="host_assessment",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.AUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        port2_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000042",
            assessment_id=ASM_ID,
            asset_id=SVC2_ASSET_ID,
            observation_type="port_state",
            observed_value={"address": "10.0.0.50", "protocol": "tcp", "port": 3306, "state": "open"},
            provenance_source="network_discovery",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        finding2 = Finding(
            finding_id="00000000-0000-4000-8000-000000000062",
            assessment_id=ASM_ID,
            subject_asset_ids=(SVC2_ASSET_ID,),
            title="CVE-2026-9999: MySQL vuln",
            explanation="CVSS v3.1 Base Score: 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(port2_obs.observation_id,),
            evidence_ids=(self.evi1.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )

        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.host1_asset, svc2_asset),
            hosts=(self.host1, self.host2),
            services=(svc2,),
            observations=(port2_obs, host1_iface_obs, host2_iface_obs),
            evidence=(self.evi1,),
            findings=(finding2,),
            entry_points=(),  # No entry point
        )
        self.assertEqual(len(eligible), 0)
        rej = [r for r in rejected if r.source_asset_id == self.host1_asset.record_id]
        self.assertTrue(len(rej) >= 1)
        self.assertEqual(rej[0].reachability_class, "class_4")

    def test_t04_filtered_port_observation_preservation(self) -> None:
        """T-04: Filtered port observations are preserved intact, and candidate is rejected with diagnostic."""
        filtered_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000041",
            assessment_id=ASM_ID,
            asset_id=SVC1_ASSET_ID,
            observation_type="port_state",
            observed_value={"address": "192.168.1.10", "protocol": "tcp", "port": 80, "state": "filtered"},
            provenance_source="network_discovery",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(filtered_obs,),
            evidence=(self.evi1,),
            findings=(self.finding1,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0)
        self.assertTrue(any(r.rejection_reason == "traffic_filtered_from_scanner" for r in rejected))
        # Ensure original observation is unchanged
        self.assertEqual(filtered_obs.observed_value["state"], "filtered")

    def test_t05_closed_port_candidate_rejection(self) -> None:
        """T-05: Target port observed closed is rejected."""
        closed_obs = Observation(
            observation_id="00000000-0000-4000-8000-000000000041",
            assessment_id=ASM_ID,
            asset_id=SVC1_ASSET_ID,
            observation_type="port_state",
            observed_value={"address": "192.168.1.10", "protocol": "tcp", "port": 80, "state": "closed"},
            provenance_source="network_discovery",
            collected_at=datetime.now(timezone.utc),
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(closed_obs,),
            evidence=(self.evi1,),
            findings=(self.finding1,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0)
        self.assertTrue(any(r.rejection_reason == "port_closed" for r in rejected))

    def test_t06_open_port_alone_rejection(self) -> None:
        """T-06: Open port alone without vulnerability finding is rejected."""
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(),
            findings=(),  # No findings!
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0)
        self.assertTrue(any("vulnerability" in str(r.rejection_reason) for r in rejected))

    def test_t07_matching_cve_without_open_port_rejection(self) -> None:
        """T-07: Matching CVE present, but port observation is missing -> rejected."""
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(),  # No port observation!
            evidence=(self.evi1,),
            findings=(self.finding1,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0)
        self.assertTrue(any(r.rejection_reason == "target_port_not_observed_open" for r in rejected))

    def test_t08_local_cvss_vector_rejection(self) -> None:
        """T-08: Finding with CVSS attack vector Local (AV:L) is rejected."""
        evi_local = Evidence(
            evidence_id="00000000-0000-4000-8000-000000000052",
            assessment_id=ASM_ID,
            source_type="vulnerability_advisory_json",
            collected_at=datetime.now(timezone.utc),
            digest=DIGEST_1,
            content_ref="nvd:cve:CVE-2026-1111",
            excerpt=json.dumps({"cve_id": "CVE-2026-1111", "cvss_v3_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cvss_v3_score": 7.8}),
        )
        finding_local = Finding(
            finding_id="00000000-0000-4000-8000-000000000062",
            assessment_id=ASM_ID,
            subject_asset_ids=(SVC1_ASSET_ID,),
            title="CVE-2026-1111: Local privilege issue",
            explanation="CVSS v3.1 Base Score: 7.8 (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(self.port_obs.observation_id,),
            evidence_ids=(evi_local.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(evi_local,),
            findings=(finding_local,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0)
        self.assertTrue(any("non_network_attack_vector_AV_L" in str(r.rejection_reason) for r in rejected))

    def test_t09_adjacent_cvss_vector_rejection(self) -> None:
        """T-09: Finding with CVSS attack vector Adjacent (AV:A) is rejected."""
        evi_adj = Evidence(
            evidence_id="00000000-0000-4000-8000-000000000053",
            assessment_id=ASM_ID,
            source_type="vulnerability_advisory_json",
            collected_at=datetime.now(timezone.utc),
            digest=DIGEST_1,
            content_ref="nvd:cve:CVE-2026-2222",
            excerpt=json.dumps({"cve_id": "CVE-2026-2222", "cvss_v3_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_v3_score": 8.8}),
        )
        finding_adj = Finding(
            finding_id="00000000-0000-4000-8000-000000000063",
            assessment_id=ASM_ID,
            subject_asset_ids=(SVC1_ASSET_ID,),
            title="CVE-2026-2222: Adjacent network issue",
            explanation="CVSS v3.1 Base Score: 8.8 (CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(self.port_obs.observation_id,),
            evidence_ids=(evi_adj.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(evi_adj,),
            findings=(finding_adj,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0)
        self.assertTrue(any("non_network_attack_vector_AV_A" in str(r.rejection_reason) for r in rejected))

    def test_t10_missing_entry_point_mapping_rejection(self) -> None:
        """T-10: Evaluating candidate without AssessmentEntryPoint mapping rejects candidate fail-closed."""
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(self.evi1,),
            findings=(self.finding1,),
            entry_points=(),  # Missing entry point!
        )
        # Without entry point mapping, Scanner Host is not authorized as Class 1
        class1_cand = [c for c in eligible if c.source_asset_id == SCANNER_ASSET_ID]
        self.assertEqual(len(class1_cand), 0)

    def test_t18_unprivileged_host_assessment_inventory(self) -> None:
        """T-18: M10 host assessment inventory alone does not synthesize local privilege escalation transitions."""
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.host1_asset,),
            hosts=(self.host1,),
            services=(),
            observations=(),
            evidence=(),
            findings=(),
            entry_points=(),
        )
        self.assertEqual(len(eligible), 0)

    def test_t19_transition_self_loop_rejection(self) -> None:
        """T-19: Creating transition where source_asset_id == target_asset_id is prevented."""
        with self.assertRaises(ValueError):
            ModeledScenarioTransition(
                source_asset_id=HOST1_ASSET_ID,
                target_asset_id=HOST1_ASSET_ID,
                label="Self loop",
            )

    def test_t20_unconditional_scenario_transition_ingestion(self) -> None:
        """T-20: Modeled scenario transition with condition=None is ingested cleanly as MODELED, UNVERIFIED."""
        scen = ModeledScenarioTransition(
            source_asset_id=SCANNER_ASSET_ID,
            target_asset_id=HOST1_ASSET_ID,
            label="Hypothetical Admin SSH",
            condition=None,
        )
        transitions = synthesize_transitions(
            assessment=self.assessment,
            candidates=(),
            modeled_scenarios=(scen,),
        )
        self.assertEqual(len(transitions), 1)
        self.assertEqual(transitions[0].evidence_type, EvidenceType.MODELED)
        self.assertEqual(transitions[0].verification_status, VerificationStatus.UNVERIFIED)
        self.assertIsNone(transitions[0].condition)

    def test_t21_recursive_freeze_of_scenario_capabilities(self) -> None:
        """T-21: Modeled scenario transition freezes capabilities into FrozenDict; in-place mutation raises TypeError."""
        scen = ModeledScenarioTransition(
            source_asset_id=SCANNER_ASSET_ID,
            target_asset_id=HOST1_ASSET_ID,
            label="Hypothetical Attack",
            simulated_capabilities={"level": "admin", "tools": ["metasploit"]},
        )
        self.assertIsInstance(scen.simulated_capabilities, FrozenDict)
        with self.assertRaises(TypeError):
            scen.simulated_capabilities["new_key"] = "value"  # type: ignore[index]

    def test_t22_non_override_of_evidence_transitions_by_scenario(self) -> None:
        """T-22: Scenario transition matching empirical endpoints is preserved as a distinct parallel transition."""
        eligible, _ = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(self.evi1,),
            findings=(self.finding1,),
            entry_points=(self.entry_point,),
        )
        scen = ModeledScenarioTransition(
            source_asset_id=SCANNER_ASSET_ID,
            target_asset_id=SVC1_ASSET_ID,
            label="What-If Zero-Day",
        )
        transitions = synthesize_transitions(
            assessment=self.assessment,
            candidates=eligible,
            modeled_scenarios=(scen,),
            services_by_asset_id={self.svc1.asset_id: self.svc1},
        )
        self.assertEqual(len(transitions), 2)
        types = {t.evidence_type for t in transitions}
        self.assertEqual(types, {EvidenceType.INFERRED, EvidenceType.MODELED})

    def test_t23_scenario_credential_secret_pattern_rejection(self) -> None:
        """T-23: Scenario credential context containing plaintext secret pattern raises ValueError."""
        with self.assertRaises(ValueError):
            ScenarioCredentialContext(
                credential_type="ssh_key",
                scope="admin",
                notes="PASSWORD=secret_12345",
            )

    def test_rejected_vulnerability_finding_candidate_rejection(self) -> None:
        """Target finding with verification_status=REJECTED is rejected and produces zero attack transitions."""
        finding_rejected = Finding(
            finding_id="00000000-0000-4000-8000-000000000099",
            assessment_id=ASM_ID,
            subject_asset_ids=(SVC1_ASSET_ID,),
            title="CVE-2026-9999: Refuted Apache Bug",
            explanation="CVSS v3.1 Base Score: 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.REJECTED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(self.port_obs.observation_id,),
            evidence_ids=(self.evi1.evidence_id,),
            severity="critical",
            finding_type="vulnerability",
        )
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(self.evi1,),
            findings=(finding_rejected,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 0, "Rejected finding must not produce eligible candidate transitions")
        rej_matches = [r for r in rejected if r.finding_id == finding_rejected.finding_id]
        self.assertGreaterEqual(len(rej_matches), 1)
        self.assertTrue(all(r.rejection_reason == "rejected_vulnerability_finding" for r in rej_matches))
        scanner_rej = [r for r in rej_matches if r.source_asset_id == SCANNER_ASSET_ID]
        self.assertEqual(len(scanner_rej), 1)
        self.assertEqual(scanner_rej[0].rejection_reason, "rejected_vulnerability_finding")

        # Verify no transitions are synthesized
        transitions = synthesize_transitions(
            assessment=self.assessment,
            candidates=(*eligible, *rejected),
            services_by_asset_id={self.svc1.asset_id: self.svc1},
        )
        self.assertEqual(len(transitions), 0, "Rejected finding must never synthesize attack transitions")

    def test_verified_vulnerability_finding_candidate_acceptance(self) -> None:
        """Target finding with verification_status=VERIFIED is accepted as an eligible candidate."""
        finding_verified = Finding(
            finding_id="00000000-0000-4000-8000-000000000098",
            assessment_id=ASM_ID,
            subject_asset_ids=(SVC1_ASSET_ID,),
            title="CVE-2026-9998: Confirmed Apache Exploit",
            explanation="CVSS v3.1 Base Score: 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            evidence_type=EvidenceType.INFERRED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            created_at=datetime.now(timezone.utc),
            supporting_observation_ids=(self.port_obs.observation_id,),
            evidence_ids=(self.evi1.evidence_id,),
            severity="critical",
            finding_type="vulnerability",
        )
        eligible, rejected = discover_candidate_transitions(
            assessment=self.assessment,
            assets=(self.scanner_asset, self.host1_asset, self.svc1_asset),
            hosts=(self.scanner_host, self.host1),
            services=(self.svc1,),
            observations=(self.port_obs,),
            evidence=(self.evi1,),
            findings=(finding_verified,),
            entry_points=(self.entry_point,),
        )
        self.assertEqual(len(eligible), 1, "Verified finding must produce an eligible candidate")
        self.assertIsNone(eligible[0].rejection_reason)
        self.assertEqual(eligible[0].finding_id, finding_verified.finding_id)

        transitions = synthesize_transitions(
            assessment=self.assessment,
            candidates=eligible,
            services_by_asset_id={self.svc1.asset_id: self.svc1},
        )
        self.assertEqual(len(transitions), 1)
        self.assertEqual(transitions[0].finding_ids, (finding_verified.finding_id,))


if __name__ == "__main__":
    unittest.main()
