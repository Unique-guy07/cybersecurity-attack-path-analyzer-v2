"""Milestone 14 Stage 2 Tests: Mitigation Simulator, PathTracer Integration, and M13 Re-Scoring."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest
from unittest.mock import patch
import uuid

from attack_path_analyzer import (
    Assessment,
    Asset,
    AttackTransition,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    FrozenDict,
    GraphProjection,
    Host,
    Observation,
    PathTracer,
    ProjectionGranularity,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from attack_path_analyzer.attack_transitions.evaluator import evaluate_transition
from attack_path_analyzer.remediation import (
    CrossAssessmentMitigationError,
    DomainMitigationComparison,
    DomainMitigationScenario,
    DuplicateActionError,
    InvalidMitigationScenarioError,
    InvalidMitigationTargetError,
    MitigationAction,
    MitigationActionType,
    MitigationConflictError,
    PathMitigationStatus,
    SIMULATION_DISCLAIMER,
    TargetReachabilityStatus,
    simulate_domain_mitigation,
    validate_mitigation_scenario,
)
from attack_path_analyzer.risk_scoring import (
    BusinessImpactInput,
    RiskScoringPolicy,
    RiskView,
    canonical_json,
    score_attack_path,
    score_transition,
    source_content_digest,
)
from attack_path_analyzer.security_serialization import LoadedAssessmentBundle


def _u() -> str:
    return str(uuid.uuid4())


class M14Stage2SimulatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        self.asm_id = _u()
        self.policy = RiskScoringPolicy("m13-default", "m13-v2", path_length_penalty_lambda=0.10)

    def _build_env(
        self,
        *,
        with_parallel_alt: bool = False,
        with_jump_host: bool = False,
        with_two_services: bool = False,
        condition_override_str: str | None = "DEFAULT",
    ) -> dict:
        asm = Assessment(
            record_id=self.asm_id,
            name="M14 Stage 2 Env",
            authorization_scope=("10.0.0.0/24",),
            operator="tester",
            created_at=self.now,
        )
        a_entry = Asset(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Entry",
            criticality="low",
            tags=("entry_point",),
        )
        h_entry = Host(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_id=a_entry.record_id,
            hostname="entry.local",
            platform_family="linux",
        )

        a_target = Asset(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="TargetDB",
            criticality="critical",
            tags=("protected_target",),
        )
        h_target = Host(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_id=a_target.record_id,
            hostname="db.local",
            platform_family="linux",
        )

        assets = [a_entry, a_target]
        hosts = [h_entry, h_target]
        services = []

        ev = Evidence(
            evidence_id=_u(),
            assessment_id=self.asm_id,
            source_type="nmap",
            collected_at=self.now,
            digest="a" * 64,
            content_ref="file://scan.xml",
        )

        obs_list = []
        findings = []
        transitions = []

        cond = (
            "network_reachable and not firewall_blocked and not exploit_mitigated"
            if condition_override_str == "DEFAULT"
            else condition_override_str
        )

        def _add_obs_finding(target_asset_id: str, port: int, sev: str, title: str) -> tuple[Observation, Finding]:
            obs = Observation(
                observation_id=_u(),
                assessment_id=self.asm_id,
                asset_id=target_asset_id,
                observation_type="port_state",
                observed_value=FrozenDict({"port": port, "protocol": "tcp", "state": "open"}),
                provenance_source="nmap",
                collected_at=self.now,
                authentication_mode=AuthenticationMode.UNAUTHENTICATED,
                confidence=ConfidenceLevel.HIGH,
                evidence_ids=(ev.evidence_id,),
            )
            finding = Finding(
                finding_id=_u(),
                assessment_id=self.asm_id,
                subject_asset_ids=(target_asset_id,),
                title=title,
                explanation=f"{title} on port {port}",
                evidence_type=EvidenceType.OBSERVED,
                confidence=ConfidenceLevel.HIGH,
                verification_status=VerificationStatus.UNVERIFIED,
                created_at=self.now,
                supporting_observation_ids=(obs.observation_id,),
                evidence_ids=(ev.evidence_id,),
                severity=sev,
                finding_type="vulnerability",
            )
            obs_list.append(obs)
            findings.append(finding)
            return obs, finding

        if with_jump_host:
            a_jump = Asset(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_type="host",
                display_name="JumpHost",
                criticality="high",
            )
            h_jump = Host(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_id=a_jump.record_id,
                hostname="jump.local",
                platform_family="linux",
            )
            assets.append(a_jump)
            hosts.append(h_jump)

            _, f1 = _add_obs_finding(a_jump.record_id, 22, "high", "CVE-2026-0001")
            _, f2 = _add_obs_finding(a_target.record_id, 5432, "critical", "CVE-2026-0002")
            t1 = AttackTransition(
                transition_id=_u(),
                assessment_id=self.asm_id,
                source_asset_id=a_entry.record_id,
                target_asset_id=a_jump.record_id,
                label="Entry to Jump",
                condition=cond,
                evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH,
                finding_ids=(f1.finding_id,),
                evidence_ids=(ev.evidence_id,),
            )
            t2 = AttackTransition(
                transition_id=_u(),
                assessment_id=self.asm_id,
                source_asset_id=a_jump.record_id,
                target_asset_id=a_target.record_id,
                label="Jump to DB",
                condition=cond,
                evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH,
                finding_ids=(f2.finding_id,),
                evidence_ids=(ev.evidence_id,),
            )
            transitions.extend([t1, t2])
        elif with_two_services:
            a_svc1 = Asset(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_type="service",
                display_name="SSH Service",
                criticality="high",
            )
            svc1 = Service(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_id=a_svc1.record_id,
                host_id=h_target.record_id,
                service_name="ssh",
                protocol="tcp",
                port_number=22,
            )
            a_svc2 = Asset(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_type="service",
                display_name="HTTP Service",
                criticality="high",
            )
            svc2 = Service(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_id=a_svc2.record_id,
                host_id=h_target.record_id,
                service_name="http",
                protocol="tcp",
                port_number=80,
            )
            a_svc_unused = Asset(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_type="service",
                display_name="Unused DNS",
                criticality="low",
            )
            svc_unused = Service(
                record_id=_u(),
                assessment_id=self.asm_id,
                asset_id=a_svc_unused.record_id,
                host_id=h_target.record_id,
                service_name="dns",
                protocol="udp",
                port_number=53,
            )
            assets.extend([a_svc1, a_svc2, a_svc_unused])
            services.extend([svc1, svc2, svc_unused])

            _, f1 = _add_obs_finding(a_svc1.record_id, 22, "high", "CVE-SSH")
            _, f2 = _add_obs_finding(a_svc2.record_id, 80, "medium", "CVE-HTTP")
            _, f_host = _add_obs_finding(a_target.record_id, 445, "high", "CVE-SMB-HOST")
            t_ssh = AttackTransition(
                transition_id=_u(),
                assessment_id=self.asm_id,
                source_asset_id=a_entry.record_id,
                target_asset_id=a_svc1.record_id,
                label="A-SSH Exploit",
                condition=cond,
                evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH,
                finding_ids=(f1.finding_id,),
                evidence_ids=(ev.evidence_id,),
            )
            t_http = AttackTransition(
                transition_id=_u(),
                assessment_id=self.asm_id,
                source_asset_id=a_entry.record_id,
                target_asset_id=a_svc2.record_id,
                label="B-HTTP Exploit",
                condition=cond,
                evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH,
                finding_ids=(f2.finding_id,),
                evidence_ids=(ev.evidence_id,),
            )
            t_host = AttackTransition(
                transition_id=_u(),
                assessment_id=self.asm_id,
                source_asset_id=a_entry.record_id,
                target_asset_id=a_target.record_id,
                label="C-Host Direct",
                condition=cond,
                evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH,
                finding_ids=(f_host.finding_id,),
                evidence_ids=(ev.evidence_id,),
            )
            transitions.extend([t_ssh, t_http, t_host])
        else:
            _, f1 = _add_obs_finding(a_target.record_id, 22, "critical", "CVE-PRIMARY")
            t1 = AttackTransition(
                transition_id=_u(),
                assessment_id=self.asm_id,
                source_asset_id=a_entry.record_id,
                target_asset_id=a_target.record_id,
                label="A-Primary Exploit",
                condition=cond,
                evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH,
                finding_ids=(f1.finding_id,),
                evidence_ids=(ev.evidence_id,),
            )
            transitions.append(t1)
            if with_parallel_alt:
                _, f2 = _add_obs_finding(a_target.record_id, 8080, "high", "CVE-ALT")
                t2 = AttackTransition(
                    transition_id=_u(),
                    assessment_id=self.asm_id,
                    source_asset_id=a_entry.record_id,
                    target_asset_id=a_target.record_id,
                    label="B-Alternative Exploit",
                    condition=cond,
                    evidence_type=EvidenceType.OBSERVED,
                    evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                    verification_status=VerificationStatus.UNVERIFIED,
                    confidence=ConfidenceLevel.HIGH,
                    finding_ids=(f2.finding_id,),
                    evidence_ids=(ev.evidence_id,),
                )
                transitions.append(t2)

        bundle = LoadedAssessmentBundle(
            assessment=asm,
            assets=tuple(assets),
            hosts=tuple(hosts),
            services=tuple(services),
            observations=tuple(obs_list),
            evidence=(ev,),
            findings=tuple(findings),
            transitions=tuple(transitions),
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version="1.0",
            report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm,
            assets=bundle.assets,
            hosts=bundle.hosts,
            services=bundle.services,
            observations=bundle.observations,
            evidence=bundle.evidence,
            findings=bundle.findings,
            transitions=bundle.transitions,
            granularity=ProjectionGranularity.HOST,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)

        t_scores = []
        for t in bundle.transitions:
            t_scores.extend(
                score_transition(
                    t,
                    endpoint_role="target",
                    assets=bundle.assets,
                    hosts=bundle.hosts,
                    services=bundle.services,
                    findings=bundle.findings,
                    observations=bundle.observations,
                    evidence=bundle.evidence,
                    projection=proj,
                    policy=self.policy,
                    as_of=self.now,
                )
            )
        p_scores = []
        for p in paths:
            p_scores.extend(
                score_attack_path(
                    p,
                    projection=proj,
                    transition_scores=t_scores,
                    policy=self.policy,
                    as_of=self.now,
                )
            )

        return {
            "bundle": bundle,
            "projection": proj,
            "paths": paths,
            "t_scores": tuple(t_scores),
            "p_scores": tuple(p_scores),
            "assets": assets,
            "services": services,
            "findings": findings,
            "transitions": transitions,
            "entry": a_entry,
            "target": a_target,
        }

    def test_firewall_block_and_baseline_immutability_and_m13_rescoring(self) -> None:
        env = self._build_env()
        bundle_digest_before = source_content_digest(env["bundle"])
        path_before = env["paths"][0]

        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block ingress to DB",
            target_asset_ids=(env["target"].record_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Firewall Block Plan",
            actions=(action,),
            created_at=self.now,
        )
        comp = simulate_domain_mitigation(
            scenario,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )

        self.assertIsInstance(comp, DomainMitigationComparison)
        self.assertEqual(source_content_digest(env["bundle"]), bundle_digest_before)
        self.assertEqual(comp.verification_status, VerificationStatus.UNVERIFIED)
        self.assertEqual(comp.blocked_path_ids, (path_before.path_id,))
        self.assertEqual(comp.eliminated_path_ids, ())
        self.assertEqual(comp.residual_positive_risk_path_ids, ())
        self.assertTrue(comp.baseline_enumeration_complete)
        self.assertTrue(comp.mitigated_enumeration_complete)

        # M13 m13-v2 re-scoring produces BLOCKED 0.0..0.0 and unavailable POTENTIAL_UNVERIFIED
        out = comp.baseline_path_outcomes[0]
        self.assertEqual(out.status, PathMitigationStatus.BLOCKED)
        self.assertEqual(out.mitigated_group.dominant_view, RiskView.BLOCKED)
        self.assertEqual(out.mitigated_group.dominant_score.calculation_version, "m13-v2")
        self.assertEqual(out.mitigated_group.dominant_score.technical_score_max, 0.0)
        self.assertIsNone(comp.mitigated_summary.potential_unverified_maxima[0].maximum)

        tgt = comp.target_outcomes[0]
        self.assertTrue(tgt.baseline_reachable)
        self.assertEqual(tgt.mitigated_status, TargetReachabilityStatus.NO_LONGER_REACHABLE)

    def test_patch_finding_blocks_transition(self) -> None:
        env = self._build_env()
        finding = env["findings"][0]
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch CVE",
            target_finding_ids=(finding.finding_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Patch Plan",
            actions=(action,),
            created_at=self.now,
        )
        comp = simulate_domain_mitigation(
            scenario,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(comp.blocked_path_ids, (env["paths"][0].path_id,))
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.NO_LONGER_REACHABLE)

    def test_disable_service_only_affects_service_linked_transitions(self) -> None:
        env = self._build_env(with_two_services=True)
        svc_ssh, svc_http, svc_unused = env["services"]

        # Unsupported service with zero linked transitions must fail closed
        bad_action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.DISABLE_SERVICE,
            label="Disable unused DNS",
            target_service_ids=(svc_unused.record_id,),
        )
        bad_scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Bad Service",
            actions=(bad_action,),
            created_at=self.now,
        )
        with self.assertRaises(InvalidMitigationTargetError):
            validate_mitigation_scenario(bad_scenario, env["bundle"], env["projection"])

        # Disabling SSH removes t_ssh ONLY; promotes HTTP or Host transition, NEVER host-wide exclusion
        disable_ssh = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.DISABLE_SERVICE,
            label="Stop SSH daemon",
            target_service_ids=(svc_ssh.record_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Disable SSH",
            actions=(disable_ssh,),
            created_at=self.now,
        )
        comp = simulate_domain_mitigation(
            scenario,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        # Original SSH path disappeared, HTTP path promoted as NEWLY_DISCOVERED; target STILL_REACHABLE!
        self.assertEqual(comp.eliminated_path_ids, (env["paths"][0].path_id,))
        self.assertEqual(len(comp.newly_discovered_path_outcomes), 1)
        new_out = comp.newly_discovered_path_outcomes[0]
        self.assertEqual(new_out.status, PathMitigationStatus.NEWLY_DISCOVERED)
        self.assertTrue(new_out.mitigated_group.has_positive_numeric_risk)
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)

        # Even disabling BOTH services still leaves C-Host Direct intact (no host-wide removal!)
        disable_both = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.DISABLE_SERVICE,
            label="Stop SSH and HTTP",
            target_service_ids=(svc_ssh.record_id, svc_http.record_id),
        )
        comp_both = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Disable Both Services",
                actions=(disable_both,),
                created_at=self.now,
            ),
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(comp_both.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)
        self.assertEqual(len(comp_both.newly_discovered_path_outcomes), 1)

    def test_isolate_asset_and_entry_target_rejection(self) -> None:
        env = self._build_env(with_jump_host=True)
        jump_asset = env["assets"][2]

        # Reject isolating entry point or protected target
        for forbidden in (env["entry"], env["target"]):
            bad = DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Forbidden Isolate",
                actions=(
                    MitigationAction(
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Forbidden",
                        target_asset_ids=(forbidden.record_id,),
                    ),
                ),
                created_at=self.now,
            )
            with self.assertRaises(InvalidMitigationTargetError):
                simulate_domain_mitigation(
                    bad,
                    bundle=env["bundle"],
                    projection=env["projection"],
                    baseline_paths=env["paths"],
                    baseline_transition_scores=env["t_scores"],
                    baseline_path_scores=env["p_scores"],
                    policy=self.policy,
                    as_of=self.now,
                )

        # Isolating intermediate jump host eliminates the path and makes target unreachable
        iso = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Isolate Jump Host",
            actions=(
                MitigationAction(
                    assessment_id=self.asm_id,
                    action_type=MitigationActionType.ISOLATE_ASSET,
                    label="Isolate Jump",
                    target_asset_ids=(jump_asset.record_id,),
                ),
            ),
            created_at=self.now,
        )
        comp = simulate_domain_mitigation(
            iso,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(comp.eliminated_path_ids, (env["paths"][0].path_id,))
        self.assertEqual(comp.newly_discovered_path_outcomes, ())
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.NO_LONGER_REACHABLE)

    def test_parallel_alternative_promotion_on_patched_representative(self) -> None:
        env = self._build_env(with_parallel_alt=True)
        # First finding corresponds to A-Primary Exploit (representative)
        primary_finding = env["findings"][0]
        patch_primary = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch Primary CVE only",
            target_finding_ids=(primary_finding.finding_id,),
        )
        comp = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Patch Primary Only",
                actions=(patch_primary,),
                created_at=self.now,
            ),
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        # Representative T1 became blocked -> mitigated_selector promoted T2 -> new path_id!
        self.assertEqual(comp.eliminated_path_ids, (env["paths"][0].path_id,))
        self.assertEqual(len(comp.newly_discovered_path_outcomes), 1)
        new_out = comp.newly_discovered_path_outcomes[0]
        self.assertEqual(new_out.status, PathMitigationStatus.NEWLY_DISCOVERED)
        self.assertEqual(new_out.mitigated_group.dominant_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertTrue(new_out.mitigated_group.has_positive_numeric_risk)
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)

    def test_unknown_conditions_remain_unknown_and_not_claimed_blocked(self) -> None:
        env = self._build_env(condition_override_str="network_reachable and not firewall_blocked")
        t = env["transitions"][0]
        # Setting only network_reachable=True leaves firewall_blocked=None -> EVALUATION_INCOMPLETE
        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.CONDITION_OVERRIDE,
            label="Confirm network reachability only",
            target_transition_ids=(t.transition_id,),
            condition_overrides={"network_reachable": True},
        )
        comp = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Partial Unknown Override",
                actions=(act,),
                created_at=self.now,
            ),
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        out = comp.baseline_path_outcomes[0]
        self.assertNotEqual(out.status, PathMitigationStatus.BLOCKED)
        self.assertEqual(out.mitigated_group.dominant_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)

    def test_conditionless_transition_unaffected_and_warns(self) -> None:
        env = self._build_env(condition_override_str=None)
        fw = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Firewall block",
            target_asset_ids=(env["target"].record_id,),
        )
        comp = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="FW on unconditional",
                actions=(fw,),
                created_at=self.now,
            ),
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(comp.baseline_path_outcomes[0].status, PathMitigationStatus.UNCHANGED)
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)
        self.assertTrue(any("does not reference 'firewall_blocked'" in w for w in comp.warnings))

    def test_multi_action_order_independence_conflicts_and_deduplication(self) -> None:
        env = self._build_env(with_jump_host=True)
        f1, f2 = env["findings"]
        t1, _ = env["transitions"]

        a1 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch Jump",
            target_finding_ids=(f1.finding_id,),
        )
        a2 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block DB",
            target_asset_ids=(env["target"].record_id,),
        )

        s_ab = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Combined",
            actions=(a1, a2, a1),
            created_at=self.now,
        )
        s_ba = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Combined",
            actions=(a2, a1),
            created_at=self.now,
        )
        c_ab = simulate_domain_mitigation(
            s_ab,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        c_ba = simulate_domain_mitigation(
            s_ba,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(c_ab.comparison_id, c_ba.comparison_id)
        self.assertEqual(canonical_json(c_ab), canonical_json(c_ba))

        # Cross-action conflict: FIREWALL_BLOCK + CONDITION_OVERRIDE(firewall_blocked=False) on same transition
        ov_false = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.CONDITION_OVERRIDE,
            label="Allow FW",
            target_transition_ids=(t1.transition_id,),
            condition_overrides={"firewall_blocked": False},
        )
        fw_t1 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block t1",
            target_transition_ids=(t1.transition_id,),
        )
        with self.assertRaises(MitigationConflictError):
            simulate_domain_mitigation(
                DomainMitigationScenario(
                    assessment_id=self.asm_id,
                    name="Conflict FW vs Override",
                    actions=(fw_t1, ov_false),
                    created_at=self.now,
                ),
                bundle=env["bundle"],
                projection=env["projection"],
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=self.policy,
                as_of=self.now,
            )

        # Conflict against empirical_facts
        with self.assertRaises(MitigationConflictError):
            simulate_domain_mitigation(
                DomainMitigationScenario(
                    assessment_id=self.asm_id,
                    name="Empirical Conflict",
                    actions=(
                        MitigationAction(
                            assessment_id=self.asm_id,
                            action_type=MitigationActionType.CONDITION_OVERRIDE,
                            label="Deny observed reachability",
                            target_transition_ids=(t1.transition_id,),
                            condition_overrides={"network_reachable": False},
                        ),
                    ),
                    created_at=self.now,
                ),
                bundle=env["bundle"],
                projection=env["projection"],
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=self.policy,
                as_of=self.now,
                empirical_facts={"network_reachable": True},
            )

        # Duplicate action_id with differing payload rejected
        with self.assertRaises(DuplicateActionError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Bad Dup",
                actions=(
                    MitigationAction(
                        action_id="m14-action:same",
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.PATCH_FINDING,
                        label="First",
                        target_finding_ids=(f1.finding_id,),
                    ),
                    MitigationAction(
                        action_id="m14-action:same",
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.PATCH_FINDING,
                        label="Second",
                        target_finding_ids=(f2.finding_id,),
                    ),
                ),
                created_at=self.now,
            )

    def test_truncation_detected_independently_for_baseline_and_mitigated(self) -> None:
        # Diamond graph: Entry -> Mid1 -> Target and Entry -> Mid2 -> Target (2 simple paths).
        asm = Assessment(
            record_id=self.asm_id,
            name="Diamond Truncation",
            authorization_scope=("10.0.0.0/24",),
            operator="tester",
            created_at=self.now,
        )
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_m1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M1", criticality="medium")
        a_m2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M2", criticality="medium")
        a_t = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T", criticality="critical", tags=("protected_target",))

        hosts = tuple(
            Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, hostname=f"{a.display_name}.local", platform_family="linux")
            for a in (a_e, a_m1, a_m2, a_t)
        )
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="b" * 64, content_ref="file://d.xml")
        obs = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_t.record_id, observation_type="port_state",
            observed_value=FrozenDict({"port": 22, "protocol": "tcp", "state": "open"}), provenance_source="nmap",
            collected_at=self.now, authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH, evidence_ids=(ev.evidence_id,),
        )
        finding = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_t.record_id,), title="F", explanation="F",
            evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now, supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,), severity="high", finding_type="vulnerability",
        )
        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        pairs = [(a_e, a_m1), (a_m1, a_t), (a_e, a_m2), (a_m2, a_t)]
        transitions = tuple(
            AttackTransition(
                transition_id=_u(), assessment_id=self.asm_id, source_asset_id=u.record_id, target_asset_id=v.record_id,
                label=f"{u.display_name}->{v.display_name}", condition=cond, evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH, finding_ids=(finding.finding_id,), evidence_ids=(ev.evidence_id,),
            )
            for u, v in pairs
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=(a_e, a_m1, a_m2, a_t), hosts=hosts, services=(),
            observations=(obs,), evidence=(ev,), findings=(finding,), transitions=transitions,
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=bundle.assets, hosts=hosts, observations=(obs,), evidence=(ev,), findings=(finding,), transitions=transitions,
        )
        # Enumerate with max_paths=1 -> truncated!
        base_paths = PathTracer.trace_paths(proj, max_paths=1, assessment_id=self.asm_id)
        t_scores = [
            s
            for t in transitions
            for s in score_transition(
                t, endpoint_role="target", assets=bundle.assets, hosts=hosts, services=(), findings=(finding,),
                observations=(obs,), evidence=(ev,), projection=proj, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s
            for p in base_paths
            for s in score_attack_path(p, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        ]

        # 1) Block target under max_paths=1 -> BOTH baseline and mitigated enumeration truncated; target must be REACHABILITY_UNKNOWN!
        comp_trunc = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="FW Truncated",
                actions=(
                    MitigationAction(
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.FIREWALL_BLOCK,
                        label="FW block target",
                        target_asset_ids=(a_t.record_id,),
                    ),
                ),
                created_at=self.now,
            ),
            bundle=bundle,
            projection=proj,
            baseline_paths=base_paths,
            baseline_transition_scores=t_scores,
            baseline_path_scores=p_scores,
            max_paths=1,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertFalse(comp_trunc.baseline_enumeration_complete)
        self.assertFalse(comp_trunc.mitigated_enumeration_complete)
        self.assertEqual(comp_trunc.target_outcomes[0].mitigated_status, TargetReachabilityStatus.REACHABILITY_UNKNOWN)

        # 2) Isolate M1 under max_paths=1 -> baseline was truncated (False), mitigated now has only 1 path so mitigated is COMPLETE (True)!
        comp_split = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Isolate M1",
                actions=(
                    MitigationAction(
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Isolate M1",
                        target_asset_ids=(a_m1.record_id,),
                    ),
                ),
                created_at=self.now,
            ),
            bundle=bundle,
            projection=proj,
            baseline_paths=base_paths,
            baseline_transition_scores=t_scores,
            baseline_path_scores=p_scores,
            max_paths=1,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertFalse(comp_split.baseline_enumeration_complete)
        self.assertTrue(comp_split.mitigated_enumeration_complete)
        self.assertEqual(comp_split.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)

    def test_invalid_targets_cross_assessment_and_non_m13_v2_rejected(self) -> None:
        env = self._build_env()
        unknown_id = _u()
        for kwargs in (
            {"action_type": MitigationActionType.ISOLATE_ASSET, "target_asset_ids": (unknown_id,)},
            {"action_type": MitigationActionType.DISABLE_SERVICE, "target_service_ids": (unknown_id,)},
            {"action_type": MitigationActionType.PATCH_FINDING, "target_finding_ids": (unknown_id,)},
            {"action_type": MitigationActionType.FIREWALL_BLOCK, "target_transition_ids": (unknown_id,)},
        ):
            sc = DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Bad Target",
                actions=(MitigationAction(assessment_id=self.asm_id, label="Bad", **kwargs),),
                created_at=self.now,
            )
            with self.assertRaises(InvalidMitigationTargetError):
                validate_mitigation_scenario(sc, env["bundle"], env["projection"])

        other_asm = _u()
        cross_sc = DomainMitigationScenario(
            assessment_id=other_asm,
            name="Cross",
            actions=(
                MitigationAction(
                    assessment_id=other_asm,
                    action_type=MitigationActionType.ISOLATE_ASSET,
                    label="X",
                    target_asset_ids=(unknown_id,),
                ),
            ),
            created_at=self.now,
        )
        with self.assertRaises(CrossAssessmentMitigationError):
            validate_mitigation_scenario(cross_sc, env["bundle"], env["projection"])

        valid_sc = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="FW",
            actions=(
                MitigationAction(
                    assessment_id=self.asm_id,
                    action_type=MitigationActionType.FIREWALL_BLOCK,
                    label="FW",
                    target_asset_ids=(env["target"].record_id,),
                ),
            ),
            created_at=self.now,
        )
        with self.assertRaises(InvalidMitigationScenarioError):
            simulate_domain_mitigation(
                valid_sc,
                bundle=env["bundle"],
                projection=env["projection"],
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=RiskScoringPolicy("m13-old", "m13-v1"),
                as_of=self.now,
            )

    def test_regression_baseline_context_preservation_under_firewall_block(self) -> None:
        env = self._build_env(condition_override_str="network_reachable and not firewall_blocked")
        t = env["transitions"][0]
        base_ctx = {"network_reachable": True, "firewall_blocked": False}

        # Confirm baseline evaluation under baseline_context is CONDITIONS_SATISFIED
        baseline_eval = evaluate_transition(t, context=base_ctx, closed_world=False)
        self.assertEqual(baseline_eval.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        fw = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block DB port",
            target_asset_ids=(env["target"].record_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Preserve Baseline Context",
            actions=(fw,),
            created_at=self.now,
        )

        captured_contexts: list[dict] = []
        captured_results: list[AttackTransition] = []

        def _spy_eval(transition, context=None, *, closed_world=False, empirical_facts=None):
            captured_contexts.append(dict(context or {}))
            res = evaluate_transition(
                transition,
                context=context,
                closed_world=closed_world,
                empirical_facts=empirical_facts,
            )
            captured_results.append(res)
            return res

        with patch(
            "attack_path_analyzer.remediation.simulator.evaluate_transition",
            side_effect=_spy_eval,
        ):
            comp = simulate_domain_mitigation(
                scenario,
                bundle=env["bundle"],
                projection=env["projection"],
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=self.policy,
                as_of=self.now,
                baseline_context=base_ctx,
            )

        self.assertEqual(len(captured_contexts), 1)
        self.assertEqual(captured_contexts[0], {"network_reachable": True, "firewall_blocked": True})
        self.assertEqual(len(captured_results), 1)
        self.assertEqual(captured_results[0].evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)
        self.assertEqual(comp.blocked_path_ids, (env["paths"][0].path_id,))
        self.assertEqual(t.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

    def test_regression_empirical_fact_contradiction_firewall_blocked_false(self) -> None:
        env = self._build_env(condition_override_str="network_reachable and not firewall_blocked")
        fw = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Enable firewall block",
            target_asset_ids=(env["target"].record_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Empirical Firewall Contradiction",
            actions=(fw,),
            created_at=self.now,
        )
        with self.assertRaises(MitigationConflictError):
            simulate_domain_mitigation(
                scenario,
                bundle=env["bundle"],
                projection=env["projection"],
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=self.policy,
                as_of=self.now,
                empirical_facts={"firewall_blocked": False},
            )

    def test_regression_direct_transition_state_and_no_shared_mutation(self) -> None:
        env = self._build_env(with_jump_host=True)
        t_unaffected, t_mitigated = env["transitions"]
        proj = env["projection"]
        base_path = env["paths"][0]

        fw_t2 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block Jump -> DB hop only",
            target_transition_ids=(t_mitigated.transition_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Single-Hop Transition Block",
            actions=(fw_t2,),
            created_at=self.now,
        )

        projected_transitions: list[tuple[AttackTransition, ...]] = []
        orig_project = GraphProjection.project

        def _spy_project(*args, **kwargs):
            projected_transitions.append(tuple(kwargs["transitions"]))
            return orig_project(*args, **kwargs)

        with patch(
            "attack_path_analyzer.remediation.simulator.GraphProjection.project",
            side_effect=_spy_project,
        ):
            comp = simulate_domain_mitigation(
                scenario,
                bundle=env["bundle"],
                projection=proj,
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=self.policy,
                as_of=self.now,
            )

        # Direct assertions on baseline objects: zero mutation
        self.assertEqual(t_unaffected.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertEqual(t_mitigated.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertIs(proj.get_transition(t_unaffected.transition_id), t_unaffected)
        self.assertIs(proj.get_transition(t_mitigated.transition_id), t_mitigated)
        self.assertIs(base_path.hops[0].representative_transition, t_unaffected)
        self.assertIs(base_path.hops[1].representative_transition, t_mitigated)
        self.assertEqual(base_path.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # Direct assertions on mitigated transitions passed into GraphProjection.project
        self.assertEqual(len(projected_transitions), 1)
        mit_by_id = {t.transition_id: t for t in projected_transitions[0]}
        self.assertEqual(mit_by_id[t_unaffected.transition_id], t_unaffected)
        self.assertEqual(
            mit_by_id[t_unaffected.transition_id].evaluation_status,
            TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )
        self.assertIsNot(mit_by_id[t_mitigated.transition_id], t_mitigated)
        self.assertEqual(
            mit_by_id[t_mitigated.transition_id].evaluation_status,
            TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
        )
        self.assertEqual(
            mit_by_id[t_mitigated.transition_id].verification_status,
            VerificationStatus.UNVERIFIED,
        )
        self.assertEqual(comp.blocked_path_ids, (base_path.path_id,))

    def test_regression_m13_target_endpoint_scoring(self) -> None:
        env = self._build_env()
        target_asset_id = env["target"].record_id
        entry_asset_id = env["entry"].record_id
        t = env["transitions"][0]

        fw = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block DB",
            target_asset_ids=(target_asset_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Target Endpoint Scoring Check",
            actions=(fw,),
            created_at=self.now,
        )

        observed_roles: list[str] = []
        emitted_t_scores = []

        def _spy_score_transition(transition, **kwargs):
            observed_roles.append(kwargs["endpoint_role"])
            scores = score_transition(transition, **kwargs)
            emitted_t_scores.extend(scores)
            return scores

        with patch(
            "attack_path_analyzer.remediation.simulator.score_transition",
            side_effect=_spy_score_transition,
        ):
            comp = simulate_domain_mitigation(
                scenario,
                bundle=env["bundle"],
                projection=env["projection"],
                baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"],
                baseline_path_scores=env["p_scores"],
                policy=self.policy,
                as_of=self.now,
            )

        self.assertEqual(observed_roles, ["target"])
        self.assertEqual(len(emitted_t_scores), 1)
        ts = emitted_t_scores[0]
        self.assertEqual(ts.subject_type, "transition")
        self.assertEqual(ts.subject_id, t.transition_id)
        self.assertEqual(ts.endpoint_role, "target")
        self.assertEqual(ts.context_asset_id, target_asset_id)
        self.assertEqual(ts.calculation_version, "m13-v2")
        self.assertEqual(ts.score_view, RiskView.BLOCKED)

        # Verify linkage into M13 path score and M13 AssessmentRiskSummary
        mit_path_score = comp.baseline_path_outcomes[0].mitigated_group.dominant_score
        self.assertIn(ts.score_id, mit_path_score.component_score_ids)
        self.assertIn(ts.score_id, comp.mitigated_summary.source_record_ids)

        asset_summary_map = {a.asset_id: a for a in comp.mitigated_summary.asset_summaries}
        self.assertIn(ts.score_id, asset_summary_map[target_asset_id].source_record_ids)
        self.assertNotIn(ts.score_id, asset_summary_map[entry_asset_id].source_record_ids)

    def test_regression_simulator_returns_simulation_disclaimer(self) -> None:
        env = self._build_env()
        fw = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block DB",
            target_asset_ids=(env["target"].record_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Disclaimer Check",
            actions=(fw,),
            created_at=self.now,
        )
        comp = simulate_domain_mitigation(
            scenario,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(comp.verification_status, VerificationStatus.UNVERIFIED)
        self.assertEqual(comp.simulation_disclaimer, SIMULATION_DISCLAIMER)
        self.assertIn("no real system configuration was changed or verified", comp.simulation_disclaimer.lower())


if __name__ == "__main__":
    unittest.main()
