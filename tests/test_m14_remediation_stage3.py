"""Milestone 14 Stage 3 Tests: Comparative Delta Extraction, Candidate Generation, and Deterministic Ranking."""

from __future__ import annotations

from datetime import datetime, timezone
import random
import unittest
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
from attack_path_analyzer.remediation import (
    CrossAssessmentMitigationError,
    DomainMitigationComparison,
    DomainMitigationScenario,
    DuplicateActionError,
    DuplicatePathGroupError,
    InvalidMitigationScenarioError,
    InvalidMitigationTargetError,
    LogicalPathRiskGroup,
    MitigationAction,
    MitigationActionType,
    MitigationDeltaSummary,
    PathMitigationOutcome,
    PathMitigationStatus,
    SIMULATION_DISCLAIMER,
    TargetReachabilityStatus,
    extract_summary_positive_peak,
    extract_summary_view_peak,
    generate_candidate_mitigations,
    recommend_remediations,
    simulate_domain_mitigation,
    summarize_mitigation_comparison,
)
from attack_path_analyzer.risk_scoring import (
    AssessmentRiskSummary,
    BusinessImpactInput,
    RiskBand,
    RiskScore,
    RiskScoreStatus,
    RiskScoringPolicy,
    RiskView,
    ScoredMaxSummary,
    canonical_json,
    score_attack_path,
    score_transition,
)
from attack_path_analyzer.security_serialization import LoadedAssessmentBundle


def _u() -> str:
    return str(uuid.uuid4())


def _make_summary(
    asm_id: str,
    *,
    tech_pu_max: float | None = None,
    bus_pu_max: float | None = None,
    tech_pu_excluded: tuple[str, ...] = (),
    bus_pu_excluded: tuple[str, ...] = (),
    tech_acc_max: float | None = None,
    bus_acc_max: float | None = None,
    tech_acc_excluded: tuple[str, ...] = (),
    bus_acc_excluded: tuple[str, ...] = (),
) -> AssessmentRiskSummary:
    def _bucket(view: RiskView, dim: str, val: float | None, excl: tuple[str, ...]) -> ScoredMaxSummary:
        return ScoredMaxSummary(
            category="assessment",
            view=view,
            dimension=dim,
            minimum=val,
            maximum=val,
            score_status=RiskScoreStatus.COMPLETE if val is not None else RiskScoreStatus.UNAVAILABLE,
            excluded_score_ids=excl,
        )

    return AssessmentRiskSummary(
        assessment_id=asm_id,
        summary_id=f"m13-assessment-summary:{uuid.uuid4().hex}",
        accepted_maxima=(
            _bucket(RiskView.ACCEPTED, "technical", tech_acc_max, tech_acc_excluded),
            _bucket(RiskView.ACCEPTED, "business", bus_acc_max, bus_acc_excluded),
        ),
        potential_unverified_maxima=(
            _bucket(RiskView.POTENTIAL_UNVERIFIED, "technical", tech_pu_max, tech_pu_excluded),
            _bucket(RiskView.POTENTIAL_UNVERIFIED, "business", bus_pu_max, bus_pu_excluded),
        ),
    )


class M14Stage3RecommenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        self.asm_id = _u()
        self.policy = RiskScoringPolicy("m13-default", "m13-v2", path_length_penalty_lambda=0.10)

    def _build_multi_path_env(
        self,
        *,
        include_business_impact: bool = True,
    ) -> dict:
        asm = Assessment(
            record_id=self.asm_id,
            name="M14 Stage 3 Multi-Path Env",
            authorization_scope=("10.0.0.0/24",),
            operator="tester",
            created_at=self.now,
        )
        a_entry = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Entry", criticality="low", tags=("entry_point",))
        a_mid1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Mid1", criticality="medium")
        a_mid2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Mid2", criticality="high")
        a_tgt1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Target1", criticality="critical", tags=("protected_target",))
        a_tgt2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Target2", criticality="high", tags=("protected_target",))

        hosts = tuple(
            Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, hostname=f"{a.display_name}.local", platform_family="linux")
            for a in (a_entry, a_mid1, a_mid2, a_tgt1, a_tgt2)
        )
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="c" * 64, content_ref="file://s3.xml")

        obs_list: list[Observation] = []
        findings: list[Finding] = []
        for idx, (asset, sev) in enumerate(
            [(a_mid1, "medium"), (a_mid2, "critical"), (a_tgt1, "critical"), (a_tgt2, "high")],
            start=1,
        ):
            obs = Observation(
                observation_id=_u(),
                assessment_id=self.asm_id,
                asset_id=asset.record_id,
                observation_type="port_state",
                observed_value=FrozenDict({"port": 8000 + idx, "protocol": "tcp", "state": "open"}),
                provenance_source="nmap",
                collected_at=self.now,
                authentication_mode=AuthenticationMode.UNAUTHENTICATED,
                confidence=ConfidenceLevel.HIGH,
                evidence_ids=(ev.evidence_id,),
            )
            f = Finding(
                finding_id=_u(),
                assessment_id=self.asm_id,
                subject_asset_ids=(asset.record_id,),
                title=f"CVE-2026-100{idx}",
                explanation=f"Vuln {idx}",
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
            findings.append(f)

        f_m1, f_m2, f_t1, f_t2 = findings
        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"

        # Path 1 (high tech): Entry -> Mid2 -> Target1
        # Path 2 (medium tech): Entry -> Mid1 -> Target2
        t_e_m2 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_entry.record_id, target_asset_id=a_mid2.record_id,
            label="E->M2", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_m2.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_m2_t1 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_mid2.record_id, target_asset_id=a_tgt1.record_id,
            label="M2->T1", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_t1.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_e_m1 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_entry.record_id, target_asset_id=a_mid1.record_id,
            label="E->M1", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_m1.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_m1_t2 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_mid1.record_id, target_asset_id=a_tgt2.record_id,
            label="M1->T2", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_t2.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        transitions = (t_e_m2, t_m2_t1, t_e_m1, t_m1_t2)

        bundle = LoadedAssessmentBundle(
            assessment=asm,
            assets=(a_entry, a_mid1, a_mid2, a_tgt1, a_tgt2),
            hosts=hosts,
            services=(),
            observations=tuple(obs_list),
            evidence=(ev,),
            findings=tuple(findings),
            transitions=transitions,
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version="1.0",
            report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=bundle.assets, hosts=hosts, services=(),
            observations=bundle.observations, evidence=bundle.evidence, findings=bundle.findings, transitions=transitions,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)

        impacts = ()
        if include_business_impact:
            impacts = tuple(
                BusinessImpactInput(
                    record_id=_u(),
                    assessment_id=self.asm_id,
                    subject_kind="path",
                    subject_id=p.path_id,
                    impact_min=0.9 if p.node_ids[-1] == a_tgt1.record_id else 0.4,
                    impact_max=0.9 if p.node_ids[-1] == a_tgt1.record_id else 0.4,
                    created_at=self.now,
                    rationale_code="crown_jewel" if p.node_ids[-1] == a_tgt1.record_id else "secondary",
                )
                for p in paths
            )

        t_scores = [
            s
            for t in transitions
            for s in score_transition(
                t, endpoint_role="target", assets=bundle.assets, hosts=hosts, services=(),
                findings=bundle.findings, observations=bundle.observations, evidence=bundle.evidence,
                projection=proj, business_impact=impacts, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s
            for p in paths
            for s in score_attack_path(
                p, projection=proj, transition_scores=t_scores,
                business_impact=impacts, policy=self.policy, as_of=self.now,
            )
        ]
        return {
            "bundle": bundle,
            "projection": proj,
            "paths": paths,
            "t_scores": tuple(t_scores),
            "p_scores": tuple(p_scores),
            "impacts": impacts,
            "findings": findings,
            "assets": {"entry": a_entry, "mid1": a_mid1, "mid2": a_mid2, "tgt1": a_tgt1, "tgt2": a_tgt2},
            "transitions": {"e_m2": t_e_m2, "m2_t1": t_m2_t1, "e_m1": t_e_m1, "m1_t2": t_m1_t2},
        }

    def test_ranking_criterion_1_technical_reduction_descending(self) -> None:
        env = self._build_multi_path_env()
        # Isolating Mid2 blocks the critical path (Target1); isolating Mid1 blocks only the lower-risk path (Target2)
        act_high = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate Mid2",
            target_asset_ids=(env["assets"]["mid2"].record_id,),
        )
        act_low = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate Mid1",
            target_asset_ids=(env["assets"]["mid1"].record_id,),
        )
        recs = recommend_remediations(
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            candidate_actions=(act_low, act_high),
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(recs), 2)
        self.assertEqual([r.rank for r in recs], [1, 2])
        self.assertEqual(recs[0].action, act_high)
        self.assertGreater(recs[0].technical_peak_reduction, recs[1].technical_peak_reduction)
        self.assertEqual(recs[1].technical_peak_reduction, 0.0)
        self.assertEqual(recs[0].verification_status, VerificationStatus.UNVERIFIED)
        self.assertEqual(recs[0].simulation_disclaimer, SIMULATION_DISCLAIMER)

    def test_ranking_tie_break_level2_business_reduction(self) -> None:
        # Two equal-technical paths to Target1 (tech=50) and Target2 (tech=50),
        # but Target1 has business impact 0.9 vs Target2 0.3; plus a third baseline path tech=50, bus=0.1?
        # Simpler: build 2 symmetric parallel branches to Target1 & Target2 with equal tech=50,
        # OR wait: if baseline has Path1 (tech=60, bus=54) and Path2 (tech=40, bus=16):
        # No—to make two actions tie on tech_red=60 while differing on bus_red, both must drop tech peak from 60 to 0!
        # Let's construct two independent assessments or a 1-path graph where:
        # Wait: on ONE graph, if Path1 has tech=60, bus=54 and Path2 has tech=60, bus=12?
        # Blocking ONLY Path1 leaves Path2 -> tech stays 60 -> tech_red = 0!
        # How CAN two candidate actions on the SAME graph tie on tech_red > 0 and differ on bus_red?
        # Easy! Path1 = Entry -> Mid1 -> Target1 (tech=60, bus=54) and Path2 = Entry -> Mid2 -> Target1 (tech=60, bus=12).
        # Wait: if Path1 and Path2 both have tech=60, blocking ONE leaves the other at 60!
        # Instead, suppose Action A blocks Path1 (tech 60->40, bus 54->36: tech_red=20, bus_red=18)
        # while Action B blocks Path1 AND reduces Path2? Or:
        # Path_shared = Entry -> Target1 (tech=60, bus=54), Path_alt = Entry -> Mid -> Target2 (tech=40, bus=36).
        # Action A blocks Target1's incoming transition (blocks Path_shared -> peak drops tech 60->40 [red=20], bus 54->36 [red=18]).
        # Action B blocks Target1's incoming transition AND lowers Path_alt's bus? No, even cleaner:
        # Path1: Entry -> Mid1 -> Target1 (tech=60, bus=54).
        # Path2: Entry -> Mid1 -> Target2 (tech=40, bus=36).
        # Path3: Entry -> Mid2 -> Target3 (tech=40, bus=12).
        # - Action A (isolate Mid1): blocks Path1 + Path2! Remaining peak = Path3 (tech=40, bus=12) => tech_red=20, bus_red=54-12=42!
        # - Action B (block Target1): blocks Path1 only! Remaining peak = Path2 (tech=40, bus=36) => tech_red=20, bus_red=54-36=18!
        # Same tech_red (20.0), DIFFERENT bus_red (42.0 vs 18.0)!
        asm = Assessment(record_id=self.asm_id, name="Tie Level 2", authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now)
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_m1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M1", criticality="low")
        a_m2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M2", criticality="low")
        a_t1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T1", criticality="critical", tags=("protected_target",))
        a_t2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T2", criticality="medium", tags=("protected_target",))
        a_t3 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T3", criticality="medium", tags=("protected_target",))
        all_assets = (a_e, a_m1, a_m2, a_t1, a_t2, a_t3)
        hosts = tuple(Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, hostname=f"{a.display_name}.local", platform_family="linux") for a in all_assets)
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="d" * 64, content_ref="file://l2.xml")
        obs_list = []
        f_map = {}
        for idx, (a, sev) in enumerate([(a_m1, "low"), (a_m2, "low"), (a_t1, "critical"), (a_t2, "medium"), (a_t3, "medium")], start=1):
            obs = Observation(
                observation_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, observation_type="port_state",
                observed_value=FrozenDict({"port": 9000 + idx, "protocol": "tcp", "state": "open"}), provenance_source="nmap",
                collected_at=self.now, authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH, evidence_ids=(ev.evidence_id,),
            )
            f = Finding(
                finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a.record_id,), title=f"F{idx}", explanation="F",
                evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
                created_at=self.now, supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,), severity=sev, finding_type="vulnerability",
            )
            obs_list.append(obs)
            f_map[a.record_id] = f

        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        edges = [(a_e, a_m1), (a_m1, a_t1), (a_m1, a_t2), (a_e, a_m2), (a_m2, a_t3)]
        transitions = tuple(
            AttackTransition(
                transition_id=_u(), assessment_id=self.asm_id, source_asset_id=u.record_id, target_asset_id=v.record_id,
                label=f"{u.display_name}->{v.display_name}", condition=cond, evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH, finding_ids=(f_map[v.record_id].finding_id,), evidence_ids=(ev.evidence_id,),
            )
            for u, v in edges
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(), observations=tuple(obs_list),
            evidence=(ev,), findings=tuple(f_map.values()), transitions=transitions,
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(),
            observations=tuple(obs_list), evidence=(ev,), findings=tuple(f_map.values()), transitions=transitions,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        impacts = tuple(
            BusinessImpactInput(
                record_id=_u(), assessment_id=self.asm_id, subject_kind="path", subject_id=p.path_id,
                impact_min=(0.9 if p.node_ids[-1] == a_t1.record_id else 0.8 if p.node_ids[-1] == a_t2.record_id else 0.2),
                impact_max=(0.9 if p.node_ids[-1] == a_t1.record_id else 0.8 if p.node_ids[-1] == a_t2.record_id else 0.2),
                created_at=self.now, rationale_code="tier",
            )
            for p in paths
        )
        t_scores = [
            s for t in transitions for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(),
                findings=tuple(f_map.values()), observations=tuple(obs_list), evidence=(ev,),
                projection=proj, business_impact=impacts, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s for p in paths for s in score_attack_path(
                p, projection=proj, transition_scores=t_scores, business_impact=impacts, policy=self.policy, as_of=self.now,
            )
        ]

        act_iso_m1 = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate M1", target_asset_ids=(a_m1.record_id,),
        )
        act_fw_t1 = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block T1", target_asset_ids=(a_t1.record_id,),
        )
        recs = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=paths,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            candidate_actions=(act_fw_t1, act_iso_m1),
            business_impact=impacts, policy=self.policy, as_of=self.now,
        )
        self.assertEqual(recs[0].technical_peak_reduction, recs[1].technical_peak_reduction)
        self.assertGreater(recs[0].technical_peak_reduction, 0.0)
        self.assertGreater(recs[0].business_peak_reduction, recs[1].business_peak_reduction)
        self.assertEqual(recs[0].action, act_iso_m1)

    def test_ranking_tie_break_levels_3_4_and_5(self) -> None:
        # Level 3: Equal tech (0) & business (0) reduction, higher paths_eliminated_or_blocked wins!
        # Use 2 paths to Target1 (high, untouched peak) + 2 paths through Mid1 to Target2 (medium) and 1 path through Mid2 to Target3 (medium).
        # Better: Peak path E -> T_peak stays unblocked (so tech_red=0, bus_red=0 for all candidates below!).
        # Candidate A blocks 2 lower-risk paths; Candidate B blocks 1 lower-risk path -> A beats B on Level 3!
        # Candidate C (DISABLE_SERVICE) vs Candidate D (FIREWALL_BLOCK) vs Candidate E (PATCH_FINDING) all block 1 path ->
        # Level 4 orders disable_service < firewall_block < patch_finding!
        # Candidate E1 vs Candidate E2 (both PATCH_FINDING on same finding with different labels -> different action_ids) ->
        # Level 5 orders by action_id ascending!
        asm = Assessment(record_id=self.asm_id, name="Tie L3-L5", authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now)
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_t_peak = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="TPeak", criticality="critical", tags=("protected_target",))
        a_mid = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Mid", criticality="low")
        a_svc = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="service", display_name="SvcA", criticality="low")
        a_t_low1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="TL1", criticality="low", tags=("protected_target",))
        a_t_low2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="TL2", criticality="low", tags=("protected_target",))

        h_e = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_e.record_id, hostname="e.local", platform_family="linux")
        h_p = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_t_peak.record_id, hostname="tp.local", platform_family="linux")
        h_m = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_mid.record_id, hostname="m.local", platform_family="linux")
        h_l1 = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_t_low1.record_id, hostname="l1.local", platform_family="linux")
        h_l2 = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_t_low2.record_id, hostname="l2.local", platform_family="linux")
        svc = Service(record_id=_u(), assessment_id=self.asm_id, asset_id=a_svc.record_id, host_id=h_l1.record_id, service_name="app", protocol="tcp", port_number=8080)

        all_assets = (a_e, a_t_peak, a_mid, a_svc, a_t_low1, a_t_low2)
        hosts = (h_e, h_p, h_m, h_l1, h_l2)
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="e" * 64, content_ref="file://l3.xml")

        def _obs_f(asset_id: str, port: int, sev: str) -> tuple[Observation, Finding]:
            obs = Observation(
                observation_id=_u(), assessment_id=self.asm_id, asset_id=asset_id, observation_type="port_state",
                observed_value=FrozenDict({"port": port, "protocol": "tcp", "state": "open"}), provenance_source="nmap",
                collected_at=self.now, authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH, evidence_ids=(ev.evidence_id,),
            )
            f = Finding(
                finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(asset_id,), title=f"F-{port}", explanation="F",
                evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
                created_at=self.now, supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,), severity=sev, finding_type="vulnerability",
            )
            return obs, f

        o1, f_peak = _obs_f(a_t_peak.record_id, 443, "critical")
        o2, f_mid = _obs_f(a_mid.record_id, 22, "low")
        o3, f_svc = _obs_f(a_svc.record_id, 8080, "low")
        o4, f_l2 = _obs_f(a_t_low2.record_id, 9000, "low")

        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        t_peak = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_t_peak.record_id,
            label="Peak", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_peak.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_e_m = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_mid.record_id,
            label="E->Mid", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_mid.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_m_svc = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_mid.record_id, target_asset_id=a_svc.record_id,
            label="Mid->Svc", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_svc.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_m_l2 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_mid.record_id, target_asset_id=a_t_low2.record_id,
            label="Mid->L2", condition=cond, evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH, finding_ids=(f_l2.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        transitions = (t_peak, t_e_m, t_m_svc, t_m_l2)
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,),
            observations=(o1, o2, o3, o4), evidence=(ev,), findings=(f_peak, f_mid, f_svc, f_l2), transitions=transitions,
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,),
            observations=bundle.observations, evidence=(ev,), findings=bundle.findings, transitions=transitions,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        t_scores = [
            s for t in transitions for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(svc,),
                findings=bundle.findings, observations=bundle.observations, evidence=(ev,),
                projection=proj, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s for p in paths for s in score_attack_path(
                p, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now,
            )
        ]

        # Blocks 2 low paths (E->Mid->Svc and E->Mid->L2), Peak stays untouched => tech_red=0, bus_red=0, paths=2
        act_2_paths = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate Mid (2 paths)", target_asset_ids=(a_mid.record_id,),
        )
        # Following three each block ONLY 1 low path (Mid->Svc): tech_red=0, bus_red=0, paths=1
        act_dis_svc = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.DISABLE_SERVICE,
            label="Disable Svc", target_service_ids=(svc.record_id,),
        )
        act_fw_svc = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.FIREWALL_BLOCK,
            label="FW Svc", target_service_ids=(svc.record_id,),
        )
        act_patch_1 = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.PATCH_FINDING,
            label="Patch Alpha", target_finding_ids=(f_svc.finding_id,),
        )
        act_patch_2 = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.PATCH_FINDING,
            label="Patch Beta", target_finding_ids=(f_svc.finding_id,),
        )
        expected_patch_order = sorted([act_patch_1, act_patch_2], key=lambda a: a.action_id or "")

        candidates = [act_patch_2, act_fw_svc, act_dis_svc, act_patch_1, act_2_paths]
        recs = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=paths,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            candidate_actions=candidates, policy=self.policy, as_of=self.now,
        )
        self.assertEqual(
            [r.action for r in recs],
            [act_2_paths, act_dis_svc, act_fw_svc, expected_patch_order[0], expected_patch_order[1]],
        )
        self.assertEqual(recs[0].paths_eliminated_or_blocked, 2)
        self.assertEqual(recs[1].paths_eliminated_or_blocked, 1)

        # Shuffled inputs produce identical ranking and canonical JSON
        rng = random.Random(42)
        shuffled_cands = list(candidates)
        shuffled_paths = list(paths)
        shuffled_pscores = list(p_scores)
        shuffled_tscores = list(t_scores)
        rng.shuffle(shuffled_cands)
        rng.shuffle(shuffled_paths)
        rng.shuffle(shuffled_pscores)
        rng.shuffle(shuffled_tscores)
        recs_shuffled = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=shuffled_paths,
            baseline_transition_scores=shuffled_tscores, baseline_path_scores=shuffled_pscores,
            candidate_actions=shuffled_cands, policy=self.policy, as_of=self.now,
        )
        self.assertEqual(canonical_json(recs), canonical_json(recs_shuffled))

    def test_zero_negative_missing_and_incomplete_risk_reductions(self) -> None:
        # 1. Zero reduction (no-op / unrelated target, missing business impact => 0.0)
        env = self._build_multi_path_env(include_business_impact=False)
        recs_zero = recommend_remediations(
            bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
            candidate_actions=(
                MitigationAction(
                    assessment_id=self.asm_id, action_type=MitigationActionType.PATCH_FINDING,
                    label="Patch Mid1", target_finding_ids=(env["findings"][0].finding_id,),
                ),
            ),
            policy=self.policy, as_of=self.now,
        )
        self.assertEqual(recs_zero[0].technical_peak_reduction, 0.0)
        self.assertEqual(recs_zero[0].business_peak_reduction, 0.0)

        # 2. Negative raw delta clamped to 0.0 (when mitigated peak > baseline peak)
        action = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate", target_asset_ids=(env["assets"]["mid1"].record_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Neg Delta", actions=(action,), created_at=self.now,
        )
        comp_neg = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=40.0, bus_pu_max=20.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=80.0, bus_pu_max=50.0),
        )
        delta_neg = summarize_mitigation_comparison(comp_neg)
        self.assertEqual(delta_neg.raw_technical_delta, -40.0)
        self.assertEqual(delta_neg.technical_peak_reduction, 0.0)
        self.assertEqual(delta_neg.raw_business_delta, -30.0)
        self.assertEqual(delta_neg.business_peak_reduction, 0.0)

        # 3. Missing baseline peak (None) => 0.0 reduction
        comp_missing = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=None, bus_pu_max=None),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=None, bus_pu_max=None),
        )
        delta_missing = summarize_mitigation_comparison(comp_missing)
        self.assertIsNone(delta_missing.raw_technical_delta)
        self.assertEqual(delta_missing.technical_peak_reduction, 0.0)
        self.assertEqual(delta_missing.business_peak_reduction, 0.0)

        # 4. Incomplete mitigated positive risk (excluded_score_ids non-empty) => 0.0 reduction
        for mit_max in (None, 20.0):
            comp_inc = DomainMitigationComparison(
                assessment_id=self.asm_id,
                scenario=scenario,
                baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=40.0),
                mitigated_summary=_make_summary(
                    self.asm_id,
                    tech_pu_max=mit_max,
                    bus_pu_max=None,
                    tech_pu_excluded=("m13-score:incomplete-pu",),
                    bus_pu_excluded=("m13-score:incomplete-pu",),
                ),
            )
            delta_inc = summarize_mitigation_comparison(comp_inc)
            self.assertTrue(delta_inc.mitigated_has_incomplete_positive_risk)
            self.assertIsNone(delta_inc.raw_technical_delta)
            self.assertEqual(delta_inc.technical_peak_reduction, 0.0)
            self.assertEqual(delta_inc.business_peak_reduction, 0.0)

    def test_duplicate_logical_paths_and_comparator_guards(self) -> None:
        env = self._build_multi_path_env()
        # Add a second historical/coexisting score view for one path; must still count as 1 logical path!
        extra_path = env["paths"][0]
        extra_inc_score = RiskScore(
            score_id=f"m13-score:{uuid.uuid4().hex}",
            assessment_id=self.asm_id,
            subject_type="path",
            subject_id=extra_path.path_id,
            technical_score_min=None,
            technical_score_max=None,
            technical_score_status=RiskScoreStatus.UNAVAILABLE,
            technical_risk_band=RiskBand.UNAVAILABLE,
            score_view=RiskView.POTENTIAL_INCOMPLETE,
            contribution_views=(RiskView.POTENTIAL_INCOMPLETE,),
            verification_status=VerificationStatus.UNVERIFIED,
            calculation_version="m13-v2",
        )
        # Note: build_assessment_risk_summary indexes by (path_id, score_view) cleanly;
        # recommend_remediations with duplicate logical path view still counts 1 path for Mid2 isolation!
        act_m2 = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate Mid2", target_asset_ids=(env["assets"]["mid2"].record_id,),
        )
        recs = recommend_remediations(
            bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"] + (extra_inc_score,),
            candidate_actions=(act_m2,),
            business_impact=env["impacts"], policy=self.policy, as_of=self.now,
        )
        self.assertEqual(recs[0].paths_eliminated_or_blocked, 1)

        # Duplicate outcomes in manually constructed comparison must be rejected by summarize_mitigation_comparison
        pid = _u()
        s_pu = RiskScore(
            score_id=f"m13-score:{uuid.uuid4().hex}",
            assessment_id=self.asm_id, subject_type="path", subject_id=pid,
            technical_score_min=50.0, technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.COMPLETE, technical_risk_band=RiskBand.HIGH,
            score_view=RiskView.POTENTIAL_UNVERIFIED, contribution_views=(RiskView.POTENTIAL_UNVERIFIED,),
            verification_status=VerificationStatus.UNVERIFIED, calculation_version="m13-v2",
        )
        grp = LogicalPathRiskGroup(
            assessment_id=self.asm_id, path_id=pid, dominant_view=RiskView.POTENTIAL_UNVERIFIED,
            dominant_score=s_pu, all_scores=(s_pu,), has_positive_numeric_risk=True,
        )
        out = PathMitigationOutcome(
            assessment_id=self.asm_id, path_id=pid, status=PathMitigationStatus.ELIMINATED, baseline_group=grp,
        )
        comp_dup = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=DomainMitigationScenario(assessment_id=self.asm_id, name="Dup", actions=(act_m2,), created_at=self.now),
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=50.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(out, out),
            eliminated_path_ids=(pid,),
        )
        with self.assertRaises(DuplicatePathGroupError):
            summarize_mitigation_comparison(comp_dup)

    def test_auto_candidate_generation_and_invalid_inputs_rejected(self) -> None:
        env = self._build_multi_path_env()
        generated = generate_candidate_mitigations(
            env["bundle"], env["paths"], env["p_scores"], projection=env["projection"]
        )
        self.assertTrue(len(generated) > 0)
        # Never generates ISOLATE_ASSET for entry or protected targets
        entry_id = env["assets"]["entry"].record_id
        tgt_ids = {env["assets"]["tgt1"].record_id, env["assets"]["tgt2"].record_id}
        for act in generated:
            if act.action_type == MitigationActionType.ISOLATE_ASSET:
                self.assertFalse(set(act.target_asset_ids) & ({entry_id} | tgt_ids))

        recs = recommend_remediations(
            bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
            business_impact=env["impacts"], policy=self.policy, as_of=self.now,
        )
        self.assertEqual(len(recs), len(generated))
        self.assertEqual([r.rank for r in recs], list(range(1, len(recs) + 1)))

        # Empty paths => empty candidates & empty recommendations
        self.assertEqual(generate_candidate_mitigations(env["bundle"], (), ()), ())
        self.assertEqual(
            recommend_remediations(
                bundle=env["bundle"], projection=env["projection"], baseline_paths=(), policy=self.policy, as_of=self.now
            ),
            (),
        )

        # Invalid/incomplete inputs rejected fail-closed
        with self.assertRaises(InvalidMitigationScenarioError):
            recommend_remediations(
                bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
                policy=RiskScoringPolicy("m13-old", "m13-v1"), as_of=self.now,
            )

        with self.assertRaises(InvalidMitigationScenarioError):
            recommend_remediations(
                bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"], baseline_path_scores=(),
                policy=self.policy, as_of=self.now,
            )

        other_asm = _u()
        with self.assertRaises(CrossAssessmentMitigationError):
            recommend_remediations(
                bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
                candidate_actions=(
                    MitigationAction(
                        assessment_id=other_asm, action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Wrong asm", target_asset_ids=(env["assets"]["mid1"].record_id,),
                    ),
                ),
                policy=self.policy, as_of=self.now,
            )

        with self.assertRaises(DuplicateActionError):
            recommend_remediations(
                bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
                candidate_actions=(
                    MitigationAction(
                        action_id="m14-action:dup", assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET, label="A",
                        target_asset_ids=(env["assets"]["mid1"].record_id,),
                    ),
                    MitigationAction(
                        action_id="m14-action:dup", assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET, label="B",
                        target_asset_ids=(env["assets"]["mid2"].record_id,),
                    ),
                ),
                policy=self.policy, as_of=self.now,
            )

        with self.assertRaises(InvalidMitigationTargetError):
            recommend_remediations(
                bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
                baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
                candidate_actions=(
                    MitigationAction(
                        assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Forbidden Target", target_asset_ids=(env["assets"]["tgt1"].record_id,),
                    ),
                ),
                policy=self.policy, as_of=self.now,
            )

        # Direct peak extraction type checks
        with self.assertRaises(TypeError):
            extract_summary_positive_peak("not-a-summary", "technical")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            extract_summary_positive_peak(_make_summary(self.asm_id), "invalid")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            extract_summary_view_peak(_make_summary(self.asm_id), RiskView.BLOCKED, "technical")

    # ------------------------------------------------------------------
    # Audit A: Lifecycle-view separation (no cross-view subtraction)
    # ------------------------------------------------------------------

    def test_audit_a_cross_view_accepted_vs_potential_unverified_not_subtracted(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Cross View", actions=(action,), created_at=self.now
        )
        comp = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, bus_acc_max=48.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=40.0, bus_pu_max=30.0),
        )
        delta = summarize_mitigation_comparison(comp)
        self.assertFalse(delta.technical_views_compatible)
        self.assertIsNone(delta.compared_technical_view)
        self.assertIsNone(delta.raw_technical_delta)
        self.assertEqual(delta.technical_peak_reduction, 0.0)
        self.assertEqual(delta.accepted_technical_baseline, 60.0)
        self.assertIsNone(delta.accepted_technical_mitigated)
        self.assertIsNone(delta.potential_unverified_technical_baseline)
        self.assertEqual(delta.potential_unverified_technical_mitigated, 40.0)

        self.assertFalse(delta.business_views_compatible)
        self.assertIsNone(delta.compared_business_view)
        self.assertIsNone(delta.raw_business_delta)
        self.assertEqual(delta.business_peak_reduction, 0.0)

        # Dual-view baseline (both ACCEPTED and POTENTIAL_UNVERIFIED populated) compares each view independently and never merges into max()
        comp_dual = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, tech_pu_max=80.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=20.0, tech_pu_max=50.0),
        )
        delta_dual = summarize_mitigation_comparison(comp_dual)
        self.assertTrue(delta_dual.technical_views_compatible)
        self.assertIsNone(delta_dual.compared_technical_view)
        self.assertIsNone(delta_dual.baseline_technical_peak)
        self.assertIsNone(delta_dual.mitigated_technical_peak)
        self.assertEqual(delta_dual.technical_peak_reduction, 40.0)
        self.assertEqual(delta_dual.accepted_technical_baseline, 60.0)
        self.assertEqual(delta_dual.accepted_technical_mitigated, 20.0)
        self.assertEqual(delta_dual.accepted_technical_reduction, 40.0)
        self.assertEqual(delta_dual.potential_unverified_technical_baseline, 80.0)
        self.assertEqual(delta_dual.potential_unverified_technical_mitigated, 50.0)
        self.assertEqual(delta_dual.potential_unverified_technical_reduction, 30.0)

    def test_audit_a_compatible_accepted_to_accepted_and_potential_to_potential(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Same View", actions=(action,), created_at=self.now
        )

        # 1. Compatible ACCEPTED -> ACCEPTED
        comp_acc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, bus_acc_max=45.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=25.0, bus_acc_max=15.0),
        )
        d_acc = summarize_mitigation_comparison(comp_acc)
        self.assertTrue(d_acc.technical_views_compatible)
        self.assertEqual(d_acc.compared_technical_view, RiskView.ACCEPTED)
        self.assertEqual(d_acc.raw_technical_delta, 35.0)
        self.assertEqual(d_acc.technical_peak_reduction, 35.0)
        self.assertTrue(d_acc.business_views_compatible)
        self.assertEqual(d_acc.compared_business_view, RiskView.ACCEPTED)
        self.assertEqual(d_acc.business_peak_reduction, 30.0)

        # 2. Compatible ACCEPTED -> complete elimination (None across both views) WITH explicit path-level elimination evidence
        elim_pid = _u()
        elim_score = RiskScore(
            score_id=f"m13-score:{uuid.uuid4().hex}",
            assessment_id=self.asm_id,
            subject_type="path",
            subject_id=elim_pid,
            technical_score_min=60.0,
            technical_score_max=60.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            business_score_min=None,
            business_score_max=None,
            business_score_status=RiskScoreStatus.UNAVAILABLE,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
        )
        elim_outcome = PathMitigationOutcome(
            assessment_id=self.asm_id,
            path_id=elim_pid,
            status=PathMitigationStatus.ELIMINATED,
            baseline_group=LogicalPathRiskGroup(
                assessment_id=self.asm_id,
                path_id=elim_pid,
                dominant_view=RiskView.ACCEPTED,
                dominant_score=elim_score,
                all_scores=(elim_score,),
                has_positive_numeric_risk=True,
            ),
            mitigated_group=None,
        )
        comp_acc_elim = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(elim_outcome,),
            eliminated_path_ids=(elim_pid,),
            mitigated_enumeration_complete=True,
        )
        d_acc_elim = summarize_mitigation_comparison(comp_acc_elim)
        self.assertTrue(d_acc_elim.technical_views_compatible)
        self.assertEqual(d_acc_elim.compared_technical_view, RiskView.ACCEPTED)
        self.assertEqual(d_acc_elim.technical_peak_reduction, 60.0)
        self.assertFalse(d_acc_elim.technical_incomplete)

        # 3. Compatible POTENTIAL_UNVERIFIED -> POTENTIAL_UNVERIFIED
        comp_pu = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=75.0, bus_pu_max=50.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=25.0, bus_pu_max=10.0),
        )
        d_pu = summarize_mitigation_comparison(comp_pu)
        self.assertTrue(d_pu.technical_views_compatible)
        self.assertEqual(d_pu.compared_technical_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(d_pu.technical_peak_reduction, 50.0)
        self.assertEqual(d_pu.compared_business_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(d_pu.business_peak_reduction, 40.0)

    # ------------------------------------------------------------------
    # Audit B: Baseline incompleteness propagation
    # ------------------------------------------------------------------

    def test_audit_b_baseline_incompleteness_prevents_artificial_reduction(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Baseline Incomplete", actions=(action,), created_at=self.now
        )

        # Technical baseline incomplete (max=50 + excluded incomplete score), mitigated=10 -> 0.0 (not 40.0!)
        comp_tech = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id,
                tech_pu_max=50.0,
                tech_pu_excluded=("m13-score:base-inc",),
                bus_pu_max=40.0,
            ),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=10.0, bus_pu_max=10.0),
        )
        d_tech = summarize_mitigation_comparison(comp_tech)
        self.assertTrue(d_tech.baseline_has_incomplete_positive_risk)
        self.assertIsNone(d_tech.raw_technical_delta)
        self.assertEqual(d_tech.technical_peak_reduction, 0.0)
        # Independent dimension check: business was complete, so business reduction still computed
        self.assertEqual(d_tech.business_peak_reduction, 30.0)

        # Business baseline incomplete (max=50 + excluded incomplete score), mitigated=10 -> 0.0 (not 40.0!)
        comp_bus = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id,
                tech_pu_max=50.0,
                bus_pu_max=50.0,
                bus_pu_excluded=("m13-score:base-bus-inc",),
            ),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=10.0, bus_pu_max=10.0),
        )
        d_bus = summarize_mitigation_comparison(comp_bus)
        self.assertTrue(d_bus.baseline_has_incomplete_positive_risk)
        self.assertEqual(d_bus.technical_peak_reduction, 40.0)
        self.assertIsNone(d_bus.raw_business_delta)
        self.assertEqual(d_bus.business_peak_reduction, 0.0)

        # ACCEPTED baseline incompleteness also blocks artificial positive reduction
        comp_acc_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id, tech_acc_max=50.0, tech_acc_excluded=("m13-score:acc-inc",)
            ),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=10.0),
        )
        d_acc_inc = summarize_mitigation_comparison(comp_acc_inc)
        self.assertTrue(d_acc_inc.baseline_has_incomplete_positive_risk)
        self.assertEqual(d_acc_inc.technical_peak_reduction, 0.0)

    # ------------------------------------------------------------------
    # Audit C: Path-level business risk calculation
    # ------------------------------------------------------------------

    def test_audit_c_asset_level_transition_business_not_inferred_as_path_business(self) -> None:
        env = self._build_multi_path_env(include_business_impact=False)
        # Supply ONLY asset-level BusinessImpactInput (impact=1.0 -> transition business_score_max=100.0),
        # with ZERO path-level BusinessImpactInput (so path business_score_max is None).
        asset_impacts = tuple(
            BusinessImpactInput(
                record_id=_u(),
                assessment_id=self.asm_id,
                subject_kind="asset",
                subject_id=a.record_id,
                impact_min=1.0,
                impact_max=1.0,
                created_at=self.now,
                rationale_code="asset_critical",
            )
            for a in env["bundle"].assets
        )
        t_scores = [
            s
            for t in env["bundle"].transitions
            for s in score_transition(
                t, endpoint_role="target", assets=env["bundle"].assets, hosts=env["bundle"].hosts,
                services=(), findings=env["bundle"].findings, observations=env["bundle"].observations,
                evidence=env["bundle"].evidence, projection=env["projection"],
                business_impact=asset_impacts, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s
            for p in env["paths"]
            for s in score_attack_path(
                p, projection=env["projection"], transition_scores=t_scores,
                business_impact=asset_impacts, policy=self.policy, as_of=self.now,
            )
        ]
        # Verify M13 precondition: transition business max == 100.0, path business max == None
        self.assertTrue(any(s.business_score_max == 100.0 for s in t_scores))
        self.assertTrue(all(s.business_score_max is None for s in p_scores))

        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate Mid2",
            target_asset_ids=(env["assets"]["mid2"].record_id,),
        )
        recs = recommend_remediations(
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=t_scores,
            baseline_path_scores=p_scores,
            candidate_actions=(act,),
            business_impact=asset_impacts,
            policy=self.policy,
            as_of=self.now,
        )
        comp = recs[0].comparison
        # Global M13 summary holds 100.0 from asset-level transition scores:
        self.assertEqual(comp.baseline_summary.potential_unverified_maxima[1].maximum, 100.0)
        # Comparator must NOT extract 100.0 as path business risk or claim positive business reduction:
        deltas = summarize_mitigation_comparison(comp)
        self.assertIsNone(deltas.baseline_business_peak)
        self.assertEqual(deltas.business_peak_reduction, 0.0)
        self.assertEqual(recs[0].business_peak_reduction, 0.0)

    def test_audit_c_valid_path_scoped_business_reduction_521_417(self) -> None:
        # 3-hop path: Entry -> Mid1 -> Mid2 -> Target, all low severity/criticality (0.25 * 0.25 = 0.0625),
        # L = 1 / (1 + 0.10 * 2) = 1/1.2 -> tech = 6.25/1.2 = 5.20..5.21; impact = 0.80 -> bus = 4.16..4.17.
        asm = Assessment(
            record_id=self.asm_id, name="Path Scoped 5.21/4.17",
            authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now,
        )
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_m1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M1", criticality="low")
        a_m2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M2", criticality="low")
        a_t = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T", criticality="low", tags=("protected_target",))
        all_assets = (a_e, a_m1, a_m2, a_t)
        hosts = tuple(Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, hostname=f"{a.display_name}.local", platform_family="linux") for a in all_assets)
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="f" * 64, content_ref="file://c.xml")

        obs_list = []
        f_map = {}
        for idx, a in enumerate((a_m1, a_m2, a_t), start=1):
            obs = Observation(
                observation_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, observation_type="port_state",
                observed_value=FrozenDict({"port": 7000 + idx, "protocol": "tcp", "state": "open"}),
                provenance_source="nmap", collected_at=self.now,
                authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH,
                evidence_ids=(ev.evidence_id,),
            )
            f = Finding(
                finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a.record_id,), title=f"LowF{idx}",
                explanation="Low", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH,
                verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
                supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,),
                severity="low", finding_type="vulnerability",
            )
            obs_list.append(obs)
            f_map[a.record_id] = f

        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        transitions = tuple(
            AttackTransition(
                transition_id=_u(), assessment_id=self.asm_id, source_asset_id=u.record_id, target_asset_id=v.record_id,
                label=f"{u.display_name}->{v.display_name}", condition=cond, evidence_type=EvidenceType.OBSERVED,
                evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
                confidence=ConfidenceLevel.HIGH, finding_ids=(f_map[v.record_id].finding_id,), evidence_ids=(ev.evidence_id,),
            )
            for u, v in [(a_e, a_m1), (a_m1, a_m2), (a_m2, a_t)]
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(), observations=tuple(obs_list),
            evidence=(ev,), findings=tuple(f_map.values()), transitions=transitions,
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(),
            observations=tuple(obs_list), evidence=(ev,), findings=tuple(f_map.values()), transitions=transitions,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        path_impact = (
            BusinessImpactInput(
                record_id=_u(), assessment_id=self.asm_id, subject_kind="path", subject_id=paths[0].path_id,
                impact_min=0.80, impact_max=0.80, created_at=self.now, rationale_code="scoped_impact",
            ),
        )
        t_scores = [
            s for t in transitions for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(),
                findings=tuple(f_map.values()), observations=tuple(obs_list), evidence=(ev,),
                projection=proj, business_impact=path_impact, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = score_attack_path(
            paths[0], projection=proj, transition_scores=t_scores,
            business_impact=path_impact, policy=self.policy, as_of=self.now,
        )
        self.assertAlmostEqual(p_scores[0].technical_score_min, 5.20, places=2)
        self.assertAlmostEqual(p_scores[0].technical_score_max, 5.21, places=2)
        self.assertAlmostEqual(p_scores[0].business_score_min, 4.16, places=2)
        self.assertAlmostEqual(p_scores[0].business_score_max, 4.17, places=2)

        iso_m1 = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET,
            label="Eliminate via M1", target_asset_ids=(a_m1.record_id,),
        )
        recs = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=paths,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            candidate_actions=(iso_m1,), business_impact=path_impact, policy=self.policy, as_of=self.now,
        )
        comp = recs[0].comparison
        self.assertTrue(comp.baseline_enumeration_complete)
        self.assertTrue(comp.mitigated_enumeration_complete)
        self.assertEqual(comp.eliminated_path_ids, (paths[0].path_id,))
        self.assertAlmostEqual(recs[0].business_peak_reduction, p_scores[0].business_score_max, places=2)
        self.assertAlmostEqual(recs[0].business_peak_reduction, 4.17, places=2)

        # Also verify full transition+path reduction when patching shared finding across all hops
        patch_all = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.PATCH_FINDING,
            label="Patch shared vuln", target_finding_ids=(f_map[a_t.record_id].finding_id,),
        )
        # Re-build transitions using shared finding so one PATCH_FINDING blocks all hops
        transitions_shared = tuple(
            AttackTransition(
                transition_id=t.transition_id, assessment_id=t.assessment_id,
                source_asset_id=t.source_asset_id, target_asset_id=t.target_asset_id,
                label=t.label, condition=t.condition, evidence_type=t.evidence_type,
                evaluation_status=t.evaluation_status, verification_status=t.verification_status,
                confidence=t.confidence, finding_ids=(f_map[a_t.record_id].finding_id,), evidence_ids=t.evidence_ids,
            )
            for t in transitions
        )
        bundle_s = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(), observations=tuple(obs_list),
            evidence=(ev,), findings=tuple(f_map.values()), transitions=transitions_shared,
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj_s = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(),
            observations=tuple(obs_list), evidence=(ev,), findings=tuple(f_map.values()), transitions=transitions_shared,
        )
        paths_s = PathTracer.trace_paths(proj_s, assessment_id=self.asm_id)
        impact_s = (
            BusinessImpactInput(
                record_id=_u(), assessment_id=self.asm_id, subject_kind="path", subject_id=paths_s[0].path_id,
                impact_min=0.80, impact_max=0.80, created_at=self.now, rationale_code="scoped_impact",
            ),
        )
        t_scores_s = [
            s for t in transitions_shared for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(),
                findings=tuple(f_map.values()), observations=tuple(obs_list), evidence=(ev,),
                projection=proj_s, business_impact=impact_s, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores_s = score_attack_path(
            paths_s[0], projection=proj_s, transition_scores=t_scores_s,
            business_impact=impact_s, policy=self.policy, as_of=self.now,
        )
        recs_s = recommend_remediations(
            bundle=bundle_s, projection=proj_s, baseline_paths=paths_s,
            baseline_transition_scores=t_scores_s, baseline_path_scores=p_scores_s,
            candidate_actions=(patch_all,), business_impact=impact_s, policy=self.policy, as_of=self.now,
        )
        self.assertAlmostEqual(recs_s[0].business_peak_reduction, 4.17, places=2)
        self.assertGreater(recs_s[0].technical_peak_reduction, 0.0)

    # ------------------------------------------------------------------
    # Audit D: Scenario paths, dual-endpoint firewall candidates, no CONDITION_OVERRIDE
    # ------------------------------------------------------------------

    def test_audit_d_scenario_paths_eligible_for_candidate_generation(self) -> None:
        asm = Assessment(
            record_id=self.asm_id, name="Scenario Candidates",
            authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now,
        )
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_m = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="M", criticality="medium")
        a_t = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T", criticality="high", tags=("protected_target",))
        a_rej = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="RejT", criticality="high", tags=("protected_target",))
        all_assets = (a_e, a_m, a_t, a_rej)
        hosts = tuple(Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, hostname=f"{a.display_name}.local", platform_family="linux") for a in all_assets)
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="manual", collected_at=self.now, digest="1" * 64, content_ref="file://m.json")
        obs = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_t.record_id, observation_type="port_state",
            observed_value=FrozenDict({"port": 22, "protocol": "tcp", "state": "open"}),
            provenance_source="manual", collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.MEDIUM,
            evidence_ids=(ev.evidence_id,),
        )
        f_scen = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_t.record_id,), title="Modeled Cred Pivot",
            explanation="Modeled lateral movement", evidence_type=EvidenceType.MODELED, confidence=ConfidenceLevel.MEDIUM,
            verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
            supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="high", finding_type="vulnerability",
        )
        f_rej = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_rej.record_id,), title="Rejected Vuln",
            explanation="False positive", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.LOW,
            verification_status=VerificationStatus.REJECTED, created_at=self.now,
            supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="high", finding_type="vulnerability",
        )
        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        t1 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_m.record_id,
            label="E->M", condition=cond, evidence_type=EvidenceType.MODELED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.MEDIUM, finding_ids=(f_scen.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t2 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_m.record_id, target_asset_id=a_t.record_id,
            label="M->T", condition=cond, evidence_type=EvidenceType.MODELED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.MEDIUM, finding_ids=(f_scen.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_rej = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_rej.record_id,
            label="E->Rej", condition=cond, evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.REJECTED,
            confidence=ConfidenceLevel.LOW, finding_ids=(f_rej.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(), observations=(obs,),
            evidence=(ev,), findings=(f_scen, f_rej), transitions=(t1, t2, t_rej),
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(),
            observations=(obs,), evidence=(ev,), findings=(f_scen, f_rej), transitions=(t1, t2, t_rej),
            include_rejected=True,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        t_scores = [
            s for t in (t1, t2, t_rej) for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(),
                findings=(f_scen, f_rej), observations=(obs,), evidence=(ev,),
                projection=proj, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s for p in paths for s in score_attack_path(
                p, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now,
            )
        ]
        # Verify one SCENARIO path and one REJECTED path
        views = {s.score_view for s in p_scores}
        self.assertEqual(views, {RiskView.SCENARIO, RiskView.REJECTED})

        cands = generate_candidate_mitigations(bundle, paths, p_scores, projection=proj)
        # SCENARIO path yields valid candidates (PATCH_FINDING for f_scen, FIREWALL_BLOCK, ISOLATE_ASSET for a_m),
        # while REJECTED finding f_rej is NOT generated.
        self.assertTrue(any(a.target_finding_ids == (f_scen.finding_id,) for a in cands))
        self.assertFalse(any(a.target_finding_ids == (f_rej.finding_id,) for a in cands))
        self.assertTrue(any(a.target_asset_ids == (a_m.record_id,) for a in cands))

        recs = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=paths,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            policy=self.policy, as_of=self.now,
        )
        self.assertTrue(len(recs) >= 1)
        self.assertTrue(all(r.business_peak_reduction == 0.0 for r in recs))
        self.assertTrue(any(r.paths_eliminated_or_blocked == 1 for r in recs))

    def test_audit_d_firewall_candidate_source_service_target_host_no_host_wide_impact(self) -> None:
        asm = Assessment(
            record_id=self.asm_id, name="Source Service -> Target Host",
            authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now,
        )
        a_e1 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E1", criticality="low", tags=("entry_point",))
        a_e2 = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E2", criticality="low", tags=("entry_point",))
        a_svc = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="service", display_name="EgressProxy", criticality="medium")
        a_tgt = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="TargetHost", criticality="critical", tags=("protected_target",))

        h_e1 = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_e1.record_id, hostname="e1.local", platform_family="linux")
        h_e2 = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_e2.record_id, hostname="e2.local", platform_family="linux")
        h_tgt = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_tgt.record_id, hostname="tgt.local", platform_family="linux")
        svc = Service(
            record_id=_u(), assessment_id=self.asm_id, asset_id=a_svc.record_id,
            host_id=h_e1.record_id, service_name="proxy", protocol="tcp", port_number=3128,
        )
        all_assets = (a_e1, a_e2, a_svc, a_tgt)
        hosts = (h_e1, h_e2, h_tgt)
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="2" * 64, content_ref="file://s.xml")
        obs_svc = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_svc.record_id, observation_type="port_state",
            observed_value=FrozenDict({"port": 3128, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap", collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH,
            evidence_ids=(ev.evidence_id,),
        )
        obs_tgt = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_tgt.record_id, observation_type="port_state",
            observed_value=FrozenDict({"port": 443, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap", collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH,
            evidence_ids=(ev.evidence_id,),
        )
        f1 = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_svc.record_id,), title="ProxyPivot",
            explanation="Proxy pivot", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
            supporting_observation_ids=(obs_svc.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="high", finding_type="vulnerability",
        )
        f2 = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_tgt.record_id,), title="DirectExposure",
            explanation="Direct exposure", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
            supporting_observation_ids=(obs_tgt.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="high", finding_type="vulnerability",
        )
        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        # t_svc_to_host: source is Service asset, target is Host asset!
        t_svc_to_host = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_svc.record_id, target_asset_id=a_tgt.record_id,
            label="Proxy->Target", condition=cond, evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, finding_ids=(f1.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_unrelated = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e2.record_id, target_asset_id=a_tgt.record_id,
            label="Direct->Target", condition="network_reachable and not firewall_blocked",
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f2.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        # Only trace from a_e1 first to generate candidate solely from t_svc_to_host
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,), observations=(obs_svc, obs_tgt),
            evidence=(ev,), findings=(f1, f2), transitions=(t_svc_to_host, t_unrelated),
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,),
            observations=(obs_svc, obs_tgt), evidence=(ev,), findings=(f1, f2), transitions=(t_svc_to_host, t_unrelated),
        )
        paths_all = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        path_svc = [p for p in paths_all if p.node_ids[0] == a_e1.record_id][0]
        path_unrel = [p for p in paths_all if p.node_ids[0] == a_e2.record_id][0]

        t_scores = [
            s for t in (t_svc_to_host, t_unrelated) for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(svc,),
                findings=(f1, f2), observations=(obs_svc, obs_tgt), evidence=(ev,),
                projection=proj, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s for p in paths_all for s in score_attack_path(
                p, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now,
            )
        ]

        # Generate candidates solely from path_svc (which has t_svc_to_host: Service -> Host)
        cands = generate_candidate_mitigations(
            bundle, (path_svc,), p_scores, projection=proj
        )
        fw_cands = [a for a in cands if a.action_type == MitigationActionType.FIREWALL_BLOCK]
        self.assertEqual(len(fw_cands), 1)
        self.assertEqual(fw_cands[0].target_service_ids, (svc.record_id,))
        self.assertEqual(fw_cands[0].target_asset_ids, ())

        # Simulating this service-specific FIREWALL_BLOCK must block path_svc ONLY and leave path_unrel UNCHANGED!
        comp = simulate_domain_mitigation(
            DomainMitigationScenario(
                assessment_id=self.asm_id, name="Service FW Check", actions=(fw_cands[0],), created_at=self.now
            ),
            bundle=bundle, projection=proj, baseline_paths=paths_all,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            policy=self.policy, as_of=self.now,
        )
        by_pid = {o.path_id: o for o in comp.baseline_path_outcomes}
        self.assertEqual(by_pid[path_svc.path_id].status, PathMitigationStatus.BLOCKED)
        self.assertEqual(by_pid[path_unrel.path_id].status, PathMitigationStatus.UNCHANGED)
        self.assertEqual(comp.target_outcomes[0].mitigated_status, TargetReachabilityStatus.STILL_REACHABLE)

    def test_audit_d_condition_override_not_autogenerated_and_alternative_dedup(self) -> None:
        asm = Assessment(
            record_id=self.asm_id, name="Alt & No Auto Override",
            authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now,
        )
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_t = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T", criticality="high", tags=("protected_target",))
        hosts = tuple(Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a.record_id, hostname=f"{a.display_name}.local", platform_family="linux") for a in (a_e, a_t))
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="3" * 64, content_ref="file://alt.xml")
        obs = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_t.record_id, observation_type="port_state",
            observed_value=FrozenDict({"port": 22, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap", collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH,
            evidence_ids=(ev.evidence_id,),
        )
        f_rep = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_t.record_id,), title="F-Rep",
            explanation="Rep", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
            supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="high", finding_type="vulnerability",
        )
        f_alt = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_t.record_id,), title="F-Alt",
            explanation="Alt", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
            supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="medium", finding_type="vulnerability",
        )
        t_rep = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_t.record_id,
            label="A-Rep", condition="custom_guard and network_reachable and not firewall_blocked",
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f_rep.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_alt = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_t.record_id,
            label="B-Alt", condition="network_reachable and not firewall_blocked",
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f_alt.finding_id, f_rep.finding_id), evidence_ids=(ev.evidence_id,),
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=(a_e, a_t), hosts=hosts, services=(), observations=(obs,),
            evidence=(ev,), findings=(f_rep, f_alt), transitions=(t_rep, t_alt),
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=(a_e, a_t), hosts=hosts, services=(),
            observations=(obs,), evidence=(ev,), findings=(f_rep, f_alt), transitions=(t_rep, t_alt),
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        t_scores = [
            s for t in (t_rep, t_alt) for s in score_transition(
                t, endpoint_role="target", assets=(a_e, a_t), hosts=hosts, services=(),
                findings=(f_rep, f_alt), observations=(obs,), evidence=(ev,),
                projection=proj, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = score_attack_path(paths[0], projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)

        cands = generate_candidate_mitigations(bundle, paths, p_scores, projection=proj)
        # 1. CONDITION_OVERRIDE must NEVER be auto-generated
        self.assertFalse(any(a.action_type == MitigationActionType.CONDITION_OVERRIDE for a in cands))
        # 2. Alternative transition finding (f_alt) IS included and shared f_rep / firewall target is deduplicated
        patch_fids = [a.target_finding_ids[0] for a in cands if a.action_type == MitigationActionType.PATCH_FINDING]
        self.assertEqual(set(patch_fids), {f_rep.finding_id, f_alt.finding_id})
        self.assertEqual(len(patch_fids), 2)
        self.assertEqual(len({a.action_id for a in cands}), len(cands))

        # Explicit CONDITION_OVERRIDE remains supported via candidate_actions
        explicit_ov = MitigationAction(
            assessment_id=self.asm_id, action_type=MitigationActionType.CONDITION_OVERRIDE,
            label="Disable custom_guard", target_transition_ids=(t_rep.transition_id,),
            condition_overrides={"custom_guard": False},
        )
        recs = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=paths,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            candidate_actions=(explicit_ov,), policy=self.policy, as_of=self.now,
        )
        self.assertEqual(recs[0].action, explicit_ov)

    # ------------------------------------------------------------------
    # Audit E: Isolated ranking tie-breakers (Level 4 & Level 5)
    # ------------------------------------------------------------------

    def test_ranking_tie_break_level4_action_type_ascending_isolated(self) -> None:
        # All candidates tie on technical reduction, business reduction, and paths_eliminated_or_blocked;
        # differ ONLY in action_type: DISABLE_SERVICE < FIREWALL_BLOCK < ISOLATE_ASSET < PATCH_FINDING.
        asm = Assessment(
            record_id=self.asm_id, name="L4 Isolated",
            authorization_scope=("10.0.0.0/24",), operator="t", created_at=self.now,
        )
        a_e = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="E", criticality="low", tags=("entry_point",))
        a_svc = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="service", display_name="Svc", criticality="high")
        a_t = Asset(record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="T", criticality="high", tags=("protected_target",))
        h_e = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_e.record_id, hostname="e.local", platform_family="linux")
        h_t = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_t.record_id, hostname="t.local", platform_family="linux")
        svc = Service(
            record_id=_u(), assessment_id=self.asm_id, asset_id=a_svc.record_id,
            host_id=h_t.record_id, service_name="db", protocol="tcp", port_number=5432,
        )
        all_assets = (a_e, a_svc, a_t)
        hosts = (h_e, h_t)
        ev = Evidence(evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now, digest="4" * 64, content_ref="file://l4.xml")
        obs = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_svc.record_id, observation_type="port_state",
            observed_value=FrozenDict({"port": 5432, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap", collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED, confidence=ConfidenceLevel.HIGH,
            evidence_ids=(ev.evidence_id,),
        )
        f = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_svc.record_id,), title="DBVuln",
            explanation="DBVuln", evidence_type=EvidenceType.OBSERVED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED, created_at=self.now,
            supporting_observation_ids=(obs.observation_id,), evidence_ids=(ev.evidence_id,),
            severity="high", finding_type="vulnerability",
        )
        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        t = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_e.record_id, target_asset_id=a_svc.record_id,
            label="E->Svc", condition=cond, evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification_status=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, finding_ids=(f.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,), observations=(obs,),
            evidence=(ev,), findings=(f,), transitions=(t,),
            serialization_schema_version="1.0", input_schema_version="1.0", domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,),
            observations=(obs,), evidence=(ev,), findings=(f,), transitions=(t,),
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        impacts = (
            BusinessImpactInput(
                record_id=_u(), assessment_id=self.asm_id, subject_kind="path", subject_id=paths[0].path_id,
                impact_min=0.5, impact_max=0.5, created_at=self.now, rationale_code="db",
            ),
        )
        t_scores = score_transition(
            t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(svc,),
            findings=(f,), observations=(obs,), evidence=(ev,),
            projection=proj, business_impact=impacts, policy=self.policy, as_of=self.now,
        )
        p_scores = score_attack_path(
            paths[0], projection=proj, transition_scores=t_scores,
            business_impact=impacts, policy=self.policy, as_of=self.now,
        )

        act_dis = MitigationAction(assessment_id=self.asm_id, action_type=MitigationActionType.DISABLE_SERVICE, label="Disable", target_service_ids=(svc.record_id,))
        act_fw = MitigationAction(assessment_id=self.asm_id, action_type=MitigationActionType.FIREWALL_BLOCK, label="FW", target_service_ids=(svc.record_id,))
        act_iso = MitigationAction(assessment_id=self.asm_id, action_type=MitigationActionType.ISOLATE_ASSET, label="Isolate Svc", target_asset_ids=(a_svc.record_id,))
        act_patch = MitigationAction(assessment_id=self.asm_id, action_type=MitigationActionType.PATCH_FINDING, label="Patch", target_finding_ids=(f.finding_id,))

        recs = recommend_remediations(
            bundle=bundle, projection=proj, baseline_paths=paths,
            baseline_transition_scores=t_scores, baseline_path_scores=p_scores,
            candidate_actions=(act_patch, act_iso, act_fw, act_dis),
            business_impact=impacts, policy=self.policy, as_of=self.now,
        )
        self.assertEqual([r.action for r in recs], [act_dis, act_fw, act_iso, act_patch])
        self.assertEqual(len({r.technical_peak_reduction for r in recs}), 1)
        self.assertEqual(len({r.business_peak_reduction for r in recs}), 1)
        self.assertEqual(len({r.paths_eliminated_or_blocked for r in recs}), 1)

    def test_ranking_tie_break_level5_action_id_ascending_isolated(self) -> None:
        env = self._build_multi_path_env()
        f_m2 = env["findings"][1]
        a1 = MitigationAction(
            action_id="m14-action:zeta",
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch Z",
            target_finding_ids=(f_m2.finding_id,),
        )
        a2 = MitigationAction(
            action_id="m14-action:alpha",
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch A",
            target_finding_ids=(f_m2.finding_id,),
        )
        a3 = MitigationAction(
            action_id="m14-action:mid",
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch M",
            target_finding_ids=(f_m2.finding_id,),
        )
        recs = recommend_remediations(
            bundle=env["bundle"], projection=env["projection"], baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"], baseline_path_scores=env["p_scores"],
            candidate_actions=(a1, a2, a3),
            business_impact=env["impacts"], policy=self.policy, as_of=self.now,
        )
        self.assertEqual([r.action.action_id for r in recs], ["m14-action:alpha", "m14-action:mid", "m14-action:zeta"])
        self.assertEqual(len({r.technical_peak_reduction for r in recs}), 1)
        self.assertEqual(len({r.business_peak_reduction for r in recs}), 1)
        self.assertEqual(len({r.paths_eliminated_or_blocked for r in recs}), 1)

    # ------------------------------------------------------------------
    # Final Comparator Corrections 1 & 2 Regression Tests
    # ------------------------------------------------------------------

    def _make_path_outcome(
        self,
        *,
        path_id: str | None = None,
        status: PathMitigationStatus,
        base_view: RiskView | None = None,
        base_tech: float | None = None,
        base_bus: float | None = None,
        mit_view: RiskView | None = None,
        mit_tech: float | None = None,
        mit_bus: float | None = None,
    ) -> PathMitigationOutcome:
        pid = path_id or _u()

        def _make_group(view: RiskView, tech: float | None, bus: float | None) -> LogicalPathRiskGroup:
            score = RiskScore(
                score_id=f"m13-score:{uuid.uuid4().hex}",
                assessment_id=self.asm_id,
                subject_type="path",
                subject_id=pid,
                technical_score_min=tech,
                technical_score_max=tech,
                technical_score_status=RiskScoreStatus.COMPLETE if tech is not None else RiskScoreStatus.UNAVAILABLE,
                business_score_min=bus,
                business_score_max=bus,
                business_score_status=RiskScoreStatus.COMPLETE if bus is not None else RiskScoreStatus.UNAVAILABLE,
                score_view=view,
                accepted_eligible=(view == RiskView.ACCEPTED and tech is not None),
                contribution_views=(view,),
            )
            has_pos = (
                (view == RiskView.ACCEPTED and score.accepted_eligible and tech is not None and tech > 0.0)
                or (view == RiskView.POTENTIAL_UNVERIFIED and tech is not None and tech > 0.0)
            )
            return LogicalPathRiskGroup(
                assessment_id=self.asm_id,
                path_id=pid,
                dominant_view=view,
                dominant_score=score,
                all_scores=(score,),
                has_positive_numeric_risk=has_pos,
            )

        base_grp = _make_group(base_view, base_tech, base_bus) if base_view is not None else None
        mit_grp = _make_group(mit_view, mit_tech, mit_bus) if mit_view is not None else None
        return PathMitigationOutcome(
            assessment_id=self.asm_id,
            path_id=pid,
            status=status,
            baseline_group=base_grp,
            mitigated_group=mit_grp,
        )

    def test_correction1_coexisting_views_60_80_to_30_40_and_partial_incompleteness(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Dual View", actions=(action,), created_at=self.now
        )

        # 1. Coexisting ACCEPTED (60 -> 30) and POTENTIAL_UNVERIFIED (80 -> 40)
        comp_coexist = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id,
                tech_acc_max=60.0,
                tech_pu_max=80.0,
                bus_acc_max=50.0,
                bus_pu_max=70.0,
            ),
            mitigated_summary=_make_summary(
                self.asm_id,
                tech_acc_max=30.0,
                tech_pu_max=40.0,
                bus_acc_max=20.0,
                bus_pu_max=25.0,
            ),
        )
        d_co = summarize_mitigation_comparison(comp_coexist)
        self.assertTrue(d_co.technical_views_compatible)
        self.assertTrue(d_co.business_views_compatible)
        self.assertIsNone(d_co.baseline_technical_peak)
        self.assertIsNone(d_co.mitigated_technical_peak)
        self.assertIsNone(d_co.compared_technical_view)
        self.assertEqual(d_co.accepted_technical_baseline, 60.0)
        self.assertEqual(d_co.accepted_technical_mitigated, 30.0)
        self.assertEqual(d_co.accepted_technical_reduction, 30.0)
        self.assertEqual(d_co.accepted_technical_delta, 30.0)
        self.assertEqual(d_co.potential_unverified_technical_baseline, 80.0)
        self.assertEqual(d_co.potential_unverified_technical_mitigated, 40.0)
        self.assertEqual(d_co.potential_unverified_technical_reduction, 40.0)
        self.assertEqual(d_co.potential_unverified_technical_delta, 40.0)
        self.assertEqual(d_co.technical_peak_reduction, 40.0)
        self.assertEqual(d_co.accepted_business_reduction, 30.0)
        self.assertEqual(d_co.potential_unverified_business_reduction, 45.0)
        self.assertEqual(d_co.business_peak_reduction, 45.0)
        self.assertFalse(d_co.technical_incomplete)
        self.assertFalse(d_co.business_incomplete)

        # 2. Single-view ACCEPTED only
        comp_acc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=30.0),
        )
        d_acc = summarize_mitigation_comparison(comp_acc)
        self.assertEqual(d_acc.compared_technical_view, RiskView.ACCEPTED)
        self.assertEqual(d_acc.accepted_technical_reduction, 30.0)
        self.assertIsNone(d_acc.potential_unverified_technical_delta)
        self.assertEqual(d_acc.potential_unverified_technical_reduction, 0.0)
        self.assertEqual(d_acc.technical_peak_reduction, 30.0)

        # 3. Single-view POTENTIAL_UNVERIFIED only
        comp_pu = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=80.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=40.0),
        )
        d_pu = summarize_mitigation_comparison(comp_pu)
        self.assertEqual(d_pu.compared_technical_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(d_pu.potential_unverified_technical_reduction, 40.0)
        self.assertIsNone(d_pu.accepted_technical_delta)
        self.assertEqual(d_pu.accepted_technical_reduction, 0.0)
        self.assertEqual(d_pu.technical_peak_reduction, 40.0)

        # 4. Cross-view only remains incompatible with conservative 0.0 reduction
        comp_cross = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=80.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=30.0),
        )
        d_cross = summarize_mitigation_comparison(comp_cross)
        self.assertFalse(d_cross.technical_views_compatible)
        self.assertEqual(d_cross.technical_peak_reduction, 0.0)

        # 5. One view incomplete while the other view remains complete
        comp_partial = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, tech_pu_max=80.0),
            mitigated_summary=_make_summary(
                self.asm_id,
                tech_acc_max=30.0,
                tech_pu_max=20.0,
                tech_pu_excluded=("m13-score:pu-inc",),
            ),
        )
        d_part = summarize_mitigation_comparison(comp_partial)
        self.assertTrue(d_part.technical_views_compatible)
        self.assertTrue(d_part.technical_incomplete)
        self.assertTrue(d_part.mitigated_has_incomplete_positive_risk)
        self.assertEqual(d_part.accepted_technical_reduction, 30.0)
        self.assertEqual(d_part.potential_unverified_technical_reduction, 0.0)
        self.assertEqual(d_part.technical_peak_reduction, 30.0)

    def test_correction2_absent_mitigated_maxima_gating(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch",
            target_finding_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Correction 2 Gating", actions=(action,), created_at=self.now
        )

        # Case 1: Complete elimination established (ELIMINATED & BLOCKED path outcomes + complete enumeration)
        elim_pu = self._make_path_outcome(
            status=PathMitigationStatus.ELIMINATED,
            base_view=RiskView.POTENTIAL_UNVERIFIED,
            base_tech=65.0,
            base_bus=55.0,
        )
        blocked_acc = self._make_path_outcome(
            status=PathMitigationStatus.BLOCKED,
            base_view=RiskView.ACCEPTED,
            base_tech=75.0,
            base_bus=45.0,
            mit_view=RiskView.BLOCKED,
            mit_tech=None,
            mit_bus=None,
        )
        comp_complete_elim = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id,
                tech_acc_max=75.0,
                bus_acc_max=45.0,
                tech_pu_max=65.0,
                bus_pu_max=55.0,
            ),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(blocked_acc, elim_pu),
            eliminated_path_ids=(elim_pu.path_id,),
            blocked_path_ids=(blocked_acc.path_id,),
            mitigated_enumeration_complete=True,
        )
        d1 = summarize_mitigation_comparison(comp_complete_elim)
        self.assertFalse(d1.technical_incomplete)
        self.assertFalse(d1.business_incomplete)
        self.assertEqual(d1.accepted_technical_reduction, 75.0)
        self.assertEqual(d1.potential_unverified_technical_reduction, 65.0)
        self.assertEqual(d1.technical_peak_reduction, 75.0)
        self.assertEqual(d1.accepted_business_reduction, 45.0)
        self.assertEqual(d1.potential_unverified_business_reduction, 55.0)
        self.assertEqual(d1.business_peak_reduction, 55.0)

        # Case 2: Incomplete mitigated enumeration -> 0.0 reduction and marked incomplete
        comp_enum_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(elim_pu,),
            eliminated_path_ids=(elim_pu.path_id,),
            mitigated_enumeration_complete=False,
        )
        d2 = summarize_mitigation_comparison(comp_enum_inc)
        self.assertTrue(d2.technical_incomplete)
        self.assertTrue(d2.business_incomplete)
        self.assertEqual(d2.technical_peak_reduction, 0.0)
        self.assertEqual(d2.business_peak_reduction, 0.0)
        self.assertIsNone(d2.raw_technical_delta)
        self.assertIsNone(d2.raw_business_delta)

        # Case 3: Absent mitigated max without path-level elimination evidence (asset-only or empty path outcomes)
        comp_no_path_evidence = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(),
            mitigated_enumeration_complete=True,
        )
        d3 = summarize_mitigation_comparison(comp_no_path_evidence)
        self.assertTrue(d3.technical_incomplete)
        self.assertTrue(d3.business_incomplete)
        self.assertEqual(d3.technical_peak_reduction, 0.0)
        self.assertEqual(d3.business_peak_reduction, 0.0)

        # Case 4: Unavailable mitigated score despite complete enumeration (surviving path became POTENTIAL_INCOMPLETE)
        surviving_unavail = self._make_path_outcome(
            status=PathMitigationStatus.REDUCED_RISK,
            base_view=RiskView.POTENTIAL_UNVERIFIED,
            base_tech=65.0,
            base_bus=55.0,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=None,
            mit_bus=None,
        )
        comp_unavail_mit = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(surviving_unavail,),
            mitigated_enumeration_complete=True,
        )
        d4 = summarize_mitigation_comparison(comp_unavail_mit)
        self.assertTrue(d4.technical_incomplete)
        self.assertTrue(d4.business_incomplete)
        self.assertEqual(d4.technical_peak_reduction, 0.0)
        self.assertEqual(d4.business_peak_reduction, 0.0)

        # Case 5: Excluded mitigated score IDs -> 0.0 reduction and marked incomplete
        comp_mit_excl = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(
                self.asm_id,
                tech_pu_excluded=("m13-score:mit-tech-inc",),
                bus_pu_excluded=("m13-score:mit-bus-inc",),
            ),
            baseline_path_outcomes=(elim_pu,),
            eliminated_path_ids=(elim_pu.path_id,),
            mitigated_enumeration_complete=True,
        )
        d5 = summarize_mitigation_comparison(comp_mit_excl)
        self.assertTrue(d5.technical_incomplete)
        self.assertTrue(d5.business_incomplete)
        self.assertTrue(d5.mitigated_has_incomplete_positive_risk)
        self.assertEqual(d5.technical_peak_reduction, 0.0)
        self.assertEqual(d5.business_peak_reduction, 0.0)

        # Case 6: Technical incomplete while business remains complete
        surviving_bus_only = self._make_path_outcome(
            status=PathMitigationStatus.REDUCED_RISK,
            base_view=RiskView.POTENTIAL_UNVERIFIED,
            base_tech=65.0,
            base_bus=55.0,
            mit_view=RiskView.POTENTIAL_UNVERIFIED,
            mit_tech=None,
            mit_bus=20.0,
        )
        comp_tech_inc_bus_ok = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id, bus_pu_max=20.0),
            baseline_path_outcomes=(surviving_bus_only,),
            mitigated_enumeration_complete=True,
        )
        d6 = summarize_mitigation_comparison(comp_tech_inc_bus_ok)
        self.assertTrue(d6.technical_incomplete)
        self.assertFalse(d6.business_incomplete)
        self.assertEqual(d6.technical_peak_reduction, 0.0)
        self.assertEqual(d6.business_peak_reduction, 35.0)

        # Case 7: Business incomplete while technical remains complete
        surviving_tech_only = self._make_path_outcome(
            status=PathMitigationStatus.REDUCED_RISK,
            base_view=RiskView.POTENTIAL_UNVERIFIED,
            base_tech=65.0,
            base_bus=55.0,
            mit_view=RiskView.POTENTIAL_UNVERIFIED,
            mit_tech=25.0,
            mit_bus=None,
        )
        comp_bus_inc_tech_ok = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=25.0),
            baseline_path_outcomes=(surviving_tech_only,),
            mitigated_enumeration_complete=True,
        )
        d7 = summarize_mitigation_comparison(comp_bus_inc_tech_ok)
        self.assertFalse(d7.technical_incomplete)
        self.assertTrue(d7.business_incomplete)
        self.assertEqual(d7.technical_peak_reduction, 40.0)
        self.assertEqual(d7.business_peak_reduction, 0.0)

        # Case 8: Newly discovered paths present alongside eliminated baseline paths
        # 8a: Newly discovered path with POTENTIAL_INCOMPLETE blocks absent-mitigated elimination credit
        new_incomplete = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=None,
            mit_bus=None,
        )
        comp_new_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(elim_pu,),
            newly_discovered_path_outcomes=(new_incomplete,),
            eliminated_path_ids=(elim_pu.path_id,),
            mitigated_enumeration_complete=True,
        )
        d8a = summarize_mitigation_comparison(comp_new_inc)
        self.assertTrue(d8a.technical_incomplete)
        self.assertTrue(d8a.business_incomplete)
        self.assertEqual(d8a.technical_peak_reduction, 0.0)
        self.assertEqual(d8a.business_peak_reduction, 0.0)

        # 8b: Newly discovered path in POTENTIAL_UNVERIFIED has numeric tech=25.0 but missing bus=None -> bus incomplete
        new_missing_bus = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.POTENTIAL_UNVERIFIED,
            mit_tech=25.0,
            mit_bus=None,
        )
        comp_new_no_bus = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=65.0, bus_pu_max=55.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=25.0),
            baseline_path_outcomes=(elim_pu,),
            newly_discovered_path_outcomes=(new_missing_bus,),
            eliminated_path_ids=(elim_pu.path_id,),
            mitigated_enumeration_complete=True,
        )
        d8b = summarize_mitigation_comparison(comp_new_no_bus)
        self.assertFalse(d8b.technical_incomplete)
        self.assertTrue(d8b.business_incomplete)
        self.assertEqual(d8b.technical_peak_reduction, 40.0)
        self.assertEqual(d8b.business_peak_reduction, 0.0)

        # Case 9: Empty lifecycle view (never populated in baseline or mitigated) is NOT incomplete
        comp_empty_view = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id),
            mitigated_summary=_make_summary(self.asm_id),
            mitigated_enumeration_complete=True,
        )
        d9 = summarize_mitigation_comparison(comp_empty_view)
        self.assertFalse(d9.technical_incomplete)
        self.assertFalse(d9.business_incomplete)
        self.assertEqual(d9.technical_peak_reduction, 0.0)
        self.assertEqual(d9.business_peak_reduction, 0.0)

    # ------------------------------------------------------------------
    # Final Incompleteness-Flag Review (Issues A & B)
    # ------------------------------------------------------------------

    def test_issue_a_preexisting_incomplete_baseline_paths_preserve_valid_reductions(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Issue A", actions=(action,), created_at=self.now
        )
        unchanged_pi = self._make_path_outcome(
            status=PathMitigationStatus.UNCHANGED,
            base_view=RiskView.POTENTIAL_INCOMPLETE,
            base_tech=None,
            base_bus=None,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=None,
            mit_bus=None,
        )

        # 1. Baseline ACCEPTED path eliminated while unrelated POTENTIAL_INCOMPLETE baseline path unchanged
        acc_elim = self._make_path_outcome(
            status=PathMitigationStatus.ELIMINATED,
            base_view=RiskView.ACCEPTED,
            base_tech=60.0,
            base_bus=40.0,
        )
        comp_acc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, bus_acc_max=40.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(acc_elim, unchanged_pi),
            eliminated_path_ids=(acc_elim.path_id,),
            mitigated_enumeration_complete=True,
        )
        d_acc = summarize_mitigation_comparison(comp_acc)
        self.assertEqual(d_acc.accepted_technical_reduction, 60.0)
        self.assertEqual(d_acc.accepted_business_reduction, 40.0)
        self.assertEqual(d_acc.technical_peak_reduction, 60.0)
        self.assertEqual(d_acc.business_peak_reduction, 40.0)
        self.assertTrue(d_acc.technical_incomplete)
        self.assertTrue(d_acc.business_incomplete)

        # 2. Baseline POTENTIAL_UNVERIFIED path eliminated while unrelated POTENTIAL_INCOMPLETE baseline path unchanged
        pu_elim = self._make_path_outcome(
            status=PathMitigationStatus.ELIMINATED,
            base_view=RiskView.POTENTIAL_UNVERIFIED,
            base_tech=80.0,
            base_bus=50.0,
        )
        comp_pu = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=80.0, bus_pu_max=50.0),
            mitigated_summary=_make_summary(self.asm_id),
            baseline_path_outcomes=(pu_elim, unchanged_pi),
            eliminated_path_ids=(pu_elim.path_id,),
            mitigated_enumeration_complete=True,
        )
        d_pu = summarize_mitigation_comparison(comp_pu)
        self.assertEqual(d_pu.potential_unverified_technical_reduction, 80.0)
        self.assertEqual(d_pu.potential_unverified_business_reduction, 50.0)
        self.assertEqual(d_pu.technical_peak_reduction, 80.0)
        self.assertEqual(d_pu.business_peak_reduction, 50.0)
        self.assertTrue(d_pu.technical_incomplete)
        self.assertTrue(d_pu.business_incomplete)

    def test_issue_b_newly_discovered_incomplete_or_structural_paths_and_dimension_isolation(self) -> None:
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch",
            target_finding_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Issue B", actions=(action,), created_at=self.now
        )

        # 3. Numeric ACCEPTED reduction alongside newly discovered STRUCTURAL path
        acc_reduced = self._make_path_outcome(
            status=PathMitigationStatus.REDUCED_RISK,
            base_view=RiskView.ACCEPTED,
            base_tech=60.0,
            base_bus=40.0,
            mit_view=RiskView.ACCEPTED,
            mit_tech=30.0,
            mit_bus=20.0,
        )
        new_structural = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.STRUCTURAL,
            mit_tech=None,
            mit_bus=None,
        )
        comp_acc_struct = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, bus_acc_max=40.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=30.0, bus_acc_max=20.0),
            baseline_path_outcomes=(acc_reduced,),
            newly_discovered_path_outcomes=(new_structural,),
            mitigated_enumeration_complete=True,
        )
        d_acc_struct = summarize_mitigation_comparison(comp_acc_struct)
        self.assertEqual(d_acc_struct.accepted_technical_reduction, 30.0)
        self.assertEqual(d_acc_struct.accepted_business_reduction, 20.0)
        self.assertEqual(d_acc_struct.technical_peak_reduction, 30.0)
        self.assertEqual(d_acc_struct.business_peak_reduction, 20.0)
        self.assertTrue(d_acc_struct.technical_incomplete)
        self.assertTrue(d_acc_struct.business_incomplete)

        # 4. Numeric POTENTIAL_UNVERIFIED reduction alongside newly discovered POTENTIAL_INCOMPLETE path
        pu_reduced = self._make_path_outcome(
            status=PathMitigationStatus.REDUCED_RISK,
            base_view=RiskView.POTENTIAL_UNVERIFIED,
            base_tech=80.0,
            base_bus=50.0,
            mit_view=RiskView.POTENTIAL_UNVERIFIED,
            mit_tech=40.0,
            mit_bus=25.0,
        )
        new_pi = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=None,
            mit_bus=None,
        )
        comp_pu_pi = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_pu_max=80.0, bus_pu_max=50.0),
            mitigated_summary=_make_summary(self.asm_id, tech_pu_max=40.0, bus_pu_max=25.0),
            baseline_path_outcomes=(pu_reduced,),
            newly_discovered_path_outcomes=(new_pi,),
            mitigated_enumeration_complete=True,
        )
        d_pu_pi = summarize_mitigation_comparison(comp_pu_pi)
        self.assertEqual(d_pu_pi.potential_unverified_technical_reduction, 40.0)
        self.assertEqual(d_pu_pi.potential_unverified_business_reduction, 25.0)
        self.assertEqual(d_pu_pi.technical_peak_reduction, 40.0)
        self.assertEqual(d_pu_pi.business_peak_reduction, 25.0)
        self.assertTrue(d_pu_pi.technical_incomplete)
        self.assertTrue(d_pu_pi.business_incomplete)

        # 5a. Independent business incompleteness only (missing business score on newly discovered path)
        new_missing_bus_only = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=25.0,
            mit_bus=None,
        )
        comp_bus_only_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, bus_acc_max=40.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=30.0, bus_acc_max=20.0),
            baseline_path_outcomes=(acc_reduced,),
            newly_discovered_path_outcomes=(new_missing_bus_only,),
            mitigated_enumeration_complete=True,
        )
        d_bus_inc = summarize_mitigation_comparison(comp_bus_only_inc)
        self.assertEqual(d_bus_inc.accepted_technical_reduction, 30.0)
        self.assertEqual(d_bus_inc.accepted_business_reduction, 20.0)
        self.assertFalse(d_bus_inc.technical_incomplete)
        self.assertTrue(d_bus_inc.business_incomplete)

        # 5a-dual. Missing business score on newly discovered POTENTIAL_UNVERIFIED path under dual-view
        new_pu_missing_bus = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.POTENTIAL_UNVERIFIED,
            mit_tech=25.0,
            mit_bus=None,
        )
        comp_dual_bus_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id, tech_acc_max=60.0, tech_pu_max=80.0, bus_acc_max=40.0, bus_pu_max=50.0
            ),
            mitigated_summary=_make_summary(
                self.asm_id, tech_acc_max=30.0, tech_pu_max=40.0, bus_acc_max=20.0, bus_pu_max=25.0
            ),
            baseline_path_outcomes=(acc_reduced, pu_reduced),
            newly_discovered_path_outcomes=(new_pu_missing_bus,),
            mitigated_enumeration_complete=True,
        )
        d_dual_bus_inc = summarize_mitigation_comparison(comp_dual_bus_inc)
        self.assertEqual(d_dual_bus_inc.accepted_technical_reduction, 30.0)
        self.assertEqual(d_dual_bus_inc.potential_unverified_technical_reduction, 40.0)
        self.assertEqual(d_dual_bus_inc.accepted_business_reduction, 20.0)
        self.assertFalse(d_dual_bus_inc.technical_incomplete)
        self.assertTrue(d_dual_bus_inc.business_incomplete)

        # 5b. Independent technical incompleteness only (missing technical score on newly discovered path)
        new_missing_tech_only = self._make_path_outcome(
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=None,
            mit_bus=15.0,
        )
        comp_tech_only_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, tech_acc_max=60.0, bus_acc_max=40.0),
            mitigated_summary=_make_summary(self.asm_id, tech_acc_max=30.0, bus_acc_max=20.0),
            baseline_path_outcomes=(acc_reduced,),
            newly_discovered_path_outcomes=(new_missing_tech_only,),
            mitigated_enumeration_complete=True,
        )
        d_tech_inc = summarize_mitigation_comparison(comp_tech_only_inc)
        self.assertEqual(d_tech_inc.accepted_technical_reduction, 30.0)
        self.assertEqual(d_tech_inc.accepted_business_reduction, 20.0)
        self.assertTrue(d_tech_inc.technical_incomplete)
        self.assertFalse(d_tech_inc.business_incomplete)

        # 6. Dual-view per-view reductions preserved unchanged while unresolved baseline/new paths set overall flags
        unchanged_pi = self._make_path_outcome(
            status=PathMitigationStatus.UNCHANGED,
            base_view=RiskView.POTENTIAL_INCOMPLETE,
            base_tech=None,
            base_bus=None,
            mit_view=RiskView.POTENTIAL_INCOMPLETE,
            mit_tech=None,
            mit_bus=None,
        )
        comp_dual_with_unresolved = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(
                self.asm_id, tech_acc_max=60.0, tech_pu_max=80.0, bus_acc_max=40.0, bus_pu_max=50.0
            ),
            mitigated_summary=_make_summary(
                self.asm_id, tech_acc_max=30.0, tech_pu_max=40.0, bus_acc_max=20.0, bus_pu_max=25.0
            ),
            baseline_path_outcomes=(acc_reduced, pu_reduced, unchanged_pi),
            newly_discovered_path_outcomes=(new_structural,),
            mitigated_enumeration_complete=True,
        )
        d_dual = summarize_mitigation_comparison(comp_dual_with_unresolved)
        self.assertEqual(d_dual.accepted_technical_reduction, 30.0)
        self.assertEqual(d_dual.potential_unverified_technical_reduction, 40.0)
        self.assertEqual(d_dual.technical_peak_reduction, 40.0)
        self.assertEqual(d_dual.accepted_business_reduction, 20.0)
        self.assertEqual(d_dual.potential_unverified_business_reduction, 25.0)
        self.assertEqual(d_dual.business_peak_reduction, 25.0)
        self.assertTrue(d_dual.technical_incomplete)
        self.assertTrue(d_dual.business_incomplete)


if __name__ == "__main__":
    unittest.main()
