"""Milestone 14 Stage 4 Tests: Deterministic Canonical JSON and Plain-Text Reporting."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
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
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from attack_path_analyzer.remediation import (
    CrossAssessmentMitigationError,
    DomainMitigationComparison,
    DomainMitigationScenario,
    InvalidMitigationScenarioError,
    LogicalPathRiskGroup,
    MitigationAction,
    MitigationActionType,
    MitigationDeltaSummary,
    PathMitigationOutcome,
    PathMitigationStatus,
    REPORT_SCHEMA_VERSION,
    RemediationRecommendation,
    SIMULATION_DISCLAIMER,
    TargetMitigationOutcome,
    TargetReachabilityStatus,
    recommend_remediations,
    render_mitigation_json_report,
    render_mitigation_text_report,
    simulate_domain_mitigation,
    summarize_mitigation_comparison,
)
from attack_path_analyzer.risk_scoring import (
    AssessmentRiskSummary,
    AssetRiskSummary,
    BusinessImpactInput,
    CoverageStatus,
    RiskBand,
    RiskDimension,
    RiskDimensionStatus,
    RiskProvenanceCategory,
    RiskScore,
    RiskScoreStatus,
    RiskScoringPolicy,
    RiskView,
    ScoredMaxSummary,
    score_attack_path,
    score_transition,
)
from attack_path_analyzer.security_serialization import LoadedAssessmentBundle


def _u() -> str:
    return str(uuid.uuid4())


def _make_summary(
    asm_id: str,
    *,
    as_of: datetime | None = None,
    tech_acc: float | None = None,
    bus_acc: float | None = None,
    tech_pu: float | None = None,
    bus_pu: float | None = None,
    tech_acc_excl: tuple[str, ...] = (),
    bus_acc_excl: tuple[str, ...] = (),
    tech_pu_excl: tuple[str, ...] = (),
    bus_pu_excl: tuple[str, ...] = (),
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
            _bucket(RiskView.ACCEPTED, "technical", tech_acc, tech_acc_excl),
            _bucket(RiskView.ACCEPTED, "business", bus_acc, bus_acc_excl),
        ),
        potential_unverified_maxima=(
            _bucket(RiskView.POTENTIAL_UNVERIFIED, "technical", tech_pu, tech_pu_excl),
            _bucket(RiskView.POTENTIAL_UNVERIFIED, "business", bus_pu, bus_pu_excl),
        ),
        as_of=as_of,
        calculation_version="m13-v2",
    )


def _make_group(
    asm_id: str,
    path_id: str,
    *,
    view: RiskView,
    tech: float | None,
    bus: float | None,
    as_of: datetime | None = None,
) -> LogicalPathRiskGroup:
    score = RiskScore(
        score_id=f"m13-score:{uuid.uuid4().hex}",
        assessment_id=asm_id,
        subject_type="path",
        subject_id=path_id,
        technical_score_min=tech,
        technical_score_max=tech,
        technical_score_status=RiskScoreStatus.COMPLETE if tech is not None else RiskScoreStatus.UNAVAILABLE,
        business_score_min=bus,
        business_score_max=bus,
        business_score_status=RiskScoreStatus.COMPLETE if bus is not None else RiskScoreStatus.UNAVAILABLE,
        score_view=view,
        accepted_eligible=(view == RiskView.ACCEPTED and tech is not None),
        contribution_views=(view,),
        verification_status=VerificationStatus.UNVERIFIED,
        as_of=as_of,
        calculation_version="m13-v2",
    )
    has_pos = (
        (view == RiskView.ACCEPTED and score.accepted_eligible and tech is not None and tech > 0.0)
        or (view == RiskView.POTENTIAL_UNVERIFIED and tech is not None and tech > 0.0)
    )
    return LogicalPathRiskGroup(
        assessment_id=asm_id,
        path_id=path_id,
        dominant_view=view,
        dominant_score=score,
        all_scores=(score,),
        has_positive_numeric_risk=has_pos,
    )


def _assert_keys_sorted(obj: object) -> None:
    if isinstance(obj, dict):
        keys = list(obj.keys())
        if keys != sorted(keys):
            raise AssertionError(f"JSON keys not sorted: {keys}")
        for v in obj.values():
            _assert_keys_sorted(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_keys_sorted(item)


class M14Stage4ReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        self.asm_id = _u()
        self.policy = RiskScoringPolicy("m13-default", "m13-v2", path_length_penalty_lambda=0.10)

    def _build_e2e_env(
        self,
        *,
        with_parallel_alternative: bool = True,
        with_business_impact: bool = True,
    ) -> dict:
        asm = Assessment(
            record_id=self.asm_id,
            name="M14 Stage 4 End-to-End Env",
            authorization_scope=("10.0.0.0/24",),
            operator="auditor",
            created_at=self.now,
        )
        a_entry = Asset(
            record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="InternetEntry",
            criticality="low", tags=("entry_point",),
        )
        a_pivot = Asset(
            record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="PivotApp",
            criticality="medium",
        )
        a_svc = Asset(
            record_id=_u(), assessment_id=self.asm_id, asset_type="service", display_name="AdminRPC",
            criticality="high",
        )
        a_tgt = Asset(
            record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="VaultDB",
            criticality="critical", tags=("protected_target",),
        )
        all_assets = (a_entry, a_pivot, a_svc, a_tgt)
        h_entry = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_entry.record_id, hostname="entry.local", platform_family="linux")
        h_pivot = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_pivot.record_id, hostname="pivot.local", platform_family="linux")
        h_tgt = Host(record_id=_u(), assessment_id=self.asm_id, asset_id=a_tgt.record_id, hostname="vault.local", platform_family="linux")
        hosts = (h_entry, h_pivot, h_tgt)
        svc = Service(
            record_id=_u(), assessment_id=self.asm_id, host_id=h_pivot.record_id, asset_id=a_svc.record_id,
            port_number=8443, protocol="tcp", service_name="admin-rpc",
        )
        ev = Evidence(
            evidence_id=_u(), assessment_id=self.asm_id, source_type="nmap", collected_at=self.now,
            digest="e" * 64, content_ref="file://stage4.xml",
        )
        obs_pivot = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_pivot.record_id,
            observation_type="port_state", observed_value=FrozenDict({"port": 8080, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap", collected_at=self.now, authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH, evidence_ids=(ev.evidence_id,),
        )
        obs_tgt = Observation(
            observation_id=_u(), assessment_id=self.asm_id, asset_id=a_tgt.record_id,
            observation_type="port_state", observed_value=FrozenDict({"port": 5432, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap", collected_at=self.now, authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH, evidence_ids=(ev.evidence_id,),
        )
        f_primary = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_pivot.record_id,),
            title="Primary RCE", explanation="RCE on pivot", evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now, supporting_observation_ids=(obs_pivot.observation_id,),
            evidence_ids=(ev.evidence_id,), severity="critical", finding_type="vulnerability",
        )
        f_alt = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_pivot.record_id,),
            title="Backup SSH Pivot", explanation="Secondary pivot", evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.MEDIUM, verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now, supporting_observation_ids=(obs_pivot.observation_id,),
            evidence_ids=(ev.evidence_id,), severity="high", finding_type="vulnerability",
        )
        f_tgt = Finding(
            finding_id=_u(), assessment_id=self.asm_id, subject_asset_ids=(a_tgt.record_id,),
            title="Vault Auth Bypass", explanation="Bypass on vault", evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now, supporting_observation_ids=(obs_tgt.observation_id,),
            evidence_ids=(ev.evidence_id,), severity="critical", finding_type="vulnerability",
        )
        cond = "network_reachable and not firewall_blocked and not exploit_mitigated"
        t_ep_primary = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_entry.record_id,
            target_asset_id=a_pivot.record_id, label="A_PrimaryPivot", condition=cond,
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f_primary.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_ep_alt = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_entry.record_id,
            target_asset_id=a_pivot.record_id, label="B_AltPivot", condition=cond,
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.MEDIUM,
            finding_ids=(f_alt.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_pt = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_pivot.record_id,
            target_asset_id=a_tgt.record_id, label="PivotToVault", condition=cond,
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f_tgt.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_svc = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_entry.record_id,
            target_asset_id=a_svc.record_id, label="EntryToSvc", condition=cond,
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f_primary.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t_svct = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id, source_asset_id=a_svc.record_id,
            target_asset_id=a_tgt.record_id, label="SvcToVault", condition=cond,
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(f_tgt.finding_id,), evidence_ids=(ev.evidence_id,),
        )
        transitions = (
            (t_ep_primary, t_ep_alt, t_pt, t_svc, t_svct)
            if with_parallel_alternative
            else (t_ep_primary, t_pt, t_svc, t_svct)
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,),
            observations=(obs_pivot, obs_tgt), evidence=(ev,),
            findings=(f_primary, f_alt, f_tgt), transitions=transitions,
            serialization_schema_version="1.0", input_schema_version="1.0",
            domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj = GraphProjection.project(
            assessment=asm, assets=all_assets, hosts=hosts, services=(svc,),
            observations=(obs_pivot, obs_tgt), evidence=(ev,),
            findings=(f_primary, f_alt, f_tgt), transitions=transitions,
        )
        paths = PathTracer.trace_paths(proj, assessment_id=self.asm_id)
        impacts = (
            tuple(
                BusinessImpactInput(
                    record_id=_u(), assessment_id=self.asm_id, subject_kind="path",
                    subject_id=p.path_id, impact_min=0.75, impact_max=0.75,
                    created_at=self.now, rationale_code="vault_impact",
                )
                for p in paths
            )
            if with_business_impact
            else ()
        )
        t_scores = [
            s for t in transitions for s in score_transition(
                t, endpoint_role="target", assets=all_assets, hosts=hosts, services=(svc,),
                findings=(f_primary, f_alt, f_tgt), observations=(obs_pivot, obs_tgt),
                evidence=(ev,), projection=proj, business_impact=impacts, policy=self.policy, as_of=self.now,
            )
        ]
        p_scores = [
            s for p in paths for s in score_attack_path(
                p, projection=proj, transition_scores=t_scores,
                business_impact=impacts, policy=self.policy, as_of=self.now,
            )
        ]
        return {
            "bundle": bundle,
            "projection": proj,
            "paths": paths,
            "t_scores": t_scores,
            "p_scores": p_scores,
            "impacts": impacts,
            "assets": {"entry": a_entry, "pivot": a_pivot, "svc": a_svc, "tgt": a_tgt},
            "findings": {"primary": f_primary, "alt": f_alt, "tgt": f_tgt},
            "svc": svc,
            "transitions": {"ep_primary": t_ep_primary, "ep_alt": t_ep_alt, "pt": t_pt},
        }

    # ------------------------------------------------------------------
    # Canonical JSON Report Tests
    # ------------------------------------------------------------------

    def test_json_report_e2e_determinism_enums_none_preservation_and_immutability(self) -> None:
        env = self._build_e2e_env(with_parallel_alternative=True, with_business_impact=True)
        patch_primary = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch primary pivot RCE",
            target_finding_ids=(env["findings"]["primary"].finding_id,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Primary patch with parallel fallback",
            actions=(patch_primary,),
            created_at=self.now,
        )
        comp = simulate_domain_mitigation(
            scenario,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )
        recs = recommend_remediations(
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )

        # Snapshot mutable baseline inputs before rendering
        before_comp_id = comp.comparison_id
        before_warnings = tuple(comp.warnings)
        before_rec_ids = [r.recommendation_id for r in recs]

        json_a = render_mitigation_json_report(comp, recs)
        json_b = render_mitigation_json_report(comp, tuple(reversed(recs)))

        # Byte-for-byte identical regardless of call count or caller recommendation sequence order
        self.assertEqual(json_a, json_b)
        self.assertEqual(json_a, render_mitigation_json_report(comp, recs))

        parsed = json.loads(json_a)
        _assert_keys_sorted(parsed)

        self.assertEqual(parsed["report_schema_version"], REPORT_SCHEMA_VERSION)
        self.assertTrue(parsed["report_id"].startswith("m14-report:"))
        self.assertEqual(parsed["assessment_id"], self.asm_id)
        self.assertEqual(parsed["comparison_id"], before_comp_id)
        self.assertEqual(parsed["verification_status"], VerificationStatus.UNVERIFIED.value)
        self.assertEqual(parsed["simulation_disclaimer"], SIMULATION_DISCLAIMER)
        self.assertEqual(
            parsed["simulation_notice"],
            "No real system configuration was changed or verified.",
        )
        self.assertIn(
            "no real system configuration was changed or verified.",
            parsed["simulation_disclaimer"].lower(),
        )

        # Enum serialization uses .value strings, datetimes use ISO 8601 UTC
        c_doc = parsed["comparison"]
        self.assertEqual(c_doc["scenario"]["actions"][0]["action_type"], "patch_finding")
        self.assertEqual(c_doc["scenario"]["created_at"], "2026-11-28T12:00:00.000000Z")
        self.assertTrue(len(c_doc["newly_discovered_path_outcomes"]) >= 1)
        self.assertEqual(c_doc["newly_discovered_path_outcomes"][0]["status"], "newly_discovered")
        self.assertEqual(c_doc["target_outcomes"][0]["mitigated_status"], "still_reachable")

        # Missing business score on newly discovered path stays null (None), never fabricated as 0.0
        self.assertIsNone(
            c_doc["newly_discovered_path_outcomes"][0]["mitigated_group"]["dominant_score"]["business_score_max"]
        )
        self.assertTrue(c_doc["delta_summary"]["business_incomplete"])

        # Recommendations serialized in deterministic rank order with full fields
        self.assertEqual([r["rank"] for r in parsed["recommendations"]], list(range(1, len(recs) + 1)))
        self.assertEqual(parsed["recommendation_ids"], before_rec_ids)

        # Input immutability preserved
        self.assertEqual(comp.comparison_id, before_comp_id)
        self.assertEqual(comp.warnings, before_warnings)
        self.assertEqual([r.recommendation_id for r in recs], before_rec_ids)

    def test_json_compact_mode_and_no_memory_addresses(self) -> None:
        env = self._build_e2e_env(with_parallel_alternative=False, with_business_impact=False)
        recs = recommend_remediations(
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        compact = render_mitigation_json_report(recommendations=recs, indent=None)
        parsed = json.loads(compact)
        _assert_keys_sorted(parsed)
        self.assertIsNone(parsed["comparison"])
        self.assertIsNone(parsed["delta_summary"])
        self.assertNotIn("0x", compact)
        self.assertEqual(parsed["verification_status"], "unverified")
        self.assertEqual(
            parsed["simulation_notice"],
            "No real system configuration was changed or verified.",
        )
        self.assertIn(
            "no real system configuration was changed or verified.",
            parsed["simulation_disclaimer"].lower(),
        )

    # ------------------------------------------------------------------
    # Plain-Text Report Tests
    # ------------------------------------------------------------------

    def test_text_report_all_11_sections_reachability_truncation_and_incomplete_visibility(self) -> None:
        env = self._build_e2e_env(with_parallel_alternative=True, with_business_impact=True)
        # Add a second intermediate host relay so there are >= 2 distinct simple paths, forcing max_paths=1 truncation
        a_relay = Asset(
            record_id=_u(), assessment_id=self.asm_id, asset_type="host", display_name="Relay2",
            criticality="medium",
        )
        h_relay = Host(
            record_id=_u(), assessment_id=self.asm_id, asset_id=a_relay.record_id,
            hostname="relay2.local", platform_family="linux",
        )
        t_r1 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id,
            source_asset_id=env["assets"]["entry"].record_id, target_asset_id=a_relay.record_id,
            label="EntryToRelay", condition="network_reachable and not firewall_blocked and not exploit_mitigated",
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(env["findings"]["primary"].finding_id,),
            evidence_ids=env["bundle"].transitions[0].evidence_ids,
        )
        t_r2 = AttackTransition(
            transition_id=_u(), assessment_id=self.asm_id,
            source_asset_id=a_relay.record_id, target_asset_id=env["assets"]["tgt"].record_id,
            label="RelayToVault", condition="network_reachable and not firewall_blocked and not exploit_mitigated",
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(env["findings"]["tgt"].finding_id,),
            evidence_ids=env["bundle"].transitions[0].evidence_ids,
        )
        bundle_t = LoadedAssessmentBundle(
            assessment=env["bundle"].assessment,
            assets=(*env["bundle"].assets, a_relay),
            hosts=(*env["bundle"].hosts, h_relay),
            services=env["bundle"].services,
            observations=env["bundle"].observations,
            evidence=env["bundle"].evidence,
            findings=env["bundle"].findings,
            transitions=(*env["bundle"].transitions, t_r1, t_r2),
            serialization_schema_version="1.0", input_schema_version="1.0",
            domain_schema_version="1.0", report_schema_version="1.0",
        )
        proj_t = GraphProjection.project(
            assessment=bundle_t.assessment, assets=bundle_t.assets, hosts=bundle_t.hosts,
            services=bundle_t.services, observations=bundle_t.observations, evidence=bundle_t.evidence,
            findings=bundle_t.findings, transitions=bundle_t.transitions,
        )
        all_paths_t = PathTracer.trace_paths(proj_t, assessment_id=self.asm_id)
        t_scores_t = [
            s for t in bundle_t.transitions for s in score_transition(
                t, endpoint_role="target", assets=bundle_t.assets, hosts=bundle_t.hosts,
                services=bundle_t.services, findings=bundle_t.findings,
                observations=bundle_t.observations, evidence=bundle_t.evidence,
                projection=proj_t, business_impact=env["impacts"], policy=self.policy, as_of=self.now,
            )
        ]
        p_scores_t = [
            s for p in all_paths_t for s in score_attack_path(
                p, projection=proj_t, transition_scores=t_scores_t,
                business_impact=env["impacts"], policy=self.policy, as_of=self.now,
            )
        ]
        iso_pivot = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate PivotApp",
            target_asset_ids=(env["assets"]["pivot"].record_id,),
        )
        patch_tgt = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch Vault Bypass",
            target_finding_ids=(env["findings"]["tgt"].finding_id,),
        )
        # Patching Vault Bypass blocks all routes to VaultDB, while max_paths=1 leaves truncation=True -> REACHABILITY_UNKNOWN
        scen_trunc = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Truncated Reachability Test",
            actions=(patch_tgt,),
            created_at=self.now,
        )
        comp_trunc = simulate_domain_mitigation(
            scen_trunc,
            bundle=bundle_t,
            projection=proj_t,
            baseline_paths=all_paths_t[:1],
            baseline_transition_scores=t_scores_t,
            baseline_path_scores=p_scores_t,
            max_paths=1,
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )
        recs = recommend_remediations(
            bundle=bundle_t,
            projection=proj_t,
            baseline_paths=all_paths_t,
            baseline_transition_scores=t_scores_t,
            baseline_path_scores=p_scores_t,
            candidate_actions=(iso_pivot, patch_tgt),
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )

        text1 = render_mitigation_text_report(comp_trunc, recs)
        text2 = render_mitigation_text_report(comp_trunc, tuple(reversed(recs)))
        self.assertEqual(text1, text2)

        required_headings = (
            "1. Report Identification",
            "2. Verification Status and Simulation Disclaimer",
            "3. Scenario and Applied Hypothetical Actions",
            "4. Baseline Risk Summary",
            "5. Mitigated Risk Summary",
            "6. Risk Comparison",
            "7. Baseline Path Outcomes",
            "8. Newly Discovered Paths",
            "9. Protected-Target Reachability",
            "10. Remediation Recommendations and Ranking",
            "11. Warnings, Uncertainty, and Enumeration Completeness",
        )
        for heading in required_headings:
            self.assertIn(heading, text1)

        self.assertIn("Verification Status   : unverified", text1)
        self.assertIn("No real system configuration was changed or verified.", text1)
        self.assertIn("mitigated_status=reachability_unknown", text1)
        self.assertNotIn("mitigated_status=no_longer_reachable", text1)
        self.assertIn("Baseline Enumeration Complete  : False", text1)
        self.assertIn("Path enumeration was truncated", text1)
        self.assertIn("[WARNING]", text1)
        self.assertIn("Rank 1:", text1)
        self.assertIn("Rank 2:", text1)
        self.assertLess(text1.index("Rank 1:"), text1.index("Rank 2:"))

    # ------------------------------------------------------------------
    # Edge Cases (Empty Collections, Partial Incompleteness, Dual-View, No-Op)
    # ------------------------------------------------------------------

    def test_edge_cases_independent_incomplete_dimensions_dual_view_empty_and_noop(self) -> None:
        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate Node",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Synthetic Edge Cases", actions=(act,), created_at=self.now
        )

        # 1. Dual-view baseline + incomplete technical (complete business) + REACHABILITY_UNKNOWN + empty recs/warnings
        p1 = _u()
        p2 = _u()
        p_new = _u()
        out_elim = PathMitigationOutcome(
            assessment_id=self.asm_id,
            path_id=p1,
            status=PathMitigationStatus.ELIMINATED,
            baseline_group=_make_group(self.asm_id, p1, view=RiskView.ACCEPTED, tech=60.0, bus=40.0, as_of=self.now),
            mitigated_group=None,
        )
        out_surv = PathMitigationOutcome(
            assessment_id=self.asm_id,
            path_id=p2,
            status=PathMitigationStatus.REDUCED_RISK,
            baseline_group=_make_group(self.asm_id, p2, view=RiskView.POTENTIAL_UNVERIFIED, tech=80.0, bus=50.0, as_of=self.now),
            mitigated_group=_make_group(self.asm_id, p2, view=RiskView.POTENTIAL_UNVERIFIED, tech=None, bus=20.0, as_of=self.now),
        )
        out_new = PathMitigationOutcome(
            assessment_id=self.asm_id,
            path_id=p_new,
            status=PathMitigationStatus.NEWLY_DISCOVERED,
            baseline_group=None,
            mitigated_group=_make_group(self.asm_id, p_new, view=RiskView.STRUCTURAL, tech=None, bus=None, as_of=self.now),
        )
        tgt_unk = TargetMitigationOutcome(
            target_node_id="HOST:vault",
            target_asset_id=_u(),
            baseline_reachable=True,
            mitigated_status=TargetReachabilityStatus.REACHABILITY_UNKNOWN,
            eliminated_baseline_path_ids=(p1,),
            surviving_baseline_path_ids=(p2,),
            newly_discovered_path_ids=(p_new,),
            enumeration_complete=False,
        )
        comp_mixed = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, as_of=self.now, tech_acc=60.0, tech_pu=80.0),
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=None),
            baseline_path_outcomes=(out_elim, out_surv),
            newly_discovered_path_outcomes=(out_new,),
            target_outcomes=(tgt_unk,),
            eliminated_path_ids=(p1,),
            residual_positive_risk_path_ids=(p2,),
            baseline_enumeration_complete=False,
            mitigated_enumeration_complete=False,
            warnings=(),
        )
        ds_mixed = summarize_mitigation_comparison(comp_mixed)
        self.assertTrue(ds_mixed.technical_incomplete)
        self.assertTrue(ds_mixed.business_incomplete)
        self.assertEqual(ds_mixed.potential_unverified_business_reduction, 30.0)

        json_mixed = render_mitigation_json_report(comp_mixed, ())
        doc_mixed = json.loads(json_mixed)
        self.assertEqual(doc_mixed["recommendations"], [])
        self.assertEqual(doc_mixed["warnings"], [])
        self.assertIsNone(doc_mixed["delta_summary"]["baseline_technical_peak"])
        self.assertEqual(doc_mixed["delta_summary"]["potential_unverified_business_reduction"], 30.0)
        self.assertEqual(doc_mixed["comparison"]["target_outcomes"][0]["mitigated_status"], "reachability_unknown")

        text_mixed = render_mitigation_text_report(comp_mixed, ())
        self.assertIn("UNAVAILABLE", text_mixed)
        self.assertIn("Warnings: (none)", text_mixed)
        self.assertIn("10. Remediation Recommendations and Ranking\n" + ("-" * 72) + "\n  (none)", text_mixed)
        self.assertIn("UNKNOWN: cannot confirm unreachable", text_mixed)
        self.assertIn("INCOMPLETE", text_mixed)

        # 2. Complete technical, incomplete business only
        comp_tech_ok_bus_inc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, as_of=self.now, tech_acc=60.0),
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now, tech_acc=20.0),
            baseline_path_outcomes=(
                PathMitigationOutcome(
                    assessment_id=self.asm_id,
                    path_id=p1,
                    status=PathMitigationStatus.REDUCED_RISK,
                    baseline_group=_make_group(self.asm_id, p1, view=RiskView.ACCEPTED, tech=60.0, bus=40.0, as_of=self.now),
                    mitigated_group=_make_group(self.asm_id, p1, view=RiskView.ACCEPTED, tech=20.0, bus=None, as_of=self.now),
                ),
            ),
            mitigated_enumeration_complete=True,
        )
        doc_t_ok = json.loads(render_mitigation_json_report(comp_tech_ok_bus_inc))
        self.assertFalse(doc_t_ok["delta_summary"]["technical_incomplete"])
        self.assertTrue(doc_t_ok["delta_summary"]["business_incomplete"])
        self.assertEqual(doc_t_ok["delta_summary"]["accepted_technical_reduction"], 40.0)
        self.assertIsNone(doc_t_ok["delta_summary"]["accepted_business_mitigated"])
        self.assertEqual(doc_t_ok["delta_summary"]["accepted_business_reduction"], 0.0)

        # 3. No-op mitigation on real M8-M14 environment preserves baseline reachability and warns
        env = self._build_e2e_env(with_parallel_alternative=False, with_business_impact=False)
        noop_act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch unrelated finding",
            target_finding_ids=(env["findings"]["alt"].finding_id,),
        )
        noop_scen = DomainMitigationScenario(
            assessment_id=self.asm_id, name="No-Op Scenario", actions=(noop_act,), created_at=self.now
        )
        comp_noop = simulate_domain_mitigation(
            noop_scen,
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            policy=self.policy,
            as_of=self.now,
        )
        noop_json = json.loads(render_mitigation_json_report(comp_noop))
        noop_text = render_mitigation_text_report(comp_noop)
        self.assertEqual(noop_json["simulation_notice"], "No real system configuration was changed or verified.")
        self.assertEqual(noop_json["delta_summary"]["technical_peak_reduction"], 0.0)
        self.assertEqual(noop_json["delta_summary"]["paths_eliminated_or_blocked"], 0)
        self.assertEqual(noop_json["comparison"]["target_outcomes"][0]["mitigated_status"], "still_reachable")
        self.assertIn("still_reachable", noop_text)

    def test_validation_rejects_empty_and_cross_assessment_inputs(self) -> None:
        with self.assertRaises(InvalidMitigationScenarioError):
            render_mitigation_json_report(None, ())
        with self.assertRaises(InvalidMitigationScenarioError):
            render_mitigation_text_report(None, ())
        with self.assertRaises(ValueError):
            render_mitigation_json_report(
                DomainMitigationComparison(
                    assessment_id=self.asm_id,
                    scenario=DomainMitigationScenario(
                        assessment_id=self.asm_id,
                        name="S",
                        actions=(
                            MitigationAction(
                                assessment_id=self.asm_id,
                                action_type=MitigationActionType.ISOLATE_ASSET,
                                label="Iso",
                                target_asset_ids=(_u(),),
                            ),
                        ),
                        created_at=self.now,
                    ),
                    baseline_summary=_make_summary(self.asm_id),
                    mitigated_summary=_make_summary(self.asm_id),
                ),
                indent=-1,
            )

        other_asm = _u()
        comp_a = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="A",
                actions=(
                    MitigationAction(
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Iso",
                        target_asset_ids=(_u(),),
                    ),
                ),
                created_at=self.now,
            ),
            baseline_summary=_make_summary(self.asm_id),
            mitigated_summary=_make_summary(self.asm_id),
        )
        wrong_deltas = summarize_mitigation_comparison(
            DomainMitigationComparison(
                assessment_id=other_asm,
                scenario=DomainMitigationScenario(
                    assessment_id=other_asm,
                    name="B",
                    actions=(
                        MitigationAction(
                            assessment_id=other_asm,
                            action_type=MitigationActionType.ISOLATE_ASSET,
                            label="Iso",
                            target_asset_ids=(_u(),),
                        ),
                    ),
                    created_at=self.now,
                ),
                baseline_summary=_make_summary(other_asm),
                mitigated_summary=_make_summary(other_asm),
            )
        )
        with self.assertRaises(CrossAssessmentMitigationError):
            render_mitigation_json_report(comp_a, delta_summary=wrong_deltas)

    # ------------------------------------------------------------------
    # Audit-Driven Corrections 1-6 Tests
    # ------------------------------------------------------------------

    def test_correction1_nested_asset_summaries_and_risk_score_diagnostics_in_json(self) -> None:
        asset_id = _u()
        pid = _u()
        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Iso",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Diagnostics", actions=(act,), created_at=self.now
        )
        asset_sum = AssetRiskSummary(
            assessment_id=self.asm_id,
            asset_id=asset_id,
            asset_content_digest="sha256:" + ("a" * 64),
            maxima=(
                ScoredMaxSummary(
                    category="asset",
                    view=RiskView.ACCEPTED,
                    dimension="technical",
                    minimum=55.0,
                    maximum=55.0,
                    score_status=RiskScoreStatus.COMPLETE,
                ),
            ),
            risk_presence="positive",
            coverage_state=CoverageStatus.ASSESSED_WITH_RISK,
            classification="critical_asset",
            source_record_ids=("m13-score:src1",),
            source_content_digests=("sha256:" + ("b" * 64),),
            policy_digest="sha256:" + ("c" * 64),
            summary_id="m13-asset-summary:1",
        )
        base_summary = AssessmentRiskSummary(
            assessment_id=self.asm_id,
            summary_id="m13-assessment-summary:base-diag",
            asset_summaries=(asset_sum,),
            accepted_maxima=(
                ScoredMaxSummary(
                    category="assessment", view=RiskView.ACCEPTED, dimension="technical",
                    minimum=55.0, maximum=55.0, score_status=RiskScoreStatus.COMPLETE,
                ),
                ScoredMaxSummary(
                    category="assessment", view=RiskView.ACCEPTED, dimension="business",
                    minimum=30.0, maximum=30.0, score_status=RiskScoreStatus.COMPLETE,
                ),
            ),
            as_of=self.now,
            calculation_version="m13-v2",
        )
        dim = RiskDimension(
            name="exploitability",
            min_value=0.6,
            max_value=0.6,
            status=RiskDimensionStatus.COMPLETE,
            provenance_category=RiskProvenanceCategory.OBSERVED,
            source_record_ids=("rec-1",),
            uncertainty_flags=("dim_flag",),
        )
        diag_score = RiskScore(
            score_id="m13-score:diag1",
            assessment_id=self.asm_id,
            subject_type="path",
            subject_id=pid,
            technical_score_min=55.0,
            technical_score_max=55.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            technical_risk_band=RiskBand.HIGH,
            business_score_min=30.0,
            business_score_max=30.0,
            business_score_status=RiskScoreStatus.COMPLETE,
            business_risk_band=RiskBand.MEDIUM,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            verification_status=VerificationStatus.UNVERIFIED,
            supporting_evidence_state="mixed_verified_unverified",
            has_mixed_verification=True,
            verified_support_record_ids=("ver-1",),
            unverified_support_record_ids=("unv-1",),
            confidence=ConfidenceLevel.HIGH,
            accepted_route_ids=("route-a",),
            rejected_route_ids=("route-r",),
            dimensions=(dim,),
            component_score_ids=("comp-1",),
            component_score_views=(("t1", "accepted", "accepted"),),
            component_view_fallbacks=(("t1", "accepted", "potential_unverified", "unverified"),),
            path_level_eligibility_reason="all_hops_verified",
            uncertainty_flags=("diag_flag_1",),
            as_of=self.now,
            calculation_version="m13-v2",
        )
        grp = LogicalPathRiskGroup(
            assessment_id=self.asm_id,
            path_id=pid,
            dominant_view=RiskView.ACCEPTED,
            dominant_score=diag_score,
            all_scores=(diag_score,),
            has_positive_numeric_risk=True,
        )
        # Note: RiskScore in LogicalPathRiskGroup requires contribution_views == (score_view,) in M14 grouping,
        # while PathMitigationOutcome accepts LogicalPathRiskGroup directly; verify single-element or sorted multi-view.
        comp = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=base_summary,
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now),
            baseline_path_outcomes=(
                PathMitigationOutcome(
                    assessment_id=self.asm_id,
                    path_id=pid,
                    status=PathMitigationStatus.ELIMINATED,
                    baseline_group=grp,
                    mitigated_group=None,
                ),
            ),
            eliminated_path_ids=(pid,),
            mitigated_enumeration_complete=True,
        )
        # Wait: LogicalPathRiskGroup enforces contribution_views == (score_view,); we verify both diagnostics & sorting
        doc = json.loads(render_mitigation_json_report(comp))
        asset_sums = doc["comparison"]["baseline_summary"]["asset_summaries"]
        self.assertEqual(len(asset_sums), 1)
        self.assertEqual(asset_sums[0]["coverage_state"], "assessed_with_risk")
        self.assertEqual(asset_sums[0]["risk_presence"], "positive")
        self.assertEqual(asset_sums[0]["classification"], "critical_asset")
        self.assertEqual(asset_sums[0]["maxima"][0]["maximum"], 55.0)

        dom = doc["comparison"]["baseline_path_outcomes"][0]["baseline_group"]["dominant_score"]
        self.assertEqual(dom["confidence"], "high")
        self.assertEqual(dom["uncertainty_flags"], ["diag_flag_1"])
        self.assertEqual(dom["path_level_eligibility_reason"], "all_hops_verified")
        self.assertEqual(dom["component_score_ids"], ["comp-1"])
        self.assertEqual(dom["component_view_fallbacks"], [["t1", "accepted", "potential_unverified", "unverified"]])
        self.assertEqual(dom["accepted_route_ids"], ["route-a"])
        self.assertEqual(dom["rejected_route_ids"], ["route-r"])
        self.assertEqual(dom["supporting_evidence_state"], "mixed_verified_unverified")
        self.assertTrue(dom["has_mixed_verification"])
        self.assertEqual(dom["contribution_views"], ["accepted"])
        self.assertEqual(dom["dimensions"][0]["name"], "exploitability")

        # Also verify L4 deterministic sorting on a multi-view RiskScore passed to _serialize_risk_score
        from attack_path_analyzer.remediation.reporting import _serialize_risk_score
        multi_view_score = RiskScore(
            score_id="m13-score:multi",
            assessment_id=self.asm_id,
            subject_type="path",
            subject_id=pid,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.POTENTIAL_UNVERIFIED, RiskView.ACCEPTED),
            calculation_version="m13-v2",
        )
        self.assertEqual(
            _serialize_risk_score(multi_view_score)["contribution_views"],
            ["accepted", "potential_unverified"],
        )

    def test_correction2_a_independent_technical_incomplete_business_complete(self) -> None:
        p1 = _u()
        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Iso",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="TechInc BusOk", actions=(act,), created_at=self.now
        )
        comp = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=70.0, bus_pu=50.0),
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=None, bus_pu=25.0),
            baseline_path_outcomes=(
                PathMitigationOutcome(
                    assessment_id=self.asm_id,
                    path_id=p1,
                    status=PathMitigationStatus.REDUCED_RISK,
                    baseline_group=_make_group(self.asm_id, p1, view=RiskView.POTENTIAL_UNVERIFIED, tech=70.0, bus=50.0, as_of=self.now),
                    mitigated_group=_make_group(self.asm_id, p1, view=RiskView.POTENTIAL_UNVERIFIED, tech=None, bus=25.0, as_of=self.now),
                ),
            ),
            mitigated_enumeration_complete=True,
        )
        doc = json.loads(render_mitigation_json_report(comp))
        self.assertTrue(doc["delta_summary"]["technical_incomplete"])
        self.assertFalse(doc["delta_summary"]["business_incomplete"])
        self.assertEqual(doc["delta_summary"]["potential_unverified_technical_reduction"], 0.0)
        self.assertEqual(doc["delta_summary"]["potential_unverified_business_reduction"], 25.0)

        text = render_mitigation_text_report(comp)
        self.assertIn("Technical Incomplete           : True", text)
        self.assertIn("Business Incomplete            : False", text)
        self.assertIn("Overall Technical Incomplete   : True", text)
        self.assertIn("Overall Business Incomplete    : False", text)

    def test_correction2_b_recommendations_only_json_and_text_reports(self) -> None:
        env = self._build_e2e_env(with_parallel_alternative=False, with_business_impact=True)
        recs = recommend_remediations(
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )
        # Ensure at least one warning exists across recommendations to verify warning propagation
        recs_with_warn = (
            RemediationRecommendation(
                rank=1,
                action=recs[0].action,
                technical_peak_reduction=recs[0].technical_peak_reduction,
                business_peak_reduction=recs[0].business_peak_reduction,
                paths_eliminated_or_blocked=recs[0].paths_eliminated_or_blocked,
                comparison=DomainMitigationComparison(
                    assessment_id=self.asm_id,
                    scenario=recs[0].comparison.scenario,
                    baseline_summary=recs[0].comparison.baseline_summary,
                    mitigated_summary=recs[0].comparison.mitigated_summary,
                    warnings=("Advisory: bounded evaluation context",),
                ),
            ),
        )
        doc = json.loads(render_mitigation_json_report(None, recs_with_warn))
        self.assertIsNone(doc["comparison"])
        self.assertEqual(len(doc["recommendations"]), 1)
        self.assertEqual(doc["recommendations"][0]["rank"], 1)
        self.assertEqual(doc["recommendations"][0]["action_id"], recs[0].action.action_id)
        self.assertEqual(doc["warnings"], ["Advisory: bounded evaluation context"])
        self.assertEqual(doc["verification_status"], "unverified")
        self.assertEqual(doc["simulation_notice"], "No real system configuration was changed or verified.")

        text = render_mitigation_text_report(None, recs_with_warn)
        self.assertIn("Verification Status   : unverified", text)
        self.assertIn("Verification Notice   : No real system configuration was changed or verified.", text)
        self.assertIn("Rank 1:", text)
        self.assertIn("Baseline Enumeration Complete  : UNAVAILABLE (no primary comparison supplied)", text)
        self.assertIn("Mitigated Enumeration Complete : UNAVAILABLE (no primary comparison supplied)", text)
        self.assertIn("Recommendation Completeness    :", text)
        self.assertIn("[WARNING] Advisory: bounded evaluation context", text)

    def test_correction2_c_text_report_path_outcomes_newly_discovered_and_no_longer_reachable(self) -> None:
        p_elim, p_blk, p_red, p_unc, p_new = _u(), _u(), _u(), _u(), _u()
        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Iso",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="All Statuses", actions=(act,), created_at=self.now
        )
        comp = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=80.0, bus_pu=60.0),
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=50.0, bus_pu=40.0),
            baseline_path_outcomes=(
                PathMitigationOutcome(
                    assessment_id=self.asm_id, path_id=p_elim, status=PathMitigationStatus.ELIMINATED,
                    baseline_group=_make_group(self.asm_id, p_elim, view=RiskView.POTENTIAL_UNVERIFIED, tech=80.0, bus=60.0, as_of=self.now),
                    mitigated_group=None,
                ),
                PathMitigationOutcome(
                    assessment_id=self.asm_id, path_id=p_blk, status=PathMitigationStatus.BLOCKED,
                    baseline_group=_make_group(self.asm_id, p_blk, view=RiskView.POTENTIAL_UNVERIFIED, tech=70.0, bus=50.0, as_of=self.now),
                    mitigated_group=_make_group(self.asm_id, p_blk, view=RiskView.BLOCKED, tech=None, bus=None, as_of=self.now),
                ),
                PathMitigationOutcome(
                    assessment_id=self.asm_id, path_id=p_red, status=PathMitigationStatus.REDUCED_RISK,
                    baseline_group=_make_group(self.asm_id, p_red, view=RiskView.POTENTIAL_UNVERIFIED, tech=60.0, bus=45.0, as_of=self.now),
                    mitigated_group=_make_group(self.asm_id, p_red, view=RiskView.POTENTIAL_UNVERIFIED, tech=40.0, bus=30.0, as_of=self.now),
                ),
                PathMitigationOutcome(
                    assessment_id=self.asm_id, path_id=p_unc, status=PathMitigationStatus.UNCHANGED,
                    baseline_group=_make_group(self.asm_id, p_unc, view=RiskView.POTENTIAL_UNVERIFIED, tech=50.0, bus=40.0, as_of=self.now),
                    mitigated_group=_make_group(self.asm_id, p_unc, view=RiskView.POTENTIAL_UNVERIFIED, tech=50.0, bus=40.0, as_of=self.now),
                ),
            ),
            newly_discovered_path_outcomes=(
                PathMitigationOutcome(
                    assessment_id=self.asm_id, path_id=p_new, status=PathMitigationStatus.NEWLY_DISCOVERED,
                    baseline_group=None,
                    mitigated_group=_make_group(self.asm_id, p_new, view=RiskView.POTENTIAL_UNVERIFIED, tech=45.0, bus=35.0, as_of=self.now),
                ),
            ),
            target_outcomes=(
                TargetMitigationOutcome(
                    target_node_id="HOST:cleared",
                    target_asset_id=_u(),
                    baseline_reachable=True,
                    mitigated_status=TargetReachabilityStatus.NO_LONGER_REACHABLE,
                    eliminated_baseline_path_ids=(p_elim,),
                    blocked_path_ids=(p_blk,),
                    enumeration_complete=True,
                ),
            ),
            eliminated_path_ids=(p_elim,),
            blocked_path_ids=(p_blk,),
            baseline_enumeration_complete=True,
            mitigated_enumeration_complete=True,
        )
        text = render_mitigation_text_report(comp)
        self.assertEqual(text.count("No real system configuration was changed or verified."), 1)
        self.assertNotIn("  Notice                :", text)
        self.assertIn(f"Path {p_elim}: status=eliminated", text)
        self.assertIn(f"Path {p_blk}: status=blocked", text)
        self.assertIn(f"Path {p_red}: status=reduced_risk", text)
        self.assertIn(f"Path {p_unc}: status=unchanged", text)
        self.assertIn(f"Path {p_new}: status=newly_discovered", text)
        self.assertIn("mitigated_status=no_longer_reachable", text)

        comp_mit_trunc = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=80.0),
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now),
            target_outcomes=(
                TargetMitigationOutcome(
                    target_node_id="HOST:cleared",
                    target_asset_id=_u(),
                    baseline_reachable=True,
                    mitigated_status=TargetReachabilityStatus.REACHABILITY_UNKNOWN,
                    enumeration_complete=False,
                ),
            ),
            baseline_enumeration_complete=True,
            mitigated_enumeration_complete=False,
        )
        self.assertIn("Mitigated Enumeration Complete : False", render_mitigation_text_report(comp_mit_trunc))

    def test_correction2_d_mutable_list_immutability_in_both_renderers(self) -> None:
        env = self._build_e2e_env(with_parallel_alternative=False, with_business_impact=True)
        recs = recommend_remediations(
            bundle=env["bundle"],
            projection=env["projection"],
            baseline_paths=env["paths"],
            baseline_transition_scores=env["t_scores"],
            baseline_path_scores=env["p_scores"],
            business_impact=env["impacts"],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertGreaterEqual(len(recs), 2)
        mutable_recs = list(reversed(recs))
        expected_unsorted_ids = [r.recommendation_id for r in mutable_recs]
        expected_sorted_ids = [r.recommendation_id for r in sorted(recs, key=lambda r: (r.rank, r.recommendation_id or ""))]

        doc = json.loads(render_mitigation_json_report(None, mutable_recs))
        text = render_mitigation_text_report(None, mutable_recs)

        # Caller's mutable list was never mutated or re-sorted in-place
        self.assertEqual([r.recommendation_id for r in mutable_recs], expected_unsorted_ids)
        self.assertEqual(doc["recommendation_ids"], expected_sorted_ids)
        self.assertLess(text.index("Rank 1:"), text.index("Rank 2:"))

    def test_correction2_e_and_l3_canonical_validation_and_report_id_delta_override(self) -> None:
        act = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Iso",
            target_asset_ids=(_u(),),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id, name="Valid", actions=(act,), created_at=self.now
        )
        comp = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=50.0),
            mitigated_summary=_make_summary(self.asm_id, as_of=self.now, tech_pu=50.0),
        )

        # 1. Negative zero (-0.0) normalized to 0.0
        neg_zero_delta = MitigationDeltaSummary(
            assessment_id=self.asm_id,
            comparison_id=comp.comparison_id or "",
            baseline_technical_peak=50.0,
            mitigated_technical_peak=50.0,
            raw_technical_delta=-0.0,
            technical_peak_reduction=-0.0,
            baseline_business_peak=None,
            mitigated_business_peak=None,
            raw_business_delta=None,
            business_peak_reduction=-0.0,
            paths_eliminated_or_blocked=0,
            newly_discovered_path_count=0,
            residual_positive_risk_path_count=1,
            mitigated_has_incomplete_positive_risk=False,
            baseline_enumeration_complete=True,
            mitigated_enumeration_complete=True,
            verification_status=VerificationStatus.UNVERIFIED,
        )
        raw_json = render_mitigation_json_report(comp, delta_summary=neg_zero_delta)
        self.assertNotIn("-0.0", raw_json)

        # 2. L3: different delta_summary overrides produce distinct report_ids
        alt_delta = MitigationDeltaSummary(
            assessment_id=self.asm_id,
            comparison_id=comp.comparison_id or "",
            baseline_technical_peak=50.0,
            mitigated_technical_peak=20.0,
            raw_technical_delta=30.0,
            technical_peak_reduction=30.0,
            baseline_business_peak=None,
            mitigated_business_peak=None,
            raw_business_delta=None,
            business_peak_reduction=0.0,
            paths_eliminated_or_blocked=1,
            newly_discovered_path_count=0,
            residual_positive_risk_path_count=1,
            mitigated_has_incomplete_positive_risk=False,
            baseline_enumeration_complete=True,
            mitigated_enumeration_complete=True,
            verification_status=VerificationStatus.UNVERIFIED,
        )
        doc1 = json.loads(raw_json)
        doc2 = json.loads(render_mitigation_json_report(comp, delta_summary=alt_delta))
        self.assertNotEqual(doc1["report_id"], doc2["report_id"])

        # 3. Non-finite float rejections (NaN, +inf, -inf)
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            bad_delta = MitigationDeltaSummary(
                assessment_id=self.asm_id,
                comparison_id=comp.comparison_id or "",
                baseline_technical_peak=50.0,
                mitigated_technical_peak=50.0,
                raw_technical_delta=bad_val,
                technical_peak_reduction=0.0,
                baseline_business_peak=None,
                mitigated_business_peak=None,
                raw_business_delta=None,
                business_peak_reduction=0.0,
                paths_eliminated_or_blocked=0,
                newly_discovered_path_count=0,
                residual_positive_risk_path_count=1,
                mitigated_has_incomplete_positive_risk=False,
                baseline_enumeration_complete=True,
                mitigated_enumeration_complete=True,
                verification_status=VerificationStatus.UNVERIFIED,
            )
            with self.assertRaises(InvalidMitigationScenarioError):
                render_mitigation_json_report(comp, delta_summary=bad_delta)

        # 4. Naive datetime rejection (from internal datetime normalizer on non-UTC-aware object if bypassed)
        from attack_path_analyzer.remediation.reporting import _normalize_dt
        with self.assertRaises(InvalidMitigationScenarioError):
            _normalize_dt(datetime(2026, 11, 28, 12, 0, 0))

        # 5. Type & validation error checks
        with self.assertRaises(TypeError):
            render_mitigation_json_report("not-a-comparison")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            render_mitigation_json_report(comp, "not-a-sequence")  # type: ignore[arg-type]
        with self.assertRaises(InvalidMitigationScenarioError):
            render_mitigation_json_report(comp, title="   ")

        wrong_comp_id_delta = MitigationDeltaSummary(
            assessment_id=self.asm_id,
            comparison_id="m14-comparison:different",
            baseline_technical_peak=50.0,
            mitigated_technical_peak=50.0,
            raw_technical_delta=0.0,
            technical_peak_reduction=0.0,
            baseline_business_peak=None,
            mitigated_business_peak=None,
            raw_business_delta=None,
            business_peak_reduction=0.0,
            paths_eliminated_or_blocked=0,
            newly_discovered_path_count=0,
            residual_positive_risk_path_count=1,
            mitigated_has_incomplete_positive_risk=False,
            baseline_enumeration_complete=True,
            mitigated_enumeration_complete=True,
            verification_status=VerificationStatus.UNVERIFIED,
        )
        with self.assertRaises(InvalidMitigationScenarioError):
            render_mitigation_json_report(comp, delta_summary=wrong_comp_id_delta)

        other_asm = _u()
        other_rec = RemediationRecommendation(
            rank=1,
            action=MitigationAction(
                assessment_id=other_asm,
                action_type=MitigationActionType.ISOLATE_ASSET,
                label="Other",
                target_asset_ids=(_u(),),
            ),
            technical_peak_reduction=0.0,
            business_peak_reduction=0.0,
            paths_eliminated_or_blocked=0,
            comparison=DomainMitigationComparison(
                assessment_id=other_asm,
                scenario=DomainMitigationScenario(
                    assessment_id=other_asm,
                    name="Other",
                    actions=(
                        MitigationAction(
                            assessment_id=other_asm,
                            action_type=MitigationActionType.ISOLATE_ASSET,
                            label="Other",
                            target_asset_ids=(_u(),),
                        ),
                    ),
                    created_at=self.now,
                ),
                baseline_summary=_make_summary(other_asm),
                mitigated_summary=_make_summary(other_asm),
            ),
        )
        with self.assertRaises(CrossAssessmentMitigationError):
            render_mitigation_json_report(comp, (other_rec,))


if __name__ == "__main__":
    unittest.main()
